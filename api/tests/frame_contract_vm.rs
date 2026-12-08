#![cfg(feature = "dev-frame-vm")]
use alloy::{
    hex,
    rlp::{encode, Header},
};
use basic_bootloader::bootloader::{
    block_flow::{PostSystemInitOp, ZKHeaderPostInitOp},
    config::BasicBootloaderForwardSimulationConfig,
    runner::RunnerMemoryBuffers,
    transaction::rlp_encoded::frame_wire::FrameTransaction,
    transaction_flow::zk::ZkTransactionFlowOnlyEOA,
    BasicBootloader,
};
use basic_system::system_implementation::flat_storage_model::{
    address_into_special_storage_key, AccountProperties, ACCOUNT_PROPERTIES_STORAGE_ADDRESS,
};
use forward_system::{
    run::{
        make_oracle_for_proofs_and_dumps,
        test_impl::{InMemoryPreimageSource, InMemoryTree},
        BlockContext, NoFriProofSidecar,
    },
    system::system_types::ForwardRunningSystem,
};
use ruint::aliases::{B160, U256};
use zk_ee::{
    common_structs::{derive_flat_storage_key, system_hooks::HooksStorage},
    reference_implementations::{BaseResources, DecreasingNative},
    system::{
        metadata::zk_metadata::ZkMetadata, tracer::NopTracer, validator::NopTxValidator, Resource,
        Resources, System,
    },
};
use zksync_os_api::helpers::set_properties_code;
use zksync_os_interface::traits::TxListSource;

fn list(items: &[Vec<u8>]) -> Vec<u8> {
    let payload = items.concat();
    let mut encoded = Vec::new();
    Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut encoded);
    encoded.extend(payload);
    encoded
}

fn payload(address: &[u8; 20], limit: u64, explicit: bool) -> Vec<u8> {
    let mut claim = [0u8; 67];
    claim[31] = 1;
    if explicit {
        claim[63] = 2;
    }
    claim[64..].copy_from_slice(&[1, 2, 3]);
    let frame = list(&[
        encode(3u8),
        encode(0u8),
        encode(address.as_slice()),
        list(&[encode(limit), encode(0u8)]),
        encode(0u8),
        encode(claim.as_slice()),
    ]);
    let mut result = vec![6];
    result.extend(list(&[
        encode(31_337u64),
        list(&[]),
        encode(0u8),
        encode(&[0x12; 20][..]),
        list(&[frame]),
        list(&[encode(100_000u64), encode(0u8)]),
        list(&[]),
    ]));
    result
}

#[test]
fn contract_proofs_execute_real_evm_bytecode_in_pure_context() {
    std::thread::Builder::new()
        .stack_size(32 << 20)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
}

fn run() {
    let mut tree = InMemoryTree::<false>::empty();
    let mut preimages = InMemoryPreimageSource::default();
    let addr = |index: u8| {
        let mut bytes = [0x33; 20];
        bytes[19] = index;
        bytes
    };
    // The contract accepts exactly the canonical signed message. Explicit message 2 must be distinct.
    let original = payload(&addr(0), 50_000, false);
    let hash = FrameTransaction::decode(&original)
        .unwrap()
        .signature_hash();
    let mut verify_msg = vec![0x7f];
    verify_msg.extend(hash);
    verify_msg.extend_from_slice(&[
        0x60, 0x20, 0x35, 0x14, 0x60, 0x2b, 0x57, 0x5f, 0x5f, 0xfd, 0x5b, 0x00,
    ]);
    let mut delegation = vec![0xef, 0x01, 0x00];
    delegation.extend(addr(0));
    let programs = [
        verify_msg,
        vec![0x43, 0x50, 0],
        vec![0x5f, 0x54, 0],
        vec![0x60, 1, 0x5f, 0x55, 0],
        // Calling SHA-256 through STATICCALL is permitted. A non-precompile must cause an exceptional halt.
        vec![
            0x5f, 0x5f, 0x5f, 0x5f, 0x60, 2, 0x61, 0xff, 0xff, 0xfa, 0x15, 0x60, 0x0f, 0x57, 0,
            0x5b, 0x5f, 0x5f, 0xfd,
        ],
        vec![
            0x5f, 0x5f, 0x5f, 0x5f, 0x60, 0xff, 0x61, 0xff, 0xff, 0xfa, 0,
        ],
        vec![0x30, 0],
        vec![
            0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x60, 4, 0x61, 0xff, 0xff, 0xf1, 0,
        ],
        delegation,
        // Prefix fixture: a witness byte 0x42 at offset 64 is accepted.
        vec![
            0x60, 0x40, 0x35, 0x60, 0xf8, 0x1c, 0x60, 0x42, 0x14, 0x60, 0x0f, 0x57, 0x5f, 0x5f,
            0xfd, 0x5b, 0x00,
        ],
        claim_account(&addr(9), false),
        claim_account(&addr(9), true),
        vec![0x60, 1, 0x5f, 0x55, 0x60, 3, 0x5f, 0x5f, 0xaa],
        vec![0x60, 1, 0x5f, 0x5f, 0xaa],
        vec![0x60, 2, 0x5f, 0x5f, 0xaa],
        vec![0x5f, 0x5f, 0x5f, 0x5f, 0xb2, 0x60, 3, 0x5f, 0x5f, 0xaa],
        vec![0x60, 5, 0x60, 1, 0xb3, 0x60, 3, 0x5f, 0x5f, 0xaa],
        vec![0x00],
        rotation_account(),
        // Store the ABI word in slot zero, and emit an empty LOG0.
        vec![0x5f, 0x35, 0x5f, 0x55, 0x5f, 0x5f, 0xa0, 0x00],
        vec![0x5f, 0x5f, 0xfd],
        // Fail if transient zero was already written by a prior top-level frame.
        vec![
            0x5f, 0x5c, 0x15, 0x60, 9, 0x57, 0x5f, 0x5f, 0xfd, 0x5b, 0x60, 1, 0x5f, 0x5d, 0x00,
        ],
        // Deploy a one-byte STOP using CREATE2(0, initcode, 0); fail this frame if it failed.
        hex::decode("6360015ff35f525f6004601c5ff5156016575f5fa0005b5f5ffd").unwrap(),
    ];
    for (i, program) in programs.iter().enumerate() {
        let address = B160::from_be_bytes(addr(i as u8));
        let mut props = AccountProperties::default();
        props.balance = U256::from(1_000_000_000u64);
        let code = set_properties_code(&mut props, program);
        preimages.inner.insert(props.bytecode_hash, code);
        let key = derive_flat_storage_key(
            &ACCOUNT_PROPERTIES_STORAGE_ADDRESS,
            &address_into_special_storage_key(&address),
        );
        let hash = props.compute_hash();
        preimages.inner.insert(hash, props.encoding().to_vec());
        tree.cold_storage.insert(key, hash);
        tree.storage_tree.insert(&key, &hash);
    }
    let block = BlockContext::new_for_test();
    let metadata = ZkMetadata {
        block_level: block.clone(),
        tx_level: Default::default(),
        chain_config: zk_ee::system::metadata::chain_config::ChainConfig::new(
            31_337,
            false,
            1 << 24,
        )
        .unwrap(),
        _marker: Default::default(),
    };
    let oracle = make_oracle_for_proofs_and_dumps(
        block,
        tree,
        preimages,
        TxListSource {
            transactions: Default::default(),
        },
        NoFriProofSidecar,
        None,
        None,
        None,
        true,
        false,
    );
    let mut system =
        System::<ForwardRunningSystem>::init_from_metadata_and_oracle(metadata, oracle).unwrap();
    let mut hooks = HooksStorage::new_in(system.get_allocator());
    ZKHeaderPostInitOp::post_init_op::<BasicBootloaderForwardSimulationConfig>(
        &mut system,
        &mut hooks,
    )
    .unwrap();
    let mut heaps = Box::<[u8]>::new_uninit_slice(2 << 20);
    let mut outputs = Box::<[u8]>::new_uninit_slice(2 << 20);
    let mut memory = RunnerMemoryBuffers {
        heaps: &mut heaps,
        return_data: &mut outputs,
    };
    let mut check = |address: &[u8; 20], gas: u64, explicit: bool, expected: bool| {
        let raw = payload(address, gas, explicit);
        let tx = FrameTransaction::decode(&raw).unwrap();
        let validated = tx.validate_static().unwrap();
        let mut resources = <BaseResources<DecreasingNative> as Resource>::FORMAL_INFINITE;
        let initial = resources.ergs();
        let ok = BasicBootloader::<
            ForwardRunningSystem,
            ZkTransactionFlowOnlyEOA<ForwardRunningSystem>,
        >::verify_contract_proof(
            &mut system,
            &mut hooks,
            memory.reborrow(),
            &validated,
            0,
            &mut resources,
            &mut NopTracer::default(),
            &mut NopTxValidator,
        )
        .unwrap();
        assert_eq!(
            ok, expected,
            "{address:?} with {gas} gas, explicit={explicit}"
        );
        assert_eq!(initial.0 - resources.ergs().0, gas * 256);
    };
    for (index, ok) in [true, false, false, false, true, false, false, false, false]
        .into_iter()
        .enumerate()
    {
        check(&addr(index as u8), 50_000, false, ok);
    }
    check(&addr(0), 50_000, true, false);
    check(&addr(17), 2_999, false, false);
    check(&addr(17), 3_000, false, true);
    check(&addr(99), 50_000, false, false);
    let mut identity = [0; 20];
    identity[19] = 4;
    check(&identity, 50_000, false, false);
    check(&addr(0), 50_000, false, true);
    let mut prefix = |owner: u8, proofs: Vec<Vec<u8>>, verifies: Vec<(u8, u8)>, nonce: u64| {
        let mut frames = proofs;
        for (target, scope) in verifies {
            frames.push(frame(1, scope, &addr(target), 20_000, &[]));
        }
        let mut raw = vec![6];
        raw.extend(list(&[
            encode(31_337u64),
            list(&[]),
            encode(nonce),
            encode(addr(owner).as_slice()),
            list(&frames),
            list(&[encode(1_000_000_000u64), encode(1u64)]),
            list(&[]),
        ]));
        let tx = FrameTransaction::decode(&raw).unwrap();
        let checked = tx.validate_static().unwrap();
        let mut resources = <BaseResources<DecreasingNative> as Resource>::FORMAL_INFINITE;
        let observed = BasicBootloader::<
            ForwardRunningSystem,
            ZkTransactionFlowOnlyEOA<ForwardRunningSystem>,
        >::rehearse_contract_prefix(
            &mut system,
            &mut hooks,
            memory.reborrow(),
            &checked,
            &mut resources,
            &mut NopTracer::default(),
            &mut NopTxValidator,
        )
        .unwrap();
        assert!(system.frame_transaction.is_none());
        use zk_ee::system::IOSubsystem;
        let original_nonce = system
            .io
            .read_nonce(
                zk_ee::execution_environment_type::ExecutionEnvironmentType::NoEE,
                &mut resources,
                &B160::from_be_bytes(addr(owner)),
            )
            .unwrap();
        assert_eq!(original_nonce, 0);
        observed
    };
    let proof = |byte: u8| {
        let mut data = vec![0; 65];
        data[31] = 1;
        data[63] = 2;
        data[64] = byte;
        frame(3, 0, &addr(9), 20_000, &data)
    };
    let valid = prefix(10, vec![proof(0x42)], vec![(10, 3)], 0).unwrap();
    assert_eq!(valid.payer, B160::from_be_bytes(addr(10)));
    assert_eq!(valid.next_nonce, 1);
    assert!(valid.reserved > U256::ZERO);
    assert_eq!(
        valid.balance_after_reservation + valid.reserved,
        U256::from(1_000_000_000u64)
    );
    assert!(prefix(10, vec![proof(0x41)], vec![(10, 3)], 0).is_none());
    assert!(prefix(10, vec![], vec![(10, 3)], 0).is_none());
    assert!(prefix(11, vec![proof(0x42)], vec![(11, 3)], 0).is_none());
    assert!(prefix(10, vec![proof(0x42)], vec![(10, 3)], 1).is_none());
    assert!(prefix(12, vec![proof(0x42)], vec![(12, 3)], 0).is_none());
    // No payer can approve before the sender. A second execution approval invalidates VERIFY.
    assert!(prefix(14, vec![], vec![(13, 1), (14, 2)], 0).is_none());
    assert!(prefix(14, vec![], vec![(14, 2), (14, 2), (13, 1)], 0).is_none());
    let sponsored = prefix(14, vec![], vec![(14, 2), (13, 1)], 0).unwrap();
    assert_eq!(sponsored.payer, B160::from_be_bytes(addr(13)));
    assert_eq!(sponsored.next_nonce, 1);
    // Even an empty copy cannot read a PROOF frame. Current/future status is not observable.
    assert!(prefix(15, vec![proof(0x42)], vec![(15, 3)], 0).is_none());
    assert!(prefix(16, vec![proof(0x42)], vec![(16, 3)], 0).is_none());
    let mut sequence = |before_payer: bool, values: &[u64], body: &[(u8, u8, u8, u64, &[u8])]| {
        let mut frames = vec![];
        let paying = frame(1, 3, &addr(18), 30_000, &[]);
        for (i, &(mode, flags, index, state, data)) in body.iter().enumerate() {
            frames.push(list(&[
                encode(mode),
                encode(flags),
                encode(addr(index).as_slice()),
                list(&[encode(100_000u64), encode(state)]),
                encode(values.get(i).copied().unwrap_or(0u64)),
                encode(data),
            ]));
        }
        if before_payer {
            frames.push(paying);
        } else {
            frames.insert(0, paying);
        }
        let mut raw = vec![6];
        raw.extend(list(&[
            encode(31337u64),
            list(&[]),
            encode(0u8),
            encode(addr(18).as_slice()),
            list(&frames),
            list(&[encode(1_000_000_000u64), encode(1u64)]),
            list(&[]),
        ]));
        let tx = FrameTransaction::decode(&raw).unwrap();
        let envelope = tx.validate_static().unwrap();
        let mut resources = <BaseResources<DecreasingNative> as Resource>::FORMAL_INFINITE;
        let result = BasicBootloader::<
            ForwardRunningSystem,
            ZkTransactionFlowOnlyEOA<ForwardRunningSystem>,
        >::rehearse_contract_execution(
            &mut system,
            &mut hooks,
            memory.reborrow(),
            &envelope,
            &mut resources,
            &mut NopTracer::default(),
            &mut NopTxValidator,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            result.payer_balance_after_settlement
                + result.settlement.base_fee_paid
                + result.settlement.tip,
            U256::from(1_000_000_000u64)
        );
        result
    };
    use basic_bootloader::bootloader::block_flow::zk::receipt::frame::Status::{
        Failed, Skipped, Success,
    };
    let finished = sequence(
        false,
        &[],
        &[
            (2, 0, 18, 195_840, &[1]),
            (2, 0, 20, 0, &[]),
            (2, 0, 18, 0, &[2]),
        ],
    );
    assert_eq!(
        finished
            .frames
            .results
            .iter()
            .map(|r| r.status)
            .collect::<Vec<_>>(),
        [Success, Success, Failed, Success]
    );
    assert_eq!(finished.frames.results[1].state, 195_840);
    assert_eq!(finished.settlement.state_gas, 195_840);
    let shortage = sequence(
        false,
        &[],
        &[(2, 0, 18, 195_839, &[1]), (2, 0, 18, 0, &[2])],
    );
    assert_eq!(
        shortage
            .frames
            .results
            .iter()
            .map(|r| r.status)
            .collect::<Vec<_>>(),
        [Success, Failed, Failed]
    );
    assert_eq!(shortage.settlement.state_gas, 0);
    assert_eq!(shortage.frames.results[1].execution, 100_000);
    let mut one = [0; 32];
    one[31] = 1;
    let unroll = sequence(
        false,
        &[],
        &[
            (2, 0, 19, 97_920, &one),
            (2, 4, 19, 0, &[]),
            (2, 4, 20, 0, &[]),
            (2, 0, 19, 0, &[]),
            (2, 0, 21, 0, &[]),
            (2, 0, 21, 0, &[]),
        ],
    );
    assert_eq!(
        unroll
            .frames
            .results
            .iter()
            .map(|r| r.status)
            .collect::<Vec<_>>(),
        [Success, Success, Success, Failed, Skipped, Success, Success]
    );
    assert_eq!(
        unroll
            .frames
            .results
            .iter()
            .map(|r| r.logs)
            .collect::<Vec<_>>(),
        [0, 1, 0, 0, 0, 0, 0]
    );
    assert_eq!(unroll.frames.results[1].state, 97_920);
    let clear = sequence(false, &[], &[(2, 0, 19, 97_920, &one), (2, 0, 19, 0, &[])]);
    assert_eq!(clear.frames.results[1].state, 0);
    assert_eq!(clear.frames.results[2].state, 0);
    assert_eq!(clear.settlement.state_gas, 0);
    // 183600 for the newly created account and 1530 for its one runtime byte.
    let deployed = sequence(true, &[], &[(0, 0, 22, 185_130, &[])]);
    assert_eq!(deployed.frames.results[0].status, Success);
    assert_eq!(deployed.frames.results[0].state, 185_130);
    assert_eq!(deployed.frames.results[0].logs, 1);
    let failed = sequence(true, &[], &[(0, 0, 22, 185_129, &[])]);
    assert_eq!(failed.frames.results[0].status, Failed);
    assert_eq!(failed.frames.results[0].state, 0);
    assert_eq!(failed.frames.results[0].logs, 0);
    assert_eq!(failed.frames.results[1].status, Success);
    for (value, state_limit, gas) in [(1u64, 183_599u64, 100_000), (2_000_000_000, 0, 3_000)] {
        let payment = sequence(false, &[value], &[(2, 0, 33, state_limit, &[])]);
        let frame = &payment.frames.results[1];
        assert_eq!(
            (frame.status, frame.execution, frame.state, frame.logs),
            (Failed, gas, 0, 0)
        );
    }
    let mut verify_native = |raw: &[u8], expected: bool| {
        let tx = FrameTransaction::decode(raw).unwrap();
        let envelope = tx.validate_static().unwrap();
        let mut resources = <BaseResources<DecreasingNative> as Resource>::FORMAL_INFINITE;
        let ok = BasicBootloader::<
            ForwardRunningSystem,
            ZkTransactionFlowOnlyEOA<ForwardRunningSystem>,
        >::verify_frame_proof(
            &mut system,
            &mut hooks,
            memory.reborrow(),
            &envelope,
            0,
            &mut resources,
            &mut NopTracer::default(),
            &mut NopTxValidator,
        )
        .unwrap();
        assert_eq!(ok, expected);
    };
    // Deterministic 31337 Pali proxy fixture, also executed in Ethereum's Bogota reference VM.
    for fixture in [
        include_str!("fixtures/pali-proxy-548.hex"),
        include_str!("fixtures/pali-proxy-5777.hex"),
    ] {
        let mut raw = hex::decode(fixture.trim()).unwrap();
        verify_native(&raw, true);
        let witness = FrameTransaction::decode(&raw)
            .unwrap()
            .frames()
            .next()
            .unwrap()
            .proof()
            .unwrap()
            .1;
        let offset = witness.as_ptr() as usize - raw.as_ptr() as usize + witness.len() - 1;
        raw[offset] ^= 1;
        verify_native(&raw, false);
    }
    verify_native(
        &hex::decode(include_str!("fixtures/pali-proxy-proof-gas-short.hex").trim()).unwrap(),
        false,
    );
    check_frame_storage(&mut system);
}

fn frame(mode: u8, flags: u8, target: &[u8; 20], gas: u64, data: &[u8]) -> Vec<u8> {
    list(&[
        encode(mode),
        encode(flags),
        encode(target.as_slice()),
        list(&[encode(gas), encode(0u8)]),
        encode(0u8),
        encode(data),
    ])
}

fn claim_account(verifier: &[u8; 20], high_bits: bool) -> Vec<u8> {
    let mut code = vec![0x60, 2, 0x60, 1, 0x7f];
    let mut target = [0u8; 32];
    target[0] = u8::from(high_bits);
    target[12..].copy_from_slice(verifier);
    code.extend(target);
    code.extend([0xb4, 0x60, 0, 0x57, 0x5f, 0x5f, 0xfd]);
    let valid = code.len();
    code[valid - 5] = valid as u8;
    code.extend([0x5b, 0x60, 3, 0x5f, 0x5f, 0xaa]);
    code
}

fn check_frame_storage(system: &mut System<ForwardRunningSystem>) {
    use zk_ee::{
        execution_environment_type::ExecutionEnvironmentType::EVM,
        system::{IOSubsystem, IOSubsystemExt, SlotChange},
        utils::Bytes32,
    };

    let address = B160::from_limbs([0xfeed, 0, 0]);
    let slot = Bytes32::ZERO;
    let value = Bytes32::from_array([1; 32]);
    system.io.begin_next_tx();
    // Original zero is looked up in the real cache once; metering never warms it with a second read.
    let write = |system: &mut System<ForwardRunningSystem>, new_value| {
        let mut resources = <BaseResources<DecreasingNative> as Resource>::FORMAL_INFINITE;
        let before = resources.ergs().0;
        let change = system
            .io
            .storage_write_with_profile::<false, true>(
                EVM,
                &mut resources,
                &address,
                &slot,
                &new_value,
            )
            .unwrap();
        ((before - resources.ergs().0) / 256, change)
    };
    assert_eq!(write(system, value), (12_100, SlotChange::Allocate));
    assert_eq!(write(system, value), (100, SlotChange::None));
    let after_set = system.start_global_frame().unwrap();
    assert_eq!(write(system, Bytes32::ZERO), (100, SlotChange::Release));
    assert_eq!(system.io.get_refund_counter().ergs().0, 10_000 * 256);
    system.finish_global_frame(Some(&after_set)).unwrap();
    assert_eq!(system.io.get_refund_counter().ergs().0, 0);
    assert_eq!(write(system, value), (100, SlotChange::None));
    system.finish_valid_tx().unwrap();
    system.io.begin_next_tx();
    assert_eq!(write(system, Bytes32::ZERO), (12_100, SlotChange::None));
    assert_eq!(system.io.get_refund_counter().ergs().0, 11_616 * 256);
    assert_eq!(write(system, value), (100, SlotChange::None));
    assert_eq!(system.io.get_refund_counter().ergs().0, 10_000 * 256);
    system.finish_valid_tx().unwrap();
}

fn rotation_account() -> Vec<u8> {
    // VERIFY approves. SENDER selector 1 changes two storage slots; selector 2 checks both.
    let mut code = vec![
        0x36, 0x15, 0x60, 0, 0x57, 0x5f, 0x35, 0x60, 0xf8, 0x1c, 0x60, 2, 0x14, 0x60, 0, 0x57,
    ];
    code.extend([0x60, 1, 0x5f, 0x55, 0x60, 1, 0x60, 1, 0x55, 0]);
    code[14] = code.len() as u8;
    code.extend([
        0x5b, 0x5f, 0x54, 0x60, 1, 0x54, 0x16, 0x60, 0, 0x57, 0x5f, 0x5f, 0xfd,
    ]);
    let end = code.len();
    code[end - 5] = end as u8;
    code.extend([0x5b, 0]);
    code[3] = code.len() as u8;
    code.extend([0x5b, 0x60, 3, 0x5f, 0x5f, 0xaa]);
    code
}
