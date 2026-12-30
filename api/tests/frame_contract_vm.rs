#![cfg(feature = "dev-frame-vm")]
use alloy::{
    hex,
    rlp::{encode, Header},
};
use basic_bootloader::bootloader::{
    block_flow::{PostSystemInitOp, ZKHeaderPostInitOp},
    config::BasicBootloaderForwardSimulationConfig,
    runner::RunnerMemoryBuffers,
    transaction::rlp_encoded::frame_wire::{
        constraints::{ATOMIC_BATCH, REQUIRE_TRUE},
        FrameTransaction,
    },
    transaction_flow::zk::ZkTransactionFlowOnlyEOA,
    BasicBootloader,
};
use basic_system::system_implementation::flat_storage_model::{
    address_into_special_storage_key, AccountProperties, ACCOUNT_PROPERTIES_STORAGE_ADDRESS,
};
use forward_system::{
    run::{
        make_oracle_for_proofs_and_dumps,
        test_impl::{interface_tracer, InMemoryPreimageSource, InMemoryTree},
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

// Rehearse against the same domain as the selected SHRINCS guest profile.
#[cfg(feature = "zksys-5757")]
const FIXTURE_CHAIN_ID: u64 = 5757;
#[cfg(not(feature = "zksys-5757"))]
const FIXTURE_CHAIN_ID: u64 = 31337;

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
    proof_payload(address, limit, &claim)
}

fn proof_payload(address: &[u8; 20], limit: u64, claim: &[u8]) -> Vec<u8> {
    let frame = frame(3, 0, address, limit, claim);
    let mut result = vec![6];
    result.extend(list(&[
        encode(FIXTURE_CHAIN_ID),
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
        // Synthetic tank-funded accounts 23–26 only.
        rotation_account(),
        rotation_account(),
        rotation_account(),
        rotation_account(),
        whole_balance_token_fixture(&addr(23), &addr(17)),
        // SYSCOIN: 28 and 29 share an initially absent beneficiary. 30 has no balance.
        [&[0x73][..], &addr(40), &[0xff]].concat(),
        [&[0x73][..], &addr(40), &[0xff]].concat(),
        [&[0x73][..], &addr(41), &[0xff]].concat(),
        // SYSCOIN: an existing contract targeting itself makes no transfer.
        vec![0x30, 0xff],
        // Write slot 0, emit LOG0, and echo calldata as return data (revert data for value 2).
        hex::decode("60015f555f5fa0365f5f3734600214601557365ff35b365ffd").unwrap(),
    ];
    for (i, program) in programs.iter().enumerate() {
        let address = B160::from_be_bytes(addr(i as u8));
        let mut props = AccountProperties::default();
        props.balance = U256::from(if matches!(i, 23 | 26 | 30) {
            0u64
        } else {
            1_000_000_000u64
        });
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
    use zk_ee::utils::Bytes32;
    let tank = B160::from_be_bytes([0x44; 20]);
    let credit = 10_000_000_000u64;
    let total_credit = U256::from(credit * 2 + 2);
    let key_for_credit = |i| {
        let mut preimage = [0u8; 64];
        preimage[12..32].copy_from_slice(&addr(i));
        Bytes32::from_array(alloy::primitives::keccak256(preimage).0)
    };
    let mut total_slot_bytes = [0; 32];
    total_slot_bytes[31] = 1;
    let total_slot = Bytes32::from_array(total_slot_bytes);
    for (slot, amount) in [
        (key_for_credit(23), U256::from(credit)),
        (key_for_credit(24), U256::from(credit)),
        (key_for_credit(25), U256::ONE),
        (key_for_credit(26), U256::ONE),
        (total_slot, total_credit),
    ] {
        let key = derive_flat_storage_key(&tank, &slot);
        let value = Bytes32::from_array(amount.to_be_bytes::<32>());
        tree.cold_storage.insert(key, value);
        tree.storage_tree.insert(&key, &value);
    }
    let fixture_token_key = derive_flat_storage_key(&B160::from_be_bytes(addr(27)), &Bytes32::ZERO);
    let liquid = Bytes32::from_array(U256::from(77).to_be_bytes::<32>());
    tree.cold_storage.insert(fixture_token_key, liquid);
    tree.storage_tree.insert(&fixture_token_key, &liquid);
    let block = BlockContext::new_for_test();
    let metadata = ZkMetadata {
        block_level: block.clone(),
        tx_level: Default::default(),
        chain_config: zk_ee::system::metadata::chain_config::ChainConfig::new(
            FIXTURE_CHAIN_ID,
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
            encode(FIXTURE_CHAIN_ID),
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
    type BodyFrame<'a> = (u8, u8, u8, u64, &'a [u8]);
    let mut with_limit = |gas: u64, before_payer: bool, values: &[u64], body: &[BodyFrame<'_>]| {
        let mut frames = vec![];
        let paying = frame(1, 3, &addr(18), 30_000, &[]);
        for (i, &(mode, flags, index, state, data)) in body.iter().enumerate() {
            frames.push(list(&[
                encode(mode),
                encode(flags),
                encode(addr(index).as_slice()),
                list(&[encode(gas), encode(state)]),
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
            encode(FIXTURE_CHAIN_ID),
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
            // The Server routes even its no-op tracer through the interface adapter.
            &mut interface_tracer(&mut zksync_os_interface::tracing::NopTracer),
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
    // SYSCOIN: failed target access consumes the execution limit and rolls back warmth.
    let mut cold_charge = None;
    for (gas, status, next_cost) in [
        (500, Failed, 500),
        (2_999, Failed, 2_999),
        (3_000, Success, 100),
    ] {
        let tx = with_limit(gas, false, &[], &[(2, 0, 33, 0, &[]), (2, 0, 33, 0, &[])]);
        let body = &tx.frames.results[1..];
        assert_eq!(body.len(), 2);
        for (r, spent) in body.iter().zip([gas, next_cost]) {
            assert_eq!(
                (r.status, r.execution, r.state, r.logs),
                (status, spent, 0, 0)
            );
        }
        let fees = tx.settlement;
        assert_eq!(fees.block_execution_gas, fees.execution_gas);
        assert_eq!(fees.gas_used, fees.execution_gas);
        if status == Failed {
            // The two limits have the same encoded length and intrinsic cost.
            let overhead = fees.execution_gas - 2 * gas;
            assert_eq!(*cold_charge.get_or_insert(overhead), overhead);
        }
    }
    let mut one = [0; 32];
    one[31] = 1;
    // Keep the rotation outside the group. The next writes to both rolled-back
    // slots must cost the full new-slot charge, and the skipped frame costs zero.
    let batch = with_limit(
        48_000,
        false,
        &[],
        &[
            (2, 0, 18, 195_840, &[1]),
            (2, ATOMIC_BATCH, 19, 97_920, &one),
            (2, REQUIRE_TRUE | ATOMIC_BATCH, 32, 97_920, &[0; 32]),
            (2, 0, 19, 0, &[]),
            (2, 0, 18, 0, &[2]),
            (2, REQUIRE_TRUE, 32, 97_920, &one),
            (2, 0, 19, 97_920, &one),
        ],
    );
    let records = &batch.frames.results;
    assert_eq!(
        records
            .iter()
            .map(|r| (r.status, r.state, r.logs))
            .collect::<Vec<_>>(),
        [
            (Success, 0, 0),
            (Success, 195_840, 0),
            (Success, 0, 0),
            (Failed, 0, 0),
            (Skipped, 0, 0),
            (Success, 0, 0),
            (Success, 97_920, 1),
            (Success, 97_920, 1),
        ]
    );
    assert!(records[2].execution > 0 && records[3].execution > 0);
    assert_eq!(records[4].execution, 0);
    assert_eq!(batch.settlement.state_gas, 195_840 + 2 * 97_920);
    let mut sequence = |before_payer, values: &[u64], body: &[BodyFrame<'_>]| {
        with_limit(100_000, before_payer, values, body)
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
    let checked = sequence(false, &[], &[(2, REQUIRE_TRUE, 32, 97_920, &one)]);
    let ok = &checked.frames.results[1];
    assert_eq!((ok.status, ok.state, ok.logs), (Success, 97_920, 1));
    let mut dirty = one;
    dirty[0] = 1;
    let mut two = one;
    two[31] = 2;
    let mut extra = [0; 33];
    extra[..32].copy_from_slice(&one);
    for data in [&[][..], &[0; 32], &[1], &one[1..], &dirty, &two, &extra] {
        let unchecked = sequence(false, &[], &[(2, 0, 32, 97_920, data)]);
        let checked = sequence(false, &[], &[(2, REQUIRE_TRUE, 32, 97_920, data)]);
        let accepted = &unchecked.frames.results[1];
        let rejected = &checked.frames.results[1];
        assert_eq!(
            (accepted.status, accepted.state, accepted.logs),
            (Success, 97_920, 1)
        );
        assert_eq!(
            (rejected.status, rejected.state, rejected.logs),
            (Failed, 0, 0)
        );
        assert_eq!(rejected.execution, accepted.execution);
        assert_eq!(checked.settlement.state_gas, 0);
        assert_eq!(
            checked.settlement.execution_gas,
            unchecked.settlement.execution_gas
        );
    }
    // with_limit also checks full payer balance minus fees. No value can escape.
    for (value, target, data) in [(1, 32, &[0; 32][..]), (2, 32, &one), (1, 33, &[])] {
        let failed = sequence(false, &[value], &[(2, REQUIRE_TRUE, target, 183_600, data)]);
        let result = &failed.frames.results[1];
        assert_eq!((result.status, result.state, result.logs), (Failed, 0, 0));
    }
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
    // SYSCOIN: a failed SELFDESTRUCT must leave both the balance and the
    // beneficiary's cold, empty state intact for the next frame.
    for limit in [0, 183_599] {
        let tx = sequence(
            false,
            &[],
            &[
                (2, 0, 28, limit, &[]),
                (2, 0, 28, 183_600, &[]),
                (2, 0, 29, 0, &[]),
                (2, 0, 30, 0, &[]),
            ],
        );
        let body = &tx.frames.results[1..];
        assert_eq!(body.len(), 4);
        // 3,000 per frame target, PUSH20, 5,000 base. A cold beneficiary
        // adds 3,000. Only a positive transfer to an empty account adds 9,000.
        for (frame, expected) in body.iter().zip([
            (Failed, 100_000, 0),
            (Success, 20_003, 183_600),
            (Success, 8_003, 0),
            (Success, 11_003, 0),
        ]) {
            assert_eq!((frame.status, frame.execution, frame.state), expected);
        }
        assert_eq!(tx.settlement.state_gas, 183_600);
        // SYSCOIN: only the two funded transfers survive, including the
        // second payment to the now-existing beneficiary.
        assert_eq!(
            body.iter().map(|f| f.logs).collect::<Vec<_>>(),
            [0, 1, 1, 0]
        );
    }
    let same = sequence(false, &[], &[(2, 0, 31, 0, &[])]);
    assert_eq!(same.frames.results[1].status, Success);
    assert_eq!(same.frames.results[1].logs, 0);
    // SYSCOIN: an atomic sibling can undo a successful beneficiary allocation.
    let undo = sequence(false, &[], &[(2, 4, 28, 183_600, &[]), (2, 0, 20, 0, &[])]);
    let prior = &undo.frames.results[1];
    assert_eq!(
        (prior.status, prior.execution, prior.state),
        (Success, 20_003, 0)
    );
    assert_eq!(undo.frames.results[2].status, Failed);
    assert_eq!(undo.settlement.state_gas, 0);
    assert_eq!(prior.logs, 0);
    for (limit, status, state) in [(20_002, Failed, 0), (20_003, Success, 183_600)] {
        let tx = with_limit(limit, false, &[], &[(2, 0, 28, 183_600, &[])]);
        let frame = &tx.frames.results[1];
        assert_eq!(
            (frame.status, frame.execution, frame.state),
            (status, limit, state)
        );
        assert_eq!(tx.settlement.state_gas, state);
        assert_eq!(frame.logs, u32::from(status == Success));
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
        BaseResources::FORMAL_INFINITE.diff(resources)
    };
    #[cfg(feature = "zksys-5757")]
    {
        use dev_shrincs::{
            hash::{HashSuite, Sha256},
            Structure,
        };
        use zk_ee::system::Computational;

        let target = B160::from_limbs([0x0102, 0, 0]).to_be_bytes();
        let (sk, pk) = dev_shrincs::keygen(&[0x57; 48], Structure::unbalanced(255)).unwrap();
        // An explicit digest isolates the verifier charge and stays valid
        // across both execution limits.
        let digest = [0x57; 32];
        for (depth, gas, native) in [
            (1u8, 10_100, 1_000_000),
            (8, 10_100, 1_000_000),
            (9, 20_100, 2_000_000),
            (255, 20_100, 2_000_000),
            (0, 80_100, 8_000_000),
        ] {
            let counter = depth.checked_sub(1).map(u64::from);
            let signature = dev_shrincs::sign(&digest, b"", &sk, counter, None).unwrap();
            assert_eq!(signature[0], 255 - depth);
            let mut claim = Sha256::digest(&[&pk]).to_vec();
            claim.extend(digest);
            claim.extend(pk);
            claim.extend(signature);
            let charged = verify_native(&proof_payload(&target, gas, &claim), true);
            assert_eq!(charged.ergs().0, gas * 256);
            assert_eq!(charged.native().as_u64(), native);
            verify_native(&proof_payload(&target, gas - 1, &claim), false);
        }
    }
    #[cfg(not(feature = "zksys-5757"))]
    let signatures = [
        include_str!("fixtures/pali-proxy-548.hex")
            .trim()
            .to_owned(),
        include_str!("fixtures/pali-proxy-5777.hex")
            .trim()
            .to_owned(),
    ];
    #[cfg(feature = "zksys-5757")]
    let signatures = {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("fixtures/eels-pali-5757-value-blocks.json"))
                .unwrap();
        [0, 1].map(|i| {
            vectors["transactions"][i]["raw"]
                .as_str()
                .unwrap()
                .to_owned()
        })
    };
    for fixture in signatures {
        let mut raw = hex::decode(fixture).unwrap();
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
    #[cfg(not(feature = "zksys-5757"))]
    verify_native(
        &hex::decode(include_str!("fixtures/pali-proxy-proof-gas-short.hex").trim()).unwrap(),
        false,
    );
    let mut tank_sequence = |account: u8, app: u8, value: u64, tip: u64, state: u64| {
        let verify = list(&[
            encode(1u8),
            encode(3u8),
            encode(addr(account).as_slice()),
            list(&[encode(30_000u64), encode(state)]),
            encode(0u8),
            encode(&[] as &[u8]),
        ]);
        let mut data = Vec::new();
        if app == 27 {
            data.extend_from_slice(&[0xa9, 0x05, 0x9c, 0xbb]);
            data.extend_from_slice(&[0; 12]);
            data.extend_from_slice(&addr(17));
            data.extend_from_slice(&U256::from(77).to_be_bytes::<32>());
        }
        let execute = list(&[
            encode(2u8),
            encode(0u8),
            encode(addr(app).as_slice()),
            list(&[
                encode(60_000u64),
                encode(if app == 27 { 97_920u64 } else { 0 }),
            ]),
            encode(value),
            encode(data.as_slice()),
        ]);
        let mut calls = vec![verify, execute];
        if app == 27 {
            // Independent post-APP observation inside this same VM execution.
            calls.push(frame(2, 0, &addr(27), 20_000, &[]));
        }
        let mut raw = vec![6];
        raw.extend(list(&[
            encode(FIXTURE_CHAIN_ID),
            list(&[]),
            encode(0u8),
            encode(addr(account).as_slice()),
            list(&calls),
            list(&[encode(1_000_000_000u64), encode(tip)]),
            list(&[]),
        ]));
        let tx = FrameTransaction::decode(&raw).unwrap();
        let envelope = tx.validate_static().unwrap();
        let mut resources = <BaseResources<DecreasingNative> as Resource>::FORMAL_INFINITE;
        let trial = BasicBootloader::<
            ForwardRunningSystem,
            ZkTransactionFlowOnlyEOA<ForwardRunningSystem>,
        >::rehearse_contract_execution_with_synthetic_tank(
            &mut system,
            &mut hooks,
            memory.reborrow(),
            &envelope,
            &mut resources,
            &mut NopTracer::default(),
            &mut NopTxValidator,
            tank,
        )
        .unwrap();

        // Success is disposable too; the parent nonce, SYS and prepaid
        // balances must still apply after the entire rehearsal rolls back.
        use zk_ee::execution_environment_type::ExecutionEnvironmentType::NoEE;
        use zk_ee::system::{IOSubsystem, IOSubsystemExt};
        let sender = B160::from_be_bytes(addr(account));
        assert_eq!(
            system.io.read_nonce(NoEE, &mut resources, &sender).unwrap(),
            0
        );
        let expected_balance = if account == 23 || account == 26 {
            0u64
        } else {
            1_000_000_000u64
        };
        assert_eq!(
            system
                .io
                .get_nominal_token_balance(NoEE, &mut resources, &sender)
                .unwrap(),
            U256::from(expected_balance)
        );
        let expected_credit = if account == 23 || account == 24 {
            credit
        } else {
            1
        };
        let observed = system
            .io
            .fee_ledger_storage_read(&mut resources, &tank, &key_for_credit(account))
            .unwrap();
        assert_eq!(
            U256::from_be_bytes(observed.as_u8_array()),
            U256::from(expected_credit)
        );
        let observed = system
            .io
            .fee_ledger_storage_read(&mut resources, &tank, &total_slot)
            .unwrap();
        assert_eq!(U256::from_be_bytes(observed.as_u8_array()), total_credit);
        trial
    };
    use zk_ee::system::frame_context::fee_tank::TANK_STATE_GAS_PER_DIFF;
    use zksync_os_api::frame_receipt::FrameFeeAsset;
    let budget = 3 * TANK_STATE_GAS_PER_DIFF;
    for (account, app, expected_status) in [(23, 27, Success), (24, 20, Failed)] {
        let trial = tank_sequence(account, app, 0, 7, budget).unwrap();
        let credits = trial.tank_after_settlement.unwrap();
        let fee = trial.frames.observed_fee;
        assert_eq!(fee.asset(), FrameFeeAsset::PrepaidZkSys { tank });
        assert_eq!(fee.payer(), B160::from_be_bytes(addr(account)));
        assert_eq!(fee.base(), trial.settlement.base_fee_paid);
        assert_eq!(fee.tip(), trial.settlement.tip);
        assert_eq!(fee.refund(), trial.settlement.payer_refund);
        assert_eq!(fee.reserved(), fee.base() + fee.tip() + fee.refund());
        assert_eq!(trial.frames.results[1].status, expected_status);
        if account == 23 {
            // Transfer required the exact full amount and the later frame
            // checked both balances before the disposable parent rollback.
            assert_eq!(trial.frames.results[2].status, Success);
            assert_eq!(trial.frames.results[1].state, 97_920);
        }
        assert_eq!(trial.frames.results[0].state, budget);
        assert!(trial.settlement.tip > U256::ZERO);
        assert_eq!(credits.coinbase, Some(trial.settlement.tip));
        assert_eq!(credits.total, total_credit - trial.settlement.base_fee_paid);
        assert_eq!(
            credits.payer,
            U256::from(credit) - trial.settlement.base_fee_paid - trial.settlement.tip
        );
    }
    let no_tip = tank_sequence(23, 17, 0, 0, 2 * TANK_STATE_GAS_PER_DIFF).unwrap();
    assert_eq!(no_tip.settlement.tip, U256::ZERO);
    assert_eq!(no_tip.tank_after_settlement.unwrap().coinbase, None);
    let fallback = tank_sequence(25, 17, 0, 7, 0).unwrap();
    assert!(fallback.tank_after_settlement.is_none());
    let fee = fallback.frames.observed_fee;
    assert_eq!(fee.asset(), FrameFeeAsset::NativeSys);
    assert_eq!(fee.reserved(), fee.base() + fee.tip() + fee.refund());
    assert!(fallback.payer_balance_after_settlement < U256::from(1_000_000_000u64));
    assert!(tank_sequence(26, 17, 0, 7, budget).is_none());
    assert!(tank_sequence(23, 17, 1, 7, budget).is_none());
    assert!(tank_sequence(23, 17, 0, 7, budget - 1).is_none());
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

// Test-only subset of ERC-20: send the entire slot-0 balance from one
// authorized owner to one fixed recipient, storing the result in slot 1.
// An empty call checks that those exact balances were observed after sending.
fn whole_balance_token_fixture(owner: &[u8; 20], recipient: &[u8; 20]) -> Vec<u8> {
    fn require(code: &mut Vec<u8>, condition: &[u8]) {
        code.extend(condition);
        let jump = code.len();
        // PUSH1 destination; JUMPI; PUSH0 PUSH0 REVERT; JUMPDEST.
        code.extend([0x60, 0, 0x57, 0x5f, 0x5f, 0xfd, 0x5b]);
        code[jump + 1] = u8::try_from(jump + 6).unwrap();
    }
    let mut code = vec![0x36, 0x15, 0x60, 0, 0x57]; // Branch on empty calldata.
    require(&mut code, &[0x36, 0x60, 68, 0x14]); // CALLDATASIZE == 68.
    require(
        &mut code,
        &[
            0x5f, 0x35, 0x60, 224, 0x1c, 0x63, 0xa9, 0x05, 0x9c, 0xbb, 0x14,
        ],
    );
    let mut check_caller = vec![0x33, 0x73];
    check_caller.extend(owner);
    check_caller.push(0x14);
    require(&mut code, &check_caller);
    let mut check_recipient = vec![0x60, 4, 0x35, 0x73];
    check_recipient.extend(recipient);
    check_recipient.push(0x14);
    require(&mut code, &check_recipient);
    require(&mut code, &[0x60, 36, 0x35, 0x5f, 0x54, 0x14]); // Full balance.
                                                             // Update the two liquid-balance slots, then return successfully.
    code.extend([0x5f, 0x5f, 0x55, 0x60, 36, 0x35, 0x60, 1, 0x55, 0x00]);
    code[3] = u8::try_from(code.len()).unwrap();
    code.push(0x5b);
    require(&mut code, &[0x5f, 0x54, 0x15]); // Old balance == 0.
    require(&mut code, &[0x60, 1, 0x54, 0x60, 77, 0x14]); // New == 77.
    code.push(0x00);
    code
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
