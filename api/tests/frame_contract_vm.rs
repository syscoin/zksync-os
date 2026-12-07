#![cfg(feature = "dev-frame-vm")]
use alloy::rlp::{encode, Header};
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
use ruint::aliases::B160;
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
    ];
    for (i, program) in programs.iter().enumerate() {
        let address = B160::from_be_bytes(addr(i as u8));
        let mut props = AccountProperties::default();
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
        chain_config: Default::default(),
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
    check(&addr(0), 2_599, false, false);
    check(&addr(99), 50_000, false, false);
    let mut identity = [0; 20];
    identity[19] = 4;
    check(&identity, 50_000, false, false);
    check(&addr(0), 50_000, false, true);
}
