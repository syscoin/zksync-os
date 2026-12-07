#![cfg(feature = "dev-frame-block")]
use alloy::{hex, primitives::Address};
use basic_system::system_implementation::flat_storage_model::AccountProperties;
use forward_system::run::{
    run_block,
    test_impl::{InMemoryPreimageSource, InMemoryTree, NoopTxCallback},
    BlockContext, NoFriProofSidecar,
};
use ruint::aliases::{B160, U256};
use zk_ee::{
    system::{metadata::chain_config::ChainConfig, tracer::NopTracer, validator::NopTxValidator},
    utils::Bytes32,
};
use zksync_os_api::{dev_frame::*, helpers::set_properties_code};
use zksync_os_interface::{
    traits::{EncodedTx, TxListSource},
    types::ExecutionResult,
};

fn priority_call(from: [u8; 20], to: [u8; 20]) -> EncodedTx {
    use alloy_sol_types::SolValue;
    let words = (
        U256::from(0x7f),
        U256::from_be_slice(&from),
        U256::from_be_slice(&to),
        U256::from(2_000_000),
        U256::ZERO,
        U256::ZERO,
        U256::ZERO,
        U256::ZERO,
        U256::ZERO,
        U256::ZERO,
        [U256::ZERO; 4],
        alloy::primitives::Bytes::from_static(&[1]),
        alloy::primitives::Bytes::new(),
        Vec::<alloy::primitives::B256>::new(),
        alloy::primitives::Bytes::new(),
        alloy::primitives::Bytes::new(),
    );
    EncodedTx::Abi(words.abi_encode_params())
}

#[test]
fn ordinary_blocks_commit_calls_and_reopen_after_revert() {
    let birth = hex::decode(include_str!("fixtures/shrincs-ordinary-call-0.hex").trim()).unwrap();
    let next = hex::decode(include_str!("fixtures/shrincs-ordinary-call-1.hex").trim()).unwrap();
    let (c, data) = inspect_local_call(&birth, 31337).unwrap();
    assert_eq!(data, [1]);
    let (c1, data) = inspect_local_call(&next, 31337).unwrap();
    assert_eq!(data, [0]);
    let legacy=hex::decode("02f867827a698001830186a28252089416000000000000000000000000000000000000018080c080a03116cdc626cb934eb57af20415dd4e6056acab377322807fa3551376feb72f2da0151a68094f0a7c6dbece5319eb4334f81803a7e9b1da5cf39408f82424674f15").unwrap();
    let ordinary: [u8; 20] = hex::decode("7e5f4552091a69125d5dfcb7b8c2659029395bdf")
        .unwrap()
        .try_into()
        .unwrap();
    let mut tree = InMemoryTree::<false>::empty();
    let mut pre = InMemoryPreimageSource::default();
    let funded = || AccountProperties {
        balance: U256::from(10u128.pow(18)),
        ..Default::default()
    };
    let mut contract = AccountProperties::default();
    // A nonzero input writes slot zero. A zero input attempts the same write then reverts.
    let code = hex::decode("60003560001a806000556010575f5ffd5b00").unwrap();
    let code = set_properties_code(&mut contract, &code);
    pre.inner.insert(contract.bytecode_hash, code);
    for (address, props) in [
        (c.sender, funded()),
        (ordinary, funded()),
        (c.recipient, contract),
    ] {
        let key = account_properties_key(&address);
        let hash = props.compute_hash();
        pre.inner.insert(hash, props.encoding().to_vec());
        tree.cold_storage.insert(key, hash);
        tree.storage_tree.insert(&key, &hash);
    }
    let marker = local_profile_key();
    assert_eq!(
        hex::encode(marker.as_u8_ref()),
        "0180a66fbcaa3faa511a69877c038bc5a705dafcb0dc608c9d5bbc26a10821c9"
    );
    tree.storage_tree
        .insert(&marker, &Bytes32::from_array(LOCAL_PROFILE_VALUE));
    tree.cold_storage
        .insert(marker, Bytes32::from_array(LOCAL_PROFILE_VALUE));
    let protected = hex!("2b5ad5c4795c026514f8317c7a215e218dccd6cf");
    let protected_balance = funded().balance;
    let props = funded();
    let key = account_properties_key(&protected);
    let hash = props.compute_hash();
    tree.cold_storage.insert(key, hash);
    tree.storage_tree.insert(&key, &hash);
    let slot = dev_commitment_key(&protected);
    let installed = Bytes32::from_array([0x35; 32]);
    tree.cold_storage.insert(slot, installed);
    tree.storage_tree.insert(&slot, &installed);
    let blocked =
        hex::decode(include_str!("fixtures/ordinary-registered-classical.hex").trim()).unwrap();
    let auth =
        hex::decode(include_str!("fixtures/ordinary-registered-authorization.hex").trim()).unwrap();
    let owner = Address::from(c.sender);
    let config = ChainConfig::new(31337, false, 1 << 24).unwrap();
    let mut corrupted = birth.clone();
    let last = corrupted.len() / 2;
    corrupted[last] ^= 1;
    let db = tempfile::tempdir().unwrap();
    let stored_block_state = db.path().join("state");
    let mut remaining = funded().balance;
    let queues = [
        vec![
            EncodedTx::Rlp(legacy, ordinary.into()),
            EncodedTx::Rlp(blocked, protected.into()),
            EncodedTx::Rlp(auth, ordinary.into()),
            EncodedTx::Rlp(corrupted, owner),
            EncodedTx::Rlp(birth.clone(), owner),
        ],
        vec![EncodedTx::Rlp(birth, owner), EncodedTx::Rlp(next, owner)],
    ];
    for (i, transactions) in queues.into_iter().enumerate() {
        if i > 0 {
            (tree, pre) =
                bincode::deserialize_from(std::fs::File::open(&stored_block_state).unwrap())
                    .unwrap();
        }
        let context = BlockContext {
            block_number: i as u64 + 1,
            timestamp: i as u64 + 2,
            eip1559_basefee: U256::from(100_000),
            native_price: U256::ONE,
            pubdata_price: U256::from(10),
            blob_fee: U256::ONE,
            coinbase: B160::from_be_bytes([0x96; 20]),
            ..BlockContext::new_for_test()
        };
        if i == 0 {
            let root_before = *tree.storage_tree.root();
            let simulated = forward_system::run::simulate_tx(
                config,
                transactions[1].clone(),
                context,
                tree.clone(),
                pre.clone(),
                &mut NopTracer::default(),
                &mut NopTxValidator,
            )
            .unwrap()
            .unwrap();
            assert!(matches!(
                simulated.execution_result,
                ExecutionResult::Success(_)
            ));
            assert_eq!(
                read_dev_account(&mut tree, &mut pre, &protected)
                    .unwrap()
                    .nonce,
                0
            );
            assert_eq!(
                tree.cold_storage[&dev_commitment_key(&protected)],
                installed
            );
            assert_eq!(*tree.storage_tree.root(), root_before);
            let priorities = run_block(
                config,
                context,
                tree.clone(),
                pre.clone(),
                TxListSource {
                    transactions: vec![
                        priority_call(protected, c.recipient),
                        priority_call(ordinary, c.recipient),
                    ]
                    .into(),
                },
                NoFriProofSidecar,
                None,
                NoopTxCallback,
                &mut NopTracer::default(),
                &mut NopTxValidator,
            )
            .unwrap();
            assert!(matches!(
                priorities.tx_results[0].as_ref().unwrap().execution_result,
                ExecutionResult::Revert(_)
            ));
            assert!(matches!(
                priorities.tx_results[1].as_ref().unwrap().execution_result,
                ExecutionResult::Success(_)
            ));
            let mut unmarked = tree.clone();
            unmarked.cold_storage.insert(marker, Bytes32::ZERO);
            unmarked.storage_tree.insert(&marker, &Bytes32::ZERO);
            let forward = run_block(
                config,
                context,
                unmarked,
                pre.clone(),
                TxListSource {
                    transactions: vec![
                        transactions[0].clone(),
                        transactions.last().unwrap().clone(),
                    ]
                    .into(),
                },
                NoFriProofSidecar,
                None,
                NoopTxCallback,
                &mut NopTracer::default(),
                &mut NopTxValidator,
            )
            .unwrap();
            assert!(forward.tx_results[0].is_ok());
            assert!(forward.tx_results[1].is_err());
        }
        let submitted = transactions.clone();
        let out = run_block(
            config,
            context,
            tree.clone(),
            pre.clone(),
            TxListSource {
                transactions: transactions.into(),
            },
            NoFriProofSidecar,
            None,
            NoopTxCallback,
            &mut NopTracer::default(),
            &mut NopTxValidator,
        )
        .unwrap();
        if let Some(dist) = std::env::var_os("ZKOS_ORDINARY_FRAME_GUEST") {
            use crypto::MiniDigest;
            use forward_system::run::{generate_proof_input, StorageCommitment};
            use zk_ee::common_structs::{DACommitmentScheme, ProofData};
            let parent = ProofData {
                state_root_view: StorageCommitment {
                    root: *tree.storage_tree.root(),
                    next_free_slot: tree.storage_tree.next_free_slot,
                },
                last_block_timestamp: context.timestamp - 1,
            };
            let accepted: Vec<_> = submitted
                .into_iter()
                .zip(&out.tx_results)
                .filter_map(|(tx, res)| res.is_ok().then_some(tx))
                .collect();
            let (words, guest_forward, _) = generate_proof_input(
                config,
                context,
                parent,
                DACommitmentScheme::BlobsZKsyncOS,
                tree.clone(),
                pre.clone(),
                TxListSource {
                    transactions: accepted.into(),
                },
                NoFriProofSidecar,
                None,
                NoopTxCallback,
            )
            .unwrap();
            assert!(guest_forward.tx_results.iter().all(Result::is_ok));
            assert!(guest_forward
                .storage_writes
                .iter()
                .map(|w| (w.key, w.value))
                .eq(out.storage_writes.iter().map(|w| (w.key, w.value))));
            let mut expected = crypto::blake2s::Blake2s256::new();
            for write in &out.storage_writes {
                expected.update(write.key.as_slice());
                expected.update(write.value.as_slice());
            }
            let output = zksync_os_runner::Runner::new(dist.into())
                .with_cycles(500_000_000)
                .run(&words);
            let bytes: Vec<u8> = output
                .output
                .into_iter()
                .flat_map(u32::to_le_bytes)
                .collect();
            assert_eq!(bytes, expected.finalize());
            eprintln!(
                "block {} guest diff {} cycles {:?}",
                i + 1,
                hex::encode(bytes),
                output.block_effective
            );
        }
        if i == 0 {
            assert!(out.tx_results[1].is_err());
            assert!(matches!(
                out.tx_results[2].as_ref().unwrap().execution_result,
                ExecutionResult::Success(_)
            ));
            assert!(out.tx_results[0].is_ok(), "{:?}", out.tx_results[0]);
        }
        let n = out.tx_results.len();
        assert!(out.tx_results[n - 2].is_err());
        let result = out.tx_results[n - 1].as_ref().unwrap();
        assert_eq!(
            matches!(result.execution_result, ExecutionResult::Success(_)),
            i == 0,
            "{result:?}"
        );
        for w in out.storage_writes {
            let k = Bytes32::from_array(w.key.0);
            let v = Bytes32::from_array(w.value.0);
            tree.storage_tree.insert(&k, &v);
            tree.cold_storage.insert(k, v);
        }
        for (hash, bytes) in out.published_preimages {
            pre.inner.insert(Bytes32::from_array(hash.0), bytes);
        }
        assert_eq!(
            read_dev_account(&mut tree, &mut pre, &c.sender)
                .unwrap()
                .nonce,
            i as u64 + 1
        );
        remaining -= U256::from(result.gas_used) * U256::from(100001);
        assert_eq!(
            read_dev_account(&mut tree, &mut pre, &c.sender)
                .unwrap()
                .balance,
            remaining
        );
        bincode::serialize_into(
            std::fs::File::create(&stored_block_state).unwrap(),
            &(&tree, &pre),
        )
        .unwrap();
        let protected_account = read_dev_account(&mut tree, &mut pre, &protected).unwrap();
        assert_eq!(protected_account.nonce, 0);
        assert!(!protected_account.versioning_data.is_delegated());
        assert_eq!(
            protected_account.balance,
            protected_balance + U256::from(23)
        );
        assert_eq!(
            tree.cold_storage[&dev_commitment_key(&protected)],
            installed
        );
        let claim = if i == 0 { &c } else { &c1 };
        assert_eq!(
            tree.cold_storage[&dev_commitment_key(&c.sender)].as_u8_ref(),
            &claim.verify_data[32..]
        );
        let slot = zk_ee::common_structs::derive_flat_storage_key(
            &B160::from_be_bytes(c.recipient),
            &Bytes32::ZERO,
        );
        assert_eq!(tree.cold_storage[&slot].as_u8_ref()[31], 1);
    }
}
