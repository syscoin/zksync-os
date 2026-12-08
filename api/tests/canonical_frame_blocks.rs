#![cfg(feature = "dev-frame-vm")]
use alloy::{hex, primitives::Address};
use basic_bootloader::bootloader::transaction::rlp_encoded::frame_wire::{
    profile, FrameTransaction,
};
use basic_system::system_implementation::flat_storage_model::{
    address_into_special_storage_key, AccountProperties, ACCOUNT_PROPERTIES_STORAGE_ADDRESS,
};
use forward_system::run::{
    run_block_with_frame_receipts,
    test_impl::{InMemoryPreimageSource, InMemoryTree, NoopTxCallback},
    BlockContext, NoFriProofSidecar,
};
use ruint::aliases::{B160, U256};
use serde_json::Value;
use zk_ee::{
    common_structs::derive_flat_storage_key,
    system::{
        metadata::{chain_config::ChainConfig, zk_metadata::BlockHashes},
        tracer::NopTracer,
        validator::NopTxValidator,
    },
    utils::Bytes32,
};
use zksync_os_api::helpers::set_properties_code;
use zksync_os_interface::traits::{EncodedTx, TxListSource};

fn number(s: &str) -> U256 {
    U256::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}
fn fixed<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s).unwrap().try_into().unwrap()
}
fn key(a: &B160) -> Bytes32 {
    derive_flat_storage_key(
        &ACCOUNT_PROPERTIES_STORAGE_ADDRESS,
        &address_into_special_storage_key(a),
    )
}
fn put(tree: &mut InMemoryTree<false>, key: Bytes32, value: Bytes32) {
    tree.cold_storage.insert(key, value);
    tree.storage_tree.insert(&key, &value);
}

#[test]
fn two_pali_spends_match_reference_receipts_and_state_in_the_ordinary_block_loop() {
    std::thread::Builder::new()
        .stack_size(32 << 20)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
}

fn run() {
    // Pali's two signed transactions and Bogota reference poststates, exported by
    // syscoin/zksync-os-server Actions run 47956984025 (artifact SHA256 98803830…fdccef).
    let reference: Value =
        serde_json::from_str(include_str!("fixtures/eels-pali-private-frame-blocks.json")).unwrap();
    let mut tree = InMemoryTree::<false>::empty();
    let mut pre = InMemoryPreimageSource::default();
    for (address, alloc) in reference["alloc"].as_object().unwrap() {
        let address = B160::from_be_bytes(fixed::<20>(address));
        let mut props = AccountProperties {
            nonce: number(alloc["nonce"].as_str().unwrap()).try_into().unwrap(),
            balance: number(alloc["balance"].as_str().unwrap()),
            ..Default::default()
        };
        let code = hex::decode(alloc["code"].as_str().unwrap()).unwrap();
        if !code.is_empty() {
            let code = set_properties_code(&mut props, &code);
            pre.inner.insert(props.bytecode_hash, code);
        }
        let hash = props.compute_hash();
        pre.inner.insert(hash, props.encoding().to_vec());
        put(&mut tree, key(&address), hash);
        for (slot, value) in alloc["storage"].as_object().unwrap() {
            let path =
                derive_flat_storage_key(&address, &Bytes32::from_array(number(slot).to_be_bytes()));
            put(
                &mut tree,
                path,
                Bytes32::from_array(number(value.as_str().unwrap()).to_be_bytes()),
            );
        }
    }
    put(
        &mut tree,
        profile::marker_key(),
        Bytes32::from_array(profile::CANONICAL_MARKER),
    );
    let sender = B160::from_be_bytes(fixed::<20>(reference["sender"].as_str().unwrap()));
    let from = Address::from(sender.to_be_bytes::<20>());
    let mut history = [U256::ZERO; 256];
    let mut prior = None;
    let mut state_after = None;
    for (i, v) in reference["transactions"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let raw = hex::decode(v["raw"].as_str().unwrap()).unwrap();
        let tx = FrameTransaction::decode(&raw).unwrap();
        assert_eq!(
            tx.transaction_hash(),
            fixed::<32>(v["id"].as_str().unwrap())
        );
        let mut bad = raw.clone();
        let witness = tx.frames().next().unwrap().proof().unwrap().1;
        let offset = witness.as_ptr() as usize - raw.as_ptr() as usize + witness.len() - 1;
        bad[offset] ^= 1;
        let mut transactions = vec![
            EncodedTx::Rlp(bad, from),
            EncodedTx::Rlp(raw.clone(), Address::ZERO),
        ];
        if let Some(replay) = prior.take() {
            transactions.push(EncodedTx::Rlp(replay, from));
        }
        let config = ChainConfig::new(31_337, false, 1 << 24).unwrap();
        let context = BlockContext {
            block_hashes: BlockHashes(history),
            block_number: 1 + i as u64,
            timestamp: 1000 + i as u64,
            eip1559_basefee: U256::ONE,
            native_price: U256::ZERO,
            pubdata_price: U256::ZERO,
            blob_fee: U256::ONE,
            coinbase: B160::from_be_bytes([0xab; 20]),
            ..BlockContext::new_for_test()
        };
        if i == 0 {
            use alloy::{
                consensus::TxEip1559, primitives::TxKind, signers::local::PrivateKeySigner,
            };
            use zksync_os_interface::types::{ExecutionOutput, ExecutionResult};
            let guardian = Address::from(fixed::<20>("aaaa000000000000000000000000000000000088"));
            let call = zksync_os_api::helpers::sign_and_encode_alloy_tx(
                TxEip1559 {
                    chain_id: 31_337,
                    gas_limit: 200_000,
                    to: TxKind::Call(guardian),
                    input: hex::decode("5dab2420").unwrap().into(),
                    ..Default::default()
                },
                &PrivateKeySigner::from_slice(&[1; 32]).unwrap(),
            );
            let out = forward_system::run::simulate_tx(
                config,
                call.clone(),
                context,
                tree.clone(),
                pre.clone(),
                &mut NopTracer::default(),
                &mut NopTxValidator,
            )
            .unwrap()
            .unwrap();
            let ExecutionResult::Success(ExecutionOutput::Call(bytes)) = out.execution_result
            else {
                panic!("guardian account() simulation failed");
            };
            assert_eq!(
                bytes.as_slice(),
                &U256::from_be_slice(from.as_slice()).to_be_bytes::<32>()
            );
            transactions.push(call);
        }
        let accepted = transactions.len();
        transactions.push(EncodedTx::Rlp(raw.clone(), from));
        let (out, receipts) = run_block_with_frame_receipts(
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
        if i == 0 {
            assert!(matches!(
                out.tx_results[accepted - 1],
                Err(zksync_os_interface::error::InvalidTransaction::InvalidEncoding)
            ));
        }
        assert!(
            out.tx_results[..accepted].iter().all(Result::is_err),
            "{:?}",
            out.tx_results
        );
        assert!(
            out.tx_results[accepted].is_ok(),
            "tx {i}: {:?}",
            out.tx_results[accepted]
        );
        let expected_receipt = hex::decode(v["receipt"].as_str().unwrap()).unwrap();
        assert_eq!(
            receipts,
            vec![(accepted, expected_receipt)],
            "transaction {i}"
        );
        assert_eq!(
            U256::from(out.header.gas_used),
            number(v["headerGasUsed"].as_str().unwrap())
        );
        if let Some(dist) = std::env::var_os("ZKOS_CANONICAL_FRAME_GUEST") {
            use forward_system::run::{
                generate_batch_proof_input, test_impl::InMemoryBatchState, BatchBlockInput,
                StorageCommitment,
            };
            use zk_ee::common_structs::{DACommitmentScheme, ProofData};
            let generated = generate_batch_proof_input(
                ProofData {
                    state_root_view: StorageCommitment {
                        root: *tree.storage_tree.root(),
                        next_free_slot: tree.storage_tree.next_free_slot,
                    },
                    last_block_timestamp: context.timestamp - 1,
                },
                InMemoryBatchState {
                    tree: tree.clone(),
                    preimage_source: pre.clone(),
                },
                vec![BatchBlockInput {
                    block_context: context,
                    tx_source: TxListSource {
                        transactions: vec![EncodedTx::Rlp(raw.clone(), from)].into(),
                    },
                }],
                DACommitmentScheme::SyscoinPoDA,
                config,
            )
            .unwrap();
            assert_eq!(generated.block_outputs[0].header.hash(), out.header.hash());
            let pi = &generated.batch_public_input;
            if let Some(parent) = state_after {
                assert_eq!(pi.state_before, parent);
            }
            state_after = Some(pi.state_after);
            let run = zksync_os_runner::Runner::new(dist.into())
                .with_cycles(500_000_000)
                .run(&generated.prover_input);
            let registers: Vec<_> = run.output.into_iter().flat_map(u32::to_le_bytes).collect();
            assert_eq!(registers, pi.hash());
            eprintln!(
                "private canonical frame batch {} public input {}",
                i + 1,
                hex::encode(pi.hash())
            );
        }
        history.rotate_left(1);
        history[255] = U256::from_be_bytes(out.header.hash().0);
        for w in out.storage_writes {
            put(
                &mut tree,
                Bytes32::from_array(w.key.0),
                Bytes32::from_array(w.value.0),
            );
        }
        for (h, bytes) in out.published_preimages {
            pre.inner.insert(Bytes32::from_array(h.0), bytes);
        }
        let account = AccountProperties::decode(
            pre.inner[&tree.cold_storage[&key(&sender)]]
                .as_slice()
                .try_into()
                .unwrap(),
        );
        assert_eq!(
            U256::from(account.nonce),
            number(v["nonce"].as_str().unwrap())
        );
        assert_eq!(account.balance, number(v["balance"].as_str().unwrap()));
        for (slot, value) in v["storage"].as_object().unwrap() {
            let path =
                derive_flat_storage_key(&sender, &Bytes32::from_array(number(slot).to_be_bytes()));
            assert_eq!(
                tree.cold_storage[&path],
                Bytes32::from_array(number(value.as_str().unwrap()).to_be_bytes())
            );
        }
        prior = Some(raw);
    }
}
