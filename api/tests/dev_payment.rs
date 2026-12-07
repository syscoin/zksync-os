#![cfg(feature = "dev-frame-payment")]
use alloy::hex;
use basic_bootloader::bootloader::constants::BOOTLOADER_FORMAL_ADDRESS;
use basic_system::system_implementation::flat_storage_model::AccountProperties;
use forward_system::{
    run::{
        make_oracle_for_proofs_and_dumps_with_chain_config,
        test_impl::{InMemoryPreimageSource, InMemoryTree},
        BlockContext, NoFriProofSidecar,
    },
    system::system_types::ForwardRunningSystem,
};
use ruint::aliases::{B160, U256};
use zk_ee::{
    execution_environment_type::ExecutionEnvironmentType::NoEE,
    system::{
        metadata::{chain_config::ChainConfig, zk_metadata::ZkMetadata},
        IOSubsystem, Resource, System, SystemTypes,
    },
};
use zksync_os_api::dev_frame::*;
use zksync_os_interface::traits::TxListSource;

const CHAIN: u64 = 31337;
const BIRTH: &str = include_str!("fixtures/shrincs-metered-0.hex");
const NEXT: &str = include_str!("fixtures/shrincs-metered-1.hex");
type R = <ForwardRunningSystem as SystemTypes>::Resources;
fn seeded_storage(funds: U256) -> (InMemoryTree<false>, InMemoryPreimageSource) {
    let raw = hex::decode(BIRTH.trim()).unwrap();
    let sender = inspect(&raw, CHAIN).unwrap().sender;
    let mut tree = InMemoryTree::<false>::empty();
    let mut preimages = InMemoryPreimageSource::default();
    let props = AccountProperties {
        balance: funds,
        ..Default::default()
    };
    let hash = props.compute_hash();
    let key = account_properties_key(&sender);
    tree.cold_storage.insert(key, hash);
    tree.storage_tree.insert(&key, &hash);
    let mut corrupted = props.encoding();
    corrupted[47] ^= 1;
    preimages.inner.insert(hash, corrupted.to_vec());
    assert_eq!(
        authorize_from_storage(&raw, CHAIN, U256::ONE, &mut tree, &mut preimages).unwrap_err(),
        InspectionError::InvalidAccountPreimage
    );
    preimages.inner.insert(hash, props.encoding().to_vec());
    assert_eq!(
        authorize_from_storage(&raw, CHAIN, U256::ONE, &mut tree, &mut preimages)
            .unwrap()
            .next_nonce,
        1
    );
    (tree, preimages)
}
fn boot(
    funds: U256,
    queue: Vec<zksync_os_interface::traits::EncodedTx>,
) -> System<ForwardRunningSystem> {
    let (tree, preimages) = seeded_storage(funds);
    let chain = ChainConfig::new(CHAIN, false, 1 << 24).unwrap();
    let context = BlockContext {
        eip1559_basefee: U256::ONE,
        coinbase: B160::from_be_bytes([0x96; 20]),
        ..BlockContext::new_for_test()
    };
    let oracle = make_oracle_for_proofs_and_dumps_with_chain_config(
        chain,
        context,
        tree,
        preimages,
        TxListSource {
            transactions: queue.into(),
        },
        NoFriProofSidecar,
        None,
        None,
        None,
        false,
        false,
    );
    System::init_from_metadata_and_oracle(
        ZkMetadata {
            block_level: context,
            tx_level: Default::default(),
            chain_config: chain,
            _marker: Default::default(),
        },
        oracle,
    )
    .unwrap()
}
fn ledger(system: &mut System<ForwardRunningSystem>, sender: &[u8; 20]) -> (U256, u64, [u8; 32]) {
    let mut r = R::FORMAL_INFINITE;
    let a = B160::from_be_bytes(*sender);
    (
        system
            .io
            .get_nominal_token_balance(NoEE, &mut r, &a)
            .unwrap(),
        system.io.read_nonce(NoEE, &mut r, &a).unwrap(),
        system
            .io
            .storage_read::<false>(
                NoEE,
                &mut r,
                &BOOTLOADER_FORMAL_ADDRESS,
                &dev_commitment_slot(sender),
            )
            .unwrap()
            .as_u8_array(),
    )
}
fn run(
    s: &mut System<ForwardRunningSystem>,
) -> Result<payment::DevelopmentPayment, basic_bootloader::bootloader::errors::TxError> {
    payment::execute_next(s, &mut R::FORMAL_INFINITE.clone()).expect("next queued payment")
}
#[test]
fn native_os_payments_and_revert() {
    let birth = hex::decode(BIRTH.trim()).unwrap();
    let next = hex::decode(NEXT.trim()).unwrap();
    let parsed = inspect(&birth, CHAIN).unwrap();
    let funds = U256::from(10u128.pow(18));
    let quote = check_payment_authorization(
        &birth,
        CHAIN,
        U256::ONE,
        &SimulatedAccount {
            address: parsed.sender,
            nonce: 0,
            rotation: 0,
            balance: funds,
            has_code: false,
            installed_key: None,
        },
    )
    .unwrap();
    assert!(!parsed.value.is_zero());
    for (initial, ok) in [(funds, true), (quote.max_cost, false)] {
        let mut broken = birth.clone();
        broken[120] ^= 1;
        let from = alloy::primitives::Address::from(parsed.sender);
        let mut queue = vec![zksync_os_interface::traits::EncodedTx::Rlp(
            birth.clone(),
            alloy::primitives::Address::ZERO,
        )];
        for raw in [&broken, &birth, &birth, &next] {
            queue.push(zksync_os_interface::traits::EncodedTx::Rlp(
                raw.clone(),
                from,
            ));
        }
        let mut system = boot(initial, queue);
        let initial_state = ledger(&mut system, &parsed.sender);
        assert!(run(&mut system).is_err());
        assert_eq!(ledger(&mut system, &parsed.sender), initial_state);
        assert!(run(&mut system).is_err());
        assert_eq!(ledger(&mut system, &parsed.sender), initial_state);
        let result = run(&mut system).unwrap();
        assert_eq!(
            result.transaction_id,
            hex!("40c9e471f70eca589e682e46e6bbbdfd6f6b667047f995ba9daaa710ea641c10")
        );
        assert_eq!(result.action_succeeded, ok);
        assert_eq!(result.transaction_id, parsed.transaction_id);
        assert_eq!(result.state_gas, if ok { 281_520 } else { 97_920 });
        let value = if ok { parsed.value } else { U256::ZERO };
        let sender_after = ledger(&mut system, &parsed.sender);
        assert_eq!(
            sender_after,
            (
                initial - result.fee_burned - result.tip - value,
                1,
                quote.next_commitment
            )
        );
        assert_eq!(ledger(&mut system, &parsed.recipient).0, value);
        assert_eq!(ledger(&mut system, &[0x96; 20]).0, result.tip);
        assert!(run(&mut system).is_err());
        assert_eq!(ledger(&mut system, &parsed.sender), sender_after);
        if ok {
            let later = run(&mut system).unwrap();
            assert!(later.action_succeeded);
            assert_eq!(
                later.transaction_id,
                hex!("19433e4f4c379bd61fe8acaf360b812a305ad4abecd0319cf93572a8fb67999d")
            );
            assert_eq!(ledger(&mut system, &parsed.sender).1, 2);
            assert_eq!(ledger(&mut system, &parsed.sender).2, later.next_commitment);
        }
    }
}

#[test]
fn private_block_diffs_reopen_with_signed_successor() {
    use block::run_development_payment_block;
    use zksync_os_interface::traits::EncodedTx;
    let birth = hex::decode(BIRTH.trim()).unwrap();
    let next = hex::decode(NEXT.trim()).unwrap();
    let c = inspect(&birth, CHAIN).unwrap();
    let address = alloy::primitives::Address::from(c.sender);
    let chain = ChainConfig::new(CHAIN, false, 1 << 24).unwrap();
    let coinbase = [0x96; 20];
    let context = BlockContext {
        eip1559_basefee: U256::ONE,
        coinbase: B160::from_be_bytes(coinbase),
        gas_limit: 1_000_000,
        ..BlockContext::new_for_test()
    };
    let ample = U256::from(10u128.pow(18));
    let (mut tree, mut pre) = seeded_storage(ample);
    let escrow = authorize_from_storage(&birth, CHAIN, U256::ONE, &mut tree, &mut pre)
        .unwrap()
        .max_cost;
    for invalid in [
        EncodedTx::Abi(vec![]),
        EncodedTx::Rlp(vec![], address),
        EncodedTx::Rlp(vec![0; 8193], address),
    ] {
        assert!(
            run_development_payment_block(chain, context, tree.clone(), pre.clone(), invalid)
                .is_err()
        );
    }
    for (funds, should_pay) in [(ample, true), (escrow, false)] {
        let (mut tree, mut pre) = seeded_storage(funds);
        let original_root = *tree.storage_tree.root();
        let mut current_funds = funds;
        let mut received = U256::ZERO;
        let mut tips = U256::ZERO;
        for (i, raw) in [&birth, &next].into_iter().enumerate() {
            if i == 1 && !should_pay {
                break;
            }
            let previous_timestamp = if i == 0 { 0 } else { context.timestamp };
            let context = BlockContext {
                block_number: context.block_number + i as u64,
                timestamp: context.timestamp + i as u64,
                ..context
            };
            let auth = authorize_from_storage(raw, CHAIN, U256::ONE, &mut tree, &mut pre).unwrap();
            let envelope = EncodedTx::Rlp(raw.clone(), address);
            let parent = payment::guest::State {
                root: *tree.storage_tree.root(),
                next_free_slot: tree.storage_tree.next_free_slot,
            };
            if i == 0 && should_pay {
                let stale = payment::guest::State {
                    next_free_slot: parent.next_free_slot + 1,
                    ..parent
                };
                assert!(forward_system::run::private_payment_witness(
                    chain,
                    context,
                    tree.clone(),
                    pre.clone(),
                    envelope.clone(),
                    zk_ee::common_structs::ProofData {
                        state_root_view: stale,
                        last_block_timestamp: previous_timestamp
                    },
                )
                .is_err());
            }
            let (witness, proof_output) = forward_system::run::private_payment_witness(
                chain,
                context,
                tree.clone(),
                pre.clone(),
                envelope.clone(),
                zk_ee::common_structs::ProofData {
                    state_root_view: parent,
                    last_block_timestamp: previous_timestamp,
                },
            )
            .unwrap();
            let out = run_development_payment_block(
                chain,
                context,
                tree.clone(),
                pre.clone(),
                envelope.clone(),
            )
            .unwrap();
            assert_eq!(out.payment.action_succeeded, should_pay);
            assert_eq!(out.payment.next_commitment, auth.next_commitment);
            assert_eq!(out.payment.transaction_id, auth.claim.transaction_id);
            // Independently calculated from the Pali wire, with a one-wei base fee.
            let execution = if i == 0 { 558225u64 } else { 641889 };
            let state = match (i, should_pay) {
                (0, true) => 281520u64,
                (0, false) => 97920,
                _ => 0,
            };
            let burn = U256::from(execution + state);
            let tip = burn * U256::from(1_000_000_000);
            assert_eq!(
                (out.payment.execution_gas, out.payment.state_gas),
                (execution, state)
            );
            assert_eq!((out.payment.fee_burned, out.payment.tip), (burn, tip));
            let moved = if should_pay {
                auth.claim.value
            } else {
                U256::ZERO
            };
            current_funds -= burn + tip + moved;
            tips += tip;
            received += moved;
            for (k, v) in out.storage_writes {
                tree.cold_storage.insert(k, v);
                tree.storage_tree.insert(&k, &v);
            }
            for (h, b) in out.preimages {
                pre.inner.insert(h, b);
            }
            let expected = payment::guest::commitment(
                chain,
                &context,
                previous_timestamp,
                parent,
                payment::guest::State {
                    root: *tree.storage_tree.root(),
                    next_free_slot: tree.storage_tree.next_free_slot,
                },
                &out.payment,
            );
            assert_eq!(proof_output, expected);
            let vector = match (i, should_pay) {
                (0, true) => "3c6193da04dd5bffe448b18f58efd22da064b5415d784d355c2e1d0af97e549a",
                (1, true) => "1aee28240e07a1eef96d1877dc704fc7dac0e5e238a69f8050ce87b799648c62",
                (0, false) => "d7bcd1005470e89fe8e0624441d7049bf08d8120a31ec554e519ab372830dcbe",
                _ => unreachable!(),
            };
            assert_eq!(hex::encode(expected), vector);
            if let Some(dir) = std::env::var_os("SHRINCS_PAYMENT_WITNESS_DIR") {
                let path = std::path::Path::new(&dir).join(format!("{vector}.u32le"));
                std::fs::write(
                    path,
                    witness
                        .iter()
                        .flat_map(|w| w.to_le_bytes())
                        .collect::<Vec<_>>(),
                )
                .unwrap();
            }
            if let Some(dist) = std::env::var_os("SHRINCS_PRIVATE_PAYMENT_GUEST") {
                let rv = zksync_os_runner::Runner::new(dist.into()).run(&witness);
                let bytes: [u8; 32] =
                    core::array::from_fn(|i| rv.output[i / 4].to_le_bytes()[i % 4]);
                assert_eq!(bytes, expected);
                eprintln!(
                    "RV32 payment={} pubinput={} witness_words={}",
                    hex::encode(out.payment.transaction_id),
                    hex::encode(bytes),
                    witness.len()
                );
            }
            assert_ne!(*tree.storage_tree.root(), original_root);
            eprintln!("private development run funded={should_pay} payment={i} genesis={original_root:?} state_after={:?} sender={current_funds} recipient={received} coinbase={tips}",tree.storage_tree.root());
            let account = read_dev_account(&mut tree, &mut pre, &c.sender).unwrap();
            assert_eq!(
                (account.nonce, account.balance),
                (i as u64 + 1, current_funds)
            );
            assert_eq!(
                tree.cold_storage[&dev_commitment_key(&c.sender)].as_u8_array(),
                auth.next_commitment
            );
            assert_eq!(
                read_dev_account(&mut tree, &mut pre, &coinbase)
                    .unwrap()
                    .balance,
                tips
            );
            assert_eq!(
                read_dev_account(&mut tree, &mut pre, &c.recipient)
                    .unwrap()
                    .balance,
                received
            );
            let before = *tree.storage_tree.root();
            assert!(run_development_payment_block(
                chain,
                context,
                tree.clone(),
                pre.clone(),
                envelope
            )
            .is_err());
            assert_eq!(*tree.storage_tree.root(), before);
        }
    }
}
