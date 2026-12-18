#![cfg(feature = "dev-frame-vm")]

use alloy::{
    consensus::{SignableTransaction, TxEip1559, TxEnvelope},
    primitives::{Address, Signature, TxKind},
};
use basic_system::system_implementation::flat_storage_model::{
    address_into_special_storage_key, AccountProperties, ACCOUNT_PROPERTIES_STORAGE_ADDRESS,
};
use forward_system::run::{
    output::BlockOutput,
    simulate_tx, simulate_tx_with_synthetic_estimate_tank,
    test_impl::{InMemoryPreimageSource, InMemoryTree},
    BlockContext,
};
use ruint::aliases::{B160, U256};
use zk_ee::{
    common_structs::derive_flat_storage_key,
    system::{metadata::chain_config::ChainConfig, tracer::NopTracer, validator::NopTxValidator},
    utils::Bytes32,
};
use zksync_os_api::helpers::{encode_envelope_2718, set_properties_code};
use zksync_os_interface::{
    error::InvalidTransaction,
    traits::EncodedTx,
    types::{ExecutionOutput, ExecutionResult},
};

const BASE: u64 = 1000;
const TIP: u64 = 7;
const CAP: u64 = 1500;
const PRICE: u64 = BASE + TIP;
const TANK_LIMIT: u64 = 60_000;
const CREDIT: u64 = PRICE * TANK_LIMIT;
const OTHER_CREDIT: u64 = 128;
const SENDER: [u8; 20] = [0x31; 20];
const TANK: [u8; 20] = [0x42; 20];
const COINBASE: [u8; 20] = [0x53; 20];

// Test-only contract exposing GASPRICE, sender's actual SYS balance, and the
// exact prepaid credit visible during APP. It touches the real mapping slot
// used by both precharge and refund. Empty return data is used for APP revert.
fn view_code(revert: bool) -> Vec<u8> {
    if revert {
        return vec![0x5f, 0x5f, 0xfd];
    }
    vec![
        0x3a, 0x5f, 0x52, // mstore(0, gasprice())
        0x33, 0x31, 0x60, 0x20, 0x52, // mstore(32, balance(caller()))
        0x33, 0x60, 0x60, 0x52, // mstore(96, caller())
        0x5f, 0x60, 0x80, 0x52, // mstore(128, 0)
        0x60, 0x40, 0x60, 0x60, 0x20, 0x54, // sload(keccak256(96, 64))
        0x60, 0x40, 0x52, 0x60, 0x60, 0x5f, 0xf3, // mstore(64, credit); return(0,96)
    ]
}

fn word(value: u64) -> Bytes32 {
    Bytes32::from_array(U256::from(value).to_be_bytes::<32>())
}

fn credit_slot(address: [u8; 20]) -> Bytes32 {
    let mut key = [0u8; 64];
    key[12..32].copy_from_slice(&address);
    Bytes32::from_array(alloy::primitives::keccak256(key).0)
}

fn put(tree: &mut InMemoryTree, key: Bytes32, value: Bytes32) {
    tree.cold_storage.insert(key, value);
    tree.storage_tree.insert(&key, &value);
}

fn fixture(balance: u64, credit: u64, revert: bool) -> (InMemoryTree, InMemoryPreimageSource) {
    let mut tree = InMemoryTree::empty();
    let mut preimages = InMemoryPreimageSource::default();
    for (address, balance, code) in [(SENDER, balance, vec![0x00]), (TANK, 0, view_code(revert))] {
        // The sender is deliberately a contract, as with a Frame account.
        // The call wrapper is simulated, never accepted as EOA authorization.
        let mut props = AccountProperties::default();
        props.balance = U256::from(balance);
        let code = set_properties_code(&mut props, &code);
        preimages.inner.insert(props.bytecode_hash, code);
        let hash = props.compute_hash();
        preimages.inner.insert(hash, props.encoding().to_vec());
        let key = derive_flat_storage_key(
            &ACCOUNT_PROPERTIES_STORAGE_ADDRESS,
            &address_into_special_storage_key(&B160::from_be_bytes(address)),
        );
        put(&mut tree, key, hash);
    }
    let tank = B160::from_be_bytes(TANK);
    put(
        &mut tree,
        derive_flat_storage_key(&tank, &credit_slot(SENDER)),
        word(credit),
    );
    put(
        &mut tree,
        derive_flat_storage_key(&tank, &word(1)),
        word(credit + OTHER_CREDIT),
    );
    #[cfg(feature = "zksys-5757")]
    {
        use basic_bootloader::bootloader::transaction::rlp_encoded::frame_wire::profile;
        put(
            &mut tree,
            profile::marker_key(),
            Bytes32::from_array(profile::ZKSYS_MARKER),
        );
        put(
            &mut tree,
            derive_flat_storage_key(&B160::from_limbs([0x800b, 0, 0]), &Bytes32::ZERO),
            word(profile::NEVM_CHAIN_ID),
        );
    }
    (tree, preimages)
}

fn chain_id() -> u64 {
    if cfg!(feature = "zksys-5757") {
        5757
    } else {
        31337
    }
}

fn envelope(limit: u64, value: u64) -> EncodedTx {
    let wrapper = TxEip1559 {
        chain_id: chain_id(),
        gas_limit: limit,
        max_fee_per_gas: CAP.into(),
        max_priority_fee_per_gas: TIP.into(),
        to: TxKind::Call(Address::from(TANK)),
        value: alloy::primitives::U256::from_be_bytes(U256::from(value).to_be_bytes::<32>()),
        ..Default::default()
    };
    let env: TxEnvelope = wrapper
        .into_signed(Signature::new(
            Default::default(),
            Default::default(),
            false,
        ))
        .into();
    EncodedTx::Rlp(encode_envelope_2718(&env), Address::from(SENDER))
}

fn block() -> BlockContext {
    BlockContext {
        eip1559_basefee: U256::from(BASE),
        native_price: U256::ONE,
        pubdata_price: U256::ONE,
        blob_fee: U256::ONE,
        coinbase: B160::from_be_bytes(COINBASE),
        ..BlockContext::new_for_test()
    }
}

fn encoded_result(output: &BlockOutput) -> [U256; 3] {
    let out = output.tx_results[0].as_ref().unwrap();
    let ExecutionResult::Success(ExecutionOutput::Call(bytes)) = &out.execution_result else {
        panic!("test APP did not return: {:?}", out.execution_result);
    };
    assert_eq!(bytes.len(), 96);
    core::array::from_fn(|i| U256::from_be_slice(&bytes[i * 32..(i + 1) * 32]))
}

fn updated_slot(output: &BlockOutput, slot: Bytes32) -> Option<U256> {
    let flat = derive_flat_storage_key(&B160::from_be_bytes(TANK), &slot).as_u8_array();
    output
        .storage_writes
        .iter()
        .find(|write| write.key.0 == flat)
        .map(|write| U256::from_be_bytes(write.value.0))
}

#[test]
fn priced_estimate_vm_keeps_real_sys_and_settles_the_selected_asset() {
    std::thread::Builder::new()
        .stack_size(32 << 20)
        .spawn(|| {
            let config = ChainConfig::new(chain_id(), false, 1 << 24).unwrap();
            let execute = |balance, credit, limit, value, revert| {
                let (state, preimages) = fixture(balance, credit, revert);
                simulate_tx_with_synthetic_estimate_tank(
                    config,
                    envelope(limit, value),
                    block(),
                    state,
                    preimages,
                    &mut NopTracer::default(),
                    &mut NopTxValidator,
                    B160::from_be_bytes(TANK),
                )
                .unwrap()
            };

            let (state, preimages) = fixture(0, CREDIT, false);
            assert!(matches!(
                simulate_tx(
                    config,
                    envelope(TANK_LIMIT, 0),
                    block(),
                    state,
                    preimages,
                    &mut NopTracer::default(),
                    &mut NopTxValidator,
                )
                .unwrap(),
                Err(InvalidTransaction::LackOfFundForMaxFee { .. })
            ));

            for initial_sys in [0, 500_000_000] {
                let output = execute(initial_sys, CREDIT, TANK_LIMIT, 0, false);
                assert_eq!(
                    encoded_result(&output),
                    [U256::from(PRICE), U256::from(initial_sys), U256::ZERO,]
                );
                let gas = output.tx_results[0].as_ref().unwrap().gas_used;
                assert_eq!(
                    updated_slot(&output, credit_slot(SENDER)),
                    Some(U256::from(CREDIT - gas * PRICE))
                );
                assert_eq!(
                    updated_slot(&output, credit_slot(COINBASE)),
                    Some(U256::from(gas * TIP))
                );
                assert_eq!(
                    updated_slot(&output, word(1)),
                    Some(U256::from(CREDIT + OTHER_CREDIT - gas * BASE))
                );
            }
            let output = execute(0, CREDIT, TANK_LIMIT, 0, true);
            let result = output.tx_results[0].as_ref().unwrap();
            assert!(matches!(
                result.execution_result,
                ExecutionResult::Revert(_)
            ));
            assert_eq!(
                updated_slot(&output, credit_slot(SENDER)),
                Some(U256::from(CREDIT - result.gas_used * PRICE))
            );
            assert_eq!(
                updated_slot(&output, credit_slot(COINBASE)),
                Some(U256::from(result.gas_used * TIP))
            );
            assert_eq!(
                updated_slot(&output, word(1)),
                Some(U256::from(CREDIT + OTHER_CREDIT - result.gas_used * BASE))
            );

            // Build both intervals from the same real fixture values. For this
            // control the application requires the full initial SYS balance to
            // still be visible, which is true for a tank-paid probe only.
            let funding = zk_ee::system::frame_context::fee_tank::FrameFeeBalances {
                native_sys: U256::from(500_000_000),
                tank: Some((U256::from(CREDIT), U256::from(CREDIT + OTHER_CREDIT))),
            };
            let ranges = funding
                .estimate_gas_regions(U256::ZERO, U256::from(PRICE), U256::from(CAP), 70_000)
                .unwrap();
            assert_eq!(ranges.tank.unwrap().last, TANK_LIMIT);
            assert_eq!(ranges.native.unwrap().first, TANK_LIMIT + 1);
            let selected = ranges
                .search(|limit| -> Result<bool, core::convert::Infallible> {
                    let out = execute(500_000_000, CREDIT, limit, 0, false);
                    let Ok(tx) = &out.tx_results[0] else {
                        return Ok(false);
                    };
                    let ExecutionResult::Success(ExecutionOutput::Call(_)) = &tx.execution_result
                    else {
                        return Ok(false);
                    };
                    Ok(encoded_result(&out)[1] == U256::from(500_000_000))
                })
                .unwrap()
                .unwrap();
            assert!(selected <= TANK_LIMIT);
            assert_eq!(
                encoded_result(&execute(500_000_000, CREDIT, selected, 0, false))[1],
                U256::from(500_000_000)
            );
            let native = execute(500_000_000, CREDIT, TANK_LIMIT + 1, 0, false);
            assert_eq!(
                encoded_result(&native),
                [
                    U256::from(PRICE),
                    U256::from(500_000_000 - (TANK_LIMIT + 1) * PRICE),
                    U256::from(CREDIT),
                ]
            );
            assert!(updated_slot(&native, credit_slot(SENDER)).is_none());
            for (limit, value) in [(TANK_LIMIT + 1, 0), (TANK_LIMIT, 1)] {
                let out = execute(0, CREDIT, limit, value, false);
                assert!(matches!(
                    &out.tx_results[0],
                    Err(InvalidTransaction::LackOfFundForMaxFee { .. })
                ));
                assert!(updated_slot(&out, credit_slot(SENDER)).is_none());
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn standard_priced_request_selects_a_tank_only_limit_with_zero_sys() {
    std::thread::Builder::new()
        .stack_size(32 << 20)
        .spawn(|| {
            use alloy::rpc::types::TransactionRequest;
            use serde_json::json;
            use zk_ee::system::frame_context::fee_tank::FrameFeeBalances;

            // The owned fixture accepts the standard method/request shape.
            // The trusted tank address is fixture configuration, not an RPC field.
            let raw = json!({"jsonrpc":"2.0","id":1,"method":"eth_estimateGas","params":[{
                "from": Address::from(SENDER), "to": Address::from(TANK),
                "gas": "0x11170", "maxFeePerGas": "0x5dc",
                "maxPriorityFeePerGas": "0x7", "value": "0x0"
            }]});
            assert_eq!(raw["method"], "eth_estimateGas");
            let req: TransactionRequest = serde_json::from_value(raw["params"][0].clone()).unwrap();
            let maximum = req.max_fee_per_gas.unwrap();
            let priority = req.max_priority_fee_per_gas.unwrap();
            let charged_price = (u128::from(BASE) + priority).min(maximum);
            let value = req.value.unwrap();
            let funding = FrameFeeBalances {
                native_sys: U256::ZERO,
                tank: Some((U256::from(CREDIT), U256::from(CREDIT + OTHER_CREDIT))),
            };
            let ranges = funding
                .estimate_gas_regions(
                    U256::from_be_bytes(value.to_be_bytes::<32>()),
                    U256::from(charged_price),
                    U256::from(maximum),
                    req.gas.unwrap(),
                )
                .unwrap();
            assert_eq!(ranges.tank.unwrap().last, TANK_LIMIT);
            assert!(ranges.native.is_none());
            let config = ChainConfig::new(chain_id(), false, 1 << 24).unwrap();
            let (tree, preimages) = fixture(0, CREDIT, false);
            let run = |limit| {
                let transaction = TxEip1559 {
                    chain_id: chain_id(),
                    gas_limit: limit,
                    to: req.to.unwrap(),
                    value,
                    max_fee_per_gas: maximum,
                    max_priority_fee_per_gas: priority,
                    input: req.input.clone().into_input().unwrap_or_default(),
                    ..Default::default()
                };
                let signature = Signature::new(Default::default(), Default::default(), false);
                let env: TxEnvelope = transaction.into_signed(signature).into();
                simulate_tx_with_synthetic_estimate_tank(
                    config,
                    EncodedTx::Rlp(encode_envelope_2718(&env), req.from.unwrap()),
                    block(),
                    tree.clone(),
                    preimages.clone(),
                    &mut NopTracer::default(),
                    &mut NopTxValidator,
                    B160::from_be_bytes(TANK),
                )
            };
            let limit = ranges
                .search(|limit| {
                    run(limit).map(|out| {
                        out.tx_results[0].as_ref().is_ok_and(|tx| {
                            matches!(tx.execution_result, ExecutionResult::Success(_))
                        })
                    })
                })
                .unwrap()
                .unwrap();
            let app = encoded_result(&run(limit).unwrap());
            assert_eq!(app[0], U256::from(PRICE));
            assert_eq!(app[1], U256::ZERO);
            assert_eq!(app[2], U256::from(CREDIT - PRICE * limit));
            let reply = json!({"jsonrpc":"2.0","id":raw["id"],"result":format!("0x{limit:x}")});
            assert!(reply["result"].as_str().unwrap().starts_with("0x"));
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn priced_api_probe_preserves_admit_and_judge() {
    use alloy::primitives::B256;
    use forward_system::run::RunBlockForward;
    use zksync_os_interface::{
        tracing::{AnyTxValidator, BeginTxContext, NopTracer, TxValidationResult, TxValidator},
        traits::{AnyBlockContext, PreimageSource, ReadStorage},
    };

    struct Context([U256; 256]);
    impl AnyBlockContext for Context {
        fn chain_id(&self) -> u64 {
            chain_id()
        }
        fn block_number(&self) -> u64 {
            1
        }
        fn block_hashes(&self) -> &[U256; 256] {
            &self.0
        }
        fn timestamp(&self) -> u64 {
            1
        }
        fn eip1559_basefee(&self) -> U256 {
            U256::from(BASE)
        }
        fn pubdata_price(&self) -> U256 {
            U256::ONE
        }
        fn native_price(&self) -> U256 {
            U256::ONE
        }
        fn coinbase(&self) -> Address {
            Address::from(COINBASE)
        }
        fn gas_limit(&self) -> u64 {
            100_000
        }
        fn pubdata_limit(&self) -> u64 {
            1_000_000
        }
        fn mix_hash(&self) -> U256 {
            U256::ZERO
        }
        fn blob_fee(&self) -> U256 {
            U256::ONE
        }
        fn is_gateway(&self) -> bool {
            false
        }
    }
    struct Slots(InMemoryTree);
    impl ReadStorage for Slots {
        fn read(&mut self, key: B256) -> Option<B256> {
            self.0
                .cold_storage
                .get(&Bytes32::from_array(key.0))
                .map(|v| B256::from(v.as_u8_array()))
        }
    }
    struct Preimages(InMemoryPreimageSource);
    impl PreimageSource for Preimages {
        fn get_preimage(&mut self, key: B256) -> Option<Vec<u8>> {
            self.0.inner.get(&Bytes32::from_array(key.0)).cloned()
        }
    }
    #[derive(Default)]
    struct Policy {
        admit: u8,
        judge: u8,
        deny_at: u8,
    }
    impl AnyTxValidator for Policy {
        fn as_evm(&mut self) -> Option<&mut impl TxValidator> {
            Some(self)
        }
    }
    impl TxValidator for Policy {
        fn begin_tx(&mut self, ctx: &BeginTxContext<'_>) -> TxValidationResult {
            self.admit += 1;
            assert_eq!(ctx.from, Address::from(SENDER));
            assert_eq!(ctx.to, Some(Address::from(TANK)));
            assert_eq!(ctx.gas_limit, TANK_LIMIT);
            assert_eq!(ctx.value, U256::ZERO);
            if self.deny_at == 1 {
                Err(InvalidTransaction::FilteredByValidator)
            } else {
                Ok(())
            }
        }
        fn finish_tx(&mut self) -> TxValidationResult {
            self.judge += 1;
            if self.deny_at == 2 {
                Err(InvalidTransaction::FilteredByValidator)
            } else {
                Ok(())
            }
        }
    }
    std::thread::Builder::new()
        .stack_size(32 << 20)
        .spawn(|| {
            let config = ChainConfig::new(chain_id(), false, 1 << 24).unwrap();
            let forward = RunBlockForward::default();
            for deny_at in [0, 1, 2] {
                let (state, preimages) = fixture(0, CREDIT, false);
                let mut policy = Policy {
                    deny_at,
                    ..Policy::default()
                };
                let result = forward
                    .simulate_tx_with_synthetic_estimate_tank(
                        config,
                        envelope(TANK_LIMIT, 0),
                        Context([U256::ZERO; 256]),
                        Slots(state),
                        Preimages(preimages),
                        &mut NopTracer,
                        &mut policy,
                        Address::from(TANK),
                    )
                    .unwrap();
                assert_eq!(policy.admit, 1);
                assert_eq!(policy.judge, u8::from(deny_at != 1));
                if deny_at == 0 {
                    let ExecutionResult::Success(ExecutionOutput::Call(bytes)) =
                        result.unwrap().execution_result
                    else {
                        panic!("paid probe failed")
                    };
                    assert_eq!(U256::from_be_slice(&bytes[..32]), U256::from(PRICE));
                    assert_eq!(U256::from_be_slice(&bytes[32..64]), U256::ZERO);
                } else {
                    assert!(matches!(
                        result,
                        Err(InvalidTransaction::FilteredByValidator)
                    ));
                }
            }
        })
        .unwrap()
        .join()
        .unwrap();
}
