use super::*;
use crate::bootloader::{
    block_flow::NopTransactionDataKeeper,
    constants::BOOTLOADER_FORMAL_ADDRESS,
    transaction::{
        charge_keccak,
        rlp_encoded::frame_wire::{profile, FrameTransaction, TYPE},
        Transaction, TxEncodingFormat, TxEncodingFormatQuery, TxFromQuery,
    },
    transaction_flow::{
        gas_helpers::{
            calculate_l2_tx_intrinsic_computational_native_resources, create_resources_for_tx,
            L2TxIntrinsicNativeInput,
        },
        zk::{ZkTransactionFlowOnlyEOA, ZkTxResult},
    },
};
use zk_ee::{
    oracle::simple_oracle_query::SimpleOracleQuery,
    system::{
        metadata::zk_metadata::{TxLevelMetadata, ZkMetadata},
        validator::BeginTxContext,
        Computational,
    },
    utils::{u256_try_to_u64, Bytes32, UsizeAlignedByteBox},
};

impl<S: EthereumLikeTypes<Metadata = ZkMetadata>> BasicBootloader<S, ZkTransactionFlowOnlyEOA<S>>
where
    S::IO: IOSubsystemExt,
{
    pub(crate) fn canonical_block_profile(
        system: &mut System<S>,
    ) -> Result<bool, BootloaderSubsystemError> {
        // SYSCOIN: A release witness cannot select another chain, DA mode, or authorization profile.
        let chain = system.get_chain_id();
        #[cfg(feature = "zksys-5757")]
        if chain != profile::ZKSYS_CHAIN_ID
            || system.get_chain_config().pubdata_content()
                != zk_ee::common_structs::da_commitment_scheme::PubdataContent::FullPubdata
        {
            return Err(zk_ee::internal_error!(
                "zkSYS release requires chain 5757 and full pubdata"
            )
            .into());
        }
        #[cfg(not(feature = "zksys-5757"))]
        if chain != 31_337 {
            return Ok(false);
        }
        // Every attempt uses the parent's marker, even when an upgrade runs first.
        let mut resources = S::Resources::FORMAL_INFINITE;
        let value = system.io.storage_read::<false>(
            ExecutionEnvironmentType::NoEE,
            &mut resources,
            &BOOTLOADER_FORMAL_ADDRESS,
            &Bytes32::from_array(profile::MARKER_SLOT),
        )?;
        let canonical =
            profile::from_marker(chain, value.as_u8_array()) == profile::FrameProfile::Canonical;
        #[cfg(feature = "zksys-5757")]
        if !canonical {
            return Err(zk_ee::internal_error!("missing zkSYS mainnet frame profile").into());
        }
        Ok(canonical)
    }

    pub(crate) fn process_canonical_block_transaction<'a, Config: BasicBootloaderExecutionConfig>(
        buffer: UsizeAlignedByteBox<S::Allocator>,
        system: &mut System<S>,
        hooks: &mut HooksStorage<S, S::Allocator>,
        memories: RunnerMemoryBuffers<'a>,
        first: bool,
        keeper: &mut NopTransactionDataKeeper,
        tracer: &mut impl Tracer<S>,
        validator: &mut impl TxValidator<S>,
        execution_used: u64,
        state_used: u64,
    ) -> Result<ZkTxResult<'a>, TxError>
    where
        S: 'a,
    {
        if buffer.as_slice().first() != Some(&TYPE) {
            let tx = Transaction::try_from_buffer(buffer, system)?;
            // eth_call wraps a read in an ordinary Ethereum transaction. Only its dedicated
            // simulation configuration can run that wrapper on a canonical-frame chain.
            if !Config::SIMULATION && !tx.is_upgrade() && !tx.is_l1_l2() && !tx.is_service() {
                return Err(InvalidTransaction::InvalidEncoding.into());
            }
            return Self::process_parsed_transaction::<Config>(
                tx, system, hooks, memories, first, keeper, tracer, validator,
            );
        }

        if !matches!(
            TxEncodingFormatQuery::get(system.io.oracle(), &())?,
            TxEncodingFormat::Rlp
        ) {
            return Err(InvalidTransaction::InvalidEncoding.into());
        }
        let supplied_sender = TxFromQuery::get(system.io.oracle(), &())?;
        let raw = buffer.as_slice();
        let tx = FrameTransaction::decode(raw)?;
        let sender = B160::from_be_bytes(*tx.header().sender);
        if sender != supplied_sender {
            return Err(InvalidTransaction::IncorrectFrom {
                tx: supplied_sender,
                recovered: sender,
            }
            .into());
        }
        if tx.header().chain_id != U256::from(system.get_chain_id()) {
            return Err(InvalidTransaction::InvalidChainId.into());
        }
        let validated = tx
            .validate_static()
            .map_err(|_| InvalidTransaction::InvalidEncoding)?;
        let limits = validated.gas();
        let execution = (limits.intrinsic + limits.frame_execution).max(limits.calldata_floor);
        let block_limit = system.get_gas_limit();
        if execution > system.get_individual_tx_gas_limit() {
            return Err(InvalidTransaction::CallerGasLimitMoreThanTxLimit.into());
        }
        if execution > block_limit.saturating_sub(execution_used)
            || limits.frame_state > block_limit.saturating_sub(state_used)
        {
            return Err(InvalidTransaction::BlockGasLimitReached.into());
        }
        let fee = validated
            .fee_budget(
                system.get_eip1559_basefee(),
                system.get_blob_base_fee_per_gas(),
            )
            .map_err(|_| InvalidTransaction::OverflowPaymentInTransaction)?;
        let native_price = system.get_native_price();
        let native_budget = tx
            .header()
            .max_fee
            .checked_div(native_price)
            .map_or(0, |n| u256_try_to_u64(&n).unwrap_or(u64::MAX));
        let native_per_byte = u256_try_to_u64(
            &system
                .get_pubdata_price()
                .checked_div(native_price)
                .unwrap_or_default(),
        )
        .ok_or(InvalidTransaction::PubdataPriceTooHigh)?;
        // Bound decoding, hashing and execution by the same computational cap as other L2 transactions.
        // The profile bills its protocol EVM gas; the native coverage check below prevents subsidised inclusion.
        let intrinsic =
            calculate_l2_tx_intrinsic_computational_native_resources(&L2TxIntrinsicNativeInput {
                calldata_byte_length: raw.len() as u64,
                free_native: native_price.is_zero(),
                ..Default::default()
            });
        let (mut budget, err) = create_resources_for_tx::<S>(
            execution,
            native_price.is_zero(),
            native_budget,
            native_per_byte,
            0,
            intrinsic,
            0,
        );
        if let Some(err) = err {
            return Err(err.into());
        }
        let resources = &mut budget.main_resources;
        let initial_native = resources.native().as_u64();
        system.set_tx_context(TxLevelMetadata {
            tx_origin: sender,
            tx_gas_price: fee.gas_price,
            ..Default::default()
        });
        validator
            .begin_tx(&BeginTxContext {
                from: sender,
                to: None,
                value: U256::ZERO,
                calldata: raw,
                gas_limit: execution,
            })
            .map_err(|e| TxError::Validation(e.into()))?;
        #[cfg(feature = "zksys-5757")]
        let fee_tank = deployed_fee_tank(system, resources)?;
        #[cfg(not(feature = "zksys-5757"))]
        let fee_tank = None;
        let (_, Some(outcome)) = Self::run_contract_frames::<true, true>(
            system, hooks, memories, &validated, resources, tracer, validator, fee_tank,
        )
        .map_err(TxError::oon_as_validation)?
        .ok_or(InvalidTransaction::InvalidEncoding)?
        else {
            return Err(InvalidTransaction::InvalidEncoding.into());
        };
        // The signed hash was already authenticated and charged during account validation.
        let mut proofs = 0;
        for (_, witness) in tx.frames().filter_map(|f| f.proof()) {
            charge_keccak(witness.len(), resources)?;
            proofs += 1;
        }
        charge_keccak(32 * proofs, resources)?;
        charge_keccak(69, resources)?;
        let tx_hash =
            Bytes32::from_array(tx.transaction_hash_from_signature(&outcome.signature_hash));

        let computational_native_used = intrinsic + (initial_native - resources.native().as_u64());
        let pubdata_used = system.net_pubdata_used()?;
        let native_used = native_per_byte
            .checked_mul(pubdata_used)
            .and_then(|n| n.checked_add(computational_native_used))
            .ok_or(InvalidTransaction::OutOfNativeResourcesDuringValidation)?;
        let paid = outcome.settlement.base_fee_paid + outcome.settlement.tip;
        if !native_price.is_zero() && U256::from(native_used) > paid / native_price {
            return Err(InvalidTransaction::OutOfNativeResourcesDuringValidation.into());
        }
        validator
            .finish_tx()
            .map_err(|e| TxError::Validation(e.into()))?;
        Ok(ZkTxResult {
            frame_receipt: Some(outcome.frames),
            // Application failure is reported by each frame. The authenticated outer transaction finalized.
            result: ExecutionResult::Success {
                output: ExecutionOutput::Call(&[]),
            },
            tx_hash,
            tx_type: TYPE,
            is_priority_tx: false,
            is_upgrade_tx: false,
            is_service_tx: false,
            gas_used: outcome.settlement.gas_used,
            gas_refunded: outcome.settlement.applied_refund,
            native_used,
            computational_native_used,
            pubdata_used,
            blob_gas_used: 0,
        })
    }
}
