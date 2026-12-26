//! Rehearses the contract-defined validation prefix inside a disposable system journal.
mod body;
mod ordinary;
use super::*;
use crate::bootloader::transaction::rlp_encoded::frame_wire::{
    constraints::ValidatedFrames, FrameMode,
};
use alloc::vec::Vec;
pub use body::RehearsedExecution;
use zk_ee::system::frame_context::{
    fee_tank::FrameFeeTank, FrameAuthority, FrameContext, FrameInput, FrameReceipt,
};
use zk_ee::system::{AccountDataRequest, CallModifier, Ergs, IOSubsystem, Resource, Resources};
use zk_ee::types_config::TryIntoLowAddress;
use zk_ee::utils::Bytes32;

#[cfg(feature = "zksys-5757")]
pub(crate) fn deployed_fee_tank<S: EthereumLikeTypes>(
    system: &mut System<S>,
    resources: &mut S::Resources,
) -> Result<Option<FrameFeeTank>, TxError>
where
    S::IO: IOSubsystemExt,
{
    use crate::bootloader::transaction::rlp_encoded::frame_wire::profile;
    let address = B160::from_be_bytes(profile::ZKSYS_GAS_TANK_ADDRESS);
    let runtime = resources.with_infinite_ergs(|r| {
        system
            .io
            .get_observable_bytecode_hash(ExecutionEnvironmentType::NoEE, r, &address)
    })?;
    // Bootstrap transactions pay native fees until the tank has been deployed.
    if runtime == Bytes32::ZERO {
        return Ok(None);
    }
    if runtime.as_u8_array() != profile::ZKSYS_GAS_TANK_RUNTIME_HASH {
        return Err(InvalidTransaction::InvalidEncoding.into());
    }
    Ok(Some(FrameFeeTank(address)))
}

#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedFeeReservation {
    pub payer: B160,
    pub next_nonce: u64,
    pub balance_after_reservation: U256,
    pub reserved: U256,
    pub paying_frame: usize,
    pub(super) tank_payer_slot: Option<Bytes32>,
}

impl<S: EthereumLikeTypes, F: BasicTransactionFlow<S>> BasicBootloader<S, F>
where
    S::IO: IOSubsystemExt,
{
    /// Evaluate real proof/VERIFY contracts and return the fee reservation as observed
    /// inside the journal. A public caller cannot admit a transaction through this method.
    pub fn rehearse_contract_prefix(
        system: &mut System<S>,
        hooks: &mut HooksStorage<S, S::Allocator>,
        memories: RunnerMemoryBuffers<'_>,
        envelope: &ValidatedFrames<'_, '_>,
        resources: &mut S::Resources,
        tracer: &mut impl Tracer<S>,
        validator: &mut impl TxValidator<S>,
    ) -> Result<Option<VerifiedFeeReservation>, BootloaderSubsystemError> {
        Ok(Self::run_contract_frames::<false, false>(
            system, hooks, memories, envelope, resources, tracer, validator, None,
        )?
        .map(|(reservation, _)| reservation))
    }

    /// Execute a contract-authenticated zero-value sequence inside a disposable journal.
    /// The result contains the actual post-refund frame receipts and balance observations.
    pub fn rehearse_contract_execution(
        system: &mut System<S>,
        hooks: &mut HooksStorage<S, S::Allocator>,
        memories: RunnerMemoryBuffers<'_>,
        envelope: &ValidatedFrames<'_, '_>,
        resources: &mut S::Resources,
        tracer: &mut impl Tracer<S>,
        validator: &mut impl TxValidator<S>,
    ) -> Result<Option<RehearsedExecution>, BootloaderSubsystemError> {
        Ok(Self::run_contract_frames::<true, false>(
            system, hooks, memories, envelope, resources, tracer, validator, None,
        )?
        .and_then(|(_, execution)| execution))
    }

    /// Runs the same VM approval/body path with a synthetic tank binding in a
    /// disposable journal. This method cannot insert a transaction into a block.
    pub fn rehearse_contract_execution_with_synthetic_tank(
        system: &mut System<S>,
        hooks: &mut HooksStorage<S, S::Allocator>,
        memories: RunnerMemoryBuffers<'_>,
        envelope: &ValidatedFrames<'_, '_>,
        resources: &mut S::Resources,
        tracer: &mut impl Tracer<S>,
        validator: &mut impl TxValidator<S>,
        tank_address: B160,
    ) -> Result<Option<RehearsedExecution>, BootloaderSubsystemError> {
        if tank_address == B160::ZERO {
            return Ok(None);
        }
        Ok(Self::run_contract_frames::<true, false>(
            system,
            hooks,
            memories,
            envelope,
            resources,
            tracer,
            validator,
            Some(FrameFeeTank(tank_address)),
        )?
        .and_then(|(_, execution)| execution))
    }

    fn run_contract_frames<const COMPLETE: bool, const PERSIST: bool>(
        system: &mut System<S>,
        hooks: &mut HooksStorage<S, S::Allocator>,
        mut memories: RunnerMemoryBuffers<'_>,
        envelope: &ValidatedFrames<'_, '_>,
        resources: &mut S::Resources,
        tracer: &mut impl Tracer<S>,
        validator: &mut impl TxValidator<S>,
        fee_tank: Option<FrameFeeTank>,
    ) -> Result<
        Option<(VerifiedFeeReservation, Option<RehearsedExecution>)>,
        BootloaderSubsystemError,
    > {
        let tx = envelope.transaction();
        let h = tx.header();
        if system.frame_transaction.is_some()
            || h.chain_id != U256::from(system.get_chain_id())
            || tx.blob_hashes().len() != 0
        {
            return Ok(None);
        }
        let Ok(fee) = envelope.fee_budget(
            system.get_eip1559_basefee(),
            system.get_blob_base_fee_per_gas(),
        ) else {
            return Ok(None);
        };
        let alloc = system.get_allocator();
        let sender = B160::from_be_bytes(*h.sender);
        let mut frames = Vec::with_capacity_in(tx.frames().len(), alloc.clone());
        frames.extend(tx.frames().map(|frame| FrameInput {
            target: B160::from_be_bytes(*frame.target.unwrap_or(h.sender)),
            flags: frame.flags,
            mode: frame.mode as u8,
            execution_limit: frame.execution_limit,
            state_limit: frame.state_limit,
            value: frame.value,
            data_len: frame.data.len(),
            data: (frame.mode != FrameMode::Proof).then(|| frame.data.to_vec_in(alloc.clone())),
            status: None,
        }));
        let proof_count = frames
            .iter()
            .take_while(|f| f.mode == FrameMode::Proof as u8)
            .count();
        let ctx = FrameContext {
            frames,
            sender,
            nonce: h.nonce,
            max_fee: h.max_fee,
            priority: h.max_priority_fee_per_gas,
            max_cost: fee.max_cost,
            gas_price: fee.gas_price,
            blob_count: 0,
            sig_hash: Self::metered_signature_hash(tx, resources)?,
            current: 0,
            verified_claims: Vec::with_capacity_in(proof_count, alloc.clone()),
            authority: FrameAuthority::default(),
            fee_tank,
            storage: zk_ee::system::frame_context::FrameStorage::new(alloc.clone()),
        };
        // Validation failure always unwinds the complete transaction, including factory deployment.
        let journal = system.start_global_frame()?;
        system.frame_transaction = Some(Box::new_in(ctx, alloc));
        let result = (|| {
            let nonce = resources.with_infinite_ergs(|r| {
                system
                    .io
                    .read_nonce(ExecutionEnvironmentType::NoEE, r, &sender)
            })?;
            if nonce != h.nonce {
                return Ok(None);
            }
            let coinbase = system.get_coinbase();
            for address in [sender, coinbase] {
                resources.with_infinite_ergs(|r| {
                    system
                        .io
                        .touch_account(ExecutionEnvironmentType::NoEE, r, &address)
                })?;
            }
            for &low in evm_interpreter::precompile_addresses::PRECOMPILE_ADDRESSES_LOWS {
                if hooks.find_call_hook(low).is_some() {
                    resources.with_infinite_ergs(|r| {
                        system.io.touch_account(
                            ExecutionEnvironmentType::NoEE,
                            r,
                            &B160::from_limbs([u64::from(low), 0, 0]),
                        )
                    })?;
                }
            }
            for (index, frame) in tx.frames().enumerate() {
                if !system.io.select_frame_transient_scope(Some(index as u8)) {
                    return Ok(None);
                }
                let ctx = system.frame_transaction.as_mut().unwrap();
                ctx.current = index;
                ctx.authority.state_gas_left = frame.state_limit;
                let target = ctx.current().target;
                let exec_used;
                let mut status = 1;
                let mut logs = 0;
                match frame.mode {
                    FrameMode::Proof => {
                        if !Self::verify_frame_proof(
                            system,
                            hooks,
                            memories.reborrow(),
                            envelope,
                            index,
                            resources,
                            tracer,
                            validator,
                        )? {
                            return Ok(None);
                        }
                        let ctx = system.frame_transaction.as_mut().unwrap();
                        let (claim, _) = frame.proof().expect("decoded PROOF");
                        let key = U256::from_be_slice(&claim[..32]);
                        let msg = if claim[32..] == [0; 32] {
                            U256::from_be_bytes(ctx.sig_hash)
                        } else {
                            U256::from_be_slice(&claim[32..])
                        };
                        let verified = (U256::from_be_slice(&target.to_be_bytes::<20>()), key, msg);
                        if let Err(pos) = ctx.verified_claims.binary_search(&verified) {
                            ctx.verified_claims.insert(pos, verified);
                        }
                        exec_used = frame.execution_limit;
                    }
                    FrameMode::Verify => {
                        // This rehearsal handles only account bytecode. Active hooks, delegation,
                        // and the native default account have their own dispatch rules.
                        if target
                            .try_into_low()
                            .and_then(|v| u16::try_from(v).ok())
                            .is_some_and(|n| {
                                matches!(n, 0x81a1..=0x81a3 | 0x0102)
                                    || hooks.find_call_hook(n).is_some()
                            })
                        {
                            return Ok(None);
                        }
                        let limit = Ergs(frame.execution_limit * evm_interpreter::ERGS_PER_GAS);
                        resources.charge(&S::Resources::from_ergs(limit))?;
                        let mut budget = S::Resources::from_ergs(limit);
                        resources.give_native_to(&mut budget);
                        let code = system.io.read_account_properties(
                            ExecutionEnvironmentType::EVM,
                            &mut budget,
                            &target,
                            AccountDataRequest::empty()
                                .with_ee_version()
                                .with_unpadded_code_len()
                                .with_is_delegated(),
                        );
                        let code = match code {
                            Ok(code) => code,
                            Err(zk_ee::system::errors::system::SystemError::LeafRuntime(
                                zk_ee::system::errors::runtime::RuntimeError::OutOfErgs(_),
                            )) => {
                                budget.give_native_to(resources);
                                return Ok(None);
                            }
                            Err(e) => return Err(e.into()),
                        };
                        if code.ee_version.0 != ExecutionEnvironmentType::EVM_EE_BYTE
                            || code.unpadded_code_len.0 == 0
                            || code.is_delegated.0
                        {
                            budget.give_native_to(resources);
                            return Ok(None);
                        }
                        let mut outcome = Self::run_single_interaction_as(
                            system,
                            hooks,
                            memories.reborrow(),
                            frame.data,
                            &B160::from_limbs([0xaa, 0, 0]),
                            &target,
                            budget,
                            &U256::ZERO,
                            true,
                            CallModifier::Static,
                            tracer,
                            validator,
                        )?;
                        if outcome.result.failed() {
                            outcome.resources_returned.give_native_to(resources);
                            return Ok(None);
                        }
                        exec_used = (limit.0 - outcome.resources_returned.ergs().0)
                            .div_ceil(evm_interpreter::ERGS_PER_GAS);
                        resources.reclaim(outcome.resources_returned);
                    }
                    FrameMode::Default if frame.flags == 0 => {
                        let Some(result) = Self::call_body_contract(
                            system,
                            hooks,
                            memories.reborrow(),
                            &frame,
                            resources,
                            tracer,
                            validator,
                        )?
                        else {
                            return Ok(None);
                        };
                        exec_used = result.execution;
                        status = result.status as u8;
                        logs = result.logs;
                    }
                    _ => return Ok(None),
                }
                let ctx = system.frame_transaction.as_mut().unwrap();
                ctx.frames[index].status = Some(FrameReceipt {
                    status,
                    logs,
                    execution: exec_used,
                    state: frame.state_limit - ctx.authority.state_gas_left,
                });
                if let Some(payer) = ctx.authority.payer {
                    let tank_payer_slot = ctx.authority.tank_payer_slot;
                    let balance = if let Some(slot) = tank_payer_slot {
                        fee_tank
                            .ok_or_else(|| zk_ee::internal_error!("missing approved fee tank"))?
                            .read::<S>(&mut system.io, resources, &slot)?
                    } else {
                        resources.with_infinite_ergs(|r| {
                            system.io.get_nominal_token_balance(
                                ExecutionEnvironmentType::NoEE,
                                r,
                                &payer,
                            )
                        })?
                    };
                    let nonce = resources.with_infinite_ergs(|r| {
                        system
                            .io
                            .read_nonce(ExecutionEnvironmentType::NoEE, r, &sender)
                    })?;
                    let reservation = VerifiedFeeReservation {
                        payer,
                        next_nonce: nonce,
                        balance_after_reservation: balance,
                        reserved: fee.max_cost,
                        paying_frame: index,
                        tank_payer_slot,
                    };
                    let executed = if COMPLETE {
                        let Some(trial) = Self::execute_paid_contract_body(
                            system,
                            hooks,
                            memories.reborrow(),
                            envelope,
                            &reservation,
                            resources,
                            tracer,
                            validator,
                        )?
                        else {
                            return Ok(None);
                        };
                        Some(trial)
                    } else {
                        None
                    };
                    return Ok(Some((reservation, executed)));
                }
            }
            Ok(None)
        })();
        system.io.select_frame_transient_scope(None);
        system.frame_transaction = None;
        let commit = PERSIST && matches!(&result, Ok(Some((_, Some(_)))));
        system.finish_global_frame((!commit).then_some(&journal))?;
        result
    }
}
