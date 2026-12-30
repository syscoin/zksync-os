use super::*;
use crate::bootloader::block_flow::zk::receipt::frame::{
    ExecutedFrames, FrameFeeAsset, FrameResult, ObservedFrameFee, Settlement, Status,
};
use crate::bootloader::transaction::rlp_encoded::frame_wire::{
    constraints::{ATOMIC_BATCH, REQUIRE_TRUE},
    Frame,
};
use basic_system::{
    system_functions::keccak256::keccak256_native_cost_u64,
    system_implementation::flat_storage_model::cost_constants::{
        COLD_NEW_STORAGE_READ_NATIVE_COST, COLD_NEW_STORAGE_WRITE_EXTRA_NATIVE_COST,
        WARM_STORAGE_READ_NATIVE_COST, WARM_STORAGE_WRITE_EXTRA_NATIVE_COST,
    },
};
use zk_ee::internal_error;
use zk_ee::system::frame_context::fee_tank::{FrameFeeTank, TankFeeCredits};
use zk_ee::system::{
    errors::{cascade::CascadedError, subsystem::SubsystemError},
    Computational, SystemFrameSnapshot,
};

#[derive(Debug)]
pub struct RehearsedExecution {
    pub frames: ExecutedFrames,
    pub(super) signature_hash: [u8; 32],
    pub settlement: Settlement,
    pub payer_balance_after_settlement: U256,
    /// Observed token ledger after settlement, only for a tank-funded rehearsal.
    pub tank_after_settlement: Option<TankFeeCredits>,
}

impl<S: EthereumLikeTypes, F: BasicTransactionFlow<S>> BasicBootloader<S, F>
where
    S::IO: IOSubsystemExt,
{
    pub(super) fn execute_paid_contract_body(
        system: &mut System<S>,
        hooks: &mut HooksStorage<S, S::Allocator>,
        memories: RunnerMemoryBuffers<'_>,
        envelope: &ValidatedFrames<'_, '_>,
        reservation: &VerifiedFeeReservation,
        resources: &mut S::Resources,
        tracer: &mut impl Tracer<S>,
        validator: &mut impl TxValidator<S>,
    ) -> Result<Option<RehearsedExecution>, BootloaderSubsystemError> {
        let ctx = system.frame_transaction.as_ref().unwrap();
        let mut tank_native = if reservation.tank_payer_slot.is_some() {
            let separate_tip =
                reservation.payer != system.get_coinbase() && ctx.priority != U256::ZERO;
            // Each finalized slot is read then written without an intervening
            // revert: at most two warm reads, one cold admission, one write.
            const NATIVE_PER_SLOT: u64 = 2 * WARM_STORAGE_READ_NATIVE_COST
                + COLD_NEW_STORAGE_READ_NATIVE_COST
                + WARM_STORAGE_WRITE_EXTRA_NATIVE_COST
                + COLD_NEW_STORAGE_WRITE_EXTRA_NATIVE_COST;
            let bound = (2 + u64::from(separate_tip)) * NATIVE_PER_SLOT
                + if separate_tip {
                    keccak256_native_cost_u64(64)
                } else {
                    0
                };
            let hold = S::Resources::from_native(
                <S::Resources as Resources>::Native::from_computational(bound),
            );
            resources.charge(&hold)?;
            Some(hold)
        } else {
            None
        };
        let result = Self::execute_paid_contract_body_inner(
            system,
            hooks,
            memories,
            envelope,
            reservation,
            resources,
            tracer,
            validator,
            tank_native.as_mut(),
        );
        if let Some(unspent) = tank_native {
            resources.reclaim_withheld(unspent);
        }
        result
    }

    fn execute_paid_contract_body_inner(
        system: &mut System<S>,
        hooks: &mut HooksStorage<S, S::Allocator>,
        mut memories: RunnerMemoryBuffers<'_>,
        envelope: &ValidatedFrames<'_, '_>,
        reservation: &VerifiedFeeReservation,
        resources: &mut S::Resources,
        tracer: &mut impl Tracer<S>,
        validator: &mut impl TxValidator<S>,
        tank_native: Option<&mut S::Resources>,
    ) -> Result<Option<RehearsedExecution>, BootloaderSubsystemError> {
        let start = reservation.paying_frame + 1;
        let tx = envelope.transaction();
        if tx
            .frames()
            .skip(start)
            .any(|f| !matches!(f.mode, FrameMode::Default | FrameMode::Sender) || f.flags & 3 != 0)
        {
            return Ok(None);
        }
        let ctx = system.frame_transaction.as_ref().unwrap();
        let mut results = arrayvec::ArrayVec::new();
        for frame in &ctx.frames[..start] {
            let r = frame.status.expect("completed validation frame");
            results.push(FrameResult {
                status: match r.status {
                    0 => Status::Failed,
                    1 => Status::Success,
                    2 => Status::Skipped,
                    _ => return Err(internal_error!("invalid validation frame status").into()),
                },
                execution: r.execution,
                state: r.state,
                logs: r.logs,
            });
        }
        let mut group: Option<(usize, SystemFrameSnapshot<S>)> = None;
        let mut skip = false;
        for (index, f) in tx.frames().enumerate().skip(start) {
            if !system.io.select_frame_transient_scope(Some(index as u8)) {
                return Ok(None);
            }
            let ctx = system.frame_transaction.as_mut().unwrap();
            ctx.current = index;
            ctx.authority.state_gas_left = f.state_limit;
            let joins_next = f.flags & ATOMIC_BATCH != 0;
            if f.mode == FrameMode::Sender && !ctx.authority.sender_approved {
                return Ok(None);
            }
            let r = if skip {
                skip = joins_next;
                FrameResult {
                    status: Status::Skipped,
                    execution: 0,
                    state: 0,
                    logs: 0,
                }
            } else {
                if group.is_none() && joins_next {
                    group = Some((index, system.start_global_frame()?));
                }
                let Some(r) = Self::call_body_contract(
                    system,
                    hooks,
                    memories.reborrow(),
                    &f,
                    resources,
                    tracer,
                    validator,
                )?
                else {
                    return Ok(None);
                };
                if r.status == Status::Failed {
                    if let Some((first, handle)) = group.take() {
                        system.finish_global_frame(Some(&handle))?;
                        for (offset, prior) in results[first..index].iter_mut().enumerate() {
                            prior.state = 0;
                            prior.logs = 0;
                            system.frame_transaction.as_mut().unwrap().frames[first + offset]
                                .status
                                .as_mut()
                                .unwrap()
                                .state = 0;
                        }
                    }
                    skip = joins_next;
                } else if !joins_next && group.take().is_some() {
                    system.finish_global_frame(None)?;
                }
                r
            };
            system.frame_transaction.as_mut().unwrap().frames[index].status = Some(FrameReceipt {
                status: r.status as u8,
                execution: r.execution,
                state: r.state,
                logs: r.logs,
            });
            results.push(r);
        }
        let ctx = system.frame_transaction.as_ref().unwrap();
        for (i, r) in results.iter_mut().enumerate() {
            r.state = ctx
                .storage
                .net_state(i, r.state)
                .ok_or_else(|| internal_error!("frame state gas refund exceeds charge"))?;
        }
        let refund = system.io.get_refund_counter().ergs().0 / evm_interpreter::ERGS_PER_GAS;
        let Ok(settlement) = envelope.settle(
            &results,
            refund,
            system.get_eip1559_basefee(),
            system.get_blob_base_fee_per_gas(),
        ) else {
            return Ok(None);
        };
        let (asset, payer_balance_after_settlement, tank_after_settlement) =
            if let Some(slot) = reservation.tank_payer_slot {
                let tank = system
                    .frame_transaction
                    .as_ref()
                    .and_then(|ctx| ctx.fee_tank)
                    .ok_or_else(|| internal_error!("missing approved fee tank"))?;
                let coinbase = system.get_coinbase();
                let fee_resources = tank_native
                    .ok_or_else(|| internal_error!("missing tank native settlement budget"))?;
                let tip_slot = if settlement.tip != U256::ZERO && coinbase != reservation.payer {
                    Some(FrameFeeTank::credit_slot::<S>(
                        coinbase,
                        fee_resources,
                        system.get_allocator(),
                    )?)
                } else {
                    None
                };
                let remaining = tank.settle::<S>(
                    &mut system.io,
                    fee_resources,
                    slot,
                    tip_slot,
                    reservation.reserved,
                    settlement.payer_refund,
                    settlement.tip,
                    settlement.base_fee_paid,
                )?;
                (
                    FrameFeeAsset::PrepaidZkSys { tank: tank.0 },
                    remaining.payer,
                    Some(remaining),
                )
            } else {
                for (recipient, credit) in [
                    (reservation.payer, settlement.payer_refund),
                    (system.get_coinbase(), settlement.tip),
                ] {
                    if credit == U256::ZERO {
                        continue;
                    }
                    let amount = resources.with_infinite_ergs(|r| {
                        system.io.update_account_nominal_token_balance(
                            ExecutionEnvironmentType::NoEE,
                            r,
                            &recipient,
                            &credit,
                            false,
                            false,
                        )
                    });
                    match amount {
                        Ok(_) => (),
                        Err(SubsystemError::LeafUsage(_)) => return Ok(None),
                        Err(SubsystemError::Cascaded(CascadedError(never, _))) => match never {},
                        Err(e) => return Err(zk_ee::wrap_error!(e)),
                    }
                }
                let payer_balance_after_settlement = resources.with_infinite_ergs(|r| {
                    system.io.get_nominal_token_balance(
                        ExecutionEnvironmentType::NoEE,
                        r,
                        &reservation.payer,
                    )
                })?;
                (
                    FrameFeeAsset::NativeSys,
                    payer_balance_after_settlement,
                    None,
                )
            };
        Ok(Some(RehearsedExecution {
            signature_hash: system.frame_transaction.as_ref().unwrap().sig_hash,
            frames: ExecutedFrames {
                payer: reservation.payer,
                observed_fee: ObservedFrameFee {
                    asset,
                    payer: reservation.payer,
                    reserved: reservation.reserved,
                    base: settlement.base_fee_paid,
                    tip: settlement.tip,
                    refund: settlement.payer_refund,
                },
                results,
                block_execution_gas: settlement.block_execution_gas,
                state_gas: settlement.state_gas,
            },
            settlement,
            payer_balance_after_settlement,
            tank_after_settlement,
        }))
    }

    pub(super) fn call_body_contract(
        system: &mut System<S>,
        hooks: &mut HooksStorage<S, S::Allocator>,
        memories: RunnerMemoryBuffers<'_>,
        f: &Frame<'_>,
        resources: &mut S::Resources,
        tracer: &mut impl Tracer<S>,
        validator: &mut impl TxValidator<S>,
    ) -> Result<Option<FrameResult>, BootloaderSubsystemError> {
        let ctx = system.frame_transaction.as_ref().unwrap();
        let target = ctx.current().target;
        if target
            .try_into_low()
            .and_then(|a| u16::try_from(a).ok())
            .is_some_and(|low| {
                matches!(low, 0x0102 | 0x81a1..=0x81a3) || hooks.find_call_hook(low).is_some()
            })
        {
            return Ok(None);
        }
        let caller = if f.mode == FrameMode::Sender {
            ctx.sender
        } else {
            B160::from_limbs([0xaa, 0, 0])
        };
        let logs_before = system.io.current_tx_event_count();
        // The target access is itself frame-local; a later revert must undo its warmth.
        let journal = system.start_global_frame()?;
        let unit = evm_interpreter::ERGS_PER_GAS;
        let limit = Ergs(f.execution_limit * unit);
        resources.charge(&S::Resources::from_ergs(limit))?;
        let mut budget = S::Resources::from_ergs(limit);
        resources.give_native_to(&mut budget);
        let execution = (|| {
            let target_code = system.io.read_account_properties(
                ExecutionEnvironmentType::EVM,
                &mut budget,
                &target,
                AccountDataRequest::empty()
                    .with_ee_version()
                    .with_unpadded_code_len()
                    .with_is_delegated(),
            );
            let code = match target_code {
                Ok(data) => data,
                Err(zk_ee::system::errors::system::SystemError::LeafRuntime(
                    zk_ee::system::errors::runtime::RuntimeError::OutOfErgs(_),
                )) => {
                    // SYSCOIN: a cold surcharge can fail against a copy of the budget.
                    // An exceptional halt must leave no execution gas for the caller.
                    budget.exhaust_ergs();
                    return Ok(Some(false));
                }
                Err(e) => return Err(e.into()),
            };
            if code.is_delegated.0
                || (code.unpadded_code_len.0 != 0
                    && code.ee_version.0 != ExecutionEnvironmentType::EVM_EE_BYTE)
            {
                return Ok(None);
            }
            let outcome = Self::run_single_interaction_as(
                system,
                hooks,
                memories,
                f.data,
                &caller,
                &target,
                core::mem::take(&mut budget),
                &f.value,
                false,
                CallModifier::NoModifier,
                tracer,
                validator,
            )?;
            budget = outcome.resources_returned;
            // Check inside the frame journal so a bad return rolls back
            // state and logs but keeps the gas spent executing the call.
            let success = !outcome.result.failed()
                && (f.flags & REQUIRE_TRUE == 0
                    || outcome.result.return_values().returndata == U256::ONE.to_be_bytes::<32>());
            Ok::<_, BootloaderSubsystemError>(Some(success))
        })()?;
        let spent = (limit.0 - budget.ergs().0).div_ceil(unit);
        resources.reclaim(budget);
        system.finish_global_frame((execution != Some(true)).then_some(&journal))?;
        let Some(ok) = execution else { return Ok(None) };
        let state = f.state_limit
            - system
                .frame_transaction
                .as_ref()
                .unwrap()
                .authority
                .state_gas_left;
        let logs = u32::try_from(system.io.current_tx_event_count() - logs_before)
            .map_err(|_| internal_error!("too many frame events"))?;
        Ok(Some(FrameResult {
            status: if ok { Status::Success } else { Status::Failed },
            execution: spent,
            state,
            logs,
        }))
    }
}
