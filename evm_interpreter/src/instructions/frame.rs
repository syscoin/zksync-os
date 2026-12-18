use super::*;
use crate::gas::gas_utils;
use crate::native_resource_constants::*;
use ruint::aliases::U256 as Word;
use zk_ee::system::{AccountDataRequest, IOSubsystem, IOSubsystemExt};

impl<S: EthereumLikeTypes> Interpreter<'_, S> {
    pub(crate) fn frame_opcode(&mut self, op: u8, system: &mut System<S>) -> InstructionResult
    where
        S::IO: IOSubsystemExt,
    {
        let invalid = || EvmError::InvalidOpcode(op);
        let ctx = system.frame_transaction.as_ref().ok_or_else(invalid)?;
        match op {
            0xaa => self.frame_approve(system),
            0xb0 => {
                self.gas
                    .spend_gas_and_native(gas_constants::BASE, CALLDATASIZE_NATIVE_COST)?;
                let result = self
                    .stack
                    .pop_1()?
                    .try_to_usize()
                    .and_then(|p| ctx.tx_param(p))
                    .ok_or_else(invalid)?;
                self.stack.push(&U256::from(result))
            }
            0xb1 => {
                self.gas
                    .spend_gas_and_native(gas_constants::VERYLOW, CALLDATALOAD_NATIVE_COST)?;
                let (offset, index) = self.stack.pop_2()?;
                let data = index
                    .try_to_usize()
                    .and_then(|i| ctx.visible_data(i))
                    .ok_or_else(invalid)?;
                let source = offset
                    .try_to_usize()
                    .and_then(|i| data.get(i..))
                    .unwrap_or_default();
                let mut word = [0; 32];
                let len = source.len().min(32);
                word[..len].copy_from_slice(&source[..len]);
                self.stack.push(&U256::from_be_bytes(&word))
            }
            0xb2 => {
                let (mem, offset, len, index) = self.stack.pop_4()?;
                // An inaccessible PROOF frame is exceptional even for a zero-byte copy.
                let data = index
                    .try_to_usize()
                    .and_then(|i| ctx.visible_data(i))
                    .ok_or_else(invalid)?;
                let size = Self::cast_to_u64(len, EvmError::InvalidOperandOOG.into())?;
                let (gas, native) = gas_utils::copy_cost_plus_very_low_gas(size)?;
                self.gas.spend_gas_and_native(
                    gas,
                    native
                        .checked_add(CALLDATACOPY_NATIVE_COST)
                        .ok_or(EvmError::OutOfGas)?,
                )?;
                let size = Self::cast_to_usize(len, EvmError::InvalidOperandOOG.into())?;
                if size == 0 {
                    return Ok(());
                }
                let dest = Self::cast_to_usize(mem, EvmError::InvalidOperandOOG.into())?;
                let source = offset
                    .try_to_usize()
                    .and_then(|i| data.get(i..))
                    .unwrap_or_default();
                self.resize_heap(dest, size)?;
                copy_and_zeropad_nonoverlapping(source, &mut self.heap[dest..dest + size]);
                Ok(())
            }
            0xb3 => {
                self.gas
                    .spend_gas_and_native(gas_constants::BASE, CALLDATASIZE_NATIVE_COST)?;
                let (index, param) = self.stack.pop_2()?;
                let result = ctx
                    .frame_param(
                        index.try_to_usize().ok_or_else(invalid)?,
                        param.try_to_usize().ok_or_else(invalid)?,
                    )
                    .ok_or_else(invalid)?;
                self.stack.push(&U256::from(result))
            }
            0xb4 => {
                // At most 64 claims. The lookup preserves all 256 bits of each operand.
                self.gas
                    .spend_gas_and_native(gas_constants::VERYLOW, CALLDATALOAD_NATIVE_COST * 7)?;
                let (verifier, key, msg) = self.stack.pop_3()?;
                let found = ctx.has_claim(
                    Word::from_limbs(*verifier.as_limbs()),
                    Word::from_limbs(*key.as_limbs()),
                    Word::from_limbs(*msg.as_limbs()),
                );
                self.stack.push_u64(u64::from(found))
            }
            _ => Err(invalid().into()),
        }
    }

    fn frame_approve(&mut self, system: &mut System<S>) -> InstructionResult
    where
        S::IO: IOSubsystemExt,
    {
        let scope = self
            .stack
            .peek_n(2)?
            .try_to_usize()
            .and_then(|n| u8::try_from(n).ok());
        // Memory expansion is shared with RETURN, before any nonce or balance write.
        match self.ret() {
            Err(ExitCode::Return) => (),
            other => return other,
        }
        let _ = self.stack.pop_1()?;
        let coinbase = system.get_coinbase();
        let allocator = system.get_allocator();
        let ctx = system
            .frame_transaction
            .as_mut()
            .ok_or(EvmError::InvalidOpcode(0xaa))?;
        let Some(scope) = scope.filter(|s| ctx.permits_approval(self.address, *s)) else {
            self.returndata_location = 0..0;
            return Err(EvmError::Revert.into());
        };
        if scope & 1 != 0 {
            let payer = self.address;
            let balance = self.gas.resources.with_infinite_ergs(|r| {
                system
                    .io
                    .get_nominal_token_balance(ExecutionEnvironmentType::NoEE, r, &payer)
            })?;
            if (ctx.fee_tank.is_none() || ctx.max_cost == Word::ZERO) && balance < ctx.max_cost {
                self.returndata_location = 0..0;
                return Err(EvmError::Revert.into());
            }
            let sender = self.gas.resources.with_infinite_ergs(|r| {
                system.io.read_account_properties(
                    ExecutionEnvironmentType::NoEE,
                    r,
                    &ctx.sender,
                    AccountDataRequest::empty()
                        .with_nonce()
                        .with_nominal_token_balance()
                        .with_observable_bytecode_len(),
                )
            })?;
            if sender.nonce.0 == u64::MAX {
                self.returndata_location = 0..0;
                return Err(EvmError::Revert.into());
            }
            use zk_ee::system::frame_context::fee_tank::{
                FrameFeeBalances, FrameFeeFundingError, FrameFeeReservation, FrameFeeTank,
                TANK_STATE_GAS_PER_DIFF,
            };
            // The fixture path uses the signed value across application
            // frames as an upfront native-only obligation, even if sponsored.
            let mut paid_from_tank = None;
            let mut tank_state_gas = 0;
            if let Some(tank) = ctx.fee_tank.filter(|_| ctx.max_cost != Word::ZERO) {
                let value = ctx.frames[ctx.current + 1..]
                    .iter()
                    .try_fold(Word::ZERO, |sum, f| sum.checked_add(f.value))
                    .ok_or(EvmError::OutOfGas)?;
                if sender.nominal_token_balance.0 < value {
                    self.returndata_location = 0..0;
                    return Err(EvmError::Revert.into());
                }
                let resources = &mut self.gas.resources;
                let slot = FrameFeeTank::credit_slot::<S>(payer, resources, allocator)?;
                let (credit, total) = tank.quote::<S>(&mut system.io, resources, &slot)?;
                let selected = FrameFeeBalances {
                    native_sys: balance,
                    tank: Some((credit, total)),
                }
                .reserve(
                    if payer == ctx.sender {
                        value
                    } else {
                        Word::ZERO
                    },
                    ctx.max_cost,
                );
                match selected {
                    Ok(FrameFeeReservation::Tank {
                        remaining_credit, ..
                    }) => {
                        // At most payer, total, and one distinct tip slot. Never
                        // let the application spend the fee lane's state budget.
                        let separate_tip = payer != coinbase && ctx.priority != Word::ZERO;
                        tank_state_gas = (2 + u64::from(separate_tip)) * TANK_STATE_GAS_PER_DIFF;
                        paid_from_tank = Some((tank, slot, credit, remaining_credit));
                    }
                    Ok(FrameFeeReservation::Native { .. }) => (),
                    Err(FrameFeeFundingError::InvalidTank(_)) => {
                        return Err(zk_ee::internal_error!("invalid tank liabilities").into())
                    }
                    Err(_) => {
                        self.returndata_location = 0..0;
                        return Err(EvmError::Revert.into());
                    }
                }
            }
            let new_account = sender.nonce.0 == 0
                && sender.nominal_token_balance.0 == Word::ZERO
                && sender.observable_bytecode_len.0 == 0;
            // SYSCOIN: charge a new payer at the same rate as any other new account.
            let creation_gas = if new_account {
                gas_constants::FRAME_NEW_ACCOUNT_STATE_GAS
            } else {
                0
            };
            let remaining = ctx
                .authority
                .state_gas_left
                .checked_sub(creation_gas + tank_state_gas)
                .ok_or(EvmError::OutOfGas)?;
            self.gas
                .resources
                .with_infinite_ergs(|r| {
                    system
                        .io
                        .increment_nonce(ExecutionEnvironmentType::NoEE, r, &ctx.sender, 1)
                })
                .map_err(|e| -> EvmSubsystemError { zk_ee::wrap_error!(e) })?;
            if let Some((tank, slot, before, after)) = paid_from_tank {
                tank.write::<S>(
                    &mut system.io,
                    &mut self.gas.resources,
                    &slot,
                    before,
                    after,
                    true,
                )?;
                ctx.authority.tank_payer_slot = Some(slot);
            } else {
                self.gas
                    .resources
                    .with_infinite_ergs(|r| {
                        system.io.update_account_nominal_token_balance(
                            ExecutionEnvironmentType::NoEE,
                            r,
                            &payer,
                            &ctx.max_cost,
                            true,
                            false,
                        )
                    })
                    .map_err(|e| -> EvmSubsystemError { zk_ee::wrap_error!(e) })?;
            }
            ctx.authority.state_gas_left = remaining;
            ctx.authority.payer = Some(payer);
        }
        if scope & 2 != 0 {
            ctx.authority.sender_approved = true;
        }
        Err(ExitCode::Return)
    }
}
