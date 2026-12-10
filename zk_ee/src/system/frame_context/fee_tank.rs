//! Checked accounting for prepaid zkSYS Frame fees.
//!
//! Reservation debits the payer's credit, but does not change aggregate
//! liabilities. The in-flight reserve still backs the refund and tip and
//! must not be observable as surplus during application execution.
use crate::internal_error;
use crate::memory::byte_slice::ArrayBuilder;
use crate::system::{
    errors::{subsystem::SubsystemError, system::SystemError},
    EthereumLikeTypes, IOSubsystemExt, Resources, SystemFunctions,
};
use crate::utils::Bytes32;
use ruint::aliases::{B160, U256};

/// Address supplied by a trusted execution profile. The only caller enabling
/// this candidate is the disposable VM rehearsal; production has no pin yet.
#[derive(Clone, Copy)]
pub struct FrameFeeTank(pub B160);

fn total_credits_slot() -> Bytes32 {
    let mut bytes = [0; 32];
    bytes[31] = 1;
    Bytes32::from_array(bytes)
}

/// Conservative full-pubdata budget for this candidate. One modified slot's
/// 32-byte key, compression marker, and up to 32-byte value fit in 66 bytes.
/// Meter native work independently through the actual IO calls.
pub const TANK_STATE_GAS_PER_DIFF: u64 = 66 * 1530;

impl FrameFeeTank {
    pub fn credit_slot<S: EthereumLikeTypes>(
        account: B160,
        resources: &mut S::Resources,
        allocator: S::Allocator,
    ) -> Result<Bytes32, SystemError> {
        // Solidity credit mapping at slot zero. Charge the native Keccak work
        // but no EVM opcode gas for protocol-owned key derivation.
        let mut encoded = [0; 64];
        encoded[12..32].copy_from_slice(&account.to_be_bytes::<20>());
        let mut output = ArrayBuilder::default();
        resources
            .with_infinite_ergs(|r| {
                S::SystemFunctions::keccak256(&encoded, &mut output, r, allocator)
            })
            .map_err(|err| match err {
                SubsystemError::LeafDefect(err) => err.into(),
                SubsystemError::LeafRuntime(err) => err.into(),
                _ => SystemError::from(internal_error!("fee ledger Keccak failed")),
            })?;
        Ok(Bytes32::from_array(output.build()))
    }

    pub fn read<S: EthereumLikeTypes>(
        self,
        io: &mut S::IO,
        resources: &mut S::Resources,
        slot: &Bytes32,
    ) -> Result<U256, SystemError>
    where
        S::IO: IOSubsystemExt,
    {
        let value = io.fee_ledger_storage_read(resources, &self.0, slot)?;
        Ok(U256::from_be_bytes(value.as_u8_array()))
    }

    pub fn quote<S: EthereumLikeTypes>(
        self,
        io: &mut S::IO,
        resources: &mut S::Resources,
        slot: &Bytes32,
    ) -> Result<(U256, U256), SystemError>
    where
        S::IO: IOSubsystemExt,
    {
        Ok((
            self.read::<S>(io, resources, slot)?,
            self.read::<S>(io, resources, &total_credits_slot())?,
        ))
    }

    pub fn write<S: EthereumLikeTypes>(
        self,
        io: &mut S::IO,
        resources: &mut S::Resources,
        slot: &Bytes32,
        old: U256,
        next: U256,
        precharge: bool,
    ) -> Result<(), SystemError>
    where
        S::IO: IOSubsystemExt,
    {
        if old != next {
            io.fee_ledger_storage_write(
                resources,
                &self.0,
                slot,
                &Bytes32::from_array(old.to_be_bytes::<32>()),
                &Bytes32::from_array(next.to_be_bytes::<32>()),
                precharge,
            )?;
        }
        Ok(())
    }

    /// Reads live credits after APP. The caller's outer transaction journal
    /// rolls back *all* writes if any resource or invariant check fails.
    pub fn settle<S: EthereumLikeTypes>(
        self,
        io: &mut S::IO,
        resources: &mut S::Resources,
        payer_slot: Bytes32,
        tip_slot: Option<Bytes32>,
        reserved: U256,
        refund: U256,
        tip: U256,
        base: U256,
    ) -> Result<TankFeeCredits, SystemError>
    where
        S::IO: IOSubsystemExt,
    {
        let tip_slot = tip_slot.filter(|slot| *slot != payer_slot && tip != U256::ZERO);
        let (payer, total) = self.quote::<S>(io, resources, &payer_slot)?;
        let coinbase = tip_slot
            .map(|slot| self.read::<S>(io, resources, &slot))
            .transpose()?;
        let old = TankFeeCredits {
            payer,
            coinbase,
            total,
        };
        let new = TankFeeReservation(reserved)
            .settle(old, refund, tip, base)
            .map_err(|_| internal_error!("fee ledger settlement invariant"))?;
        self.write::<S>(io, resources, &payer_slot, old.payer, new.payer, false)?;
        if let Some((slot, (before, after))) = tip_slot.zip(old.coinbase.zip(new.coinbase)) {
            self.write::<S>(io, resources, &slot, before, after, false)?;
        }
        self.write::<S>(
            io,
            resources,
            &total_credits_slot(),
            old.total,
            new.total,
            false,
        )?;
        Ok(new)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TankFeeError {
    InsufficientCredit,
    InvalidLiabilities,
    InvalidSettlement,
    ArithmeticOverflow,
}

#[derive(Debug, PartialEq, Eq)]
pub struct TankFeeReservation(U256);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TankFeeCredits {
    pub payer: U256,
    /// None means payer and coinbase are the same account.
    pub coinbase: Option<U256>,
    pub total: U256,
}

/// Fee balances from one attested chain state. The optional tank is absent
/// only if the chain profile lacks a tank; an unreadable tank must be an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameFeeBalances {
    pub native_sys: U256,
    /// (this payer's credit, aggregate tank credits).
    pub tank: Option<(U256, U256)>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum FrameFeeReservation {
    Tank {
        receipt: TankFeeReservation,
        remaining_credit: U256,
    },
    Native {
        remaining_sys: U256,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameFeeFundingError {
    InsufficientNativeValue,
    InsufficientFees,
    InvalidTank(TankFeeError),
}

/// Disjoint inclusive intervals for priced ordinary application simulation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EstimateGasInterval {
    pub first: u64,
    pub last: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EstimateGasRegions {
    pub tank: Option<EstimateGasInterval>,
    pub native: Option<EstimateGasInterval>,
}

impl EstimateGasRegions {
    /// Search each fee source independently, then verify the final probe.
    /// As with ordinary eth_estimateGas this assumes normal gas monotonicity
    /// within each region, not across a change in the fee asset.
    pub fn search<E>(
        self,
        mut probe: impl FnMut(u64) -> Result<bool, E>,
    ) -> Result<Option<u64>, E> {
        for interval in [self.tank, self.native].into_iter().flatten() {
            if interval.first > interval.last || !probe(interval.last)? {
                continue;
            }
            let (mut lo, mut hi) = (interval.first, interval.last);
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                if probe(mid)? {
                    hi = mid;
                } else {
                    lo = mid + 1;
                }
            }
            if probe(hi)? {
                return Ok(Some(hi));
            }
        }
        Ok(None)
    }
}

impl FrameFeeBalances {
    /// Tank-covered limits always pay from credit, even when both balances
    /// can afford the transaction. Native-only limits are above that boundary.
    /// Keep RPC probes in a single interval: changing the fee asset changes
    /// visible balances, so success need not be monotone across the boundary.
    ///
    /// The tank uses the effective upfront price; native fallback additionally
    /// preserves the ordinary maximum-fee coverage check. Each attempt and the
    /// final selected limit still need actual execution on the same snapshot.
    pub fn estimate_gas_regions(
        self,
        native_value: U256,
        effective_price: U256,
        native_max_price: U256,
        limit: u64,
    ) -> Result<EstimateGasRegions, FrameFeeFundingError> {
        let native_for_gas = self.native_for_gas(native_value)?;
        let affordable = |funds: U256, price: U256| {
            funds
                .checked_div(price)
                .unwrap_or(U256::from(limit))
                .min(U256::from(limit))
                .to::<u64>()
        };
        let tank_last = match self.tank {
            _ if effective_price == U256::ZERO => 0,
            None => 0,
            Some((credit, total)) if credit <= total => affordable(credit, effective_price),
            Some(_) => {
                return Err(FrameFeeFundingError::InvalidTank(
                    TankFeeError::InvalidLiabilities,
                ))
            }
        };
        let native_last = affordable(native_for_gas, native_max_price.max(effective_price));
        Ok(EstimateGasRegions {
            tank: (tank_last != 0).then_some(EstimateGasInterval {
                first: 1,
                last: tank_last,
            }),
            native: tank_last
                .checked_add(1)
                .filter(|first| *first <= native_last)
                .map(|first| EstimateGasInterval {
                    first,
                    last: native_last,
                }),
        })
    }

    /// A funder must not count the same native currency for fees and value.
    /// Tank credit cannot cover application transfers of native SYS. For a
    /// separate sponsor, pass zero for the sponsor and check the sender's
    /// native value separately.
    fn native_for_gas(self, native_value: U256) -> Result<U256, FrameFeeFundingError> {
        self.native_sys
            .checked_sub(native_value)
            .ok_or(FrameFeeFundingError::InsufficientNativeValue)
    }

    /// Max affordable gas for an ordinary priced call, using the V32 fixed 1:1
    /// accounting unit. The estimator must still simulate the transaction.
    /// For a full Frame quote, the caller must budget actual per-source Frame
    /// execution, state and tank overhead. Never combine two fee balances.
    pub fn gas_cap(
        self,
        native_value: U256,
        price: U256,
        limit: u64,
    ) -> Result<u64, FrameFeeFundingError> {
        let native_for_gas = self.native_for_gas(native_value)?;
        if price.is_zero() {
            return Ok(limit);
        }
        let credit = match self.tank {
            Some((credit, total)) if credit <= total => credit,
            Some(_) => {
                return Err(FrameFeeFundingError::InvalidTank(
                    TankFeeError::InvalidLiabilities,
                ));
            }
            None => U256::ZERO,
        };
        let capped = (native_for_gas.max(credit) / price).min(U256::from(limit));
        Ok(capped.to::<u64>())
    }

    /// Apply the V32 source ordering to an approved payer's full fee reserve.
    /// This produces a plan only; the execution journal must commit exactly one
    /// debit, and settlement must return any refund and tip in the same asset.
    pub fn reserve(
        self,
        native_value: U256,
        max_cost: U256,
    ) -> Result<FrameFeeReservation, FrameFeeFundingError> {
        let native_for_gas = self.native_for_gas(native_value)?;
        if !max_cost.is_zero() {
            if let Some((credit, total)) = self.tank {
                match TankFeeReservation::reserve(credit, total, max_cost) {
                    Ok((receipt, remaining_credit)) => {
                        return Ok(FrameFeeReservation::Tank {
                            receipt,
                            remaining_credit,
                        });
                    }
                    Err(TankFeeError::InsufficientCredit) => (),
                    Err(invalid) => return Err(FrameFeeFundingError::InvalidTank(invalid)),
                }
            }
        }
        if native_for_gas < max_cost {
            return Err(FrameFeeFundingError::InsufficientFees);
        }
        // native_value is reserved for the application, not debited here.
        Ok(FrameFeeReservation::Native {
            remaining_sys: self.native_sys - max_cost,
        })
    }
}

impl TankFeeReservation {
    /// Returns a receipt for the exact reserve and the new payer credit.
    /// The caller must journal the write and carry the receipt to settlement.
    pub fn reserve(
        payer_credit: U256,
        total_credits: U256,
        max_cost: U256,
    ) -> Result<(Self, U256), TankFeeError> {
        if payer_credit > total_credits {
            return Err(TankFeeError::InvalidLiabilities);
        }
        let remaining = payer_credit
            .checked_sub(max_cost)
            .ok_or(TankFeeError::InsufficientCredit)?;
        Ok((Self(max_cost), remaining))
    }

    /// Credits are freshly read at settlement; the body can legitimately fund
    /// or withdraw credit. None means a single slot will receive both credits.
    /// No value is written unless all three deltas are valid.
    pub fn settle(
        self,
        credits: TankFeeCredits,
        refund: U256,
        tip: U256,
        base_fee: U256,
    ) -> Result<TankFeeCredits, TankFeeError> {
        let reserved = self.0;
        let required_base = reserved
            .checked_sub(refund)
            .and_then(|remaining| remaining.checked_sub(tip));
        if required_base != Some(base_fee) {
            return Err(TankFeeError::InvalidSettlement);
        }

        // Current liabilities must still cover the symbolic in-flight debit
        // in addition to all observed credited balances.
        let live_floor = credits
            .payer
            .checked_add(credits.coinbase.unwrap_or(U256::ZERO))
            .and_then(|credited| credited.checked_add(reserved))
            .ok_or(TankFeeError::ArithmeticOverflow)?;
        if live_floor > credits.total {
            return Err(TankFeeError::InvalidLiabilities);
        }

        let mut payer = credits
            .payer
            .checked_add(refund)
            .ok_or(TankFeeError::ArithmeticOverflow)?;
        let coinbase = if let Some(credit) = credits.coinbase {
            // Skip the write in the caller if this balance is unchanged.
            Some(
                credit
                    .checked_add(tip)
                    .ok_or(TankFeeError::ArithmeticOverflow)?,
            )
        } else {
            payer = payer
                .checked_add(tip)
                .ok_or(TankFeeError::ArithmeticOverflow)?;
            None
        };
        let total = credits
            .total
            .checked_sub(base_fee)
            .ok_or(TankFeeError::InvalidLiabilities)?;
        Ok(TankFeeCredits {
            payer,
            coinbase,
            total,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(n: u64) -> U256 {
        U256::from(n)
    }

    #[test]
    fn priced_estimate_regions_preserve_the_source_boundary_and_native_maximum() {
        let funds = FrameFeeBalances {
            native_sys: word(37),
            tank: Some((word(12), word(13))),
        };
        assert_eq!(
            funds
                .estimate_gas_regions(word(1), word(2), word(4), 100)
                .unwrap(),
            EstimateGasRegions {
                tank: Some(EstimateGasInterval { first: 1, last: 6 }),
                native: Some(EstimateGasInterval { first: 7, last: 9 }),
            }
        );
        assert_eq!(
            FrameFeeBalances {
                native_sys: word(0),
                ..funds
            }
            .estimate_gas_regions(word(0), word(2), word(4), 100)
            .unwrap()
            .native,
            None
        );
        assert_eq!(
            FrameFeeBalances {
                native_sys: U256::MAX,
                tank: Some((U256::MAX, U256::MAX))
            }
            .estimate_gas_regions(U256::ZERO, U256::ONE, U256::ONE, u64::MAX)
            .unwrap()
            .native,
            None
        );
        assert_eq!(
            funds
                .estimate_gas_regions(word(1), word(0), word(0), 100)
                .unwrap(),
            EstimateGasRegions {
                tank: None,
                native: Some(EstimateGasInterval {
                    first: 1,
                    last: 100
                })
            }
        );
    }

    #[test]
    fn zero_sys_priced_estimation_and_reservation_use_prepaid_credit() {
        let funds = FrameFeeBalances {
            native_sys: word(0),
            tank: Some((word(40), word(100))),
        };
        assert_eq!(funds.gas_cap(word(0), word(2), 99), Ok(20));
        assert_eq!(
            funds.reserve(word(0), word(40)),
            Ok(FrameFeeReservation::Tank {
                receipt: TankFeeReservation(word(40)),
                remaining_credit: word(0),
            })
        );
        assert_eq!(
            funds.reserve(word(1), word(40)),
            Err(FrameFeeFundingError::InsufficientNativeValue)
        );
    }

    #[test]
    fn tank_wins_even_with_sys_and_no_fees_are_split() {
        let funds = FrameFeeBalances {
            native_sys: word(45),
            tank: Some((word(20), word(22))),
        };
        assert_eq!(
            funds.reserve(word(12), word(20)),
            Ok(FrameFeeReservation::Tank {
                receipt: TankFeeReservation(word(20)),
                remaining_credit: word(0),
            })
        );
        assert_eq!(
            funds.reserve(word(12), word(21)),
            Ok(FrameFeeReservation::Native {
                remaining_sys: word(24),
            })
        );
        assert_eq!(funds.gas_cap(word(12), word(1), 50), Ok(33));
        assert_eq!(
            funds.reserve(word(12), word(34)),
            Err(FrameFeeFundingError::InsufficientFees)
        );
    }

    #[test]
    fn corrupt_tank_state_is_not_inferred_to_be_native_payment() {
        let funds = FrameFeeBalances {
            native_sys: word(99),
            tank: Some((word(11), word(10))),
        };
        let error = FrameFeeFundingError::InvalidTank(TankFeeError::InvalidLiabilities);
        assert_eq!(funds.gas_cap(word(0), word(1), 90), Err(error));
        assert_eq!(funds.reserve(word(0), word(20)), Err(error));
    }

    #[test]
    fn free_estimate_and_no_tank_profile_keep_standard_native_behavior() {
        let funds = FrameFeeBalances {
            native_sys: U256::MAX,
            tank: None,
        };
        assert_eq!(funds.gas_cap(word(1), word(0), 125), Ok(125));
        assert_eq!(funds.gas_cap(word(0), word(1), u64::MAX), Ok(u64::MAX));
        assert_eq!(
            funds.reserve(U256::MAX, word(1)),
            Err(FrameFeeFundingError::InsufficientFees)
        );
        assert_eq!(
            funds.reserve(U256::MAX, word(0)),
            Ok(FrameFeeReservation::Native {
                remaining_sys: U256::MAX,
            })
        );
    }

    #[test]
    fn precharge_keeps_all_liabilities_until_settlement() {
        let (reservation, post_reserve) =
            TankFeeReservation::reserve(word(75), word(100), word(50)).unwrap();
        assert_eq!(post_reserve, word(25));
        let pre_settlement = TankFeeCredits {
            payer: post_reserve,
            coinbase: Some(word(15)),
            total: word(100),
        };
        let settled = reservation
            .settle(pre_settlement, word(28), word(4), word(18))
            .unwrap();
        assert_eq!(
            settled,
            TankFeeCredits {
                payer: word(53),
                coinbase: Some(word(19)),
                total: word(82)
            }
        );
        // Backing does not move during the Frame. Only the 18 base fee is surplus.
        assert_eq!(word(100) - settled.total, word(18));
    }

    #[test]
    fn self_tip_credits_one_slot_and_respects_body_funding() {
        let (reservation, credit) =
            TankFeeReservation::reserve(word(70), word(70), word(50)).unwrap();
        let after_funding = TankFeeCredits {
            payer: credit + word(10),
            coinbase: None,
            total: word(80),
        };
        let final_state = reservation
            .settle(after_funding, word(21), word(3), word(26))
            .unwrap();
        assert_eq!(
            final_state,
            TankFeeCredits {
                payer: word(54),
                coinbase: None,
                total: word(54)
            }
        );
    }

    #[test]
    fn rejects_insufficient_credit_without_an_alternate_asset() {
        assert_eq!(
            TankFeeReservation::reserve(word(4), word(400), word(5)),
            Err(TankFeeError::InsufficientCredit),
        );
        assert_eq!(
            TankFeeReservation::reserve(word(500), word(400), word(5)),
            Err(TankFeeError::InvalidLiabilities),
        );
    }

    #[test]
    fn rejects_over_refund_wrong_base_fee_and_missing_reserved_backing() {
        let state = TankFeeCredits {
            payer: word(0),
            coinbase: Some(word(0)),
            total: word(100),
        };
        assert_eq!(
            TankFeeReservation(word(100)).settle(state, word(99), word(2), word(0)),
            Err(TankFeeError::InvalidSettlement)
        );
        assert_eq!(
            TankFeeReservation(word(100)).settle(state, word(30), word(20), word(51)),
            Err(TankFeeError::InvalidSettlement)
        );
        let spent_reserve = TankFeeCredits {
            total: word(99),
            ..state
        };
        assert_eq!(
            TankFeeReservation(word(100)).settle(spent_reserve, word(30), word(20), word(50)),
            Err(TankFeeError::InvalidLiabilities)
        );
    }

    #[test]
    fn every_small_fee_split_preserves_exact_outstanding_liabilities() {
        for reserve in 0..=16 {
            for refund in 0..=reserve {
                for tip in 0..=reserve - refund {
                    let base = reserve - refund - tip;
                    for aliased in [false, true] {
                        let payer_before = 40;
                        let coinbase_before = if aliased { 0 } else { 15 };
                        let untouched = 21;
                        let total = payer_before + coinbase_before + untouched;
                        let (ticket, remaining) = TankFeeReservation::reserve(
                            word(payer_before),
                            word(total),
                            word(reserve),
                        )
                        .unwrap();
                        let state = TankFeeCredits {
                            payer: remaining,
                            coinbase: (!aliased).then_some(word(coinbase_before)),
                            total: word(total),
                        };
                        let end = ticket
                            .settle(state, word(refund), word(tip), word(base))
                            .unwrap();
                        assert_eq!(end.total, word(total - base));
                        assert_eq!(
                            end.payer + end.coinbase.unwrap_or(U256::ZERO) + word(untouched),
                            end.total
                        );
                        assert_eq!(
                            end.payer,
                            word(payer_before - reserve + refund + if aliased { tip } else { 0 }),
                        );
                        if !aliased {
                            assert_eq!(end.coinbase, Some(word(coinbase_before + tip)));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn handles_full_width_amounts_without_wrapping() {
        let (reservation, after) =
            TankFeeReservation::reserve(U256::MAX, U256::MAX, U256::MAX).unwrap();
        let state = TankFeeCredits {
            payer: after,
            coinbase: None,
            total: U256::MAX,
        };
        assert_eq!(
            reservation
                .settle(state, U256::MAX, U256::ZERO, U256::ZERO)
                .unwrap()
                .payer,
            U256::MAX
        );
        let corrupt = TankFeeCredits {
            payer: U256::MAX,
            ..state
        };
        assert_eq!(
            TankFeeReservation(word(1)).settle(corrupt, word(0), word(0), word(1)),
            Err(TankFeeError::ArithmeticOverflow)
        );
    }
}
