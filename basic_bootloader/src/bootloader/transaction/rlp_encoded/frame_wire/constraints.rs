//! State-independent validation and the including block's fee budget for EIP-8141.

use super::{FrameMode, FrameTransaction};
use ruint::aliases::U256;

pub const APPROVE_PAYMENT: u8 = 0x01;
pub const APPROVE_EXECUTION: u8 = 0x02;
pub const APPROVE_SCOPE_MASK: u8 = APPROVE_EXECUTION | APPROVE_PAYMENT;
pub const ATOMIC_BATCH: u8 = 0x04;
/// Syscoin extension requiring an external SENDER call to return canonical ABI true.
pub const REQUIRE_TRUE: u8 = 0x08;
pub const EXPIRY_VERIFIER: [u8; 20] = [
    0x81, 0x41, 0x3f, 0x0c, 0xf1, 0x2e, 0x9b, 0x6a, 0x49, 0xb1, 0xd0, 0x43, 0x9e, 0x08, 0x1c, 0x57,
    0x7d, 0x57, 0xff, 0xff,
];
pub const EXECUTION_GAS_CAP: u64 = 1 << 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationError {
    ValueOutsideSender,
    Proof,
    Flags,
    ApprovalTarget,
    AtomicBatch,
    Expiry,
    GasOverflow,
    ExecutionGasCap,
    InsufficientFeeBudget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameGas {
    pub intrinsic: u64,
    pub calldata_floor: u64,
    pub frame_execution: u64,
    pub frame_state: u64,
    // The sum of declared frame gas fits u64, but max_gas includes additional intrinsic gas.
    pub max_gas: u128,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeeBudget {
    pub required_max_fee: U256,
    pub max_priority_fee: U256,
    pub max_cost: U256,
    pub gas_price: U256,
}

/// Holds the limits for this exact transaction. A validated envelope still requires
/// nonce, authority, balance and execution checks in the guest.
pub struct ValidatedFrames<'tx, 'a> {
    tx: &'tx FrameTransaction<'a>,
    gas: FrameGas,
}

impl<'a> FrameTransaction<'a> {
    pub fn validate_static(&self) -> Result<ValidatedFrames<'_, 'a>, ValidationError> {
        let mut previous_atomic = false;
        let mut seen_non_proof = false;
        let mut seen_expiry = false;
        let mut frame_execution = 0u64;
        let mut frame_state = 0u64;
        // Bogota's executable fee rules (4e1f4b2e) price the canonical RLP of
        // both nonce fields. The d44d2fd4 wire restricts the keys field to [].
        let nonce_len = self.nonce_data.len() as u64;
        let nonce_nonzero = self.nonce_data.iter().filter(|b| **b != 0).count() as u64;
        let mut intrinsic = 12_000 + 4 * (nonce_len + 3 * nonce_nonzero);
        let mut calldata_floor = 12_000 + 64 * nonce_len;
        for frame in self.frames() {
            let atomic = frame.flags & ATOMIC_BATCH != 0;
            if frame.mode != FrameMode::Sender && frame.value != U256::ZERO {
                return Err(ValidationError::ValueOutsideSender);
            }
            if frame.flags & !(APPROVE_SCOPE_MASK | ATOMIC_BATCH | REQUIRE_TRUE) != 0
                || (frame.flags & REQUIRE_TRUE != 0
                    && (frame.mode != FrameMode::Sender
                        || frame
                            .target
                            .is_none_or(|target| target == self.header().sender)
                        || frame.flags & APPROVE_SCOPE_MASK != 0))
            {
                return Err(ValidationError::Flags);
            }
            if frame.flags & APPROVE_EXECUTION != 0
                && frame.target.is_some_and(|t| t != self.header().sender)
            {
                return Err(ValidationError::ApprovalTarget);
            }
            if (atomic || previous_atomic)
                && (frame.flags & APPROVE_SCOPE_MASK != 0 || frame.mode == FrameMode::Verify)
            {
                return Err(ValidationError::AtomicBatch);
            }
            previous_atomic = atomic;
            if frame.mode == FrameMode::Verify && frame.target == Some(&EXPIRY_VERIFIER) {
                if seen_expiry
                    || frame.flags != 0
                    || frame.state_limit != 0
                    || frame.data.len() != 8
                {
                    return Err(ValidationError::Expiry);
                }
                seen_expiry = true;
            }
            let (weighted_bytes, witness_len) = if let Some((claim, witness)) = frame.proof() {
                if seen_non_proof
                    || frame.flags != 0
                    || frame.state_limit != 0
                    || claim[..32] == [0; 32]
                {
                    return Err(ValidationError::Proof);
                }
                (&claim[..], witness.len() as u64)
            } else {
                seen_non_proof = true;
                (frame.data, 0)
            };
            frame_execution = frame_execution
                .checked_add(frame.execution_limit)
                .ok_or(ValidationError::GasOverflow)?;
            frame_state = frame_state
                .checked_add(frame.state_limit)
                .ok_or(ValidationError::GasOverflow)?;

            let transfer = frame.value != U256::ZERO
                && frame.target.is_some_and(|t| t != self.header().sender);
            let overhead = 475 + if transfer { 6000 } else { 0 };
            // Every decoded field fits the wire cursor's u32 input bound. Apply the
            // cheap floor first to avoid scanning calldata already over the cap.
            calldata_floor += overhead + 16 * 4 * frame.data.len() as u64;
            if calldata_floor > EXECUTION_GAS_CAP {
                return Err(ValidationError::ExecutionGasCap);
            }
            let nonzero = weighted_bytes.iter().filter(|b| **b != 0).count() as u64;
            let tokens = weighted_bytes.len() as u64 + 3 * nonzero + 4 * witness_len;
            intrinsic += overhead + 4 * tokens;
        }
        if previous_atomic {
            return Err(ValidationError::AtomicBatch);
        }
        frame_execution
            .checked_add(frame_state)
            .ok_or(ValidationError::GasOverflow)?;
        let execution = intrinsic
            .checked_add(frame_execution)
            .ok_or(ValidationError::GasOverflow)?
            .max(calldata_floor);
        if execution > EXECUTION_GAS_CAP {
            return Err(ValidationError::ExecutionGasCap);
        }
        let max_gas = u128::from(execution) + u128::from(frame_state);
        Ok(ValidatedFrames {
            tx: self,
            gas: FrameGas {
                intrinsic,
                calldata_floor,
                frame_execution,
                frame_state,
                max_gas,
            },
        })
    }
}

impl<'tx, 'a> ValidatedFrames<'tx, 'a> {
    pub fn transaction(&self) -> &'tx FrameTransaction<'a> {
        self.tx
    }

    pub fn gas(&self) -> FrameGas {
        self.gas
    }

    pub fn fee_budget(
        &self,
        base_fee: U256,
        blob_base_fee: U256,
    ) -> Result<FeeBudget, ValidationError> {
        let units = U256::from(self.gas.max_gas);
        let blob_units = U256::from(self.tx.blob_hashes().len()) * U256::from(131_072u64);
        let required_max_fee = base_fee
            .checked_mul(units)
            .and_then(|base| blob_base_fee.checked_mul(blob_units)?.checked_add(base))
            .ok_or(ValidationError::InsufficientFeeBudget)?;
        let headroom = self
            .tx
            .header()
            .max_fee
            .checked_sub(required_max_fee)
            .ok_or(ValidationError::InsufficientFeeBudget)?;
        // If the requested tip product exceeds 256 bits, the smaller budget
        // headroom remains the binding cap.
        let max_priority_fee = self
            .tx
            .header()
            .max_priority_fee_per_gas
            .saturating_mul(units)
            .min(headroom);
        Ok(FeeBudget {
            required_max_fee,
            max_priority_fee,
            max_cost: required_max_fee + max_priority_fee,
            gas_price: base_fee + max_priority_fee / units,
        })
    }
}
