//! Canonical EIP-8141 typed receipt and its zkOS Blake2s leaf.
use crate::bootloader::rlp::{
    apply_bytes_encoding, apply_list_length_encoding, apply_number_encoding,
    estimate_list_length_encoding_len, estimate_number_encoding_len, RLPEncodable,
    ADDRESS_ENCODING_LEN,
};
use crate::bootloader::transaction::rlp_encoded::frame_wire::{
    constraints::{ValidatedFrames, ATOMIC_BATCH},
    FrameMode, MAX_FRAMES, TYPE,
};
use arrayvec::ArrayVec;
use crypto::{blake2s::Blake2s256, MiniDigest};
use ruint::aliases::{B160, U256};
use zk_ee::{
    common_structs::GenericEventContentRef,
    system::MAX_EVENT_TOPICS,
    types_config::EthereumIOTypesConfig,
    utils::{write_bytes::WriteBytes, Bytes32},
};

pub type LogRef<'a> = GenericEventContentRef<'a, MAX_EVENT_TOPICS, EthereumIOTypesConfig>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    Failed = 0,
    Success = 1,
    Skipped = 2,
}

/// Log counts partition the final system journal after all nested and atomic rollbacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameResult {
    pub status: Status,
    pub execution: u64,
    pub state: u64,
    pub logs: u32,
}

impl FrameResult {
    fn check(&self) -> Result<(), Error> {
        if (self.status != Status::Success && (self.state != 0 || self.logs != 0))
            || (self.status == Status::Skipped && self.execution != 0)
        {
            return Err(Error::InvalidStatus);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    FrameCount,
    InvalidStatus,
    LogCount,
    GasLimit,
    Overflow,
    FeeBudget,
}

fn list_size(body: usize) -> Result<usize, Error> {
    body.checked_add(estimate_list_length_encoding_len(body))
        .ok_or(Error::Overflow)
}

struct Lengths {
    gas: usize,
    logs: usize,
    frame: usize,
}

impl Lengths {
    fn calculate(f: &FrameResult, logs: usize) -> Result<Self, Error> {
        let gas = estimate_number_encoding_len(&f.execution.to_be_bytes())
            + estimate_number_encoding_len(&f.state.to_be_bytes());
        let frame = (1 + list_size(gas)?)
            .checked_add(list_size(logs)?)
            .ok_or(Error::Overflow)?;
        Ok(Self { gas, logs, frame })
    }
}

/// This encoder is selected only by a canonical frame execution profile; the older
/// local development transfer uses a different receipt despite the same type byte.
pub struct Receipt<'a, 'e, I>
where
    I: Iterator<Item = LogRef<'e>> + Clone,
{
    cumulative_gas: u64,
    payer: B160,
    frames: &'a [FrameResult],
    events: I,
    lengths: ArrayVec<Lengths, MAX_FRAMES>,
    inner: usize,
    outer: usize,
}

impl<'a, 'e, I> Receipt<'a, 'e, I>
where
    I: Iterator<Item = LogRef<'e>> + Clone,
{
    pub fn new(
        cumulative_gas: u64,
        payer: B160,
        frames: &'a [FrameResult],
        events: I,
    ) -> Result<Self, Error> {
        if frames.is_empty() || frames.len() > MAX_FRAMES {
            return Err(Error::FrameCount);
        }
        let mut inner = 0usize;
        let mut lengths = ArrayVec::new();
        let mut remaining = events.clone();
        for f in frames {
            f.check()?;
            let mut logs = 0usize;
            for _ in 0..f.logs {
                let event = remaining.next().ok_or(Error::LogCount)?;
                logs = logs
                    .checked_add(event.required_buffer_len())
                    .ok_or(Error::Overflow)?;
            }
            let len = Lengths::calculate(f, logs)?;
            inner = inner
                .checked_add(list_size(len.frame)?)
                .ok_or(Error::Overflow)?;
            lengths.push(len);
        }
        if remaining.next().is_some() {
            return Err(Error::LogCount);
        }
        let head =
            estimate_number_encoding_len(&cumulative_gas.to_be_bytes()) + ADDRESS_ENCODING_LEN;
        let outer = head.checked_add(list_size(inner)?).ok_or(Error::Overflow)?;
        Ok(Self {
            cumulative_gas,
            payer,
            frames,
            events,
            lengths,
            inner,
            outer,
        })
    }
    pub fn encode_into<B: WriteBytes + ?Sized>(&self, out: &mut B) {
        out.write_byte(TYPE);
        apply_list_length_encoding(self.outer, out);
        apply_number_encoding(&self.cumulative_gas.to_be_bytes(), out);
        apply_bytes_encoding(&self.payer.to_be_bytes::<20>(), out);
        apply_list_length_encoding(self.inner, out);
        let mut events = self.events.clone();
        for (f, n) in self.frames.iter().zip(&self.lengths) {
            apply_list_length_encoding(n.frame, out);
            apply_number_encoding(&[f.status as u8], out);
            apply_list_length_encoding(n.gas, out);
            apply_number_encoding(&f.execution.to_be_bytes(), out);
            apply_number_encoding(&f.state.to_be_bytes(), out);
            apply_list_length_encoding(n.logs, out);
            for event in events.by_ref().take(f.logs as usize) {
                event.encode_into(out);
            }
        }
    }
    pub fn zk_leaf(&self) -> Bytes32 {
        let mut hash = Blake2s256::new();
        self.encode_into(&mut hash);
        Bytes32::from_array(hash.finalize())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settlement {
    pub execution_gas: u64,
    pub state_gas: u64,
    pub gas_used: u64,
    pub block_execution_gas: u64,
    pub applied_refund: u64,
    pub base_fee_paid: U256,
    pub tip: U256,
    pub payer_refund: U256,
}

impl ValidatedFrames<'_, '_> {
    /// Execution and storage gas come from the final frame journals. A storage
    /// refill already reversed its original charge; treating it as a capped EVM
    /// refund here would overcharge the payer.
    pub fn settle(
        &self,
        results: &[FrameResult],
        evm_refund: u64,
        base: U256,
        blob_price: U256,
    ) -> Result<Settlement, Error> {
        let tx = self.transaction();
        if tx.frames().count() != results.len() {
            return Err(Error::FrameCount);
        }
        let mut execution = u128::from(self.gas().intrinsic);
        let mut state = 0u64;
        let mut group_start = 0;
        let mut skipping = false;
        for (index, (f, r)) in tx.frames().zip(results).enumerate() {
            if skipping != (r.status == Status::Skipped) {
                return Err(Error::InvalidStatus);
            }
            if r.status == Status::Failed {
                if results[group_start..index]
                    .iter()
                    .any(|prior| prior.state != 0 || prior.logs != 0)
                {
                    return Err(Error::InvalidStatus);
                }
                skipping = true;
            }
            if f.flags & ATOMIC_BATCH == 0 {
                group_start = index + 1;
                skipping = false;
            }
            r.check()?;
            if r.execution > f.execution_limit || r.state > f.state_limit {
                return Err(Error::GasLimit);
            }
            if matches!(f.mode, FrameMode::Verify | FrameMode::Proof) && r.status != Status::Success
                || f.mode == FrameMode::Proof && (r.execution != f.execution_limit || r.logs != 0)
            {
                return Err(Error::InvalidStatus);
            }
            execution += u128::from(r.execution);
            state = state.checked_add(r.state).ok_or(Error::Overflow)?;
        }
        let floor = u128::from(self.gas().calldata_floor);
        let refund = u128::from(evm_refund).min((execution + u128::from(state)) / 5);
        let block_execution_gas =
            u64::try_from(execution.max(floor)).map_err(|_| Error::Overflow)?;
        let execution_gas = u64::try_from(execution.saturating_sub(refund).max(floor))
            .map_err(|_| Error::Overflow)?;
        let gas_used = execution_gas.checked_add(state).ok_or(Error::Overflow)?;
        let (base_fee_paid, tip, payer_refund) = self.settled_fees(gas_used, base, blob_price)?;
        Ok(Settlement {
            execution_gas,
            state_gas: state,
            gas_used,
            block_execution_gas,
            applied_refund: refund as u64,
            base_fee_paid,
            tip,
            payer_refund,
        })
    }

    /// Derive the actual charge from final paid gas and the including block's prices.
    /// The priority component can be capped by the signed fee budget.
    pub fn charged_fee(&self, gas_used: u64, base: U256, blob_price: U256) -> Result<U256, Error> {
        let (base_paid, tip, _) = self.settled_fees(gas_used, base, blob_price)?;
        Ok(base_paid + tip)
    }

    fn settled_fees(
        &self,
        gas_used: u64,
        base: U256,
        blob_price: U256,
    ) -> Result<(U256, U256, U256), Error> {
        if u128::from(gas_used) > self.gas().max_gas {
            return Err(Error::FeeBudget);
        }
        let fee = self
            .fee_budget(base, blob_price)
            .map_err(|_| Error::FeeBudget)?;
        let blob_gas = U256::from(self.transaction().blob_hashes().len()) * U256::from(131_072);
        let base_fee_paid = base
            .checked_mul(U256::from(gas_used))
            .and_then(|v| v.checked_add(blob_price.checked_mul(blob_gas)?))
            .ok_or(Error::Overflow)?;
        let available = fee
            .max_cost
            .checked_sub(base_fee_paid)
            .ok_or(Error::FeeBudget)?;
        let tip = self
            .transaction()
            .header()
            .max_priority_fee_per_gas
            .saturating_mul(U256::from(gas_used))
            .min(available);
        Ok((base_fee_paid, tip, available - tip))
    }
}

/// The asset actually reserved by the approved payer. This is a host
/// observation, not a field in the EIP-8141 receipt or its committed leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameFeeAsset {
    NativeSys,
    PrepaidZkSys { tank: B160 },
}

/// Exact paid fee breakdown from the VM's reservation and settlement path.
/// Neither application storage writes nor a quote from a later state can
/// substitute for this observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservedFrameFee {
    pub(crate) asset: FrameFeeAsset,
    pub(crate) payer: B160,
    pub(crate) reserved: U256,
    pub(crate) base: U256,
    pub(crate) tip: U256,
    pub(crate) refund: U256,
}

impl ObservedFrameFee {
    pub fn asset(&self) -> FrameFeeAsset {
        self.asset
    }
    pub fn payer(&self) -> B160 {
        self.payer
    }
    pub fn reserved(&self) -> U256 {
        self.reserved
    }
    pub fn base(&self) -> U256 {
        self.base
    }
    pub fn tip(&self) -> U256 {
        self.tip
    }
    pub fn refund(&self) -> U256 {
        self.refund
    }
}

/// Produced only after the selected canonical frame executor finishes all journals.
/// The enclosing block adds cumulative gas and the final ordered event stream.
#[derive(Debug)]
pub struct ExecutedFrames {
    pub payer: B160,
    pub observed_fee: ObservedFrameFee,
    pub results: ArrayVec<FrameResult, MAX_FRAMES>,
    pub block_execution_gas: u64,
    pub state_gas: u64,
}
