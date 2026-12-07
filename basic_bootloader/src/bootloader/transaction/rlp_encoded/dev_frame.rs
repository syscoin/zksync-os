//! Read-only inspection of the development SHRINCS payment shape.
use crate::bootloader::errors::InvalidTransaction;
use crate::bootloader::transaction::rlp_encoded::{
    rlp::minimal_rlp_parser::Rlp, verify_resolved_claim,
};
use arrayvec::ArrayVec;
use crypto::{sha3::Keccak256, MiniDigest};
use ruint::aliases::U256;

const INSTALL_STATE_GAS: u64 = 97_920;
const VERIFY_EXECUTION: u64 = 25_000;
const PROOF_ENTRY_AND_VERIFICATION_GAS: u64 = 100 + 250_000;
const TX_GAS_CAP: u64 = 1 << 24;
const TYPE: u8 = 6;
const PROOF_TARGET: [u8; 20] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectionError {
    InvalidAccountPreimage,
    Encoding,
    Chain,
    UnsupportedShape,
    GasLimit,
    InvalidClaim,
    AccountMismatch,
    InvalidSuccessor,
    InsufficientFeeBudget,
    InsufficientBalance,
}
impl From<InvalidTransaction> for InspectionError {
    fn from(_: InvalidTransaction) -> Self {
        Self::Encoding
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedFrameClaim {
    pub sender: [u8; 20],
    pub nonce: u64,
    pub claim_key: [u8; 32],
    pub signature_hash: [u8; 32],
    pub transaction_id: [u8; 32],
    pub verify_data: ArrayVec<u8, 64>,
    pub recipient: [u8; 20],
    pub value: U256,
    public_key: [u8; 48],
    pub max_gas: u64,
    execution_reservation: u64,
    state_reservation: u64,
    pub max_fee: U256,
    pub priority_fee: U256,
    proof_execution_limit: u64,
    verify_limits: [u64; 2],
    pub(crate) send_limits: [u64; 2],
    intrinsic_gas: u64,
    floor_gas: u64,
}
struct Frame<'a> {
    mode: u8,
    flags: u8,
    target: &'a [u8],
    execution: u64,
    state: u64,
    value: U256,
    data: &'a [u8],
    header: &'a [u8],
    encoded: &'a [u8],
}
fn finish(cursor: Rlp<'_>) -> Result<(), InspectionError> {
    if cursor.is_empty() {
        Ok(())
    } else {
        Err(InspectionError::Encoding)
    }
}
fn frame<'a>(outer: &mut Rlp<'a>) -> Result<Frame<'a>, InspectionError> {
    let start = outer.mark();
    let mut f = outer.list()?;
    let mode = f.u8()?;
    let flags = f.u8()?;
    let target = f.bytes()?;
    let mut limits = f.list()?;
    let execution = limits.u64()?;
    let state = limits.u64()?;
    finish(limits)?;
    let value = f.u256()?;
    let header = f.consumed_since(0);
    let data = f.bytes()?;
    finish(f)?;
    Ok(Frame {
        mode,
        flags,
        target,
        execution,
        state,
        value,
        data,
        header,
        encoded: outer.consumed_since(start),
    })
}
// Elision leaves at most a 64-byte claim, 64 VERIFY bytes, the fixed frame
// headers, and bounded fee/chain fields. Keep every intermediate fallible.
type EncodingBuffer = ArrayVec<u8, 1024>;
fn encode(parts: &[&[u8]], list: bool) -> Result<EncodingBuffer, InspectionError> {
    let mut out = EncodingBuffer::new();
    let n: usize = parts.iter().map(|part| part.len()).sum();
    let base = if list { 0xc0 } else { 0x80 };
    if list
        || n != 1
        || parts
            .first()
            .and_then(|p| p.first())
            .is_none_or(|x| *x >= 0x80)
    {
        if n < 56 {
            out.push(base + n as u8);
        } else {
            let bytes = n.to_be_bytes();
            let ix = bytes.iter().position(|b| *b != 0).unwrap();
            out.push(base + 55 + (bytes.len() - ix) as u8);
            out.try_extend_from_slice(&bytes[ix..])
                .map_err(|_| InspectionError::Encoding)?;
        }
    }
    for part in parts {
        out.try_extend_from_slice(part)
            .map_err(|_| InspectionError::Encoding)?;
    }
    Ok(out)
}
fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak256::new();
    for part in parts {
        h.update(part);
    }
    h.finalize()
}
fn tokens(data: &[u8]) -> u64 {
    data.iter().map(|b| if *b == 0 { 1 } else { 4 }).sum()
}

/// Checks a signature claim in a canonical three-frame payment. A claim alone
/// grants no authority over the encoded sender. No ledger writes occur.
pub fn inspect(raw: &[u8], expected_chain: u64) -> Result<VerifiedFrameClaim, InspectionError> {
    let (claim, _, witness) = inspect_inner(raw, expected_chain, 0)?;
    authenticate_witness(&claim, witness)?;
    Ok(claim)
}

#[cfg(feature = "dev-frame-block")]
pub fn inspect_local_call(
    raw: &[u8],
    expected_chain: u64,
) -> Result<(VerifiedFrameClaim, &[u8]), InspectionError> {
    let (claim, data, witness) = parse_local_call(raw, expected_chain)?;
    authenticate_witness(&claim, witness)?;
    Ok((claim, data))
}

pub(crate) fn authenticate_witness(
    claim: &VerifiedFrameClaim,
    witness: &[u8],
) -> Result<(), InspectionError> {
    verify_resolved_claim(&claim.claim_key, &claim.signature_hash, witness)
        .map_err(|_| InspectionError::InvalidClaim)
}

#[cfg(feature = "dev-frame-block")]
pub(super) fn parse_local_call(
    raw: &[u8],
    expected_chain: u64,
) -> Result<(VerifiedFrameClaim, &[u8], &[u8]), InspectionError> {
    if expected_chain != 31337 {
        return Err(InspectionError::Chain);
    }
    // Keep the reconstructed signing preimage within the fixed parser workspace.
    let parsed = inspect_inner(raw, expected_chain, 512)?;
    let claim = &parsed.0;
    if claim.sender[..18] == [0; 18]
        || claim.recipient[..18] == [0; 18]
        || claim.verify_data.len() != 64
    {
        return Err(InspectionError::UnsupportedShape);
    }
    Ok(parsed)
}

fn inspect_inner(
    raw: &[u8],
    expected_chain: u64,
    max_action_data: usize,
) -> Result<(VerifiedFrameClaim, &[u8], &[u8]), InspectionError> {
    use InspectionError::*;
    let (kind, body) = raw.split_first().ok_or(Encoding)?;
    if *kind != TYPE || raw.len() > 8192 {
        return Err(UnsupportedShape);
    }
    let mut wire = Rlp::new(body);
    let mut tx = wire.list()?;
    finish(wire)?;
    if tx.u256()? != U256::from(expected_chain) {
        return Err(Chain);
    }
    let nonce = tx.u64()?;
    if nonce == u64::MAX {
        return Err(Encoding);
    }
    let sender = *tx.bytes_exact::<20>()?;
    let prefix = tx.consumed_since(0);
    let mut frames = tx.list()?;
    let proof = frame(&mut frames)?;
    let verify = frame(&mut frames)?;
    let send = frame(&mut frames)?;
    finish(frames)?;
    let end_frames = tx.mark();
    let mut fees = tx.list()?;
    let max_fee = fees.u256()?;
    let priority_fee = fees.u256()?;
    finish(fees)?;
    finish(tx.list()?)?;
    let suffix = tx.consumed_since(end_frames);
    finish(tx)?;
    if (proof.mode, proof.flags) != (3, 0)
        || proof.target != PROOF_TARGET
        || proof.state != 0
        || !proof.value.is_zero()
        || proof.data.len() < 112
        || (verify.mode, verify.flags) != (1, 3)
        || !(verify.target.is_empty() || verify.target == sender)
        || !verify.value.is_zero()
        || !matches!(verify.data.len(), 0 | 64)
        || (send.mode, send.flags) != (2, 0)
        || send.data.len() > max_action_data
    {
        return Err(UnsupportedShape);
    }
    let recipient: [u8; 20] = send.target.try_into().map_err(|_| UnsupportedShape)?;
    let claim_key: [u8; 32] = proof.data[..32].try_into().map_err(|_| Encoding)?;
    if claim_key == [0; 32] || proof.data[32..64] != [0; 32] {
        return Err(UnsupportedShape);
    }
    let witness = &proof.data[64..];
    let value_cost = if recipient != sender && !send.value.is_zero() {
        6000
    } else {
        0
    };
    let base = 12000 + 475 * 3 + value_cost;
    let calldata_tokens = tokens(&proof.data[..64])
        + 4 * witness.len() as u64
        + tokens(verify.data)
        + tokens(send.data);
    let total_exec = proof
        .execution
        .checked_add(verify.execution)
        .and_then(|n| n.checked_add(send.execution))
        .ok_or(GasLimit)?;
    let total_state = verify.state.checked_add(send.state).ok_or(GasLimit)?;
    let intrinsic = base + 4 * calldata_tokens;
    let floor = base + 16 * 4 * (proof.data.len() + verify.data.len() + send.data.len()) as u64;
    let execution_envelope = intrinsic
        .checked_add(total_exec)
        .ok_or(GasLimit)?
        .max(floor);
    if execution_envelope > TX_GAS_CAP {
        return Err(GasLimit);
    }
    let max_gas = execution_envelope
        .checked_add(total_state)
        .ok_or(GasLimit)?;
    let claim = encode(&[&proof.data[..64]], false)?;
    let length = (witness.len() as u64).to_be_bytes();
    let proof_len = encode(
        &[&length[length.iter().position(|b| *b != 0).unwrap_or(length.len())..]],
        false,
    )?;
    let elided = encode(&[&claim, &proof_len], true)?;
    let proof_frame = encode(&[proof.header, &elided], true)?;
    let frames = encode(&[&proof_frame, verify.encoded, send.encoded], true)?;
    let signature_hash = hash(&[&[TYPE], &encode(&[prefix, &frames, suffix], true)?]);

    let witness_hash = hash(&[&hash(&[witness])]);
    let id = hash(&[
        &[TYPE],
        &encode(
            &[
                &encode(&[&signature_hash], false)?,
                &encode(&[&witness_hash], false)?,
            ],
            true,
        )?,
    ]);
    Ok((
        VerifiedFrameClaim {
            sender,
            nonce,
            claim_key,
            signature_hash,
            transaction_id: id,
            verify_data: ArrayVec::try_from(verify.data).map_err(|_| Encoding)?,
            recipient,
            value: send.value,
            max_gas,
            execution_reservation: execution_envelope,
            state_reservation: total_state,
            proof_execution_limit: proof.execution,
            verify_limits: [verify.execution, verify.state],
            send_limits: [send.execution, send.state],
            intrinsic_gas: intrinsic,
            floor_gas: floor,
            max_fee,
            priority_fee,
            public_key: witness[..48].try_into().map_err(|_| Encoding)?,
        },
        send.data,
        witness,
    ))
}

/// Caller-supplied snapshot of the sender account in a development ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulatedAccount {
    pub address: [u8; 20],
    pub nonce: u64,
    pub rotation: u64,
    pub installed_key: Option<[u8; 32]>,
    pub balance: U256,
    pub has_code: bool,
}
/// Proposed authorization transition. No transfer, fee debit or ledger write occurs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentAuthorization {
    pub claim: VerifiedFrameClaim,
    pub next_commitment: [u8; 32],
    pub next_nonce: u64,
    pub next_rotation: u64,
    pub max_cost: U256,
}
pub fn account_commitment(chain: u64, rotation: u64, salt: &[u8; 32], key: &[u8; 48]) -> [u8; 32] {
    use crypto::sha256::{Digest, Sha256};
    let tag = Sha256::digest(b"zkSYS/SHRINCS/AccountKey/dev1");
    let mut h = Sha256::new();
    h.update(tag);
    h.update(tag);
    h.update(U256::from(chain).to_be_bytes::<32>());
    h.update(rotation.to_be_bytes());
    h.update(salt);
    h.update(key);
    h.finalize().into()
}
/// Checks the signed rotation against an independently obtained account snapshot.
pub fn check_payment_authorization(
    raw: &[u8],
    chain: u64,
    base_fee: U256,
    account: &SimulatedAccount,
) -> Result<PaymentAuthorization, InspectionError> {
    check_verified_authorization(inspect(raw, chain)?, chain, base_fee, account)
}

pub fn authorize_with_lookup(
    raw: &[u8],
    chain: u64,
    base_fee: U256,
    lookup: impl FnOnce([u8; 20]) -> Result<SimulatedAccount, InspectionError>,
) -> Result<PaymentAuthorization, InspectionError> {
    let claim = inspect(raw, chain)?;
    let account = lookup(claim.sender)?;
    check_verified_authorization(claim, chain, base_fee, &account)
}

#[cfg(feature = "dev-frame-block")]
pub fn authorize_local_call_with_lookup(
    raw: &[u8],
    chain: u64,
    base_fee: U256,
    lookup: impl FnOnce([u8; 20]) -> Result<SimulatedAccount, InspectionError>,
) -> Result<PaymentAuthorization, InspectionError> {
    let (claim, _) = inspect_local_call(raw, chain)?;
    let account = lookup(claim.sender)?;
    let gas = U256::from(claim.max_gas);
    let unit_cap = claim.max_fee / gas;
    if !base_fee.is_zero() && (unit_cap < base_fee || unit_cap < claim.priority_fee) {
        return Err(InspectionError::InsufficientFeeBudget);
    }
    if (unit_cap * gas)
        .checked_add(claim.value)
        .is_none_or(|v| v > account.balance)
    {
        return Err(InspectionError::InsufficientBalance);
    }
    check_verified_authorization(claim, chain, base_fee, &account)
}

pub(crate) fn check_verified_authorization(
    claim: VerifiedFrameClaim,
    chain: u64,
    base_fee: U256,
    account: &SimulatedAccount,
) -> Result<PaymentAuthorization, InspectionError> {
    use InspectionError::*;
    if claim.sender != account.address || claim.nonce != account.nonce || account.has_code {
        return Err(AccountMismatch);
    }
    if claim.verify_data.len() != 64 {
        return Err(UnsupportedShape);
    }
    let salt = claim.verify_data[..32].try_into().map_err(|_| Encoding)?;
    let successor: [u8; 32] = claim.verify_data[32..].try_into().map_err(|_| Encoding)?;
    let current = account_commitment(chain, account.rotation, salt, &claim.public_key);
    match account.installed_key {
        None if account.nonce == 0 && account.rotation == 0 && current[12..] == claim.sender => (),
        Some(installed) if account.nonce > 0 && account.rotation > 0 && installed == current => (),
        _ => return Err(AccountMismatch),
    }
    if successor == [0; 32] || successor == current {
        return Err(InvalidSuccessor);
    }
    if claim.proof_execution_limit < PROOF_ENTRY_AND_VERIFICATION_GAS
        || claim.verify_limits[0] < VERIFY_EXECUTION
        || (account.installed_key.is_none() && claim.verify_limits[1] < INSTALL_STATE_GAS)
    {
        return Err(GasLimit);
    }
    let gas = U256::from(claim.max_gas);
    let required = base_fee.checked_mul(gas).ok_or(InsufficientFeeBudget)?;
    let headroom = claim
        .max_fee
        .checked_sub(required)
        .ok_or(InsufficientFeeBudget)?;
    let max_cost = required + claim.priority_fee.saturating_mul(gas).min(headroom);
    if account.balance.is_zero() || account.balance < max_cost {
        return Err(InsufficientBalance);
    }
    let next_nonce = account.nonce.checked_add(1).ok_or(AccountMismatch)?;
    let next_rotation = account.rotation.checked_add(1).ok_or(AccountMismatch)?;
    Ok(PaymentAuthorization {
        claim,
        next_commitment: successor,
        next_rotation,
        next_nonce,
        max_cost,
    })
}

/// The slot resides in the reserved bootloader address, outside user account storage.
pub fn dev_commitment_slot(sender: &[u8; 20]) -> zk_ee::utils::Bytes32 {
    use crypto::{blake2s::Blake2s256, MiniDigest};
    let mut h = Blake2s256::new();
    h.update(b"zkSYS/SHRINCS/InstalledCommitment/dev1");
    h.update(sender);
    zk_ee::utils::Bytes32::from_array(h.finalize())
}

/// SHA256 of ASCII zkSYS/SHRINCS/ordinary-local/profile-slot.
#[cfg(feature = "dev-frame-block")]
pub const LOCAL_PROFILE_SLOT: [u8; 32] = [
    0x6, 0x78, 0xb5, 0x76, 0xbb, 0xd3, 0xb9, 0xaf, 0x16, 0x82, 0xce, 0xb1, 0xad, 0xf1, 0x54, 0xbb,
    0xfa, 0xd2, 0x1b, 0x77, 0x3c, 0x6a, 0x8, 0x7f, 0xc1, 0x56, 0xdf, 0x41, 0xec, 0x6, 0x45, 0xfc,
];
/// SHA256 of ASCII zkSYS/SHRINCS/ordinary-local/31337/dev1.
#[cfg(feature = "dev-frame-block")]
pub const LOCAL_PROFILE_VALUE: [u8; 32] = [
    0x75, 0x8b, 0x3d, 0xf7, 0x9f, 0xf, 0xdb, 0x1b, 0x63, 0xc5, 0xf8, 0xc9, 0x24, 0x84, 0x3f, 0xf0,
    0x83, 0xa2, 0x75, 0x71, 0x45, 0x76, 0x89, 0xee, 0xa1, 0x63, 0x3e, 0x4e, 0x2d, 0x93, 0xf9, 0xf3,
];

#[cfg(feature = "dev-frame-block")]
pub(crate) fn local_profile_enabled<S: zk_ee::system::EthereumLikeTypes>(
    system: &mut zk_ee::system::System<S>,
    resources: &mut S::Resources,
) -> Result<bool, zk_ee::system::errors::system::SystemError>
where
    S::IO: zk_ee::system::IOSubsystemExt,
{
    use zk_ee::system::IOSubsystem;
    Ok(system.get_chain_id() == 31337
        && system
            .io
            .storage_read::<false>(
                zk_ee::execution_environment_type::ExecutionEnvironmentType::NoEE,
                resources,
                &crate::bootloader::constants::BOOTLOADER_FORMAL_ADDRESS,
                &zk_ee::utils::Bytes32::from_array(LOCAL_PROFILE_SLOT),
            )?
            .as_u8_array()
            == LOCAL_PROFILE_VALUE)
}

#[cfg(feature = "dev-frame-block")]
pub(crate) fn installed_owner<S: zk_ee::system::EthereumLikeTypes>(
    system: &mut zk_ee::system::System<S>,
    resources: &mut S::Resources,
    account: &ruint::aliases::B160,
) -> Result<zk_ee::utils::Bytes32, zk_ee::system::errors::system::SystemError>
where
    S::IO: zk_ee::system::IOSubsystemExt,
{
    use zk_ee::system::{Computational, IOSubsystem, Resource, Resources};
    let cost = basic_system::cost_constants::blake2s_native_cost(
        b"zkSYS/SHRINCS/InstalledCommitment/dev1".len() + 20,
    );
    resources.charge(&S::Resources::from_native(
        <S::Resources as Resources>::Native::from_computational(cost),
    ))?;
    system.io.storage_read::<false>(
        zk_ee::execution_environment_type::ExecutionEnvironmentType::NoEE,
        resources,
        &crate::bootloader::constants::BOOTLOADER_FORMAL_ADDRESS,
        &dev_commitment_slot(&account.to_be_bytes()),
    )
}

#[cfg(feature = "dev-frame-payment")]
pub mod payment;

#[cfg(all(feature = "dev-frame-block", not(target_arch = "riscv32")))]
pub struct HostLocalClaim<'a> {
    raw: &'a [u8],
    claim: VerifiedFrameClaim,
    data: &'a [u8],
    chain: u64,
}

#[cfg(all(feature = "dev-frame-block", not(target_arch = "riscv32")))]
impl<'a> HostLocalClaim<'a> {
    pub fn parse(raw: &'a [u8], chain: u64) -> Result<Self, InspectionError> {
        let (claim, data) = inspect_local_call(raw, chain)?;
        Ok(Self {
            raw,
            claim,
            data,
            chain,
        })
    }
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn claim(&self) -> &VerifiedFrameClaim {
        &self.claim
    }
    pub fn data(&self) -> &'a [u8] {
        self.data
    }
    pub fn authorize(
        &self,
        base_fee: U256,
        account: &SimulatedAccount,
    ) -> Result<PaymentAuthorization, InspectionError> {
        let claim = &self.claim;
        let gas = U256::from(claim.max_gas);
        let unit_cap = claim.max_fee / gas;
        if !base_fee.is_zero() && (unit_cap < base_fee || unit_cap < claim.priority_fee) {
            return Err(InspectionError::InsufficientFeeBudget);
        }
        if (unit_cap * gas)
            .checked_add(claim.value)
            .is_none_or(|v| v > account.balance)
        {
            return Err(InspectionError::InsufficientBalance);
        }
        check_verified_authorization(claim.clone(), self.chain, base_fee, account)
    }
}
