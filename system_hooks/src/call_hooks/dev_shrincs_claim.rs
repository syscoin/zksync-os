use sha2::{Digest, Sha256};

/// Compact claims check 240 WOTS links and at most 255 parents.
/// The larger stateless signature follows a separate five-layer verifier.
pub fn claim_native_cost(proof: &[u8]) -> u64 {
    use dev_shrincs::params::{PUBKEY_SIZE, SF_SIGNATURE_SIZE_MAX, SF_SIGNATURE_SIZE_MIN};
    match proof.len().checked_sub(PUBKEY_SIZE) {
        Some(SF_SIGNATURE_SIZE_MIN..=SF_SIGNATURE_SIZE_MAX) => 4_000_000,
        _ => 20_000_000,
    }
}

#[derive(Debug)]
pub enum ClaimError {
    InvalidEncoding,
    KeyMismatch,
    InvalidSignature,
}

pub fn verify_resolved_claim(key: &[u8], digest: &[u8], proof: &[u8]) -> Result<(), ClaimError> {
    if key.len() != 32 || digest.len() != 32 {
        return Err(ClaimError::InvalidEncoding);
    }
    let (pk, signature) = proof
        .split_first_chunk::<48>()
        .ok_or(ClaimError::InvalidEncoding)?;
    if &Sha256::digest(pk)[..] != key {
        return Err(ClaimError::KeyMismatch);
    }
    if !dev_shrincs::fixed::verify(digest, signature, pk) {
        return Err(ClaimError::InvalidSignature);
    }
    Ok(())
}
