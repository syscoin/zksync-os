use dev_shrincs::params::{FXMSS_HEIGHT, PUBKEY_SIZE};
use sha2::{Digest, Sha256};

#[derive(Debug)]
pub enum ClaimError {
    InvalidEncoding,
    KeyMismatch,
    InvalidSignature,
}

/// The verifier checks the exact path length for this same height byte.
/// Height 255 selects the stateless fallback, independent of the key's tree shape.
pub fn zksys_claim_native(proof: &[u8]) -> Option<u64> {
    let depth = FXMSS_HEIGHT - *proof.get(PUBKEY_SIZE)?;
    Some(match depth {
        0 => 8_000_000,
        1..=8 => 1_000_000,
        9.. => 2_000_000,
    })
}

pub fn verify_resolved_claim(key: &[u8], digest: &[u8], proof: &[u8]) -> Result<(), ClaimError> {
    if key.len() != 32 || digest.len() != 32 {
        return Err(ClaimError::InvalidEncoding);
    }
    let (pk, signature) = proof
        .split_first_chunk::<PUBKEY_SIZE>()
        .ok_or(ClaimError::InvalidEncoding)?;
    if &Sha256::digest(pk)[..] != key {
        return Err(ClaimError::KeyMismatch);
    }
    if !dev_shrincs::fixed::verify(digest, signature, pk) {
        return Err(ClaimError::InvalidSignature);
    }
    Ok(())
}
