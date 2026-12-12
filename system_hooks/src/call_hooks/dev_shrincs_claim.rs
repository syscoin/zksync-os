use sha2::{Digest, Sha256};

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
