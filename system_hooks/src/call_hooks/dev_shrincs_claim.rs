use evm_interpreter::ERGS_PER_GAS;
use sha2::{Digest, Sha256};
use zk_ee::common_traits::TryExtend;
use zk_ee::system::{
    base_system_functions::SystemFunction, errors::subsystem::SubsystemError, Computational, Ergs,
    Resources,
};
use zk_ee::{define_subsystem, interface_error};

define_subsystem!(DevShrincsClaim, interface ClaimError { InvalidEncoding, KeyMismatch, InvalidSignature });

pub struct DevShrincsClaim;

impl<R: Resources> SystemFunction<R, DevShrincsClaimErrors> for DevShrincsClaim {
    fn execute<D: TryExtend<u8> + ?Sized, A: core::alloc::Allocator + Clone>(
        input: &[u8],
        _: &mut D,
        resources: &mut R,
        _: A,
    ) -> Result<(), SubsystemError<DevShrincsClaimErrors>> {
        // Development-only fixed charge. Activation requires worst-case guest metering.
        resources.charge(&R::from_ergs_and_native(
            Ergs(250_000 * ERGS_PER_GAS),
            R::Native::from_computational(100_000_000),
        ))?;
        let (header, proof) = input
            .split_at_checked(64)
            .ok_or_else(|| interface_error!(ClaimError::InvalidEncoding))?;
        let (key, digest) = header.split_at(32);
        verify_resolved_claim(key, digest, proof).map_err(|error| interface_error!(error))
    }
}

/// Shared by the charged hook and the read-only raw frame inspector.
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
