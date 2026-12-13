use crate::bootloader::runner::{run_till_completion, RunnerMemoryBuffers};
use errors::BootloaderSubsystemError;
use zk_ee::common_structs::system_hooks::HooksStorage;
use zk_ee::internal_error;
use zk_ee::system::errors::{runtime::RuntimeError, system::SystemError};
use zk_ee::system::Resources;
use zk_ee::system::{
    AccountDataRequest, CallModifier, CompletedExecution, ExternalCallRequest, IOSubsystemExt,
};
use zk_ee::system::{EthereumLikeTypes, System};
use zk_ee::system_log;

use super::*;

impl<S: EthereumLikeTypes, F: BasicTransactionFlow<S>> BasicBootloader<S, F>
where
    S::IO: IOSubsystemExt,
{
    ///
    /// Pre-condition: if [nominal_token_value] is not 0, this function
    /// assumes the caller's balance has been validated. It returns an
    /// internal error in case of balance underflow.
    ///
    pub fn run_single_interaction<'a>(
        system: &mut System<S>,
        system_functions: &mut HooksStorage<S, S::Allocator>,
        memories: RunnerMemoryBuffers<'a>,
        calldata: &[u8],
        caller: &B160,
        callee: &B160,
        resources: S::Resources,
        nominal_token_value: &U256,
        should_make_frame: bool,
        tracer: &mut impl Tracer<S>,
        validator: &mut impl TxValidator<S>,
    ) -> Result<CompletedExecution<'a, S>, BootloaderSubsystemError>
    where
        S::IO: IOSubsystemExt,
    {
        Self::run_single_interaction_as(
            system,
            system_functions,
            memories,
            calldata,
            caller,
            callee,
            resources,
            nominal_token_value,
            should_make_frame,
            CallModifier::NoModifier,
            tracer,
            validator,
        )
    }

    pub(super) fn run_single_interaction_as<'a>(
        system: &mut System<S>,
        system_functions: &mut HooksStorage<S, S::Allocator>,
        memories: RunnerMemoryBuffers<'a>,
        calldata: &[u8],
        caller: &B160,
        callee: &B160,
        mut resources: S::Resources,
        nominal_token_value: &U256,
        should_make_frame: bool,
        modifier: CallModifier,
        tracer: &mut impl Tracer<S>,
        validator: &mut impl TxValidator<S>,
    ) -> Result<CompletedExecution<'a, S>, BootloaderSubsystemError> {
        if DEBUG_OUTPUT {
            system_log!(system, "`caller` = {caller:?}\n");
            system_log!(system, "`callee` = {callee:?}\n");
        }

        let ee_version = {
            resources
                .with_infinite_ergs(|inf_resources| {
                    system.io.read_account_properties(
                        ExecutionEnvironmentType::NoEE,
                        inf_resources,
                        caller,
                        AccountDataRequest::empty().with_ee_version(),
                    )
                })
                .map_err(|e| -> BootloaderSubsystemError {
                    match e {
                        SystemError::LeafRuntime(RuntimeError::OutOfErgs(_)) => {
                            unreachable!("OOG on infinite resources")
                        }
                        e @ SystemError::LeafRuntime(RuntimeError::FatalRuntimeError(_)) => {
                            e.into()
                        }
                        SystemError::LeafDefect(e) => e.into(),
                    }
                })?
                .ee_version
                .0
        };

        // start execution
        let rollback_handle = should_make_frame
            .then(|| {
                system
                    .start_global_frame()
                    .map_err(|_| internal_error!("must start a frame before execution"))
            })
            .transpose()?;

        let ee_type = ExecutionEnvironmentType::parse_ee_version_byte(ee_version)?;

        let initial_request = ExternalCallRequest {
            available_resources: resources.clone(),
            ergs_to_pass: resources.ergs(),
            callers_caller: B160::ZERO, // Fine to use placeholder
            caller: *caller,
            callee: *callee,
            modifier,
            input: calldata,
            call_scratch_space: None,
            nominal_token_value: *nominal_token_value,
        };

        let final_state = run_till_completion(
            memories,
            system,
            system_functions,
            ee_type,
            initial_request,
            tracer,
            validator,
        )?;

        let CompletedExecution {
            resources_returned,
            result,
        } = final_state;

        if let Some(ref rollback_handle) = rollback_handle {
            system
                .finish_global_frame(result.failed().then_some(rollback_handle))
                .map_err(|_| internal_error!("must finish execution frame"))?;
        }
        Ok(CompletedExecution {
            resources_returned,
            result,
        })
    }
}

// This path is deliberately separate from native signature verifiers: an EVM
// precompile which accepts arbitrary bytes cannot authenticate a claim by succeeding.
#[cfg(feature = "dev-frame-vm")]
impl<S: EthereumLikeTypes, F: BasicTransactionFlow<S>> BasicBootloader<S, F>
where
    S::IO: IOSubsystemExt,
{
    pub(super) fn metered_signature_hash(
        tx: &transaction::rlp_encoded::frame_wire::FrameTransaction<'_>,
        resources: &mut S::Resources,
    ) -> Result<[u8; 32], BootloaderSubsystemError> {
        use basic_system::system_functions::keccak256::keccak256_native_cost;
        use zk_ee::system::{Resource, Resources};
        resources.charge(&S::Resources::from_native(keccak256_native_cost::<
            S::Resources,
        >(
            tx.signing_preimage_len()
        )))?;
        Ok(tx.signature_hash())
    }

    /// Dispatch a signed claim without consulting account storage for the private
    /// SHRINCS verifier. Other contracts keep the pure EVM verification path.
    pub fn verify_frame_proof(
        system: &mut System<S>,
        hooks: &mut HooksStorage<S, S::Allocator>,
        memories: RunnerMemoryBuffers<'_>,
        envelope: &transaction::rlp_encoded::frame_wire::constraints::ValidatedFrames<'_, '_>,
        index: usize,
        resources: &mut S::Resources,
        tracer: &mut impl Tracer<S>,
        validator: &mut impl TxValidator<S>,
    ) -> Result<bool, BootloaderSubsystemError> {
        use zk_ee::system::{Computational, Ergs, Resource, Resources};
        let tx = envelope.transaction();
        let Some(frame) = tx.frames().nth(index) else {
            return Ok(false);
        };
        if B160::from_be_bytes(*frame.target.unwrap_or(tx.header().sender))
            != B160::from_limbs([0x0102, 0, 0])
        {
            return Self::verify_contract_proof(
                system, hooks, memories, envelope, index, resources, tracer, validator,
            );
        }
        // SYSCOIN: The SHRINCS authorization must belong to the chain selected at build time.
        #[cfg(feature = "zksys-5757")]
        let expected_chain = transaction::rlp_encoded::frame_wire::profile::ZKSYS_CHAIN_ID;
        #[cfg(not(feature = "zksys-5757"))]
        let expected_chain = 31_337;
        if system.get_chain_id() != expected_chain
            || tx.header().chain_id != U256::from(expected_chain)
        {
            return Ok(false);
        }
        let Some((claim, witness)) = frame.proof() else {
            return Ok(false);
        };
        let ergs = Ergs(frame.execution_limit * evm_interpreter::ERGS_PER_GAS);
        resources.charge(&S::Resources::from_ergs(ergs))?;
        // The signed limit includes warm access. Keep its 5757 price fixed at
        // 100 native units per gas, independent of the block's fee quote.
        #[cfg(feature = "zksys-5757")]
        let (base_gas, native) = {
            let Some(cost) =
                system_hooks::call_hooks::dev_shrincs_claim::zksys_claim_native(witness)
            else {
                return Ok(false);
            };
            (cost / 100, cost)
        };
        #[cfg(not(feature = "zksys-5757"))]
        let (base_gas, native) = (250_000, crate::bootloader::constants::LOCAL_CLAIM_NATIVE);
        if frame.execution_limit < 100 + base_gas {
            return Ok(false);
        }
        resources.charge(&S::Resources::from_native(
            <S::Resources as Resources>::Native::from_computational(native),
        ))?;
        let default_digest;
        let digest = if claim[32..] == [0; 32] {
            default_digest = match system.frame_transaction.as_ref() {
                Some(ctx) => ctx.sig_hash,
                None => Self::metered_signature_hash(tx, resources)?,
            };
            &default_digest[..]
        } else {
            &claim[32..]
        };
        Ok(
            system_hooks::call_hooks::dev_shrincs_claim::verify_resolved_claim(
                &claim[..32],
                digest,
                witness,
            )
            .is_ok(),
        )
    }

    /// Evaluate a contract PROOF frame against the actual account code in the current state.
    /// Always discard the verifier's accessed-account journal, including on success.
    pub fn verify_contract_proof(
        system: &mut System<S>,
        hooks: &mut HooksStorage<S, S::Allocator>,
        memories: RunnerMemoryBuffers<'_>,
        envelope: &transaction::rlp_encoded::frame_wire::constraints::ValidatedFrames<'_, '_>,
        index: usize,
        tx_resources: &mut S::Resources,
        tracer: &mut impl Tracer<S>,
        validator: &mut impl TxValidator<S>,
    ) -> Result<bool, BootloaderSubsystemError> {
        use alloc::vec::Vec;
        use zk_ee::system::{Ergs, Resource};
        use zk_ee::types_config::TryIntoLowAddress;

        let tx = envelope.transaction();
        let Some(frame) = tx.frames().nth(index) else {
            return Ok(false);
        };
        let Some((claim, _)) = frame.proof() else {
            return Ok(false);
        };
        let target = B160::from_be_bytes(*frame.target.unwrap_or(tx.header().sender));
        let units = Ergs(frame.execution_limit * evm_interpreter::ERGS_PER_GAS);
        tx_resources.charge(&S::Resources::from_ergs(units))?;
        // EIP-8038 reprices cold account access for the canonical frame fork.
        const PROOF_COLD_ENTRY_GAS: u64 = 3_000;
        if frame.execution_limit < PROOF_COLD_ENTRY_GAS
            || target
                .try_into_low()
                .and_then(|n| u16::try_from(n).ok())
                .is_some_and(|low| {
                    matches!(low, 0x81a1..=0x81a3 | 0x0102) || hooks.find_call_hook(low).is_some()
                })
        {
            return Ok(false);
        }

        let snapshot = system.start_global_frame()?;
        let checked = (|| {
            // Only stateless hooks can be reached by the verifier. Warm those in its
            // own journal so costs do not depend on preceding transaction frames.
            for &low in evm_interpreter::precompile_addresses::PRECOMPILE_ADDRESSES_LOWS {
                if hooks.find_call_hook(low).is_some() {
                    tx_resources.with_infinite_ergs(|r| {
                        system.io.touch_account(
                            ExecutionEnvironmentType::NoEE,
                            r,
                            &B160::from_limbs([u64::from(low), 0, 0]),
                        )
                    })?;
                }
            }
            // The proof is always cold on entry. Reads needed for dispatch still spend native resources.
            let account = tx_resources.with_infinite_ergs(|resources| {
                system.io.read_account_properties(
                    ExecutionEnvironmentType::EVM,
                    resources,
                    &target,
                    AccountDataRequest::empty()
                        .with_ee_version()
                        .with_unpadded_code_len()
                        .with_is_delegated(),
                )
            })?;
            if account.ee_version.0 != ExecutionEnvironmentType::EVM_EE_BYTE
                || account.is_delegated.0
                || account.unpadded_code_len.0 == 0
            {
                return Ok(false);
            }
            let mut resolved;
            let input = if claim[32..] == [0; 32] {
                resolved = Vec::with_capacity_in(frame.data.len(), system.get_allocator());
                resolved.extend_from_slice(frame.data);
                let digest = match system.frame_transaction.as_ref() {
                    Some(ctx) => ctx.sig_hash,
                    None => Self::metered_signature_hash(tx, tx_resources)?,
                };
                resolved[32..64].copy_from_slice(&digest);
                resolved.as_slice()
            } else {
                frame.data
            };
            let mut frame_resources = S::Resources::from_ergs(Ergs(
                (frame.execution_limit - PROOF_COLD_ENTRY_GAS) * evm_interpreter::ERGS_PER_GAS,
            ));
            tx_resources.give_native_to(&mut frame_resources);
            let mut outcome = Self::run_single_interaction_as(
                system,
                hooks,
                memories,
                input,
                &B160::from_limbs([0xaa, 0, 0]),
                &target,
                frame_resources,
                &U256::ZERO,
                false,
                CallModifier::FrameProof,
                tracer,
                validator,
            )?;
            outcome.resources_returned.give_native_to(tx_resources);
            Ok(!outcome.result.failed())
        })();
        system.finish_global_frame(Some(&snapshot))?;
        checked
    }
}
