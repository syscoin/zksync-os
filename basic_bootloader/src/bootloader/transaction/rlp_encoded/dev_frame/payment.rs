//! Isolated development transaction on an initialized OS System. The V32 tx
//! loop does not dispatch here. The native approval extension installs a
//! successor under the bootloader address while incrementing the nonce.
use super::*;
use crate::bootloader::{
    constants::BOOTLOADER_FORMAL_ADDRESS,
    errors::{BootloaderSubsystemError, InvalidTransaction, TxError},
};
use ruint::aliases::B160;
use zk_ee::system::Resource;
use zk_ee::{
    execution_environment_type::ExecutionEnvironmentType::NoEE,
    system::{
        AccountDataRequest, EthereumLikeTypes, IOSubsystem, IOSubsystemExt, Resources, System,
    },
    utils::Bytes32,
    wrap_error,
};

/// Subject to re-pricing before any protocol proposal. The first commitment
/// is one new slot (64 state bytes at the development CPSB of 1530).

const CREATE_ACCOUNT_STATE_GAS: u64 = 183_600;

#[derive(Debug)]
pub struct DevelopmentPayment {
    pub transaction_id: [u8; 32],
    pub sender: [u8; 20],
    pub action_succeeded: bool,
    pub next_nonce: u64,
    pub next_commitment: [u8; 32],
    pub execution_gas: u64,
    pub state_gas: u64,
    pub fee_burned: U256,
    pub tip: U256,
}
fn invalid() -> TxError {
    InvalidTransaction::InvalidStructure.into()
}

/// Reads exactly one entry from the native OS transaction source. This is a
/// separate development queue consumer, with no dispatch from the V32 tx loop.
pub fn execute_next<S: EthereumLikeTypes>(
    system: &mut System<S>,
    resources: &mut S::Resources,
) -> Option<Result<DevelopmentPayment, TxError>>
where
    S::IO: IOSubsystemExt,
{
    use crate::bootloader::transaction::{TxEncodingFormat, TxEncodingFormatQuery, TxFromQuery};
    use zk_ee::{oracle::simple_oracle_query::SimpleOracleQuery, utils::UsizeAlignedByteBox};
    let allocator = system.get_allocator();
    let item = system.try_begin_next_tx(move |size| {
        UsizeAlignedByteBox::preallocated_in(size.min(8192), allocator)
    })?;
    Some((|| {
        let (_, raw) = item.map_err(|_| invalid())?;
        if !matches!(
            TxEncodingFormatQuery::get(system.io.oracle(), &())?,
            TxEncodingFormat::Rlp
        ) {
            return Err(invalid());
        }
        let declared_from = TxFromQuery::get(system.io.oracle(), &())?;
        let outcome = execute(system, raw.as_slice(), resources, declared_from)?;
        system.finish_valid_tx()?;
        Ok(outcome)
    })())
}

/// All mutations, including fee settlement, remain inside the outer checkpoint.
/// Unsupported targets or failed authorization reject without leaving writes.
/// A signed transfer that exceeds the post-escrow balance reverts the action.
fn execute<S: EthereumLikeTypes>(
    system: &mut System<S>,
    raw: &[u8],
    resources: &mut S::Resources,
    declared_from: B160,
) -> Result<DevelopmentPayment, TxError>
where
    S::IO: IOSubsystemExt,
{
    let snapshot = system.start_global_frame()?;
    let outcome = execute_inner(system, raw, resources, declared_from);
    system.finish_global_frame(if outcome.is_err() {
        Some(&snapshot)
    } else {
        None
    })?;
    outcome
}
fn execute_inner<S: EthereumLikeTypes>(
    system: &mut System<S>,
    raw: &[u8],
    resources: &mut S::Resources,
    declared_from: B160,
) -> Result<DevelopmentPayment, TxError>
where
    S::IO: IOSubsystemExt,
{
    use zk_ee::system::{Computational, Ergs};
    resources.charge(&S::Resources::from_ergs_and_native(
        Ergs(250_000 * evm_interpreter::ERGS_PER_GAS),
        <S::Resources as Resources>::Native::from_computational(100_000_000),
    ))?;
    let chain = system.get_chain_id();
    let base_fee = system.get_eip1559_basefee();
    let claim = inspect(raw, chain).map_err(|_| invalid())?;
    let sender = B160::from_be_bytes(claim.sender);
    if sender != declared_from {
        return Err(invalid());
    }
    let to = B160::from_be_bytes(claim.recipient);
    // No precompile/system-account dispatch and no contract execution in this profile.
    if claim.sender[..18] == [0; 18] || claim.recipient[..18] == [0; 18] {
        return Err(invalid());
    }
    let state = system.io.read_account_properties(
        NoEE,
        resources,
        &sender,
        AccountDataRequest::empty()
            .with_nonce()
            .with_has_bytecode()
            .with_is_delegated()
            .with_nominal_token_balance(),
    )?;
    let recipient = system.io.read_account_properties(
        NoEE,
        resources,
        &to,
        AccountDataRequest::empty()
            .with_nonce()
            .with_has_bytecode()
            .with_is_delegated()
            .with_nominal_token_balance(),
    )?;
    if recipient.has_bytecode() || recipient.is_delegated.0 {
        return Err(invalid());
    }
    let slot = dev_commitment_slot(&claim.sender);
    let installed =
        system
            .io
            .storage_read::<false>(NoEE, resources, &BOOTLOADER_FORMAL_ADDRESS, &slot)?;
    let account = SimulatedAccount {
        address: claim.sender,
        nonce: state.nonce.0,
        rotation: state.nonce.0,
        balance: state.nominal_token_balance.0,
        has_code: state.has_bytecode() || state.is_delegated.0,
        installed_key: (!installed.is_zero()).then_some(installed.as_u8_array()),
    };
    let auth =
        check_verified_authorization(claim, chain, base_fee, &account).map_err(|_| invalid())?;
    let c = &auth.claim;
    let install_gas = if installed.is_zero() {
        INSTALL_STATE_GAS
    } else {
        0
    };
    if c.execution_reservation > system.get_gas_limit()
        || c.state_reservation > system.get_gas_limit()
    {
        return Err(invalid());
    }
    let coinbase = system.get_coinbase();
    let access = if to == sender || to == coinbase {
        100
    } else {
        2600
    };
    let insufficient = account.balance - auth.max_cost < c.value;
    let create = to != sender
        && !c.value.is_zero()
        && recipient.nonce.0 == 0
        && recipient.nominal_token_balance.0.is_zero();
    let exceptional = c.send_limits[0] < access
        || (!insufficient && create && c.send_limits[1] < CREATE_ACCOUNT_STATE_GAS);
    let success = !exceptional && !insufficient;
    let state_gas = install_gas
        + if success && create {
            CREATE_ACCOUNT_STATE_GAS
        } else {
            0
        };
    let execution_gas = (c.intrinsic_gas
        + c.proof_execution_limit
        + VERIFY_EXECUTION
        + if exceptional {
            c.send_limits[0]
        } else {
            access
        })
    .max(c.floor_gas);
    let gas = U256::from(execution_gas + state_gas);
    let burn = gas.checked_mul(base_fee).ok_or_else(invalid)?;
    let tip = c
        .priority_fee
        .saturating_mul(gas)
        .min(auth.max_cost.checked_sub(burn).ok_or_else(invalid)?);
    let refund = auth.max_cost - burn - tip;
    system
        .io
        .increment_nonce(NoEE, resources, &sender, 1)
        .map_err(|e| -> BootloaderSubsystemError { wrap_error!(e) })?;
    system.io.storage_write::<false>(
        NoEE,
        resources,
        &BOOTLOADER_FORMAL_ADDRESS,
        &slot,
        &Bytes32::from_array(auth.next_commitment),
    )?;
    system
        .io
        .update_account_nominal_token_balance(NoEE, resources, &sender, &auth.max_cost, true, false)
        .map_err(|e| -> BootloaderSubsystemError { wrap_error!(e) })?;
    if success && !c.value.is_zero() && to != sender {
        system
            .io
            .transfer_nominal_token_value(NoEE, resources, &sender, &to, &c.value)
            .map_err(|e| -> BootloaderSubsystemError { wrap_error!(e) })?;
    }
    for (who, amount) in [(sender, refund), (coinbase, tip)] {
        if !amount.is_zero() {
            system
                .io
                .update_account_nominal_token_balance(NoEE, resources, &who, &amount, false, false)
                .map_err(|e| -> BootloaderSubsystemError { wrap_error!(e) })?;
        }
    }
    Ok(DevelopmentPayment {
        transaction_id: c.transaction_id,
        sender: c.sender,
        action_succeeded: success,
        next_nonce: auth.next_nonce,
        next_commitment: auth.next_commitment,
        execution_gas,
        state_gas,
        fee_burned: burn,
        tip,
    })
}

pub mod guest;
