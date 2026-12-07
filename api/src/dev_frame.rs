pub use basic_bootloader::bootloader::transaction::rlp_encoded::dev_frame::*;
use basic_system::system_implementation::flat_storage_model::{
    address_into_special_storage_key, AccountProperties, ACCOUNT_PROPERTIES_STORAGE_ADDRESS,
};
use forward_system::run::{PreimageSource, ReadStorage};
use ruint::aliases::{B160, U256};
use zk_ee::{common_structs::derive_flat_storage_key, utils::Bytes32};

/// Domain-separated flat key for the development account extension. V32 does
/// not populate this namespace. The account nonce is the rotation number.
pub fn dev_commitment_key(sender: &[u8; 20]) -> Bytes32 {
    derive_flat_storage_key(
        &basic_bootloader::bootloader::constants::BOOTLOADER_FORMAL_ADDRESS,
        &dev_commitment_slot(sender),
    )
}

pub fn account_properties_key(sender: &[u8; 20]) -> Bytes32 {
    let account_key = address_into_special_storage_key(&B160::from_be_bytes(*sender));
    derive_flat_storage_key(&ACCOUNT_PROPERTIES_STORAGE_ADDRESS, &account_key)
}

pub fn read_dev_account(
    storage: &mut impl ReadStorage,
    preimages: &mut impl PreimageSource,
    address: &[u8; 20],
) -> Result<AccountProperties, InspectionError> {
    let Some(hash) = storage
        .read(account_properties_key(address))
        .filter(|h| !h.is_zero())
    else {
        return Ok(AccountProperties::default());
    };
    let bytes = preimages
        .get_preimage(hash)
        .ok_or(InspectionError::InvalidAccountPreimage)?;
    let properties = AccountProperties::decode(
        &bytes
            .as_slice()
            .try_into()
            .map_err(|_| InspectionError::InvalidAccountPreimage)?,
    );
    if properties.compute_hash() != hash {
        return Err(InspectionError::InvalidAccountPreimage);
    }
    Ok(properties)
}

/// Resolve ownership using the same flat storage and preimage interfaces as
/// the forward-running OS. Both readers must be pinned to the same state.
pub fn authorize_from_storage(
    raw: &[u8],
    chain: u64,
    base_fee: U256,
    storage: &mut impl ReadStorage,
    preimages: &mut impl PreimageSource,
) -> Result<PaymentAuthorization, InspectionError> {
    authorize_with_lookup(raw, chain, base_fee, |address| {
        let account = read_dev_account(storage, preimages, &address)?;
        let installed_key = storage
            .read(dev_commitment_key(&address))
            .filter(|v| !v.is_zero())
            .map(|v| v.as_u8_array());
        let snapshot = SimulatedAccount {
            address,
            nonce: account.nonce,
            rotation: account.nonce,
            balance: account.balance,
            has_code: account.observable_bytecode_len != 0
                || account.unpadded_code_len != 0
                || account.versioning_data.is_delegated(),
            installed_key,
        };
        Ok(snapshot)
    })
}

#[cfg(feature = "dev-frame-payment")]
pub mod block;
