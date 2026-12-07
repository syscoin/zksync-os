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
        snapshot(storage, preimages, address)
    })
}

#[cfg(feature = "dev-frame-block")]
pub fn authorize_local_call_from_storage(
    raw: &[u8],
    chain: u64,
    base_fee: U256,
    storage: &mut impl ReadStorage,
    preimages: &mut impl PreimageSource,
) -> Result<PaymentAuthorization, InspectionError> {
    VerifiedLocalCall::parse(raw, chain)?.authorize_from_storage(base_fee, storage, preimages)
}

/// Signature-checked immutable wire bytes. Account and fee checks still require fresh state.
#[cfg(feature = "dev-frame-block")]
pub struct VerifiedLocalCall<'a>(HostLocalClaim<'a>);

#[cfg(feature = "dev-frame-block")]
impl<'a> VerifiedLocalCall<'a> {
    pub fn parse(raw: &'a [u8], chain: u64) -> Result<Self, InspectionError> {
        HostLocalClaim::parse(raw, chain).map(Self)
    }
    pub fn claim(&self) -> &VerifiedFrameClaim {
        self.0.claim()
    }
    pub fn raw(&self) -> &'a [u8] {
        self.0.raw()
    }
    pub fn data(&self) -> &'a [u8] {
        self.0.data()
    }
    pub fn authorize_from_storage(
        &self,
        base_fee: U256,
        storage: &mut impl ReadStorage,
        preimages: &mut impl PreimageSource,
    ) -> Result<PaymentAuthorization, InspectionError> {
        if storage.read(local_profile_key()) != Some(Bytes32::from_array(LOCAL_PROFILE_VALUE)) {
            return Err(InspectionError::UnsupportedShape);
        }
        self.0.authorize(
            base_fee,
            &snapshot(storage, preimages, self.claim().sender)?,
        )
    }
    pub fn validate_resources(
        &self,
        base_fee: U256,
        native_price: U256,
        pubdata_price: U256,
    ) -> Result<(), InspectionError> {
        super::helpers::validate_local_call_budget(
            self.claim().max_gas,
            self.claim().max_fee,
            self.claim().priority_fee,
            self.data().len() as u64,
            base_fee,
            native_price,
            pubdata_price,
        )
    }
}

#[cfg(feature = "dev-frame-block")]
pub fn local_profile_key() -> Bytes32 {
    derive_flat_storage_key(
        &basic_bootloader::bootloader::constants::BOOTLOADER_FORMAL_ADDRESS,
        &Bytes32::from_array(LOCAL_PROFILE_SLOT),
    )
}

fn snapshot(
    storage: &mut impl ReadStorage,
    preimages: &mut impl PreimageSource,
    address: [u8; 20],
) -> Result<SimulatedAccount, InspectionError> {
    let account = read_dev_account(storage, preimages, &address)?;
    let installed_key = storage
        .read(dev_commitment_key(&address))
        .filter(|v| !v.is_zero())
        .map(|v| v.as_u8_array());
    Ok(SimulatedAccount {
        address,
        nonce: account.nonce,
        rotation: account.nonce,
        balance: account.balance,
        has_code: account.observable_bytecode_len != 0
            || account.unpadded_code_len != 0
            || account.versioning_data.is_delegated(),
        installed_key,
    })
}

#[cfg(feature = "dev-frame-payment")]
pub mod block;
