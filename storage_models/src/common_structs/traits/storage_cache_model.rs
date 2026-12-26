use zk_ee::utils::Bytes32;

use super::{snapshottable_io::SnapshottableIo, *};

pub trait SpecialAccountProperty: 'static + Clone + Copy + core::fmt::Debug {
    type Value: 'static + Clone + Copy + core::fmt::Debug;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct AccountAggregateDataHash;

impl SpecialAccountProperty for AccountAggregateDataHash {
    type Value = Bytes32;
}

// TODO: extend when needed

// We call it "cache model" because real work to dump everything into KV-storage
// is somewhere outside of it, but this "cache" is fully responsible for resources management
pub trait StorageCacheModel: Sized + SnapshottableIo {
    type IOTypes: SystemIOTypesConfig;
    type Resources: Resources;

    fn read(
        &mut self,
        ee_type: ExecutionEnvironmentType,
        resources: &mut Self::Resources,
        address: &<Self::IOTypes as SystemIOTypesConfig>::Address,
        key: &<Self::IOTypes as SystemIOTypesConfig>::StorageKey,
        oracle: &mut impl IOOracle,
        // cold_value_oracle_fn: impl FnMut() -> Result<<Self::IOTypes as SystemIOTypesConfig>::StorageValue, InternalError>
    ) -> Result<<Self::IOTypes as SystemIOTypesConfig>::StorageKey, SystemError>;

    fn touch(
        &mut self,
        ee_type: ExecutionEnvironmentType,
        resources: &mut Self::Resources,
        address: &<Self::IOTypes as SystemIOTypesConfig>::Address,
        key: &<Self::IOTypes as SystemIOTypesConfig>::StorageKey,
        oracle: &mut impl IOOracle,
    ) -> Result<(), SystemError>;

    // returns old value
    fn write<const FRAME: bool>(
        &mut self,
        ee_type: ExecutionEnvironmentType,
        resources: &mut Self::Resources,
        address: &<Self::IOTypes as SystemIOTypesConfig>::Address,
        key: &<Self::IOTypes as SystemIOTypesConfig>::StorageKey,
        new_value: &<Self::IOTypes as SystemIOTypesConfig>::StorageValue,
        oracle: &mut impl IOOracle,
        // cold_value_oracle_fn: impl FnMut() -> Result<(<Self::IOTypes as SystemIOTypesConfig>::StorageValue, InternalError>
    ) -> Result<
        (
            <Self::IOTypes as SystemIOTypesConfig>::StorageKey,
            zk_ee::system::SlotChange,
        ),
        SystemError,
    >;

    /// SYSCOIN: Bootloader-only read for the pinned zkSYS fee ledger. It pays
    /// native storage work without changing EVM warmth.
    fn fee_ledger_read(
        &mut self,
        resources: &mut Self::Resources,
        address: &<Self::IOTypes as SystemIOTypesConfig>::Address,
        key: &<Self::IOTypes as SystemIOTypesConfig>::StorageKey,
        oracle: &mut impl IOOracle,
    ) -> Result<<Self::IOTypes as SystemIOTypesConfig>::StorageValue, SystemError>;

    /// SYSCOIN: Bootloader-only compare-and-write for the pinned zkSYS fee
    /// ledger. It never changes EVM warmth/refunds; `rebase_evm_original`
    /// establishes the post-precharge EIP-2200 original value.
    fn fee_ledger_write(
        &mut self,
        resources: &mut Self::Resources,
        address: &<Self::IOTypes as SystemIOTypesConfig>::Address,
        key: &<Self::IOTypes as SystemIOTypesConfig>::StorageKey,
        expected_current: &<Self::IOTypes as SystemIOTypesConfig>::StorageValue,
        new_value: &<Self::IOTypes as SystemIOTypesConfig>::StorageValue,
        rebase_evm_original: bool,
        oracle: &mut impl IOOracle,
    ) -> Result<(), SystemError>;

    // special access function for account properties. Not all enum options could be supported
    fn read_special_account_property<T: SpecialAccountProperty>(
        &mut self,
        ee_type: ExecutionEnvironmentType,
        resources: &mut Self::Resources,
        address: &<Self::IOTypes as SystemIOTypesConfig>::Address,
        oracle: &mut impl IOOracle,
        // cold_value_oracle_fn: impl FnMut() -> Result<<Self::IOTypes as SystemIOTypesConfig>::StorageValue, InternalError>
    ) -> Result<T::Value, SystemError>;

    // special mutation function for account properties. Not all enum options could be supported
    fn write_special_account_property<T: SpecialAccountProperty>(
        &mut self,
        ee_type: ExecutionEnvironmentType,
        resources: &mut Self::Resources,
        address: &<Self::IOTypes as SystemIOTypesConfig>::Address,
        new_value: &T::Value,
        oracle: &mut impl IOOracle,
        // cold_value_oracle_fn: impl FnMut() -> Result<<Self::IOTypes as SystemIOTypesConfig>::StorageValue, InternalError>
    ) -> Result<T::Value, SystemError>;
}
