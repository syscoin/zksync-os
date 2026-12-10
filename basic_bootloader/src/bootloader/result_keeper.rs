///
/// This module contains definition of the result keeper trait.
///
/// Result keeper structure that will be called during execution to save the block execution result.
/// It's needed for sequencing(to collect receipts, diffs, pubdata).
///
/// Since we will not use it during the proving, it will operate with rust types.
///
use crate::bootloader::errors::InvalidTransaction;
use ruint::aliases::B160;
use zk_ee::system::{IOResultKeeper, NopResultKeeper};
use zk_ee::types_config::SystemIOTypesConfig;

#[derive(Debug)]
pub struct TxProcessingOutput<'a> {
    pub status: bool,
    pub output: &'a [u8],
    pub contract_address: Option<B160>,
    pub gas_used: u64,
    pub gas_refunded: u64,
    pub computational_native_used: u64,
    pub native_used: u64,
    pub pubdata_used: u64,
}

pub trait ResultKeeperExt<IOTypes: SystemIOTypesConfig>: IOResultKeeper<IOTypes> {
    type BlockHeader: 'static + Sized;

    fn tx_processed(&mut self, _tx_result: Result<TxProcessingOutput<'_>, InvalidTransaction>) {}

    /// Invoked immediately before tx_processed for an included canonical frame
    /// transaction. A proving guest only needs the receipt hash in the block header.
    fn canonical_frame_receipt(
        &mut self,
        _encode: impl FnOnce(&mut dyn zk_ee::utils::write_bytes::WriteBytes),
    ) {
    }

    /// Included canonical frame fee, emitted at the same attempt index as its
    /// ordinary receipt. Kept out of the canonical receipt encoding.
    fn canonical_frame_fee(
        &mut self,
        _hash: zk_ee::utils::Bytes32,
        _fee: crate::bootloader::block_flow::zk::receipt::frame::ObservedFrameFee,
    ) {
    }

    fn block_sealed(&mut self, _block_header: Self::BlockHeader) {}

    fn record_sealed_block(&mut self, _header: Self::BlockHeader) {}

    fn record_block_native_used(&mut self, _native_used: u64) {}

    fn record_block_pubdata_used(&mut self, _pubdata_used: u64) {}

    fn get_gas_used(&self) -> u64 {
        0u64
    }
}

impl<T: 'static + Sized, IOTypes: SystemIOTypesConfig> ResultKeeperExt<IOTypes>
    for NopResultKeeper<T>
{
    type BlockHeader = T;
}
