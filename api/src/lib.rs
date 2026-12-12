#![feature(allocator_api)]

/// Runs the batch, and returns the output (that contains gas usage, transaction status etc.).
pub use forward_system::run::{generate_proof_input, run_block};
#[cfg(feature = "dev-frame-inspection")]
pub mod dev_frame;
pub mod helpers;

pub use basic_bootloader::bootloader::block_flow::zk::receipt::frame as frame_receipt;

pub use basic_bootloader::bootloader::transaction::rlp_encoded::frame_wire::{
    self, profile as frame_profile,
};

// Shared affordability used by an exact-state, priced estimation adapter.
#[cfg(feature = "dev-frame-vm")]
pub use zk_ee::system::frame_context::fee_tank::{
    EstimateGasInterval, EstimateGasRegions, FrameFeeBalances, FrameFeeFundingError,
};
