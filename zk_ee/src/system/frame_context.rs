//! Transaction-local data visible to EIP-8141 instructions.

pub mod fee_tank;
mod storage;
use super::{errors::system::SystemError, EthereumLikeTypes, IOSubsystem, System};
use crate::{execution_environment_type::ExecutionEnvironmentType, utils::Bytes32};
use alloc::vec::Vec;
use arrayvec::ArrayVec;
use core::alloc::Allocator;
use ruint::aliases::{B160, U256};
pub use storage::FrameStorage;

pub struct FrameInput<A: Allocator> {
    pub target: B160,
    pub mode: u8,
    pub flags: u8,
    pub execution_limit: u64,
    pub state_limit: u64,
    pub value: U256,
    pub data_len: usize,
    /// PROOF data is never visible to introspection, even to a zero-length copy.
    pub data: Option<Vec<u8, A>>,
    pub status: Option<FrameReceipt>,
}

#[derive(Clone, Copy)]
pub struct FrameReceipt {
    pub status: u8,
    pub execution: u64,
    pub state: u64,
    pub logs: u32,
}

#[derive(Clone, Copy, Default)]
pub struct FrameAuthority {
    pub sender_approved: bool,
    pub payer: Option<B160>,
    // Snapshot with the approval so a reverted prefix cannot retain a fee source.
    pub tank_payer_slot: Option<crate::utils::Bytes32>,
    pub state_gas_left: u64,
}

pub struct FrameContext<A: Allocator + Clone> {
    pub sender: B160,
    pub nonce: u64,
    pub max_fee: U256,
    pub priority: U256,
    pub max_cost: U256,
    pub gas_price: U256,
    pub blob_count: usize,
    pub sig_hash: [u8; 32],
    pub frames: Vec<FrameInput<A>, A>,
    pub current: usize,
    // A tuple enters the context only after the corresponding verifier succeeded.
    pub verified_claims: Vec<(U256, U256, U256), A>,
    pub authority: FrameAuthority,
    pub fee_tank: Option<fee_tank::FrameFeeTank>,
    pub storage: FrameStorage<A>,
}

impl<A: Allocator + Clone> FrameContext<A> {
    pub fn current(&self) -> &FrameInput<A> {
        &self.frames[self.current]
    }
    pub fn tx_param(&self, index: usize) -> Option<U256> {
        Some(match index {
            0 => U256::from(6u8),
            1 => U256::from(self.nonce),
            2 => U256::from_be_slice(&self.sender.to_be_bytes::<20>()),
            3 => self.priority,
            4 => self.max_fee,
            7 => U256::from(self.blob_count),
            8 => U256::from_be_bytes(self.sig_hash),
            9 => U256::from(self.frames.len()),
            10 => U256::from(self.current),
            11 => U256::from(self.authority.state_gas_left),
            _ => return None,
        })
    }
    pub fn frame_param(&self, index: usize, param: usize) -> Option<U256> {
        let frame = self.frames.get(index)?;
        Some(match param {
            0 => U256::from_be_slice(&frame.target.to_be_bytes::<20>()),
            1 => U256::from(frame.execution_limit),
            2 => U256::from(frame.mode),
            3 => U256::from(frame.flags),
            4 => U256::from(frame.data_len),
            5 if index < self.current => U256::from(frame.status?.status),
            6 => U256::from(frame.flags & 3),
            7 => U256::from((frame.flags >> 2) & 1),
            8 => frame.value,
            9 => U256::from(frame.state_limit),
            10 if index < self.current => U256::from(frame.status?.execution),
            11 if index < self.current => {
                U256::from(self.storage.net_state(index, frame.status?.state)?)
            }
            _ => return None,
        })
    }
    pub fn visible_data(&self, index: usize) -> Option<&[u8]> {
        if self.current().mode == 3 {
            return None;
        }
        self.frames.get(index)?.data.as_deref()
    }
    pub fn has_claim(&self, verifier: U256, key: U256, msg: U256) -> bool {
        self.verified_claims
            .binary_search(&(verifier, key, msg))
            .is_ok()
    }
    pub fn permits_approval(&self, address: B160, scope: u8) -> bool {
        let frame = self.current();
        let execute = scope & 2 != 0;
        let pay = scope & 1 != 0;
        frame.mode != 3
            && frame.target == address
            && scope != 0
            && scope & !(frame.flags & 3) == 0
            && (!execute || (!self.authority.sender_approved && address == self.sender))
            && (!pay
                || (self.authority.payer.is_none() && (execute || self.authority.sender_approved)))
    }
}

// SYSCOIN: EIP-7708 records native transfers in the current Frame journal.
// NoEE charges native receipt work without billing a contract LOG opcode.
impl<S: EthereumLikeTypes> System<S> {
    pub fn emit_frame_transfer(
        &mut self,
        resources: &mut S::Resources,
        from: &B160,
        to: &B160,
        amount: &U256,
    ) -> Result<(), SystemError> {
        if self.frame_transaction.is_none() || from == to || amount.is_zero() {
            return Ok(());
        }
        let account_topic = |address: &B160| {
            let mut bytes = [0u8; 32];
            bytes[12..].copy_from_slice(&address.to_be_bytes::<20>());
            Bytes32::from_array(bytes)
        };
        let mut topics = ArrayVec::new();
        topics.push(Bytes32::from_array([
            0xdd, 0xf2, 0x52, 0xad, 0x1b, 0xe2, 0xc8, 0x9b, 0x69, 0xc2, 0xb0, 0x68, 0xfc, 0x37,
            0x8d, 0xaa, 0x95, 0x2b, 0xa7, 0xf1, 0x63, 0xc4, 0xa1, 0x16, 0x28, 0xf5, 0x5a, 0x4d,
            0xf5, 0x23, 0xb3, 0xef,
        ]));
        topics.push(account_topic(from));
        topics.push(account_topic(to));
        self.io.emit_event(
            ExecutionEnvironmentType::NoEE,
            resources,
            &B160::from_limbs([u64::MAX - 1, u64::MAX, u32::MAX as u64]),
            &topics,
            &amount.to_be_bytes::<32>(),
        )
    }
}
