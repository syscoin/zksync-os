//! Frame-local state gas for storage. The storage cache supplies authenticated
//! zero/nonzero transitions relative to the start of this transaction.
use super::FrameAuthority;
use crate::common_structs::skip_list_quasi_vec::ListVec;
use crate::memory::stack_trait::Stack;
use crate::system::SlotChange;
use crate::utils::Bytes32;
use alloc::collections::BTreeMap;
use core::alloc::Allocator;
use ruint::aliases::B160;

const SLOT_STATE_GAS: u64 = 64 * 1530;
use crate::common_structs::WarmStorageKey as Slot;

struct Undo {
    slot: Slot,
    previous_owner: Option<u8>,
    credited_prior_frame: bool,
}

pub struct FrameStorage<A: Allocator + Clone> {
    owners: BTreeMap<Slot, u8, A>,
    // Guest allocations cannot grow. Nested calls can journal more slots than there are frames.
    undo: ListVec<Undo, 16, A>,
    // A later release lowers the paying frame's receipt, never another frame's budget.
    prior_credits: [u64; 64],
}

impl<A: Allocator + Clone> FrameStorage<A> {
    pub fn new(alloc: A) -> Self {
        Self {
            owners: BTreeMap::new_in(alloc.clone()),
            undo: ListVec::new_in(alloc),
            prior_credits: [0; 64],
        }
    }

    pub fn snapshot(&self) -> usize {
        self.undo.len()
    }

    pub fn net_state(&self, index: usize, used: u64) -> Option<u64> {
        used.checked_sub(*self.prior_credits.get(index)?)
    }

    pub fn apply(
        &mut self,
        frame: usize,
        authority: &mut FrameAuthority,
        (address, key): (B160, Bytes32),
        change: SlotChange,
    ) -> bool {
        let slot = Slot { address, key };
        let Ok(frame) = u8::try_from(frame) else {
            return false;
        };
        if usize::from(frame) >= self.prior_credits.len() {
            return false;
        }
        match change {
            SlotChange::None => return true,
            SlotChange::Allocate => {
                let Some(left) = authority.state_gas_left.checked_sub(SLOT_STATE_GAS) else {
                    return false;
                };
                if self.owners.contains_key(&slot) {
                    return false;
                }
                self.owners.insert(slot, frame);
                authority.state_gas_left = left;
                self.undo.push(Undo {
                    slot,
                    previous_owner: None,
                    credited_prior_frame: false,
                });
            }
            SlotChange::Release => {
                let Some(owner) = self.owners.remove(&slot) else {
                    return false;
                };
                if owner == frame {
                    authority.state_gas_left += SLOT_STATE_GAS;
                } else {
                    self.prior_credits[usize::from(owner)] += SLOT_STATE_GAS;
                }
                self.undo.push(Undo {
                    slot,
                    previous_owner: Some(owner),
                    credited_prior_frame: owner != frame,
                });
            }
        }
        true
    }

    pub(in crate::system) fn rollback(&mut self, snapshot: usize) {
        while self.undo.len() > snapshot {
            let undo = self.undo.pop().unwrap();
            if let Some(owner) = undo.previous_owner {
                self.owners.insert(undo.slot, owner);
                if undo.credited_prior_frame {
                    self.prior_credits[usize::from(owner)] -= SLOT_STATE_GAS;
                }
            } else {
                self.owners.remove(&undo.slot);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::alloc::Global;

    #[test]
    fn state_pool_ownership_rolls_back_across_guest_journal_chunks() {
        let mut ledger = FrameStorage::new(Global);
        let mut authority = FrameAuthority {
            state_gas_left: 40 * SLOT_STATE_GAS,
            ..Default::default()
        };
        for i in 0..40 {
            let slot = (B160::from_limbs([i, 0, 0]), Bytes32::ZERO);
            assert!(ledger.apply(0, &mut authority, slot, SlotChange::Allocate));
        }
        ledger.rollback(15);
        assert_eq!(ledger.snapshot(), 15);
        for i in 0..40 {
            let slot = (B160::from_limbs([i, 0, 0]), Bytes32::ZERO);
            assert_eq!(
                ledger.apply(1, &mut authority, slot, SlotChange::Release),
                i < 15
            );
        }
        assert_eq!(ledger.net_state(0, 15 * SLOT_STATE_GAS), Some(0));
    }

    #[test]
    fn state_pool_ownership_survives_nested_and_atomic_rollback() {
        let mut ledger = FrameStorage::new(Global);
        let slot = (B160::ZERO, Bytes32::ZERO);
        let other = (B160::from_limbs([1, 0, 0]), Bytes32::ZERO);
        let mut authority = FrameAuthority {
            state_gas_left: 2 * SLOT_STATE_GAS,
            ..Default::default()
        };
        assert!(ledger.apply(1, &mut authority, slot, SlotChange::Allocate));
        assert!(ledger.apply(1, &mut authority, other, SlotChange::Allocate));
        assert_eq!(authority.state_gas_left, 0);
        // The actual proxy registration starts two new persistent slots.
        assert_eq!(ledger.net_state(1, 195_840), Some(195_840));
        let batch = ledger.snapshot();
        assert!(ledger.apply(2, &mut authority, slot, SlotChange::Release));
        assert_eq!(ledger.net_state(1, 195_840), Some(97_920));
        assert_eq!(authority.state_gas_left, 0);
        assert!(!ledger.apply(2, &mut authority, slot, SlotChange::Allocate));
        let nested = ledger.snapshot();
        assert!(ledger.apply(2, &mut authority, other, SlotChange::Release));
        assert_eq!(ledger.net_state(1, 195_840), Some(0));
        ledger.rollback(nested);
        assert_eq!(ledger.net_state(1, 195_840), Some(97_920));
        ledger.rollback(batch);
        assert_eq!(ledger.net_state(1, 195_840), Some(195_840));
        authority.state_gas_left = SLOT_STATE_GAS - 1;
        assert!(!ledger.apply(
            3,
            &mut authority,
            (B160::from_limbs([2, 0, 0]), Bytes32::ZERO),
            SlotChange::Allocate
        ));
        assert_eq!(ledger.snapshot(), batch);
        assert!(ledger.apply(1, &mut authority, slot, SlotChange::Release));
        assert_eq!(authority.state_gas_left, 2 * SLOT_STATE_GAS - 1);
    }
}
