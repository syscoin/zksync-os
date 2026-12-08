use alloc::alloc::Global;
use zk_ee::common_structs::history_map::HistoryMapItemRefMut;

use core::alloc::Allocator;
use core::marker::PhantomData;
use zk_ee::common_traits::key_like_with_bounds::KeyLikeWithBounds;
use zk_ee::system::errors::{internal::InternalError, system::SystemError};
use zk_ee::{
    common_structs::history_map::{CacheSnapshotId, HistoryMap},
    memory::stack_trait::StackFactory,
};

#[cfg(feature = "dev-frame-vm")]
type StoredValue<V> = (u8, V);
#[cfg(not(feature = "dev-frame-vm"))]
type StoredValue<V> = V;

pub struct GenericTransientStorage<
    K: KeyLikeWithBounds,
    V: Clone,
    SF: StackFactory<M>,
    const M: usize,
    A: Allocator + Clone = Global,
> {
    cache: HistoryMap<K, StoredValue<V>, A, ()>,
    pub(crate) current_tx_number: u32,
    #[cfg(feature = "dev-frame-vm")]
    scope: u8,
    phantom: PhantomData<SF>,
}

impl<
        K: KeyLikeWithBounds,
        V: Clone + Default,
        SF: StackFactory<M>,
        const M: usize,
        A: Allocator + Clone,
    > GenericTransientStorage<K, V, SF, M, A>
{
    pub fn new_from_parts(allocator: A) -> Self {
        Self {
            cache: HistoryMap::new(allocator.clone()),
            current_tx_number: 0,
            #[cfg(feature = "dev-frame-vm")]
            scope: 0,
            phantom: PhantomData,
        }
    }

    pub fn begin_new_tx(&mut self) {
        // Just discard old history
        // Note: it will reset snapshots counter, old snapshots handlers can't be used anymore
        // Note: We will reset it redundantly for first tx
        self.cache.clear();
        #[cfg(feature = "dev-frame-vm")]
        {
            self.scope = 0;
        }
        self.current_tx_number += 1;
    }

    #[cfg(feature = "dev-frame-vm")]
    pub fn select_frame_scope(&mut self, frame: Option<u8>) {
        // Keep outstanding outer/atomic snapshots valid while making an earlier
        // frame's transient cells invisible to subsequent top-level frames.
        self.scope = frame.map_or(0, |index| index + 1);
    }

    #[track_caller]
    pub fn start_frame(&mut self) -> CacheSnapshotId {
        self.cache.snapshot()
    }

    /// Read element and initialize it if needed
    fn materialize_element<'a>(
        cache: &'a mut HistoryMap<K, StoredValue<V>, A>,
        key: &'a K,
    ) -> Result<HistoryMapItemRefMut<'a, K, StoredValue<V>, A>, SystemError>
    where
        V: Default,
    {
        cache.get_or_insert(key, || Ok((StoredValue::<V>::default(), ())))
    }

    pub fn apply_read(&mut self, key: &K, dst: &mut V) -> Result<(), SystemError>
    where
        V: Default,
    {
        let data = Self::materialize_element(&mut self.cache, key)?;
        #[cfg(feature = "dev-frame-vm")]
        {
            *dst = if self.scope == data.current().0 {
                data.current().1.clone()
            } else {
                V::default()
            };
        }
        #[cfg(not(feature = "dev-frame-vm"))]
        {
            *dst = data.current().clone();
        }

        Ok(())
    }

    pub fn apply_write(&mut self, key: &K, value: &V) -> Result<(), SystemError>
    where
        V: Default,
    {
        let mut data = Self::materialize_element(&mut self.cache, key)?;
        data.update(|x| {
            #[cfg(feature = "dev-frame-vm")]
            {
                *x = (self.scope, value.clone());
            }
            #[cfg(not(feature = "dev-frame-vm"))]
            {
                *x = value.clone();
            }
            Ok(())
        })
        .map_err(SystemError::LeafRuntime)
    }

    #[track_caller]
    pub fn finish_frame(
        &mut self,
        rollback_handle: Option<&CacheSnapshotId>,
    ) -> Result<(), InternalError> {
        if let Some(x) = rollback_handle {
            self.cache.rollback(*x)
        } else {
            Ok(())
        }
    }
}
