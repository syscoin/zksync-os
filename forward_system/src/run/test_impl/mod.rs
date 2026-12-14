mod batch_state;
mod preimage_source;
mod tree;
mod tx_result_callback;

pub use batch_state::InMemoryBatchState;
pub use preimage_source::InMemoryPreimageSource;
pub use tree::InMemoryTree;
pub use tx_result_callback::NoopTxCallback;

#[cfg(feature = "testing")]
pub fn interface_tracer(
    tracer: &mut impl zksync_os_interface::tracing::EvmTracer,
) -> impl super::Tracer<super::ForwardRunningSystem> + '_ {
    super::tracing_impl::TracerWrapped(tracer)
}
