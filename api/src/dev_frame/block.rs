//! Single-payment private block runner. It uses zkOS's forward System and
//! flushes its ordinary flat storage diffs. No V32 block header is produced.
use super::payment::{execute_next, DevelopmentPayment};
use basic_bootloader::bootloader::errors::{InvalidTransaction, TxError};
use evm_interpreter::ERGS_PER_GAS;
use forward_system::{
    run::{
        make_oracle_for_proofs_and_dumps_with_chain_config,
        result_keeper::ForwardRunningResultKeeper, test_impl::NoopTxCallback, BlockContext,
        NoFriProofSidecar, PreimageSource, ReadStorageTree,
    },
    system::system_types::ForwardRunningSystem,
};
use zk_ee::{
    common_structs::derive_flat_storage_key,
    system::{
        metadata::{chain_config::ChainConfig, zk_metadata::ZkMetadata},
        Computational, Ergs, IOTeardown, Resources, System, SystemTypes,
    },
    utils::Bytes32,
};
use zksync_os_interface::traits::{EncodedTx, TxListSource};

pub struct DevelopmentBlockOutput {
    pub payment: DevelopmentPayment,
    pub storage_writes: Vec<(Bytes32, Bytes32)>,
    pub preimages: Vec<(Bytes32, Vec<u8>)>,
}

/// The caller supplies trusted chain/block context and state at the parent
/// block. Only a fully evaluated block yields applicable writes/preimages.
/// One transaction per block keeps the two reservations independently bounded
/// by the block gas limit. The additional native budget is a private test cap.
pub fn run_development_payment_block<T: ReadStorageTree, P: PreimageSource>(
    chain: ChainConfig,
    context: BlockContext,
    tree: T,
    preimages: P,
    transaction: EncodedTx,
) -> Result<DevelopmentBlockOutput, TxError> {
    if !matches!(&transaction, EncodedTx::Rlp(raw,_) if matches!(raw.len(),1..=8192)) {
        return Err(InvalidTransaction::InvalidEncoding.into());
    }
    type R = <ForwardRunningSystem as SystemTypes>::Resources;
    let oracle = make_oracle_for_proofs_and_dumps_with_chain_config(
        chain,
        context,
        tree,
        preimages,
        TxListSource {
            transactions: vec![transaction].into(),
        },
        NoFriProofSidecar,
        None,
        None,
        None,
        false,
        false,
    );
    let mut system = System::<ForwardRunningSystem>::init_from_metadata_and_oracle(
        ZkMetadata {
            block_level: context,
            tx_level: Default::default(),
            chain_config: chain,
            _marker: Default::default(),
        },
        oracle,
    )?;
    let ergs = context
        .gas_limit
        .checked_mul(ERGS_PER_GAS)
        .ok_or(InvalidTransaction::InvalidStructure)?;
    let mut resources = R::from_ergs_and_native(
        Ergs(ergs),
        <R as Resources>::Native::from_computational(500_000_000),
    );
    let payment =
        execute_next(&mut system, &mut resources).ok_or(InvalidTransaction::InvalidEncoding)??;
    let mut keeper = ForwardRunningResultKeeper::<NoopTxCallback>::new(NoopTxCallback);
    system.io.flush_caches(&mut keeper);
    let storage_writes = system
        .io
        .storage
        .storage_cache
        .net_diffs_iter()
        .map(|(k, v)| (derive_flat_storage_key(&k.address, &k.key), v.current_value))
        .collect();
    system.io.report_new_preimages(&mut keeper);
    let preimages = keeper
        .new_preimages
        .into_iter()
        .map(|(h, b, _)| (h, b))
        .collect();
    Ok(DevelopmentBlockOutput {
        payment,
        storage_writes,
        preimages,
    })
}
