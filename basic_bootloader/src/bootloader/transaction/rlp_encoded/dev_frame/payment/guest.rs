//! Public input of the separate one-payment development guest.
use super::*;
use crate::bootloader::{
    block_flow::MetadataInitOp, config::BasicBootloaderProvingExecutionConfig,
};
use basic_system::system_implementation::flat_storage_model::{FlatStorageCommitment, TREE_HEIGHT};
use zk_ee::{
    common_structs::ProofData,
    oracle::{
        basic_queries::{DisconnectOracleQuery, ZKProofDataQuery},
        simple_oracle_query::SimpleOracleQuery,
        IOOracle,
    },
    system::{
        metadata::{
            chain_config::ChainConfig,
            zk_metadata::{BlockMetadataFromOracle, ZkMetadata},
        },
        Computational, Ergs, IOTeardown, NopResultKeeper,
    },
};
pub type State = FlatStorageCommitment<TREE_HEIGHT>;

/// The caller must bind the trusted parent, expected transaction and block
/// context when checking this public input.
pub fn commitment(
    chain: ChainConfig,
    block: &BlockMetadataFromOracle,
    previous_timestamp: u64,
    parent: State,
    child: State,
    p: &DevelopmentPayment,
) -> [u8; 32] {
    use crypto::{blake2s::Blake2s256, MiniDigest};
    let mut h = Blake2s256::new();
    h.update(b"zkSYS/SHRINCS/PrivatePaymentBlock/dev1");
    h.update(chain.hash());
    h.update(previous_timestamp.to_be_bytes());
    h.update(block.block_number.to_be_bytes());
    h.update(block.timestamp.to_be_bytes());
    h.update(block.eip1559_basefee.to_be_bytes::<32>());
    h.update(block.coinbase.to_be_bytes::<20>());
    h.update(block.gas_limit.to_be_bytes());
    h.update(parent.root.as_u8_ref());
    h.update(parent.next_free_slot.to_be_bytes());
    h.update(p.transaction_id);
    h.update(child.root.as_u8_ref());
    h.update(child.next_free_slot.to_be_bytes());
    h.update([p.action_succeeded as u8]);
    h.update(p.execution_gas.to_be_bytes());
    h.update(p.state_gas.to_be_bytes());
    h.update(p.fee_burned.to_be_bytes::<32>());
    h.update(p.tip.to_be_bytes::<32>());
    h.finalize()
}

/// Both the witness generator and the separate RV32 program use the OS flat
/// tree's proof-environment IO. update_commitment authenticates accessed
/// parent leaves and replays all journaled writes against that root.
pub fn run<S: EthereumLikeTypes<Metadata = ZkMetadata>>(
    mut oracle: <S::IO as IOSubsystemExt>::IOOracle,
) -> Result<[u8; 32], TxError>
where
    S::IO: IOSubsystemExt + IOTeardown<S::IOTypes, IOStateCommitment = State>,
{
    let chain = ChainConfig::read_from_oracle(&mut oracle)?;
    let metadata = <ZkMetadata as MetadataInitOp<S>>::metadata_op::<
        BasicBootloaderProvingExecutionConfig,
    >(&mut oracle, S::Allocator::default(), chain)?;
    let context = metadata.block_level;
    let mut system = System::<S>::init_from_metadata_and_oracle(metadata, oracle)?;
    let proof: ProofData<State> = ZKProofDataQuery::get(system.io.oracle(), &())?;
    if context.timestamp < proof.last_block_timestamp {
        return Err(invalid());
    }
    let ergs = context
        .gas_limit
        .checked_mul(evm_interpreter::ERGS_PER_GAS)
        .ok_or_else(invalid)?;
    let mut resources = S::Resources::from_ergs_and_native(
        Ergs(ergs),
        <S::Resources as Resources>::Native::from_computational(500_000_000),
    );
    let payment = execute_next(&mut system, &mut resources).ok_or_else(invalid)??;
    if system.io.oracle().try_begin_next_tx()?.is_some() {
        return Err(invalid());
    }
    let mut keeper = NopResultKeeper::<()>::default();
    system.io.flush_caches(&mut keeper);
    let mut child = proof.state_root_view;
    let mut logger = system.get_logger();
    system
        .io
        .update_commitment(Some(&mut child), &mut logger, &mut keeper);
    DisconnectOracleQuery::get(system.io.oracle(), &())?;
    Ok(commitment(
        chain,
        &context,
        proof.last_block_timestamp,
        proof.state_root_view,
        child,
        &payment,
    ))
}
