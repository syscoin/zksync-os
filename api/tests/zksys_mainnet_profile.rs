#![cfg(feature = "zksys-5757")]
use basic_bootloader::bootloader::transaction::rlp_encoded::frame_wire::profile;
use forward_system::run::{
    generate_batch_proof_input,
    test_impl::{InMemoryBatchState, InMemoryPreimageSource, InMemoryTree},
    BatchBlockInput, BatchRunOutput, BlockContext, StorageCommitment,
};
use ruint::aliases::{B160, U256};
use zk_ee::{
    common_structs::{
        da_commitment_scheme::PubdataContent, derive_flat_storage_key, DACommitmentScheme,
        ProofData,
    },
    system::metadata::chain_config::ChainConfig,
    utils::Bytes32,
};
use zksync_os_interface::traits::TxListSource;

fn batch(
    chain: u64,
    marker: [u8; 32],
    settlement: u64,
    content: PubdataContent,
    scheme: DACommitmentScheme,
) -> Result<BatchRunOutput, String> {
    let mut tree = InMemoryTree::<false>::empty();
    let settlement_key = derive_flat_storage_key(&B160::from_limbs([0x800b, 0, 0]), &Bytes32::ZERO);
    for (key, value) in [
        (profile::marker_key(), Bytes32::from_array(marker)),
        (
            settlement_key,
            Bytes32::from_array(U256::from(settlement).to_be_bytes()),
        ),
    ] {
        if value != Bytes32::ZERO {
            tree.cold_storage.insert(key, value);
            tree.storage_tree.insert(&key, &value);
        }
    }
    let config = ChainConfig::new(chain, false, 1 << 24)
        .unwrap()
        .with_pubdata_content(content);
    let parent = ProofData {
        state_root_view: StorageCommitment {
            root: *tree.storage_tree.root(),
            next_free_slot: tree.storage_tree.next_free_slot,
        },
        last_block_timestamp: 1000,
    };
    generate_batch_proof_input(
        parent,
        InMemoryBatchState {
            tree,
            preimage_source: InMemoryPreimageSource::default(),
        },
        vec![BatchBlockInput {
            block_context: BlockContext {
                block_number: 1,
                timestamp: 1001,
                ..BlockContext::new_for_test()
            },
            tx_source: TxListSource {
                transactions: Default::default(),
            },
        }],
        scheme,
        config,
    )
    .map_err(|error| format!("{error:?}"))
}

#[test]
fn guest_accepts_only_the_marked_direct_poda_chain() {
    std::thread::Builder::new().stack_size(32 << 20).spawn(|| {
        use DACommitmentScheme::{EmptyNoDA, SyscoinPoDA};
        use PubdataContent::{FullPubdata, LogsOnly};
        let marker = profile::ZKSYS_MARKER;
        let run = batch(5757, marker, 57, FullPubdata, SyscoinPoDA).unwrap();
        assert_eq!(run.batch_output.settlement_layer_chain_id, U256::from(57));
        assert_eq!(run.batch_output.da_commitment_scheme, SyscoinPoDA);
        let config = ChainConfig::new(5757, false, 1 << 24).unwrap();
        assert_eq!(run.batch_public_input.chain_config_hash.as_u8_array(), config.hash());
        if let Some(dist) = std::env::var_os("ZKSYS_5757_GUEST") {
            let output = zksync_os_runner::Runner::new(dist.into()).with_cycles(100_000_000).run(&run.prover_input);
            let registers: Vec<_> = output.output.into_iter().flat_map(u32::to_le_bytes).collect();
            assert_eq!(registers, run.batch_public_input.hash());
            eprintln!("5757/57 guest statement {} ({} words)", alloy::hex::encode(registers), run.prover_input.len());
        }
        for (chain, profile, settlement, content, scheme) in [
            (31_337, profile::CANONICAL_MARKER, 57, FullPubdata, SyscoinPoDA),
            (5757, profile::CANONICAL_MARKER, 57, FullPubdata, SyscoinPoDA),
            (5757, [0; 32], 57, FullPubdata, SyscoinPoDA),
            (5757, marker, 0, FullPubdata, SyscoinPoDA),
            (5757, marker, 31_338, FullPubdata, SyscoinPoDA),
            (5757, marker, 57, LogsOnly, SyscoinPoDA),
            (5757, marker, 57, FullPubdata, EmptyNoDA),
        ] {
            assert!(batch(chain, profile, settlement, content, scheme).is_err(), "accepted chain {chain}, marker {profile:?}, settlement {settlement}, {content:?}, {scheme:?}");
        }
    }).unwrap().join().unwrap();
}
