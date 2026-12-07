use super::DACommitmentGenerator;
use alloc::alloc::Allocator;
use alloc::vec::Vec;
use crypto::sha3::Keccak256;
use crypto::MiniDigest;
use zk_ee::oracle::IOOracle;
use zk_ee::utils::write_bytes::WriteBytes;
use zk_ee::utils::Bytes32;

const COMPACT_DA_CHUNK_BYTES: usize = 2 * 1024 * 1024;
const BUFFER_CAPACITY: usize = COMPACT_DA_CHUNK_BYTES * 32;

/// The length prefix covers the entire batch, so it cannot be filled until the final block.
pub struct SyscoinDACommitmentGenerator<A: Allocator> {
    // An inline 64 MiB array overflows the proving stack.
    buffer: Vec<u8, A>,
    data_ids_hasher: Keccak256,
}

impl<A: Allocator> SyscoinDACommitmentGenerator<A> {
    pub fn new_in(allocator: A) -> Self {
        let mut buffer = Vec::with_capacity_in(BUFFER_CAPACITY, allocator);
        buffer.extend([0u8; 31]);
        Self {
            buffer,
            data_ids_hasher: Keccak256::new(),
        }
    }
}

impl<A: Allocator> WriteBytes for SyscoinDACommitmentGenerator<A> {
    fn write(&mut self, buf: &[u8]) {
        let new_len = self
            .buffer
            .len()
            .checked_add(buf.len())
            .expect("compact Syscoin DA buffer length overflow");
        assert!(
            new_len <= BUFFER_CAPACITY,
            "compact Syscoin DA pubdata exceeds the guest buffer capacity"
        );
        self.buffer.extend_from_slice(buf);
    }
}

impl<A: Allocator, O: IOOracle> DACommitmentGenerator<O> for SyscoinDACommitmentGenerator<A> {
    fn finalize(&mut self, _oracle: &mut O) -> Bytes32 {
        let length = self.buffer.len() - 31;
        self.buffer[0..8].copy_from_slice(&(length as u64).to_be_bytes());
        for chunk in self.buffer.chunks(COMPACT_DA_CHUNK_BYTES) {
            cycle_marker::wrap!("blob_data_id", {
                self.data_ids_hasher.update(&blob_data_id(chunk));
            });
        }
        self.data_ids_hasher.finalize_reset().into()
    }
}

fn blob_data_id(data: &[u8]) -> [u8; 32] {
    debug_assert!(data.len() <= COMPACT_DA_CHUNK_BYTES);
    crypto::blake2s::Blake2s256::digest(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::alloc::Global;

    fn expected_compact_da_commitment(payload: &[u8]) -> Bytes32 {
        // Build the protocol preimage independently from the generator's streaming state: an
        // eight-byte big-endian payload length, 23 zero bytes, then the batch pubdata.
        let mut preimage = alloc::vec![0u8; 31];
        preimage[0..8].copy_from_slice(&(payload.len() as u64).to_be_bytes());
        preimage.extend_from_slice(payload);

        let mut ordered_data_ids = Vec::new();
        for chunk in preimage.chunks(COMPACT_DA_CHUNK_BYTES) {
            ordered_data_ids.extend_from_slice(&crypto::blake2s::Blake2s256::digest(chunk));
        }
        Keccak256::digest(&ordered_data_ids).into()
    }

    fn assert_compact_da_commitment(payload: &[u8]) {
        let mut generator = SyscoinDACommitmentGenerator::new_in(Global);
        generator.write(payload);
        let mut oracle = DummyOracle;
        assert_eq!(
            generator.finalize(&mut oracle),
            expected_compact_da_commitment(payload)
        );
    }

    struct DummyOracle;

    impl IOOracle for DummyOracle {
        type RawIterator<'a> = core::iter::Empty<usize>;

        fn raw_query<
            'a,
            I: zk_ee::oracle::usize_serialization::UsizeSerializable
                + zk_ee::oracle::usize_serialization::UsizeDeserializable,
        >(
            &'a mut self,
            _query_type: u32,
            _input: &I,
        ) -> Result<Self::RawIterator<'a>, zk_ee::system::errors::internal::InternalError> {
            Ok(core::iter::empty())
        }
    }

    #[test]
    fn compact_da_buffer_is_not_inline_in_the_post_op_stack() {
        // SYSCOIN: Regression guard for the 64 MiB ArrayVec that overflowed even
        // Keccak proof-input runs because the runtime match reserved its stack slot.
        assert!(core::mem::size_of::<SyscoinDACommitmentGenerator<Global>>() < 1024);
    }

    #[test]
    fn syscoin_poda_rejects_logs_only() {
        use crate::bootloader::block_flow::zk::post_tx_op::da_commitment_generator::da_commitment_generator_from_scheme;
        use zk_ee::common_structs::da_commitment_scheme::{DACommitmentScheme, PubdataContent};

        let scheme = DACommitmentScheme::try_from(5).unwrap();
        assert_eq!(scheme, DACommitmentScheme::SyscoinPoDA);
        assert!(da_commitment_generator_from_scheme::<_, DummyOracle>(
            scheme,
            PubdataContent::LogsOnly,
            Global,
        )
        .is_err());
    }

    #[test]
    fn computes_standard_blake2s_vector() {
        assert_eq!(
            blob_data_id(b"abc"),
            [
                0x50, 0x8c, 0x5e, 0x8c, 0x32, 0x7c, 0x14, 0xe2, 0xe1, 0xa7, 0x2b, 0xa3, 0x4e, 0xeb,
                0x45, 0x2f, 0x37, 0x45, 0x8b, 0x20, 0x9e, 0xd6, 0x3a, 0x29, 0x4d, 0x99, 0x9b, 0x4c,
                0x86, 0x67, 0x59, 0x82,
            ]
        );
    }

    #[test]
    fn compact_da_matches_direct_settlement_opening() {
        let mut generator = SyscoinDACommitmentGenerator::new_in(Global);
        generator.write(&[0x03, 0x00]);
        generator.write(&[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(
            generator.finalize(&mut DummyOracle).as_u8_ref(),
            &[
                0x30, 0x97, 0x77, 0x46, 0x89, 0xeb, 0x3e, 0xfb, 0xa6, 0x68, 0x05, 0xc9, 0xd9, 0xe5,
                0xae, 0x1b, 0x21, 0xb9, 0x8d, 0x66, 0x24, 0x34, 0xc1, 0x26, 0xda, 0x0b, 0xd2, 0xd5,
                0xd5, 0xbf, 0x2d, 0x4b,
            ],
        );
    }

    #[test]
    fn compact_da_commitment_matches_one_chunk_boundary() {
        // SYSCOIN: The 31-byte length prefix must count toward the 2 MiB data-ID boundary.
        let payload = alloc::vec![0x5a; COMPACT_DA_CHUNK_BYTES - 31];
        assert_compact_da_commitment(&payload);
    }

    #[test]
    fn compact_da_commitment_matches_two_chunks_after_boundary() {
        let payload = alloc::vec![0xa5; COMPACT_DA_CHUNK_BYTES - 30];
        assert_compact_da_commitment(&payload);
    }
}
