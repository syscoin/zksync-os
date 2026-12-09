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

/// Only the first chunk needs to be kept until the total length is known.
pub struct SyscoinDACommitmentGenerator<A: Allocator> {
    first_chunk: Vec<u8, A>,
    tail_chunk: Vec<u8, A>,
    tail_ids: Vec<[u8; 32], A>,
    framed_len: usize,
}

impl<A: Allocator + Clone> SyscoinDACommitmentGenerator<A> {
    pub fn new_in(allocator: A) -> Self {
        let mut first_chunk = Vec::with_capacity_in(COMPACT_DA_CHUNK_BYTES, allocator.clone());
        first_chunk.extend([0u8; 31]);
        Self {
            first_chunk,
            tail_chunk: Vec::new_in(allocator.clone()),
            tail_ids: Vec::new_in(allocator),
            framed_len: 31,
        }
    }
}

impl<A: Allocator> WriteBytes for SyscoinDACommitmentGenerator<A> {
    fn write(&mut self, mut buf: &[u8]) {
        let new_len = self
            .framed_len
            .checked_add(buf.len())
            .expect("compact Syscoin DA buffer length overflow");
        assert!(
            new_len <= BUFFER_CAPACITY,
            "compact Syscoin DA pubdata exceeds the guest buffer capacity"
        );

        let first_len = buf
            .len()
            .min(COMPACT_DA_CHUNK_BYTES - self.first_chunk.len());
        let (first, remaining) = buf.split_at(first_len);
        self.first_chunk.extend_from_slice(first);
        buf = remaining;

        // A reusable buffer avoids depending on the alignment of write() calls and
        // bounds raw data retention to two chunks. Do not allocate it for small batches.
        if !buf.is_empty() && self.tail_chunk.capacity() == 0 {
            self.tail_chunk.reserve_exact(COMPACT_DA_CHUNK_BYTES);
        }
        while !buf.is_empty() {
            let take = buf
                .len()
                .min(COMPACT_DA_CHUNK_BYTES - self.tail_chunk.len());
            let (prefix, remaining) = buf.split_at(take);
            self.tail_chunk.extend_from_slice(prefix);
            buf = remaining;
            if self.tail_chunk.len() == COMPACT_DA_CHUNK_BYTES {
                cycle_marker::wrap!("blob_data_id", {
                    self.tail_ids.push(blob_data_id(&self.tail_chunk));
                });
                self.tail_chunk.clear();
            }
        }
        self.framed_len = new_len;
    }
}

impl<A: Allocator, O: IOOracle> DACommitmentGenerator<O> for SyscoinDACommitmentGenerator<A> {
    fn finalize(&mut self, _oracle: &mut O) -> Bytes32 {
        let length = self.framed_len - 31;
        self.first_chunk[0..8].copy_from_slice(&(length as u64).to_be_bytes());

        let mut data_ids_hasher = Keccak256::new();
        cycle_marker::wrap!("blob_data_id", {
            data_ids_hasher.update(&blob_data_id(&self.first_chunk));
        });
        for id in &self.tail_ids {
            data_ids_hasher.update(id);
        }
        if !self.tail_chunk.is_empty() {
            cycle_marker::wrap!("blob_data_id", {
                data_ids_hasher.update(&blob_data_id(&self.tail_chunk));
            });
        }
        data_ids_hasher.finalize_reset().into()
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

    #[test]
    fn empty_compact_da_does_not_allocate_a_tail_chunk() {
        let mut generator = SyscoinDACommitmentGenerator::new_in(Global);
        assert_eq!(
            generator.finalize(&mut DummyOracle),
            expected_compact_da_commitment(&[])
        );
        assert_eq!(generator.tail_chunk.capacity(), 0);
        assert!(generator.tail_ids.is_empty());
    }

    #[test]
    fn fragmented_multichunk_writes_preserve_the_order_and_commitment() {
        let mut payload = alloc::vec![0xa5; 2 * COMPACT_DA_CHUNK_BYTES - 31];
        payload[COMPACT_DA_CHUNK_BYTES - 31..].fill(0x3c);
        let mut generator = SyscoinDACommitmentGenerator::new_in(Global);
        for segment in payload.chunks(997) {
            generator.write(segment);
        }
        assert_eq!(
            generator.finalize(&mut DummyOracle),
            expected_compact_da_commitment(&payload)
        );
        assert_eq!(generator.tail_ids.len(), 1);
        assert!(generator.tail_chunk.is_empty());
        assert!(generator.first_chunk.capacity() <= COMPACT_DA_CHUNK_BYTES);
        assert!(generator.tail_chunk.capacity() <= COMPACT_DA_CHUNK_BYTES);

        // A later partial chunk must append one ID, while an exact boundary adds none.
        payload.extend_from_slice(&[0x42; 37]);
        generator.write(&[0x42; 37]);
        assert_eq!(
            generator.finalize(&mut DummyOracle),
            expected_compact_da_commitment(&payload)
        );
    }

}
