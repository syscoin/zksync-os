//! Wire format and transaction identity for EIP-8141 (ethereum/EIPs d44d2fd4).
//! Decoding does not validate execution constraints, verify a claim, or authorize a sender.

use super::{rlp::minimal_rlp_parser::Rlp, BlobHashesList};
use crate::bootloader::errors::InvalidTransaction;
use crate::bootloader::rlp::{
    apply_bytes_encoding, apply_list_length_encoding, apply_number_encoding,
    estimate_bytes_encoding_len, estimate_list_length_encoding_len, estimate_number_encoding_len,
};
use crypto::{sha3::Keccak256, MiniDigest};
use ruint::aliases::U256;
use zk_ee::utils::write_bytes::WriteBytes;

pub mod constraints;
pub mod profile;

pub const TYPE: u8 = 0x06;
pub const MAX_FRAMES: usize = 64;
const CLAIM_LEN: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameMode {
    Default,
    Verify,
    Sender,
    Proof,
}

#[derive(Debug)]
pub struct Frame<'a> {
    pub mode: FrameMode,
    pub flags: u8,
    pub target: Option<&'a [u8; 20]>,
    pub execution_limit: u64,
    pub state_limit: u64,
    pub value: U256,
    pub data: &'a [u8],
    before_data: &'a [u8],
    encoded: &'a [u8],
}

impl<'a> Frame<'a> {
    fn read(frames: &mut Rlp<'a>) -> Result<Self, InvalidTransaction> {
        let start = frames.mark();
        let mut body = frames.list()?;
        let mode = match body.u8()? {
            0 => FrameMode::Default,
            1 => FrameMode::Verify,
            2 => FrameMode::Sender,
            3 => FrameMode::Proof,
            _ => return Err(InvalidTransaction::InvalidStructure),
        };
        let flags = body.u8()?;
        let target = match body.bytes()? {
            [] => None,
            bytes => Some(
                bytes
                    .try_into()
                    .map_err(|_| InvalidTransaction::InvalidStructure)?,
            ),
        };
        let mut limits = body.list()?;
        let execution_limit = limits.u64()?;
        let state_limit = limits.u64()?;
        end(limits)?;
        let value = body.u256()?;
        let before_data = body.consumed_since(0);
        let data = body.bytes()?;
        end(body)?;
        if mode == FrameMode::Proof && data.len() < CLAIM_LEN {
            return Err(InvalidTransaction::InvalidStructure);
        }
        Ok(Self {
            mode,
            flags,
            target,
            execution_limit,
            state_limit,
            value,
            data,
            before_data,
            encoded: frames.consumed_since(start),
        })
    }

    /// The wire claim (key and message), followed by a separately borrowable witness.
    pub fn proof(&self) -> Option<(&'a [u8; CLAIM_LEN], &'a [u8])> {
        if self.mode != FrameMode::Proof {
            return None;
        }
        self.data.split_first_chunk::<CLAIM_LEN>()
    }

    fn signing_length(&self) -> usize {
        match self.proof() {
            None => self.encoded.len(),
            Some((claim, witness)) => {
                let elided_payload = estimate_bytes_encoding_len(claim)
                    + estimate_number_encoding_len(&witness.len().to_be_bytes());
                list_size(self.before_data.len() + list_size(elided_payload))
            }
        }
    }

    fn write_signing_frame(&self, out: &mut impl WriteBytes) {
        if let Some((claim, witness)) = self.proof() {
            let length = witness.len().to_be_bytes();
            let elided_payload =
                estimate_bytes_encoding_len(claim) + estimate_number_encoding_len(&length);
            apply_list_length_encoding(self.before_data.len() + list_size(elided_payload), out);
            out.write(self.before_data);
            apply_list_length_encoding(elided_payload, out);
            apply_bytes_encoding(claim, out);
            apply_number_encoding(&length, out);
        } else {
            out.write(self.encoded);
        }
    }
}

// Proof headers are bounded by the scalar widths and the fixed claim size.
fn list_size(length: usize) -> usize {
    length + estimate_list_length_encoding_len(length)
}

fn end(cursor: Rlp<'_>) -> Result<(), InvalidTransaction> {
    if cursor.is_empty() {
        Ok(())
    } else {
        Err(InvalidTransaction::InvalidStructure)
    }
}

/// Typed fields backed by the immutable, canonical transaction bytes.
#[derive(Debug)]
pub struct FrameHeader<'a> {
    pub chain_id: U256,
    pub nonce: u64,
    pub sender: &'a [u8; 20],
    pub max_fee: U256,
    pub max_priority_fee_per_gas: U256,
}

/// Zero-copy view of the typed EIP-2718 envelope. Both hosts and guests hash the original
/// canonical encodings of unchanged fields. The proof bytes are never copied or overwritten.
pub struct FrameTransaction<'a> {
    header: FrameHeader<'a>,
    blob_hashes: BlobHashesList<'a>,
    frames: Rlp<'a>,
    nonce_data: &'a [u8],
    before_frames: &'a [u8],
    after_frames: &'a [u8],
    signing_frames_len: usize,
    signing_payload_len: usize,
}

impl<'a> FrameTransaction<'a> {
    pub fn decode(raw: &'a [u8]) -> Result<Self, InvalidTransaction> {
        let (kind, body) = raw
            .split_first()
            .ok_or(InvalidTransaction::InvalidStructure)?;
        if *kind != TYPE {
            return Err(InvalidTransaction::InvalidStructure);
        }
        let mut outer = Rlp::new(body);
        let mut tx = outer.list()?;
        end(outer)?;
        let chain_id = tx.u256()?;
        let nonce_start = tx.mark();
        end(tx.list()?)?; // nonce_keys is reserved and must be the empty list.
        let nonce = tx.u64()?;
        let nonce_data = tx.consumed_since(nonce_start);
        if nonce == u64::MAX {
            return Err(InvalidTransaction::InvalidStructure);
        }
        let sender = tx.bytes_exact::<20>()?;
        let before_frames = tx.consumed_since(0);
        let frames = tx.list()?;
        let mut entries = frames;
        let mut count = 0;
        let mut signing_frames_len = 0usize;
        while !entries.is_empty() {
            if count == MAX_FRAMES {
                return Err(InvalidTransaction::InvalidStructure);
            }
            let frame = Frame::read(&mut entries)?;
            signing_frames_len = signing_frames_len
                .checked_add(frame.signing_length())
                .ok_or(InvalidTransaction::InvalidStructure)?;
            count += 1;
        }
        if count == 0 {
            return Err(InvalidTransaction::InvalidStructure);
        }
        let after_frames = tx.remaining();
        let mut fees = tx.list()?;
        let max_fee = fees.u256()?;
        let max_priority_fee_per_gas = fees.u256()?;
        end(fees)?;
        let blob_hashes = BlobHashesList::decode_list_from(&mut tx)?;
        for hash in blob_hashes.iter() {
            if hash?[0] != 0x01 {
                return Err(InvalidTransaction::InvalidStructure);
            }
        }
        end(tx)?;
        let signing_payload_len = signing_frames_len
            .checked_add(estimate_list_length_encoding_len(signing_frames_len))
            .and_then(|n| n.checked_add(before_frames.len()))
            .and_then(|n| n.checked_add(after_frames.len()))
            .ok_or(InvalidTransaction::InvalidStructure)?;
        Ok(Self {
            header: FrameHeader {
                chain_id,
                nonce,
                sender,
                max_fee,
                max_priority_fee_per_gas,
            },
            blob_hashes,
            nonce_data,
            frames,
            before_frames,
            after_frames,
            signing_frames_len,
            signing_payload_len,
        })
    }

    pub fn header(&self) -> &FrameHeader<'a> {
        &self.header
    }

    pub fn blob_hashes(&self) -> impl ExactSizeIterator<Item = &'a [u8; 32]> {
        self.blob_hashes
            .iter()
            .map(|item| item.expect("validated blob hash"))
    }

    pub fn frames(&self) -> impl Iterator<Item = Frame<'a>> {
        let mut cursor = self.frames;
        core::iter::from_fn(move || {
            if cursor.is_empty() {
                None
            } else {
                Some(Frame::read(&mut cursor).expect("validated frame"))
            }
        })
    }

    /// Writes the signed preimage, including each proof's claim and canonical witness length.
    pub fn write_signing_preimage(&self, out: &mut impl WriteBytes) {
        out.write_byte(TYPE);
        apply_list_length_encoding(self.signing_payload_len, out);
        out.write(self.before_frames);
        apply_list_length_encoding(self.signing_frames_len, out);
        for frame in self.frames() {
            frame.write_signing_frame(out);
        }
        out.write(self.after_frames);
    }

    pub fn signing_preimage_len(&self) -> usize {
        1 + list_size(self.signing_payload_len)
    }

    pub fn signature_hash(&self) -> [u8; 32] {
        let mut hash = Keccak256::new();
        self.write_signing_preimage(&mut hash);
        hash.finalize()
    }

    pub fn proof_digests(&self) -> impl Iterator<Item = [u8; 32]> + 'a {
        self.frames().filter_map(|frame| {
            frame.proof().map(|(_, witness)| {
                let mut hash = Keccak256::new();
                hash.update(witness);
                hash.finalize()
            })
        })
    }

    pub fn witness_hash(&self) -> [u8; 32] {
        let mut hash = Keccak256::new();
        for digest in self.proof_digests() {
            hash.update(&digest);
        }
        hash.finalize()
    }

    pub fn transaction_hash(&self) -> [u8; 32] {
        self.transaction_hash_from_signature(&self.signature_hash())
    }

    pub(crate) fn transaction_hash_from_signature(&self, signature_hash: &[u8; 32]) -> [u8; 32] {
        let mut hash = Keccak256::new();
        hash.write_byte(TYPE);
        // Each 32-byte RLP string has a one-byte length prefix.
        apply_list_length_encoding(2 * (1 + 32), &mut hash);
        apply_bytes_encoding(signature_hash, &mut hash);
        apply_bytes_encoding(&self.witness_hash(), &mut hash);
        hash.finalize()
    }
}
