// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reuse the public-seed SHA-256 midstate for each SHRINCS node.
use crate::params::N;

#[cfg(target_arch = "riscv32")]
#[inline(always)]
fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    #[repr(C, align(32))]
    struct State([u32; 8]);
    #[repr(C, align(64))]
    struct Schedule([u32; 16]);
    let mut work = State(*state);
    let mut schedule = Schedule([0; 16]);
    for (word, raw) in schedule.0.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*raw);
    }
    for group in 0u32..16 {
        // SAFETY: Both aligned, disjoint locals stay live throughout this call.
        // The CSR applies 4 rounds, reads and writes both buffers, and
        // advances the schedule by 4 words. No registers are written.
        unsafe {
            core::arch::asm!(
                "csrrw x0, 0x7d2, x0",
                in("x10") work.0.as_mut_ptr(),
                in("x11") schedule.0.as_mut_ptr(),
                in("x12") group,
                options(nostack)
            );
        }
    }
    for (word, delta) in state.iter_mut().zip(work.0) {
        *word = word.wrapping_add(delta);
    }
}

#[cfg(not(target_arch = "riscv32"))]
#[inline(always)]
fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let block: sha2::digest::core_api::Block<sha2::Sha256VarCore> = (*block).into();
    sha2::compress256(state, core::slice::from_ref(&block));
}

const IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

pub(super) struct SeedPrefix([u32; 8]);

impl SeedPrefix {
    pub(super) fn new(pk_seed: &[u8; N]) -> Self {
        let mut prefix = [0; 64];
        prefix[..N].copy_from_slice(pk_seed);
        let mut state = IV;
        compress_block(&mut state, &prefix);
        Self(state)
    }

    pub(super) fn hash(&self, adrs: &[u8], parts: &[&[u8]]) -> [u8; N] {
        let parts = core::iter::once(adrs).chain(parts.iter().copied());
        finish(self.0, 64, parts)
    }
}

// Message binding starts at the SHA-256 IV and uses the full digest.
pub(super) fn digest(parts: &[&[u8]]) -> [u8; 32] {
    finish(IV, 0, parts.iter().copied())
}

fn finish<'a, const OUT: usize>(
    mut state: [u32; 8],
    prefix_len: usize,
    parts: impl Iterator<Item = &'a [u8]> + Clone,
) -> [u8; OUT] {
    let suffix_len: usize = parts.clone().map(<[u8]>::len).sum();
    let bit_len = ((prefix_len + suffix_len) as u64 * 8).to_be_bytes();
    let mut block = [0u8; 64];
    let mut used = 0;
    if suffix_len <= 55 {
        // F, H and WOTS+C grinding all fit the first padded tail block.
        for part in parts {
            block[used..used + part.len()].copy_from_slice(part);
            used += part.len();
        }
        block[used] = 0x80;
    } else {
        // WOTS/FORS aggregation streams the remaining bytes and pads once.
        for mut part in parts {
            while !part.is_empty() {
                let take = part.len().min(64 - used);
                block[used..used + take].copy_from_slice(&part[..take]);
                used += take;
                part = &part[take..];
                if used == 64 {
                    compress_block(&mut state, &block);
                    block = [0u8; 64];
                    used = 0;
                }
            }
        }
        block[used] = 0x80;
        if used >= 56 {
            compress_block(&mut state, &block);
            block = [0u8; 64];
        }
    }
    block[56..].copy_from_slice(&bit_len);
    compress_block(&mut state, &block);

    let mut out = [0u8; OUT];
    for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *chunk = word.to_be_bytes();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn message_binding_matches_sha256_across_block_boundaries() {
        let bytes: [u8; 193] = core::array::from_fn(|i| i as u8);
        for n in 0..=bytes.len() {
            let data = &bytes[..n];
            let (first, rest) = data.split_at(n.min(16));
            let (second, last) = rest.split_at(rest.len().min(48));
            assert_eq!(
                digest(&[first, second, &[], last])[..],
                Sha256::digest(data)[..]
            );
        }
    }

    #[test]
    fn prefix_tails_match_full_reference_for_shrincs_and_sha_padding_boundaries() {
        for seed_byte in [0, 0x52, 0xff] {
            let mut seed_block = [0; 64];
            seed_block[..N].fill(seed_byte);
            let prefix = SeedPrefix::new(&[seed_byte; N]);
            let reference = |parts: &[&[u8]]| {
                let (adrs, parts) = parts.split_first().unwrap();
                let mut full = Sha256::new_with_prefix(seed_block);
                full.update(adrs);
                for part in parts {
                    full.update(part);
                }
                assert_eq!(prefix.hash(adrs, parts)[..], full.finalize()[..N]);
            };
            let address = [0xad; 22];
            let node = [0x1f; N];
            let other = [0xca; N];
            let digest = [0x6d; 32];
            let counter = [0x7f, 0xfe];
            reference(&[&address, &node]);
            reference(&[&address, &node, &other]);
            reference(&[&address[..10], &digest, &[0; 8], &counter]);
            reference(&[&address, &[0x69; 10 * N]]);
            reference(&[&address, &[0xa5; 32 * N]]);
            reference(&[&address, &[0xc3; 35 * N]]);
            for len in [0, 1, 54, 55, 56, 63, 64, 65, 117, 118, 127, 128, 129] {
                let tail = [0x73; 129];
                let parts = &tail[..len];
                let midpoint = len / 2;
                reference(&[&[], &parts[..midpoint], &parts[midpoint..]]);
            }
        }
    }
}
