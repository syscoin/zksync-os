// SPDX-License-Identifier: MIT OR Apache-2.0

//! Candidate allocation-free SHA-256 prefix/tail path for native SHRINCS.
//! Uses the portable V32 SLH-DSA verifier's padding/midstate design. Its
//! compressor can be swapped without changing any SHA-256 inputs or outputs.
use crate::params::N;

// Only the lab machine supports this CSR. Host tests use the standard
// compressor to check the padding and chaining separately.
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
        // The lab CSR applies 4 rounds, reads and writes both buffers, and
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

pub(super) struct PrefixCandidate([u32; 8]);

impl PrefixCandidate {
    pub(super) fn new(prefix: &[u8; 64]) -> Self {
        let mut state = IV;
        compress_block(&mut state, prefix);
        Self(state)
    }

    pub(super) fn hash(&self, adrs: &[u8], parts: &[&[u8]]) -> [u8; N] {
        let mut state = self.0;
        let parts = core::iter::once(adrs).chain(parts.iter().copied());
        let suffix_len: usize = parts.clone().map(<[u8]>::len).sum();
        let bit_len = ((64 + suffix_len) as u64 * 8).to_be_bytes();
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

        let mut out = [0u8; N];
        for (chunk, word) in out.chunks_exact_mut(4).zip(state) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn prefix_tails_match_full_reference_for_shrincs_and_sha_padding_boundaries() {
        for seed_byte in [0, 0x52, 0xff] {
            let mut seed_block = [0; 64];
            seed_block[..N].fill(seed_byte);
            let candidate = PrefixCandidate::new(&seed_block);
            let reference = |parts: &[&[u8]]| {
                let (adrs, parts) = parts.split_first().unwrap();
                let mut full = Sha256::new_with_prefix(seed_block);
                full.update(adrs);
                for part in parts {
                    full.update(part);
                }
                assert_eq!(candidate.hash(adrs, parts)[..], full.finalize()[..N]);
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
