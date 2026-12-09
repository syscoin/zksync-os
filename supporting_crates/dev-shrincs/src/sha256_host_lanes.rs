// SPDX-License-Identifier: MIT OR Apache-2.0
//
// SHA-NI register layout and schedule adapted from RustCrypto sha2 0.10.9,
// src/sha256/x86.rs, distributed under MIT OR Apache-2.0. This variant
// interleaves two independent single-block compressions.
use core::arch::x86_64::*;

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Both blocks begin from the same cached midstate. Return the 16-byte
/// truncation per lane. Call only after detecting SHA, SSSE3, and SSE4.1.
#[target_feature(enable = "sha,ssse3,sse4.1")]
pub(super) unsafe fn compress_pair(state: &[u32; 8], blocks: &[[u8; 64]; 2]) -> [[u8; 16]; 2] {
    let mask = _mm_set_epi64x(0x0c0d_0e0f_0809_0a0b, 0x0405_0607_0001_0203);
    let ptr = state.as_ptr().cast::<__m128i>();
    let cdab = _mm_shuffle_epi32(_mm_loadu_si128(ptr), 0xb1);
    let efgh = _mm_shuffle_epi32(_mm_loadu_si128(ptr.add(1)), 0x1b);
    let abef_start = _mm_alignr_epi8(cdab, efgh, 8);
    let cdgh_start = _mm_blend_epi16(efgh, cdab, 0xf0);
    let mut abef = [abef_start; 2];
    let mut cdgh = [cdgh_start; 2];
    let mut words = [_mm_setzero_si128(); 8];
    for i in 0..4 {
        for lane in 0..2 {
            let ptr = blocks[lane].as_ptr().cast::<__m128i>();
            words[2 * i + lane] = _mm_shuffle_epi8(_mm_loadu_si128(ptr.add(i)), mask);
        }
    }

    macro_rules! rounds4 {
        ($group:expr) => {{
            const GROUP: usize = $group;
            let w = 2 * (GROUP % 4);
            if GROUP >= 4 {
                let w1 = (w + 2) % 8;
                let w2 = (w + 4) % 8;
                let w3 = (w + 6) % 8;
                for l in 0..2 {
                    let t = _mm_sha256msg1_epu32(words[w + l], words[w1 + l]);
                    let cross = _mm_alignr_epi8(words[w3 + l], words[w2 + l], 4);
                    words[w + l] = _mm_sha256msg2_epu32(_mm_add_epi32(t, cross), words[w3 + l]);
                }
            }
            let c = _mm_set_epi32(
                K[4 * GROUP + 3] as i32,
                K[4 * GROUP + 2] as i32,
                K[4 * GROUP + 1] as i32,
                K[4 * GROUP] as i32,
            );
            let t0 = _mm_add_epi32(words[w], c);
            let t1 = _mm_add_epi32(words[w + 1], c);
            cdgh[0] = _mm_sha256rnds2_epu32(cdgh[0], abef[0], t0);
            cdgh[1] = _mm_sha256rnds2_epu32(cdgh[1], abef[1], t1);
            abef[0] = _mm_sha256rnds2_epu32(abef[0], cdgh[0], _mm_shuffle_epi32(t0, 0x0e));
            abef[1] = _mm_sha256rnds2_epu32(abef[1], cdgh[1], _mm_shuffle_epi32(t1, 0x0e));
        }};
    }

    rounds4!(0);
    rounds4!(1);
    rounds4!(2);
    rounds4!(3);
    rounds4!(4);
    rounds4!(5);
    rounds4!(6);
    rounds4!(7);
    rounds4!(8);
    rounds4!(9);
    rounds4!(10);
    rounds4!(11);
    rounds4!(12);
    rounds4!(13);
    rounds4!(14);
    rounds4!(15);

    let mut result = [[0u8; 16]; 2];
    for l in 0..2 {
        let feba = _mm_shuffle_epi32(_mm_add_epi32(abef[l], abef_start), 0x1b);
        let dchg = _mm_shuffle_epi32(_mm_add_epi32(cdgh[l], cdgh_start), 0xb1);
        let dcba = _mm_blend_epi16(feba, dchg, 0xf0);
        _mm_storeu_si128(result[l].as_mut_ptr().cast(), _mm_shuffle_epi8(dcba, mask));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::digest::core_api::Block;

    #[test]
    fn arbitrary_midstates_and_blocks_match_scalar() {
        if !std::is_x86_feature_detected!("sha")
            || !std::is_x86_feature_detected!("ssse3")
            || !std::is_x86_feature_detected!("sse4.1")
        {
            return;
        }
        let mut seed = 0xc58b_39fa_8a71_c590u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u32
        };
        for _ in 0..256 {
            let state = core::array::from_fn(|_| next());
            let blocks: [[u8; 64]; 2] =
                core::array::from_fn(|_| core::array::from_fn(|_| next() as u8));
            // SAFETY: check above guarantees target features; loads stay within fixed-size arrays.
            let actual = unsafe { compress_pair(&state, &blocks) };
            for l in 0..2 {
                let mut one = state;
                let raw: Block<sha2::Sha256VarCore> = blocks[l].into();
                sha2::compress256(&mut one, &[raw]);
                let expected: [u8; 16] = core::array::from_fn(|i| one[i / 4].to_be_bytes()[i % 4]);
                assert_eq!(actual[l], expected);
            }
        }
    }
}
