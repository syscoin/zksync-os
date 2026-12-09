// SPDX-License-Identifier: MIT OR Apache-2.0

//! Candidate Airbender SHA-256 round backend for the fixed SHRINCS prefix path.
//!
//! Derived from Syscoin zkOS 44cf35dbfa308096dbd8ec17bd16e41aa3fcba2f.
//! The guest CSR ABI is historical; the V33 stock machine does not implement it.

#[cfg(all(target_arch = "riscv32", feature = "sha256-round-delegation"))]
mod delegated;
#[cfg(not(all(target_arch = "riscv32", feature = "sha256-round-delegation")))]
mod portable;

#[cfg(all(target_arch = "riscv32", feature = "sha256-round-delegation"))]
use delegated as round_backend;
#[cfg(not(all(target_arch = "riscv32", feature = "sha256-round-delegation")))]
use portable as round_backend;

const BLOCK_BYTES: usize = 64;


// SYSCOIN: FIPS 180-4 SHA-256 round constants. The CSR receives the
// appropriate constant in x12; it does not rely on a circuit-local lookup.
const ROUND_CONSTANTS: [u32; DELEGATION_REQUESTS_PER_COMPRESSION] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Number of delegated round requests made for one SHA-256 compression.
const DELEGATION_REQUESTS_PER_COMPRESSION: usize = 64;

#[inline(always)]
fn small_sigma0(value: u32) -> u32 {
    value.rotate_right(7) ^ value.rotate_right(18) ^ (value >> 3)
}

#[inline(always)]
fn small_sigma1(value: u32) -> u32 {
    value.rotate_right(17) ^ value.rotate_right(19) ^ (value >> 10)
}

// The V33 circuit relies on all eight indirect state words sharing a single,
// non-wrapping 32-byte aligned address range.
#[repr(C, align(32))]
struct RoundState([u32; 8]);

/// Compress one 64-byte block into `state`.
///
/// The rolling schedule and feed-forward addition remain ordinary guest code.
/// On a proving RISC-V guest only each round transition is CSR `0x7cb`, keeping
/// the delegated circuit narrow enough for its fixed trace domain.
#[inline]
pub fn compress_block(state: &mut [u32; 8], block: &[u8; BLOCK_BYTES]) {
    let original_state = *state;
    let mut working_state = RoundState(original_state);
    let mut rolling_window: [u32; 16] = core::array::from_fn(|index| {
        let offset = index * 4;
        u32::from_be_bytes([
            block[offset],
            block[offset + 1],
            block[offset + 2],
            block[offset + 3],
        ])
    });

    for (round, round_constant) in ROUND_CONSTANTS.into_iter().enumerate() {
        // SYSCOIN: keep the schedule in a 16-word ring. At round `t`, slot
        // `t mod 16` still contains W[t - 16], so expanding in place avoids
        // shifting fifteen words before every delegated round.
        let schedule_index = round & 15;
        let word = if round < 16 {
            rolling_window[schedule_index]
        } else {
            small_sigma1(rolling_window[(schedule_index + 14) & 15])
                .wrapping_add(rolling_window[(schedule_index + 9) & 15])
                .wrapping_add(small_sigma0(rolling_window[(schedule_index + 1) & 15]))
                .wrapping_add(rolling_window[schedule_index])
        };
        rolling_window[schedule_index] = word;
        // SYSCOIN: x11 points directly at this aligned ring-buffer slot, matching the
        // delegated circuit's single indirect schedule-word read.
        round_backend::sha256_round(
            &mut working_state.0,
            &rolling_window[schedule_index],
            round_constant,
        );
    }

    for ((dst, working), original) in state.iter_mut().zip(working_state.0).zip(original_state) {
        *dst = working.wrapping_add(original);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delegated_pointer_abi_is_aligned_and_nonoverlapping() {
        let mut working_state = RoundState([0u32; 8]);
        let rolling_window = [0u32; 16];
        let state_address = core::ptr::from_mut(&mut working_state.0).addr();
        assert_eq!(core::mem::size_of_val(&working_state), 8 * 4);
        assert_eq!(core::mem::size_of_val(&rolling_window), 16 * 4);
        assert_eq!(core::mem::align_of_val(&working_state), 32);
        assert_eq!(core::mem::align_of_val(&rolling_window), 4);
        assert_eq!(state_address % 32, 0);
        let state_end = state_address + core::mem::size_of_val(&working_state);

        // SYSCOIN: every round passes one of these exact ring-buffer slots in
        // x11. Check the full set rather than relying only on the array base.
        for word in &rolling_window {
            let word_address = core::ptr::from_ref(word).addr();
            let word_end = word_address + core::mem::size_of_val(word);
            assert_eq!(word_address % 4, 0);
            assert!(state_end <= word_address || word_end <= state_address);
        }
    }

    #[test]
    #[allow(deprecated)]
    fn compression_matches_sha2_for_arbitrary_state_and_block() {
        use sha2::digest::generic_array::GenericArray;

        let mut random = 0xd1b5_4a32_d192_ed03u64;
        for _ in 0..256 {
            let mut next_u32 = || {
                random ^= random >> 12;
                random ^= random << 25;
                random ^= random >> 27;
                (random.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 32) as u32
            };
            let state = core::array::from_fn(|_| next_u32());
            let mut block = [0u8; BLOCK_BYTES];
            for chunk in block.chunks_exact_mut(4) {
                chunk.copy_from_slice(&next_u32().to_be_bytes());
            }

            let mut actual = state;
            compress_block(&mut actual, &block);

            let mut expected = state;
            let reference_block = GenericArray::clone_from_slice(&block);
            sha2::compress256(&mut expected, &[reference_block]);
            assert_eq!(actual, expected);
        }
    }
}
