//! Allocator-free verification of the draft SHA256 profile with empty context.
//! Array lengths follow the fixed draft parameters. The reference signer and
//! generic FIPS parameter sets live in the other modules.
use crate::{
    adrs::*,
    fxmss::index_fits,
    hash::{Hash, HashSuite, Sha256},
    params::*,
    PublicKey,
};
use sha2::{Digest, Sha256 as Hasher};

// Host-only optimization. The guest keeps using the original full-input
// hashing, including the separate WOTS+C grinding transcript.
#[cfg(all(feature = "host-sha256-prefix", not(target_arch = "riscv32")))]
struct SeedPrefix<'a> {
    seed: &'a [u8],
    cached: Option<crate::sha256_host_prefix::PrefixCandidate>,
    #[cfg(all(
        feature = "host-sha256-wots-lanes",
        target_arch = "x86_64",
        any(unix, windows)
    ))]
    pair_wots: bool,
}

#[cfg(all(feature = "host-sha256-prefix", not(target_arch = "riscv32")))]
impl<'a> SeedPrefix<'a> {
    fn new(seed: &'a [u8], cached: bool, _pair_wots: bool) -> Self {
        Self {
            seed,
            #[cfg(all(
                feature = "host-sha256-wots-lanes",
                target_arch = "x86_64",
                any(unix, windows)
            ))]
            pair_wots: _pair_wots
                && std::is_x86_feature_detected!("sha")
                && std::is_x86_feature_detected!("ssse3")
                && std::is_x86_feature_detected!("sse4.1"),
            cached: cached.then(|| {
                let mut block = [0; 64];
                block[..N].copy_from_slice(seed);
                crate::sha256_host_prefix::PrefixCandidate::new(&block)
            }),
        }
    }
}

#[cfg(not(all(feature = "host-sha256-prefix", not(target_arch = "riscv32"))))]
type SeedPrefix<'a> = &'a [u8];

fn tweak(prefix: &SeedPrefix<'_>, adrs: &Adrs, parts: &[&[u8]]) -> Hash {
    #[cfg(all(feature = "host-sha256-prefix", not(target_arch = "riscv32")))]
    let pk_seed = {
        if let Some(prefix) = &prefix.cached {
            return prefix.hash(adrs.as_bytes(), parts);
        }
        prefix.seed
    };
    #[cfg(not(all(feature = "host-sha256-prefix", not(target_arch = "riscv32"))))]
    let pk_seed = *prefix;
    let mut hash = Hasher::new();
    hash.update(pk_seed);
    hash.update([0; 48]);
    hash.update(adrs.as_bytes());
    for part in parts {
        hash.update(part);
    }
    hash.finalize()[..N].try_into().unwrap()
}
fn parent(prefix: &SeedPrefix<'_>, adrs: &Adrs, left: &[u8], right: &[u8]) -> Hash {
    tweak(prefix, adrs, &[left, right])
}
fn tweak_one(prefix: &SeedPrefix<'_>, adrs: &Adrs, node: &[u8]) -> Hash {
    tweak(prefix, adrs, &[node])
}
fn digits<const COUNT: usize>(x: &[u8], width: usize) -> [u32; COUNT] {
    let (mut j, mut acc, mut bits) = (0usize, 0u64, 0usize);
    core::array::from_fn(|_| {
        while bits < width {
            acc = (acc << 8) | x[j] as u64;
            j += 1;
            bits += 8;
        }
        bits -= width;
        ((acc >> bits) & ((1u64 << width) - 1)) as u32
    })
}
// Endpoints are stored by chain index, never completion order. A lane
// finishing its chain immediately starts the next nonempty chain.
#[cfg(all(
    feature = "host-sha256-wots-lanes",
    target_arch = "x86_64",
    any(unix, windows)
))]
fn recover_wots_paired(
    values: &[[u8; N]],
    idx: &[u32],
    cached: &crate::sha256_host_prefix::PrefixCandidate,
    adrs: &Adrs,
    out: &mut [u8],
) {
    const NONE: usize = usize::MAX;
    let mut lanes = [NONE; 2];
    let mut steps = [0; 2];
    // F tail: ADRS[22] || node[16] || 0x80 || zeroes || BE64((64+38)*8).
    let mut blocks = [[0u8; 64]; 2];
    for block in &mut blocks {
        block[..ADRS_SIZE].copy_from_slice(adrs.as_bytes());
        block[ADRS_SIZE + N] = 0x80;
        block[56..].copy_from_slice(&((64 + ADRS_SIZE + N) as u64 * 8).to_be_bytes());
    }
    let mut next = 0;
    loop {
        for lane in 0..2 {
            if lanes[lane] == NONE {
                while next < idx.len() {
                    let i = next;
                    next += 1;
                    if idx[i] == 15 {
                        out[i * N..(i + 1) * N].copy_from_slice(&values[i]);
                        continue;
                    }
                    lanes[lane] = i;
                    steps[lane] = idx[i];
                    blocks[lane][14..18].copy_from_slice(&(i as u32).to_be_bytes());
                    blocks[lane][ADRS_SIZE..ADRS_SIZE + N].copy_from_slice(&values[i]);
                    break;
                }
            }
        }
        if lanes == [NONE; 2] {
            return;
        }

        for lane in 0..2 {
            blocks[lane][18..22].copy_from_slice(&steps[lane].to_be_bytes());
        }
        if lanes[0] == NONE || lanes[1] == NONE {
            // Isolated tail: finish only the remaining chain, not a dummy lane.
            let l = if lanes[0] == NONE { 1 } else { 0 };
            let i = lanes[l];
            loop {
                let node = cached.single_block(&blocks[l]);
                steps[l] += 1;
                if steps[l] == 15 {
                    out[i * N..(i + 1) * N].copy_from_slice(&node);
                    return;
                }
                blocks[l][18..22].copy_from_slice(&steps[l].to_be_bytes());
                blocks[l][ADRS_SIZE..ADRS_SIZE + N].copy_from_slice(&node);
            }
        }
        // SAFETY: this routine is only called after runtime feature detection.
        let nodes = unsafe { crate::sha256_host_lanes::compress_pair(cached.state(), &blocks) };
        for lane in 0..2 {
            let i = lanes[lane];
            steps[lane] += 1;
            if steps[lane] == 15 {
                out[i * N..(i + 1) * N].copy_from_slice(&nodes[lane]);
                lanes[lane] = NONE;
            } else {
                blocks[lane][ADRS_SIZE..ADRS_SIZE + N].copy_from_slice(&nodes[lane]);
            }
        }
    }
}

fn wots_root(
    values: &[u8],
    idx: &[u32],
    prefix: &SeedPrefix<'_>,
    adrs: &mut Adrs,
    chain_type: u8,
    pk_type: u8,
) -> Hash {
    let mut chains = [0u8; WOTS_TW_CHAINS_SIZE];
    #[cfg(all(
        feature = "host-sha256-wots-lanes",
        target_arch = "x86_64",
        any(unix, windows)
    ))]
    if let Some(cached) = &prefix.cached {
        if prefix.pair_wots {
            adrs.set_type(chain_type);
            recover_wots_paired(values.as_chunks::<N>().0, idx, cached, adrs, &mut chains);
            adrs.set_type(pk_type).zero_payload12();
            return tweak_one(prefix, adrs, &chains[..idx.len() * N]);
        }
    }
    for (i, (&index, value)) in idx.iter().zip(values.as_chunks::<N>().0).enumerate() {
        adrs.set_payload1(i as u32);
        let mut node = *value;
        adrs.set_type(chain_type);
        for step in index..15 {
            adrs.set_payload2(step);
            node = tweak_one(prefix, adrs, &node);
        }
        chains[i * N..(i + 1) * N].copy_from_slice(&node);
    }
    adrs.set_type(pk_type).zero_payload12();
    tweak_one(prefix, adrs, &chains[..idx.len() * N])
}
fn wots_tw_pubkey_from_sig(
    wots_sig: &[u8],
    message: &[u8],
    prefix: &SeedPrefix<'_>,
    adrs: &mut Adrs,
) -> Hash {
    let mut idx = [0u32; WOTS_TW_CHAIN_COUNT];
    idx[..WOTS_TW_CHAIN_COUNT1].copy_from_slice(&digits::<WOTS_TW_CHAIN_COUNT1>(message, 4));
    let mut sum = WOTS_TW_CHECKSUM_MAX as u32 - idx.iter().sum::<u32>();
    for n in idx[WOTS_TW_CHAIN_COUNT1..].iter_mut().rev() {
        *n = sum & 15;
        sum >>= 4;
    }
    wots_root(wots_sig, &idx, prefix, adrs, SL_WOTS_TW_HASH, SL_WOTS_TW_PK)
}
fn wots_c_pubkey_from_sig(
    sig: &[u8],
    digest: &[u8],
    prefix: &SeedPrefix<'_>,
    adrs: &mut Adrs,
) -> Option<Hash> {
    adrs.set_type(SF_WOTS_C_GRIND);
    let hashed = {
        #[cfg(all(feature = "host-sha256-prefix", not(target_arch = "riscv32")))]
        {
            match &prefix.cached {
                Some(cached) => {
                    cached.hash(&adrs.as_bytes()[..10], &[digest, &[0u8; 8], &sig[..2]])
                }
                None => Sha256::h_grind(
                    prefix.seed,
                    adrs,
                    digest,
                    u16::from_be_bytes([sig[0], sig[1]]),
                ),
            }
        }
        #[cfg(not(all(feature = "host-sha256-prefix", not(target_arch = "riscv32"))))]
        Sha256::h_grind(prefix, adrs, digest, u16::from_be_bytes([sig[0], sig[1]]))
    };
    let idx = digits::<WOTS_C_CHAIN_COUNT>(&hashed, 4);
    if idx.iter().sum::<u32>() != WOTS_C_CONSTANT_SUM as u32 {
        return None;
    }
    adrs.zero_payload0();
    Some(wots_root(
        &sig[2..],
        &idx,
        prefix,
        adrs,
        SF_WOTS_C_HASH,
        SF_WOTS_C_PK,
    ))
}

fn shr(x: u64, n: u32) -> u64 {
    if n >= 64 {
        0
    } else {
        x >> n
    }
}
fn fxmss_pubkey_from_sig(
    leaf_index: u64,
    leaf_height: u8,
    sig: &[u8],
    digest: &[u8],
    prefix: &SeedPrefix<'_>,
) -> Option<Hash> {
    let leaf_depth = (FXMSS_HEIGHT - leaf_height) as u32;
    let head = 2 + WOTS_C_CHAINS_SIZE;
    if sig.len() != head + (leaf_depth as usize) * N || !index_fits(leaf_index, leaf_depth) {
        return None;
    }
    let (wots_sig, auth) = sig.split_at(head);
    let mut adrs = Adrs::new();
    adrs.set_node_height(leaf_height).set_node_index(leaf_index);
    let mut node = wots_c_pubkey_from_sig(wots_sig, digest, prefix, &mut adrs)?;
    adrs.set_type(SF_FXMSS_TREE).zero_payload();
    for k in 0..leaf_depth {
        adrs.set_node_height(adrs.node_height() + 1);
        adrs.set_node_index(shr(leaf_index, k + 1));
        let sib = &auth[(k as usize) * N..((k as usize) + 1) * N];
        node = if shr(leaf_index, k) & 1 == 1 {
            parent(prefix, &adrs, sib, &node)
        } else {
            parent(prefix, &adrs, &node, sib)
        };
    }
    Some(node)
}
fn xmss_pubkey_from_sig(
    keypair: u32,
    sig: &[u8],
    message: &[u8],
    prefix: &SeedPrefix<'_>,
    adrs: &mut Adrs,
    p: &SlhParams,
) -> Hash {
    let (wots_sig, auth) = sig.split_at(WOTS_TW_CHAINS_SIZE);
    adrs.set_payload0(keypair);
    let mut node = wots_tw_pubkey_from_sig(wots_sig, message, prefix, adrs);
    adrs.set_type(SL_XMSS_TREE).zero_payload0();
    for k in 0..p.h_prime {
        adrs.set_payload1((k + 1) as u32)
            .set_payload2(keypair >> (k + 1));
        let sib = &auth[k * N..(k + 1) * N];
        node = if (keypair >> k) & 1 == 1 {
            parent(prefix, adrs, sib, &node)
        } else {
            parent(prefix, adrs, &node, sib)
        };
    }
    node
}
fn hypertree_verify(
    message: &[u8],
    sig: &[u8],
    prefix: &SeedPrefix<'_>,
    mut tree: u64,
    mut leaf: u32,
    sl_root: &[u8],
    p: &SlhParams,
) -> bool {
    let mut adrs = Adrs::new();
    let mut msg: Hash = message.try_into().unwrap();
    for j in 0..p.d {
        adrs.set_layer(j as u8).set_tree_address(tree);
        let layer = &sig[j * p.xmss_signature_size()..(j + 1) * p.xmss_signature_size()];
        msg = xmss_pubkey_from_sig(leaf, layer, &msg, prefix, &mut adrs, p);
        if j < p.d - 1 {
            leaf = (tree % (1 << p.h_prime)) as u32;
            tree >>= p.h_prime;
        }
    }
    msg.as_slice() == sl_root
}
fn fors_pubkey_from_sig(
    sig: &[u8],
    digest: &[u8],
    prefix: &SeedPrefix<'_>,
    adrs: &mut Adrs,
    p: &SlhParams,
) -> Hash {
    let idx = digits::<SPHX_FORS_COUNT>(digest, SPHX_FORS_HEIGHT);
    let mut offset = 0usize;
    let mut roots = [0u8; SPHX_FORS_COUNT * N];
    for (i, &index) in idx.iter().enumerate() {
        let pre = &sig[offset..offset + N];
        offset += N;
        let tree_index = (i as u32) * (1 << p.a) + index;
        adrs.set_type(SL_FORS_TREE)
            .set_payload1(0)
            .set_payload2(tree_index);
        let mut node = tweak_one(prefix, adrs, pre);
        for j in 0..p.a {
            adrs.set_payload1((j + 1) as u32)
                .set_payload2(tree_index >> (j + 1));
            let sib = &sig[offset..offset + N];
            offset += N;
            node = if (index >> j) & 1 == 1 {
                parent(prefix, adrs, sib, &node)
            } else {
                parent(prefix, adrs, &node, sib)
            };
        }
        roots[i * N..(i + 1) * N].copy_from_slice(&node);
    }
    adrs.set_type(SL_FORS_ROOTS).zero_payload12();
    tweak_one(prefix, adrs, &roots)
}
fn fallback(
    message: &[u8],
    sig: &[u8],
    pk_seed: &[u8],
    sl_root: &[u8],
    sf_root: &[u8],
    prefix: &SeedPrefix<'_>,
) -> bool {
    if sig.len() != SPHX_SIGNATURE_SIZE {
        return false;
    }
    let p = &SHRINCS_SL;
    let r = &sig[..N];
    let inner = Sha256::digest(&[r, pk_seed, sl_root, &[0, 0], sf_root, message]);
    let digest = Sha256::digest(&[r, pk_seed, &inner, &[0; 4]]);
    let (fors, rest) = digest.split_at(FORS_DIGEST_SIZE);
    let tree = u64::from_be_bytes([0, 0, 0, rest[0], rest[1], rest[2], rest[3], rest[4]])
        & ((1 << SPHX_TREE_INDEX_BITS) - 1);
    let leaf = u16::from_be_bytes([rest[5], rest[6]]) as u32 & ((1 << SPHX_XMSS_HEIGHT) - 1);
    let mut adrs = Adrs::new();
    adrs.set_tree_address(tree).set_payload0(leaf);
    let (fors_sig, ht) = sig[N..].split_at(FORS_SIGNATURE_SIZE);
    let root = fors_pubkey_from_sig(fors_sig, fors, prefix, &mut adrs, p);
    hypertree_verify(&root, ht, prefix, tree, leaf, sl_root, p)
}

pub fn verify(message: &[u8], sig: &[u8], pk: &PublicKey) -> bool {
    verify_inner(message, sig, pk, true, true)
}

fn verify_inner(
    message: &[u8],
    sig: &[u8],
    pk: &PublicKey,
    _cache_prefix: bool,
    _pair_wots: bool,
) -> bool {
    if sig.is_empty() {
        return false;
    }
    let (pk_seed, sl_root, sf_root) = (&pk[0..16], &pk[16..32], &pk[32..48]);
    let indicator = sig[0];
    #[cfg(all(feature = "host-sha256-prefix", not(target_arch = "riscv32")))]
    let prefix = SeedPrefix::new(pk_seed, _cache_prefix, _pair_wots);
    #[cfg(not(all(feature = "host-sha256-prefix", not(target_arch = "riscv32"))))]
    let prefix = pk_seed;

    if indicator == FXMSS_HEIGHT {
        return fallback(message, &sig[1..], pk_seed, sl_root, sf_root, &prefix);
    }
    if !(SF_SIGNATURE_SIZE_MIN..=SF_SIGNATURE_SIZE_MAX).contains(&sig.len()) {
        return false;
    }
    let leaf_height = indicator;
    let leaf_depth = (FXMSS_HEIGHT - leaf_height) as u32;
    let index_len = (leaf_depth as usize).min(64).div_ceil(8);
    if sig.len() < 1 + N + index_len {
        return false;
    }
    let r = &sig[1..1 + N];
    let mut idx = [0u8; 8];
    idx[8 - index_len..].copy_from_slice(&sig[1 + N..1 + N + index_len]);
    let leaf_index = u64::from_be_bytes(idx);
    if !index_fits(leaf_index, leaf_depth) {
        return false;
    }

    let mut adrs = Adrs::new();
    adrs.set_node_height(leaf_height).set_node_index(leaf_index);
    let a9 = &adrs.as_bytes()[..9];
    let inner = Sha256::digest(&[r, pk_seed, sf_root, a9, &[0, 0], sl_root, message]);
    let digest = Sha256::digest(&[r, pk_seed, &inner, a9]);

    match fxmss_pubkey_from_sig(
        leaf_index,
        leaf_height,
        &sig[1 + N + index_len..],
        &digest,
        &prefix,
    ) {
        Some(root) => root == sf_root,
        None => false,
    }
}

#[cfg(all(test, feature = "host-sha256-prefix", not(target_arch = "riscv32")))]
mod host_tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    fn hex(s: &str) -> Vec<u8> {
        s.trim()
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    // Fixed repository fixtures only; this is not a runtime parser.
    fn item<'a>(cursor: &mut &'a [u8]) -> &'a [u8] {
        let (h, tail) = cursor.split_first().unwrap();
        let (skip, len) = match *h {
            0..=0x7f => (0, 1),
            0x80..=0xb7 => (1, (*h - 0x80) as usize),
            0xc0..=0xf7 => (1, (*h - 0xc0) as usize),
            _ => {
                let n = (*h - if *h < 0xc0 { 0xb7 } else { 0xf7 }) as usize;
                (
                    1 + n,
                    tail[..n].iter().fold(0, |acc, b| (acc << 8) | *b as usize),
                )
            }
        };
        let (prefix, rest) = cursor.split_at(skip + len);
        *cursor = rest;
        &prefix[skip..]
    }

    fn signature_case(vector: &str, digest: &str) -> (Vec<u8>, PublicKey, Vec<u8>) {
        let bytes = hex(vector);
        assert_eq!(bytes[0], 6);
        let mut tx = item(&mut &bytes[1..]);
        for _ in 0..3 {
            item(&mut tx);
        }
        let mut proof = item(&mut item(&mut tx));
        for _ in 0..5 {
            item(&mut proof);
        }
        let proof_data = item(&mut proof);
        let pk = proof_data[64..112].try_into().unwrap();
        (hex(digest), pk, proof_data[112..].to_vec())
    }

    fn fixtures() -> [(Vec<u8>, PublicKey, Vec<u8>); 4] {
        [
            signature_case(
                include_str!("../../../api/tests/fixtures/shrincs-account-0.hex"),
                "d30c21bb08c1116d44fc1d8852e735ce37ba0ea8ed0ebb919cc69e3ddf3d735c",
            ),
            signature_case(
                include_str!("../../../api/tests/fixtures/shrincs-account-1.hex"),
                "3d423aa833e86976599d44ce597d94233a0f63fbf993716235ddf816bbbfaeaf",
            ),
            signature_case(
                include_str!("../../../api/tests/fixtures/shrincs-claim-0.hex"),
                "216b118ea0eab5dc28f192c5e8eed69983d963d20e5cbe8fd534c8d46d932bbb",
            ),
            signature_case(
                include_str!("../../../api/tests/fixtures/shrincs-claim-1.hex"),
                "5a5bcf3ea8023d4a48ac6a9012e8487cec0abace5667795729374ce74d89d9bb",
            ),
        ]
    }

    #[test]
    fn host_verifier_matches_31337_frame_signature_fixtures() {
        let mut counts = [0; 2];
        for (msg, pk, sig) in fixtures() {
            counts[(sig[0] == FXMSS_HEIGHT) as usize] += 1;
            assert!(verify_inner(&msg, &sig, &pk, false, false));
            assert!(verify_inner(&msg, &sig, &pk, true, false));
            assert!(verify(&msg, &sig, &pk));
            assert!(!verify_inner(
                &msg,
                &sig[..sig.len() - 1],
                &pk,
                false,
                false
            ));
            assert!(!verify(&msg, &sig[..sig.len() - 1], &pk));
        }
        assert_eq!(counts, [2, 2]);
    }

    #[cfg(all(
        feature = "host-sha256-wots-lanes",
        target_arch = "x86_64",
        any(unix, windows)
    ))]
    #[test]
    fn wots_lane_refill_and_scalar_tail_match_scalar() {
        let paired = SeedPrefix::new(&[0x62; N], true, true);
        if !paired.pair_wots {
            return;
        }
        let scalar = SeedPrefix::new(&[0x62; N], true, false);
        let values: [u8; WOTS_TW_CHAINS_SIZE] =
            core::array::from_fn(|i| (i as u8).wrapping_mul(17));
        for len in [WOTS_C_CHAIN_COUNT, WOTS_TW_CHAIN_COUNT] {
            for scenario in 0..5 {
                let idx: Vec<u32> = (0..len)
                    .map(|i| match scenario {
                        0 => 15,
                        1 => 0,
                        2 => {
                            if i == len - 1 {
                                0
                            } else {
                                15
                            }
                        }
                        3 => {
                            if i % 2 == 0 {
                                0
                            } else {
                                15
                            }
                        }
                        _ => (i * 13 % 16) as u32,
                    })
                    .collect();
                for (hash, pk) in [
                    (SF_WOTS_C_HASH, SF_WOTS_C_PK),
                    (SL_WOTS_TW_HASH, SL_WOTS_TW_PK),
                ] {
                    let mut address = Adrs::new();
                    address
                        .set_layer(3)
                        .set_tree_address(0x0123456789abcdef)
                        .set_payload0(17);
                    let mut paired_address = address;
                    let raw = &values[..len * N];
                    assert_eq!(
                        wots_root(raw, &idx, &scalar, &mut address, hash, pk),
                        wots_root(raw, &idx, &paired, &mut paired_address, hash, pk),
                    );
                    assert_eq!(address, paired_address);
                }
            }
        }
    }

    #[test]
    #[ignore = "local wall-time microbenchmark, not a correctness or release gate"]
    fn benchmark_31337_frame_verification() {
        use core::hint::black_box;
        use std::time::Instant;
        let fixtures = fixtures();
        let repetitions = 2_000;
        for stateless in [false, true] {
            let cases: Vec<_> = fixtures
                .iter()
                .filter(|(_, _, sig)| (sig[0] == FXMSS_HEIGHT) == stateless)
                .collect();
            let mut measurements = [[0u128; 9]; 3];
            for iteration in 0..9 {
                for mode in [iteration % 3, (iteration + 1) % 3, (iteration + 2) % 3] {
                    let start = Instant::now();
                    for _ in 0..repetitions {
                        for (msg, pk, sig) in &cases {
                            assert!(black_box(verify_inner(
                                black_box(msg),
                                black_box(sig),
                                black_box(pk),
                                mode != 0,
                                mode == 2
                            )));
                        }
                    }
                    measurements[mode][iteration] =
                        start.elapsed().as_nanos() / (repetitions * cases.len()) as u128;
                }
            }
            for values in &mut measurements {
                values.sort_unstable();
            }
            std::println!(
                "stateless={stateless}: scalar={:?}, portable={:?}, paired={:?} ns/signature",
                measurements[0],
                measurements[1],
                measurements[2]
            );
        }
    }
}
