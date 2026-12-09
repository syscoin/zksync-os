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
#[cfg(all(
    any(feature = "sha256-block-compression", feature = "sha256-round-delegation"),
    any(target_arch = "riscv32", test)
))]
use crate::sha256_prefix_candidate::PrefixCandidate;
#[cfg(not(all(
    any(feature = "sha256-block-compression", feature = "sha256-round-delegation"),
    any(target_arch = "riscv32", test)
)))]
use sha2::{Digest, Sha256 as Hasher};

// Each SHA-256 invocation starts with the same full, unfinalized 64-byte block.
// Cloning the digest retains both its chaining value and its consumed byte length.
#[cfg(all(
    any(feature = "sha256-block-compression", feature = "sha256-round-delegation"),
    any(target_arch = "riscv32", test)
))]
struct SeedPrefix(PrefixCandidate);
#[cfg(not(all(
    any(feature = "sha256-block-compression", feature = "sha256-round-delegation"),
    any(target_arch = "riscv32", test)
)))]
struct SeedPrefix(Hasher);

impl SeedPrefix {
    fn new(pk_seed: &[u8; N]) -> Self {
        let mut block = [0; 64];
        block[..N].copy_from_slice(pk_seed);
        #[cfg(all(
            any(feature = "sha256-block-compression", feature = "sha256-round-delegation"),
            any(target_arch = "riscv32", test)
        ))]
        {
            Self(PrefixCandidate::new(&block))
        }
        #[cfg(not(all(
            any(feature = "sha256-block-compression", feature = "sha256-round-delegation"),
            any(target_arch = "riscv32", test)
        )))]
        {
            Self(Hasher::new_with_prefix(block))
        }
    }

    fn hash(&self, adrs: &[u8], parts: &[&[u8]]) -> Hash {
        #[cfg(all(
            any(feature = "sha256-block-compression", feature = "sha256-round-delegation"),
            any(target_arch = "riscv32", test)
        ))]
        {
            self.0.hash(adrs, parts)
        }
        #[cfg(not(all(
            any(feature = "sha256-block-compression", feature = "sha256-round-delegation"),
            any(target_arch = "riscv32", test)
        )))]
        {
            let mut hash = self.0.clone();
            hash.update(adrs);
            for part in parts {
                hash.update(part);
            }
            hash.finalize()[..N].try_into().unwrap()
        }
    }

    fn parent(&self, adrs: &Adrs, left: &[u8], right: &[u8]) -> Hash {
        self.hash(adrs.as_bytes(), &[left, right])
    }

    fn one(&self, adrs: &Adrs, node: &[u8]) -> Hash {
        self.hash(adrs.as_bytes(), &[node])
    }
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
fn wots_root(
    values: &[u8],
    idx: &[u32],
    prefix: &SeedPrefix,
    adrs: &mut Adrs,
    chain_type: u8,
    pk_type: u8,
) -> Hash {
    let mut chains = [0u8; WOTS_TW_CHAINS_SIZE];
    for (i, (&index, value)) in idx.iter().zip(values.as_chunks::<N>().0).enumerate() {
        adrs.set_payload1(i as u32);
        let mut node = *value;
        adrs.set_type(chain_type);
        for step in index..15 {
            adrs.set_payload2(step);
            node = prefix.one(adrs, &node);
        }
        chains[i * N..(i + 1) * N].copy_from_slice(&node);
    }
    adrs.set_type(pk_type).zero_payload12();
    prefix.one(adrs, &chains[..idx.len() * N])
}
fn wots_tw_pubkey_from_sig(
    wots_sig: &[u8],
    message: &[u8],
    prefix: &SeedPrefix,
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
    prefix: &SeedPrefix,
    adrs: &mut Adrs,
) -> Option<Hash> {
    adrs.set_type(SF_WOTS_C_GRIND);
    let hashed = prefix.hash(&adrs.as_bytes()[..10], &[digest, &[0u8; 8], &sig[..2]]);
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
    prefix: &SeedPrefix,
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
            prefix.parent(&adrs, sib, &node)
        } else {
            prefix.parent(&adrs, &node, sib)
        };
    }
    Some(node)
}
fn xmss_pubkey_from_sig(
    keypair: u32,
    sig: &[u8],
    message: &[u8],
    prefix: &SeedPrefix,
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
            prefix.parent(adrs, sib, &node)
        } else {
            prefix.parent(adrs, &node, sib)
        };
    }
    node
}
fn hypertree_verify(
    message: &[u8],
    sig: &[u8],
    prefix: &SeedPrefix,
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
    prefix: &SeedPrefix,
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
        let mut node = prefix.one(adrs, pre);
        for j in 0..p.a {
            adrs.set_payload1((j + 1) as u32)
                .set_payload2(tree_index >> (j + 1));
            let sib = &sig[offset..offset + N];
            offset += N;
            node = if (index >> j) & 1 == 1 {
                prefix.parent(adrs, sib, &node)
            } else {
                prefix.parent(adrs, &node, sib)
            };
        }
        roots[i * N..(i + 1) * N].copy_from_slice(&node);
    }
    adrs.set_type(SL_FORS_ROOTS).zero_payload12();
    prefix.one(adrs, &roots)
}
fn fallback(message: &[u8], sig: &[u8], pk_seed: &[u8; N], sl_root: &[u8], sf_root: &[u8]) -> bool {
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
    let prefix = SeedPrefix::new(pk_seed);
    let root = fors_pubkey_from_sig(fors_sig, fors, &prefix, &mut adrs, p);
    hypertree_verify(&root, ht, &prefix, tree, leaf, sl_root, p)
}

pub fn verify(message: &[u8], sig: &[u8], pk: &PublicKey) -> bool {
    if sig.is_empty() {
        return false;
    }
    let (pk_seed, roots) = pk.split_first_chunk::<N>().unwrap();
    let (sl_root, sf_root) = roots.split_at(N);
    let indicator = sig[0];

    if indicator == FXMSS_HEIGHT {
        return fallback(message, &sig[1..], pk_seed, sl_root, sf_root);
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
        &SeedPrefix::new(pk_seed),
    ) {
        Some(root) => root == sf_root,
        None => false,
    }
}

#[cfg(all(
    test,
    any(feature = "sha256-block-compression", feature = "sha256-round-delegation"),
    not(target_arch = "riscv32")
))]
mod tests {
    use super::*;

    #[test]
    fn fixed_verifier_matches_reference_on_both_signature_paths() {
        let message: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(7));
        let (secret, public) =
            crate::keygen(&[0x4d; SEED_SIZE], crate::Structure::balanced(1).unwrap()).unwrap();
        for counter in [Some(0), None] {
            let sig = crate::sign(&message, b"", &secret, counter, None).unwrap();
            assert!(verify(&message, &sig, &public));
            assert!(crate::verify(&message, &sig, b"", &public));
        }
    }
}
