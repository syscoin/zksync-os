use alloy::hex;
use alloy_primitives::keccak256;
use alloy_rlp::{encode, Header};
use basic_bootloader::bootloader::transaction::rlp_encoded::frame_wire::{
    FrameMode, FrameTransaction, MAX_FRAMES, TYPE,
};
use serde_json::Value;
use zk_ee::utils::write_bytes::WriteBytes;

#[derive(Default)]
struct Bytes(Vec<u8>);
impl WriteBytes for Bytes {
    fn write(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }
}

fn hex_field(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

#[test]
fn ethereum_reference_hashes_and_partial_proof_inputs() {
    // Vendored verbatim from ethereum/EIPs d44d2fd4, assets/eip-8141/transaction-hash-vectors.json.
    let cases: Vec<Value> = serde_json::from_str(include_str!(
        "fixtures/eip8141-transaction-hash-vectors.json"
    ))
    .unwrap();
    assert_eq!(cases.len(), 5);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let raw = hex_field(&case["rawTransaction"]);
        let tx = FrameTransaction::decode(&raw).unwrap();
        assert_eq!(
            &tx.signature_hash()[..],
            hex_field(&case["sigHash"]),
            "{name}"
        );
        assert_eq!(
            &tx.witness_hash()[..],
            hex_field(&case["witnessHash"]),
            "{name}"
        );
        assert_eq!(
            &tx.transaction_hash()[..],
            hex_field(&case["txHash"]),
            "{name}"
        );
        let digests: Vec<_> = tx.proof_digests().collect();
        let expected: Vec<[u8; 32]> = case["proofDigests"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| hex_field(value).try_into().unwrap())
            .collect();
        assert_eq!(digests, expected, "{name}");
        assert_ne!(tx.transaction_hash(), keccak256(&raw).0);
        if let Some(partial) = case.get("partial") {
            let mut stream = Bytes::default();
            tx.write_signing_preimage(&mut stream);
            assert_eq!(stream.0, hex_field(&partial["signingPreimage"]));
            let supplied_digests: Vec<u8> = partial["proofInputs"]
                .as_array()
                .unwrap()
                .iter()
                .flat_map(|entry| match entry.get("digest") {
                    Some(digest) => hex_field(digest),
                    None => keccak256(hex_field(&entry["proof"])).to_vec(),
                })
                .collect();
            assert_eq!(keccak256(supplied_digests).0, tx.witness_hash());
        }
    }
}

fn list(items: &[Vec<u8>]) -> Vec<u8> {
    let payload: Vec<_> = items.concat();
    let mut encoded = Vec::new();
    Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut encoded);
    encoded.extend(payload);
    encoded
}

fn frame(mode: u8, target: &[u8], data: Vec<u8>) -> Vec<u8> {
    list(&[
        encode(mode),
        encode(0u8),
        encode(target),
        list(&[encode(1u64), encode(0u64)]),
        encode(0u8),
        data,
    ])
}

fn envelope(keys: Vec<u8>, nonce: Vec<u8>, frames: &[Vec<u8>], blobs: Vec<u8>) -> Vec<u8> {
    let payload = list(&[
        encode(1u64),
        keys,
        nonce,
        encode(&[0x11; 20][..]),
        list(frames),
        list(&[encode(10u64), encode(2u64)]),
        blobs,
    ]);
    let mut result = vec![TYPE];
    result.extend(payload);
    result
}

fn wrap(frames: &[Vec<u8>]) -> Vec<u8> {
    envelope(list(&[]), encode(0u64), frames, list(&[]))
}

#[test]
fn private_payment_shape_cannot_be_mistaken_for_the_draft_wire_format() {
    let private = include_str!("../../api/tests/fixtures/shrincs-ordinary-call-0.hex");
    assert!(FrameTransaction::decode(&hex::decode(private.trim()).unwrap()).is_err());
}

#[test]
fn rejects_malformed_envelopes_and_noncanonical_fields() {
    let simple = frame(2, &[], encode(&[][..]));
    for invalid in [
        envelope(encode(&[][..]), encode(1u8), &[simple.clone()], list(&[])),
        envelope(
            list(&[encode(1u8)]),
            encode(1u8),
            &[simple.clone()],
            list(&[]),
        ),
        envelope(list(&[]), vec![0], &[simple.clone()], list(&[])),
        envelope(list(&[]), encode(u64::MAX), &[simple.clone()], list(&[])),
        envelope(
            list(&[]),
            encode(1u8),
            &[simple.clone()],
            list(&[encode(&[2; 32][..])]),
        ),
        envelope(
            list(&[]),
            encode(1u8),
            &[simple.clone()],
            list(&[encode(&[1; 31][..])]),
        ),
        wrap(&[]),
        wrap(&[frame(4, &[], encode(&[][..]))]),
        wrap(&[frame(3, &[], encode(&[1; 63][..]))]),
        wrap(&[frame(3, &[], list(&[encode(&[1; 64][..]), encode(0u8)]))]),
        wrap(&[frame(1, &[0; 19], encode(&[][..]))]),
        wrap(&vec![simple.clone(); MAX_FRAMES + 1]),
    ] {
        assert!(FrameTransaction::decode(&invalid).is_err());
    }
    let raw = wrap(&vec![simple; MAX_FRAMES]);
    assert_eq!(
        FrameTransaction::decode(&raw).unwrap().frames().count(),
        MAX_FRAMES
    );
    assert!(FrameTransaction::decode(&raw[..raw.len() - 1]).is_err());
    let mut extra = raw;
    extra.push(0x80);
    assert!(FrameTransaction::decode(&extra).is_err());
}

#[test]
fn witness_lengths_and_large_nonproof_calldata_use_canonical_rlp() {
    let sender = [0x11; 20];
    let target = [0x22; 20];
    let action = frame(2, &target, encode(&[0x45; 9000][..]));
    let default_frame = frame(0, &[], encode(&[][..]));
    for size in [0, 1, 55, 56, 127, 128, 255, 256, 7740, 8192] {
        let claim = [0x71; 64];
        let mut proof_data = claim.to_vec();
        proof_data.resize(64 + size, 0x87);
        let blob = encode(&[1; 32][..]);
        let tx_bytes = |proof| {
            envelope(
                list(&[]),
                encode(7u64),
                &[proof, default_frame.clone(), action.clone()],
                list(core::slice::from_ref(&blob)),
            )
        };
        let raw = tx_bytes(frame(3, &target, encode(proof_data.as_slice())));
        let tx = FrameTransaction::decode(&raw).unwrap();
        let expected_preimage = tx_bytes(frame(
            3,
            &target,
            list(&[encode(&claim[..]), encode(size as u64)]),
        ));
        assert_eq!(tx.signature_hash(), keccak256(&expected_preimage).0);
        assert_eq!(tx.header().nonce, 7);
        assert_eq!(tx.header().sender, &sender);
        assert_eq!(tx.blob_hashes().count(), 1);
        let modes: Vec<_> = tx.frames().map(|f| f.mode).collect();
        assert_eq!(
            modes,
            [FrameMode::Proof, FrameMode::Default, FrameMode::Sender]
        );
        let proof = tx.frames().next().unwrap();
        assert_eq!(proof.target, Some(&target));
        assert_eq!(proof.proof().unwrap().1.len(), size);
        assert_eq!(tx.frames().nth(1).unwrap().target, None);
    }
}
