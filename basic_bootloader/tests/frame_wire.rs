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

#[cfg(test)]
mod static_validity {
    use super::*;
    use basic_bootloader::bootloader::transaction::rlp_encoded::frame_wire::constraints::*;
    use ruint::aliases::U256;

    #[derive(Clone, Copy, Default)]
    struct Case<'a> {
        mode: u8,
        flags: u8,
        target: &'a [u8],
        execution: u64,
        state: u64,
        value: u64,
        data: &'a [u8],
    }
    impl Case<'_> {
        fn encode(self) -> Vec<u8> {
            list(&[
                encode(self.mode),
                encode(self.flags),
                encode(self.target),
                list(&[encode(self.execution), encode(self.state)]),
                encode(self.value),
                encode(self.data),
            ])
        }
    }
    fn validate(frames: &[Case<'_>]) -> Result<FrameGas, ValidationError> {
        let raw = wrap(&frames.iter().map(|f| f.encode()).collect::<Vec<_>>());
        FrameTransaction::decode(&raw)
            .unwrap()
            .validate_static()
            .map(|valid| valid.gas())
    }

    #[test]
    fn require_true_is_signed_and_only_valid_for_external_sender_calls() {
        assert_eq!(REQUIRE_TRUE, 0x08);
        let plain = Case {
            mode: 2,
            target: &[0x22; 20],
            value: 7,
            ..Case::default()
        };
        let checked = Case {
            flags: REQUIRE_TRUE,
            ..plain
        };
        assert_eq!(validate(&[checked]).unwrap(), validate(&[plain]).unwrap());
        for flags in (0..=u8::MAX).filter(|f| f & REQUIRE_TRUE != 0) {
            assert_eq!(
                validate(&[Case { flags, ..checked }, plain]).is_ok(),
                matches!(flags, 0x08 | 0x0c),
                "flags={flags:#x}"
            );
        }
        for flags in [REQUIRE_TRUE, REQUIRE_TRUE | ATOMIC_BATCH] {
            let checked = Case {
                flags,
                value: 0,
                ..checked
            };
            for target in [&[][..], &[0x11; 20]] {
                assert_eq!(
                    validate(&[Case { target, ..checked }, plain]),
                    Err(ValidationError::Flags)
                );
            }
            for mode in [0, 1, 3] {
                let other = Case {
                    mode,
                    data: &[1; 64],
                    ..checked
                };
                assert_eq!(validate(&[other, plain]), Err(ValidationError::Flags));
            }
        }
        let raw = wrap(&[plain.encode()]);
        let checked_raw = wrap(&[checked.encode()]);
        let tx = FrameTransaction::decode(&raw).unwrap();
        let checked_tx = FrameTransaction::decode(&checked_raw).unwrap();
        assert_ne!(checked_tx.signature_hash(), tx.signature_hash());
        assert_ne!(checked_tx.transaction_hash(), tx.transaction_hash());
        assert_eq!(checked_tx.witness_hash(), tx.witness_hash());
    }

    #[test]
    fn common_bogota_frame_and_expiry_constraints() {
        // Corresponding EEST cases: ethereum/execution-specs 4e1f4b2e,
        // tests/bogota/eip8141_frame_transactions/test_static_validity.py.
        let default = Case::default();
        let sender = Case { mode: 2, ..default };
        let verify = Case {
            mode: 1,
            flags: APPROVE_SCOPE_MASK,
            ..default
        };
        let pay = Case {
            flags: APPROVE_PAYMENT,
            target: &[0x33; 20],
            ..verify
        };
        let atomic = Case {
            flags: ATOMIC_BATCH,
            ..default
        };
        let expiry = Case {
            mode: 1,
            target: &EXPIRY_VERIFIER,
            data: &[0; 8],
            ..default
        };
        let proof = Case {
            mode: 3,
            data: &[0x41; 64],
            ..default
        };
        for (name, frames) in [
            (
                "default_with_value",
                vec![Case {
                    value: 1,
                    ..default
                }],
            ),
            ("verify_with_value", vec![Case { value: 1, ..verify }]),
            (
                "execution_approval_foreign_target",
                vec![Case {
                    flags: APPROVE_EXECUTION,
                    ..pay
                }],
            ),
            (
                "atomic_verify",
                vec![
                    Case {
                        flags: ATOMIC_BATCH,
                        ..verify
                    },
                    default,
                ],
            ),
            ("last_atomic", vec![atomic]),
            ("batched_verify", vec![atomic, Case { flags: 0, ..verify }]),
            (
                "flagged_approval",
                vec![
                    Case {
                        flags: ATOMIC_BATCH | APPROVE_PAYMENT,
                        ..atomic
                    },
                    default,
                ],
            ),
            (
                "terminating_approval",
                vec![
                    atomic,
                    Case {
                        flags: APPROVE_PAYMENT,
                        ..sender
                    },
                ],
            ),
            (
                "reserved_flag",
                vec![Case {
                    flags: 0x80,
                    ..sender
                }],
            ),
            (
                "execution_sum",
                vec![
                    Case {
                        execution: u64::MAX,
                        ..default
                    },
                    Case {
                        execution: 1,
                        ..default
                    },
                ],
            ),
            (
                "state_sum",
                vec![
                    Case {
                        state: u64::MAX,
                        ..default
                    },
                    Case {
                        state: 1,
                        ..default
                    },
                ],
            ),
            (
                "cross_dimension_sum",
                vec![Case {
                    state: u64::MAX,
                    execution: 1,
                    ..default
                }],
            ),
            (
                "expiry_empty",
                vec![Case {
                    data: &[],
                    ..expiry
                }],
            ),
            (
                "expiry_short",
                vec![Case {
                    data: &[0; 7],
                    ..expiry
                }],
            ),
            (
                "expiry_long",
                vec![Case {
                    data: &[0; 9],
                    ..expiry
                }],
            ),
            (
                "expiry_flags",
                vec![Case {
                    flags: APPROVE_PAYMENT,
                    ..expiry
                }],
            ),
            ("expiry_state", vec![Case { state: 1, ..expiry }]),
            ("duplicate_expiry", vec![expiry, expiry]),
            ("proof_after_nonproof", vec![verify, proof]),
            (
                "proof_flags",
                vec![Case {
                    flags: APPROVE_PAYMENT,
                    ..proof
                }],
            ),
            ("proof_state", vec![Case { state: 1, ..proof }]),
            (
                "zero_claim_key",
                vec![Case {
                    data: &[0; 64],
                    ..proof
                }],
            ),
            ("proof_value", vec![Case { value: 1, ..proof }]),
        ] {
            assert!(validate(&frames).is_err(), "{name}");
        }
        for (name, frames) in [
            ("sender_value", vec![verify, Case { value: 1, ..sender }]),
            (
                "approval_explicit_sender",
                vec![Case {
                    target: &[0x11; 20],
                    ..verify
                }],
            ),
            ("foreign_paymaster", vec![pay]),
            (
                "atomic_then_unbatched_approval",
                vec![atomic, default, verify],
            ),
            ("verify_expiry", vec![verify, expiry]),
            (
                "default_at_expiry_address",
                vec![Case {
                    mode: 0,
                    data: &[0; 7],
                    ..expiry
                }],
            ),
            ("leading_proofs", vec![proof, proof, verify]),
        ] {
            assert!(validate(&frames).is_ok(), "{name}");
        }
    }

    #[test]
    fn intrinsic_floor_execution_cap_and_full_width_state() {
        let frame = Case::default();
        let base = 12_000 + 475;
        let intrinsic = base + 32;
        let floor = base + 128;
        assert_eq!(
            validate(&[Case {
                execution: EXECUTION_GAS_CAP - intrinsic,
                ..frame
            }])
            .unwrap()
            .max_gas,
            u128::from(EXECUTION_GAS_CAP)
        );
        assert_eq!(
            validate(&[Case {
                execution: EXECUTION_GAS_CAP - intrinsic + 1,
                ..frame
            }]),
            Err(ValidationError::ExecutionGasCap)
        );
        let state = validate(&[Case {
            state: u64::MAX,
            ..frame
        }])
        .unwrap();
        assert_eq!(state.max_gas, u128::from(floor) + u128::from(u64::MAX));
        let allowed = (EXECUTION_GAS_CAP - floor) as usize / 64;
        assert!(validate(&[Case {
            data: &vec![0; allowed],
            ..frame
        }])
        .is_ok());
        assert_eq!(
            validate(&[Case {
                data: &vec![0; allowed + 1],
                ..frame
            }]),
            Err(ValidationError::ExecutionGasCap)
        );
        let mut data = [0u8; 66];
        data[0] = 1;
        let proof = Case {
            mode: 3,
            data: &data,
            ..frame
        };
        let gas = validate(&[proof]).unwrap();
        assert_eq!(gas.intrinsic, intrinsic + 4 * (63 + 4 + 2 * 4));
        assert_eq!(gas.calldata_floor, floor + 16 * 4 * 66);
        data[65] = 0xff;
        assert_eq!(
            validate(&[Case {
                mode: 3,
                data: &data,
                ..frame
            }])
            .unwrap(),
            gas
        );
        for (target, extra) in [(&[][..], 0), (&[0x11; 20][..], 0), (&[0x22; 20][..], 6000)] {
            assert_eq!(
                validate(&[Case {
                    mode: 2,
                    target,
                    value: 1,
                    ..frame
                }])
                .unwrap()
                .intrinsic,
                intrinsic + extra
            );
        }
    }

    #[test]
    fn nonce_cost_counts_the_canonical_rlp_including_interior_zero_bytes() {
        let frame = Case::default().encode();
        for (seq, encoded_len, nonzero) in [(0, 2, 2), (1, 2, 2), (256, 4, 3)] {
            let raw = envelope(
                list(&[]),
                encode(seq as u64),
                core::slice::from_ref(&frame),
                list(&[]),
            );
            let gas = FrameTransaction::decode(&raw)
                .unwrap()
                .validate_static()
                .unwrap()
                .gas();
            assert_eq!(gas.intrinsic, 12_475 + 4 * (encoded_len + 3 * nonzero));
            assert_eq!(gas.calldata_floor, 12_475 + 64 * encoded_len);
        }
    }

    #[test]
    fn reserve_including_blob_base_fee_and_bound_tip_even_at_integer_limits() {
        let frame = Case::default().encode();
        let raw = |budget: Vec<u8>, priority: Vec<u8>| {
            let mut tx = vec![TYPE];
            tx.extend(list(&[
                encode(1u8),
                list(&[]),
                encode(0u8),
                encode(&[0x11; 20][..]),
                list(core::slice::from_ref(&frame)),
                list(&[budget, priority]),
                list(&[encode(&[1; 32][..])]),
            ]));
            tx
        };
        let required = 12_603 * 2 + 131_072 * 3;
        let bytes = raw(encode(required + 12_604u64), encode(&[0xff; 32][..]));
        let tx = FrameTransaction::decode(&bytes).unwrap();
        let valid = tx.validate_static().unwrap();
        let budget = valid.fee_budget(U256::from(2), U256::from(3)).unwrap();
        assert_eq!(budget.required_max_fee, U256::from(required));
        assert_eq!(budget.max_priority_fee, U256::from(12_604u64));
        assert_eq!(budget.gas_price, U256::from(3));
        assert_eq!(budget.max_cost, tx.header().max_fee);
        for (base, blob) in [(U256::MAX, U256::ZERO), (U256::ZERO, U256::MAX)] {
            assert_eq!(
                valid.fee_budget(base, blob),
                Err(ValidationError::InsufficientFeeBudget)
            );
        }
        let bytes = raw(encode(required - 1), encode(0u8));
        let tx = FrameTransaction::decode(&bytes).unwrap();
        assert_eq!(
            tx.validate_static()
                .unwrap()
                .fee_budget(U256::from(2), U256::from(3)),
            Err(ValidationError::InsufficientFeeBudget)
        );
    }
}
