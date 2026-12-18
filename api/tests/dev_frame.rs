#![cfg(feature = "dev-frame-inspection")]
#![feature(allocator_api)]
use alloy::hex;
use basic_bootloader::bootloader::transaction::rlp_encoded::RlpEncodedTransaction;
use ruint::aliases::{B160, U256};
use std::alloc::Global;
use zk_ee::utils::UsizeAlignedByteBox;
use zksync_os_api::dev_frame::{
    check_payment_authorization, inspect, InspectionError, SimulatedAccount,
};

const CHAIN: u64 = 31337;
fn input(s: &str) -> Vec<u8> {
    hex::decode(s.trim()).unwrap()
}
const BIRTH: &str = include_str!("fixtures/shrincs-account-0.hex");
const LATER: &str = include_str!("fixtures/shrincs-account-1.hex");
fn snapshot() -> SimulatedAccount {
    SimulatedAccount {
        address: hex!("bf5d9ee295e5594811e5c8bdf55314f8a006814a"),
        nonce: 0,
        rotation: 0,
        installed_key: None,
        balance: U256::from(10u128.pow(18)),
        has_code: false,
    }
}

#[test]
fn cross_client_hashes_and_live_admission() {
    let cases = [
        (
            BIRTH,
            "d30c21bb08c1116d44fc1d8852e735ce37ba0ea8ed0ebb919cc69e3ddf3d735c",
            "be400a655fd4686ca2afa6da213a90bc6e1ff89e9bb93ee5be6e560e226a92ec",
        ),
        (
            LATER,
            "3d423aa833e86976599d44ce597d94233a0f63fbf993716235ddf816bbbfaeaf",
            "90925c0dd6078dea16edb66855de1c6ae63eb255799aa4b5010b488c49c1281a",
        ),
        (
            include_str!("fixtures/shrincs-claim-0.hex"),
            "216b118ea0eab5dc28f192c5e8eed69983d963d20e5cbe8fd534c8d46d932bbb",
            "9abbb6bddb5b48fcb84243f1f5cd46e133ab19d2a65c36999dbbe9d29bf7840a",
        ),
        (
            include_str!("fixtures/shrincs-claim-1.hex"),
            "5a5bcf3ea8023d4a48ac6a9012e8487cec0abace5667795729374ce74d89d9bb",
            "a6a8015e70e616ecf09e5801a2576bbb2d8c06927985582aa620587ac991fc96",
        ),
    ];
    for (fixture, digest, id) in cases {
        let raw = input(fixture);
        let verified = inspect(&raw, CHAIN).unwrap();
        assert_eq!(hex::encode(verified.transaction_id), id);
        assert_eq!(hex::encode(verified.signature_hash), digest);
        let normal_decode = RlpEncodedTransaction::parse_from_buffer(
            UsizeAlignedByteBox::from_slice_in(&raw, Global),
            CHAIN,
            B160::from_be_bytes(verified.sender),
        );
        assert_eq!(
            normal_decode.is_ok(),
            cfg!(feature = "dev-frame-block") && verified.verify_data.len() == 64
        );
        assert_eq!(inspect(&raw, CHAIN + 1), Err(InspectionError::Chain));
        assert!(inspect(&raw[..raw.len() - 1], CHAIN).is_err());
        let mut trailing = raw.clone();
        trailing.push(0);
        assert!(inspect(&trailing, CHAIN).is_err());
        let mut other = raw;
        other[0] = 2;
        assert_eq!(
            inspect(&other, CHAIN),
            Err(InspectionError::UnsupportedShape)
        );
    }
}
#[test]
fn birth_then_installed_key() {
    let a = snapshot();
    assert_eq!(
        check_payment_authorization(&input(BIRTH), CHAIN, U256::ONE, &a),
        Err(InspectionError::GasLimit)
    );
    let birth = include_str!("fixtures/shrincs-metered-0.hex");
    let next = include_str!("fixtures/shrincs-metered-1.hex");
    let c1 = hex!("0d76c29f39aa4f77d42f92f2d0137ef81d424e947790b8031ae25687fba92355");
    let c2 = hex!("bdedd0268cb4e10edc372bf5fd45678a93e9a35c78c5aa8f464dcae2acff5966");
    let a = SimulatedAccount {
        address: inspect(&input(birth), CHAIN).unwrap().sender,
        ..a
    };
    let b = check_payment_authorization(&input(birth), CHAIN, U256::from(1), &a).unwrap();
    assert_eq!(b.next_commitment, c1);
    assert_eq!(b.next_nonce, 1);
    assert_eq!(b.next_rotation, 1);
    let installed = SimulatedAccount {
        nonce: 1,
        rotation: 1,
        installed_key: Some(c1),
        ..a
    };
    let s = check_payment_authorization(&input(next), CHAIN, U256::from(1), &installed).unwrap();
    assert_eq!(s.next_commitment, c2);
    assert_eq!(s.next_nonce, 2);
    assert_eq!(s.next_rotation, 2);
    assert_eq!(
        check_payment_authorization(&input(birth), CHAIN, U256::ONE, &installed),
        Err(InspectionError::AccountMismatch)
    );
    assert_eq!(
        check_payment_authorization(
            &input(next),
            CHAIN,
            U256::ONE,
            &SimulatedAccount {
                installed_key: Some(c2),
                ..installed.clone()
            }
        ),
        Err(InspectionError::AccountMismatch)
    );
    assert_eq!(
        check_payment_authorization(
            &input(next),
            CHAIN,
            U256::ONE,
            &SimulatedAccount {
                address: [1; 20],
                ..installed.clone()
            }
        ),
        Err(InspectionError::AccountMismatch)
    );
    assert_eq!(
        check_payment_authorization(&input(birth), CHAIN, U256::MAX, &a),
        Err(InspectionError::InsufficientFeeBudget)
    );
    assert_eq!(
        check_payment_authorization(
            &input(birth),
            CHAIN,
            U256::ONE,
            &SimulatedAccount {
                balance: U256::ZERO,
                ..a.clone()
            }
        ),
        Err(InspectionError::InsufficientBalance)
    );
    assert_eq!(
        check_payment_authorization(
            &input(birth),
            CHAIN,
            U256::ONE,
            &SimulatedAccount {
                has_code: true,
                ..a.clone()
            }
        ),
        Err(InspectionError::AccountMismatch)
    );
    let mut tampered = input(birth);
    let successor = tampered.windows(32).position(|s| s == c1).unwrap();
    tampered[successor] ^= 1;
    assert_eq!(
        check_payment_authorization(&tampered, CHAIN, U256::ONE, &a),
        Err(InspectionError::InvalidClaim)
    );
    let claim_only = input(include_str!("fixtures/shrincs-claim-0.hex"));
    let c = inspect(&claim_only, CHAIN).unwrap();
    let fake = SimulatedAccount {
        address: c.sender,
        nonce: c.nonce,
        ..a.clone()
    };
    assert_eq!(
        check_payment_authorization(&claim_only, CHAIN, U256::ONE, &fake),
        Err(InspectionError::UnsupportedShape)
    );
}
