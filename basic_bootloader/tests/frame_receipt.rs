use alloy::hex;
use alloy_rlp::{encode, Header};
use arrayvec::ArrayVec;
use basic_bootloader::bootloader::{
    block_flow::zk::receipt::frame::{Error, FrameResult, LogRef, Receipt, Status},
    transaction::rlp_encoded::frame_wire::FrameTransaction,
};
use ruint::aliases::{B160, U256};
use zk_ee::utils::{write_bytes::WriteBytes, Bytes32};

#[derive(Default)]
struct Sink(Vec<u8>);
impl WriteBytes for Sink {
    fn write(&mut self, b: &[u8]) {
        self.0.extend_from_slice(b);
    }
}
fn result(status: Status, execution: u64, state: u64, logs: u32) -> FrameResult {
    FrameResult {
        status,
        execution,
        state,
        logs,
    }
}
fn list(items: &[Vec<u8>]) -> Vec<u8> {
    let body = items.concat();
    let mut out = Vec::new();
    Header {
        list: true,
        payload_length: body.len(),
    }
    .encode(&mut out);
    out.extend(body);
    out
}
fn frame(mode: u8, flags: u8, exec: u64, state: u64, data: &[u8]) -> Vec<u8> {
    list(&[
        encode(mode),
        encode(flags),
        encode(&[][..]),
        list(&[encode(exec), encode(state)]),
        encode(0u8),
        encode(data),
    ])
}

#[test]
fn eels_native_proxy_reverted_application_receipt() {
    // ethereum/execution-specs 4e1f4b2e, ordinary typed receipt for
    // b34c56a9bea201008e4851d7f230503048fbf079f081e2e7d99080cd3358ec7b.
    let expected=hex::decode("06f83b831a26ab9482b6b71ec3c93c4b2d2ae4ff6e99c5fbf920b724e1c801c58307a12080c0c701c4822afb80c0c701c48253b880c0c780c4820bbe80c0").unwrap();
    let payer = B160::from_be_bytes(hex!("82b6b71ec3c93c4b2d2ae4ff6e99c5fbf920b724"));
    let frames = [
        result(Status::Success, 500_000, 0, 0),
        result(Status::Success, 11003, 0, 0),
        result(Status::Success, 21432, 0, 0),
        result(Status::Failed, 3006, 0, 0),
    ];
    let r = Receipt::new(1713835, payer, &frames, std::iter::empty()).unwrap();
    let mut out = Sink::default();
    r.encode_into(&mut out);
    assert_eq!(out.0, expected);
    use crypto::{blake2s::Blake2s256, MiniDigest};
    let mut hash = Blake2s256::new();
    hash.update(&expected);
    assert_eq!(r.zk_leaf().as_u8_array_ref(), &hash.finalize());
}

#[test]
fn logs_belong_to_their_actual_frame_and_skips_are_empty() {
    let address = B160::from_be_bytes([0xaa; 20]);
    let topic = Bytes32::from_array([0x11; 32]);
    let topics = ArrayVec::from_iter([topic]);
    let data = [0x98; 62];
    let log = LogRef {
        address: &address,
        topics: &topics,
        data: &data,
    };
    let frames = [
        result(Status::Success, 17, 0, 0),
        result(Status::Success, 24, 45, 1),
        result(Status::Failed, 30, 0, 0),
        result(Status::Skipped, 0, 0, 0),
    ];
    let encoded_log = list(&[
        encode([0xaa; 20].as_slice()),
        list(&[encode([0x11; 32].as_slice())]),
        encode(data.as_slice()),
    ]);
    let mut rows = Vec::new();
    for f in frames {
        let logs = if f.logs == 0 {
            list(&[])
        } else {
            list(std::slice::from_ref(&encoded_log))
        };
        rows.push(list(&[
            encode(f.status as u8),
            list(&[encode(f.execution), encode(f.state)]),
            logs,
        ]));
    }
    let mut want = vec![6];
    want.extend(list(&[
        encode(512u64),
        encode([0; 20].as_slice()),
        list(&rows),
    ]));
    let mut sink = Sink::default();
    Receipt::new(512, B160::ZERO, &frames, std::iter::once(log.clone()))
        .unwrap()
        .encode_into(&mut sink);
    assert_eq!(sink.0, want);
    assert!(matches!(
        Receipt::new(0, B160::ZERO, &frames, std::iter::empty()),
        Err(Error::LogCount)
    ));
    assert!(matches!(
        Receipt::new(0, B160::ZERO, &frames, [log.clone(), log].into_iter()),
        Err(Error::LogCount)
    ));
    for invalid in [
        result(Status::Failed, 0, 1, 0),
        result(Status::Skipped, 1, 0, 0),
        result(Status::Failed, 1, 0, 1),
    ] {
        assert!(matches!(
            Receipt::new(0, B160::ZERO, &[invalid], std::iter::empty()),
            Err(Error::InvalidStatus)
        ));
    }
}

#[test]
fn refund_and_floor_keep_state_gas_and_block_capacity_independent() {
    let frames = [frame(1, 3, 20000, 200000, &[]), frame(2, 0, 12000, 0, &[])];
    let mut raw = vec![6];
    raw.extend(list(&[
        encode(31337u64),
        list(&[]),
        encode(0u8),
        encode([0x33; 20].as_slice()),
        list(&frames),
        list(&[encode(100_000_000u64), encode(3u8)]),
        list(&[]),
    ]));
    let tx = FrameTransaction::decode(&raw).unwrap();
    let checked = tx.validate_static().unwrap();
    let gas = checked.gas();
    let included = [
        result(Status::Success, 4000, 195840, 0),
        result(Status::Failed, 3000, 0, 0),
    ];
    let base = U256::from(20);
    let r = checked.settle(&included, 10_000, base, U256::ZERO).unwrap();
    assert_eq!(r.state_gas, 195840);
    assert_eq!(r.applied_refund, 10_000);
    assert_eq!(
        r.block_execution_gas,
        gas.calldata_floor.max(gas.intrinsic + 7000)
    );
    assert_eq!(
        r.execution_gas,
        gas.calldata_floor
            .max((gas.intrinsic + 7000).saturating_sub(10000))
    );
    assert_eq!(r.gas_used, r.execution_gas + 195840);
    let fee = checked.fee_budget(base, U256::ZERO).unwrap();
    assert_eq!(r.payer_refund + r.base_fee_paid + r.tip, fee.max_cost);
    assert_eq!(
        checked.charged_fee(r.gas_used, base, U256::ZERO).unwrap(),
        r.base_fee_paid + r.tip
    );
    assert_eq!(r.tip, U256::from(3) * U256::from(r.gas_used));
    let invalid = [result(Status::Success, 20001, 0, 0), included[1]];
    assert_eq!(
        checked.settle(&invalid, 0, base, U256::ZERO),
        Err(Error::GasLimit)
    );
    let bad_verify = [result(Status::Failed, 100, 0, 0), included[1]];
    assert_eq!(
        checked.settle(&bad_verify, 0, base, U256::ZERO),
        Err(Error::InvalidStatus)
    );
    assert_eq!(
        checked.settle(&included[..1], 0, base, U256::ZERO),
        Err(Error::FrameCount)
    );
}

#[test]
fn failed_atomic_group_preserves_execution_and_can_only_skip_the_remainder() {
    let frames = [
        frame(1, 3, 20000, 0, &[]),
        frame(2, 4, 20000, 97920, &[]),
        frame(2, 4, 20000, 0, &[]),
        frame(2, 0, 20000, 0, &[]),
        frame(2, 0, 20000, 0, &[]),
    ];
    let mut raw = vec![6];
    raw.extend(list(&[
        encode(31337u64),
        list(&[]),
        encode(0u8),
        encode([3; 20].as_slice()),
        list(&frames),
        list(&[encode(100_000_000u64), encode(3u8)]),
        list(&[]),
    ]));
    let tx = FrameTransaction::decode(&raw).unwrap();
    let checked = tx.validate_static().unwrap();
    let baseline = [
        result(Status::Success, 100, 0, 0),
        result(Status::Success, 110, 0, 0),
        result(Status::Failed, 120, 0, 0),
        result(Status::Skipped, 0, 0, 0),
        result(Status::Success, 80, 0, 1),
    ];
    let settle = |rows: &[FrameResult]| checked.settle(rows, 0, U256::ONE, U256::ZERO);
    let final_bill = settle(&baseline).unwrap();
    assert_eq!(final_bill.state_gas, 0);
    for (index, replacement) in [
        (1, result(Status::Success, 110, 97920, 0)),
        (1, result(Status::Success, 110, 0, 1)),
        (3, result(Status::Success, 1, 0, 0)),
        (4, result(Status::Skipped, 0, 0, 0)),
    ] {
        let mut inconsistent = baseline;
        inconsistent[index] = replacement;
        assert_eq!(settle(&inconsistent), Err(Error::InvalidStatus));
    }
}

#[test]
fn private_receipt_format_requires_the_exact_chain_and_proved_marker() {
    use basic_bootloader::bootloader::transaction::rlp_encoded::frame_wire::profile::*;
    assert_eq!(
        hex::encode(marker_key().as_u8_ref()),
        "0180a66fbcaa3faa511a69877c038bc5a705dafcb0dc608c9d5bbc26a10821c9"
    );
    assert_eq!(from_marker(31337, [0; 32]), FrameProfile::Disabled);
    assert_eq!(from_marker(31337, LEGACY_MARKER), FrameProfile::Legacy);
    assert_eq!(
        from_marker(31337, CANONICAL_MARKER),
        FrameProfile::Canonical
    );
    for id in [5757, 57570, 57001] {
        assert_eq!(from_marker(id, CANONICAL_MARKER), FrameProfile::Unsupported);
        assert_eq!(from_marker(id, LEGACY_MARKER), FrameProfile::Unsupported);
    }
    assert_eq!(from_marker(31337, ZKSYS_MARKER), FrameProfile::Unsupported);
    assert_eq!(from_marker(57, ZKSYS_MARKER), FrameProfile::Unsupported);
    #[cfg(feature = "zksys-5757")]
    assert_eq!(from_marker(5757, ZKSYS_MARKER), FrameProfile::Canonical);
    #[cfg(not(feature = "zksys-5757"))]
    assert_eq!(from_marker(5757, ZKSYS_MARKER), FrameProfile::Unsupported);
    let mut wrong = CANONICAL_MARKER;
    wrong[0] ^= 1;
    assert_eq!(from_marker(31337, wrong), FrameProfile::Unsupported);
}
