# Opt-in host SHRINCS verification experiment

This candidate is based on `2b7a82e741f85c31ea46587174d046cddf0b326c`,
the zkOS revision consumed by the private V33 server admission candidate.
It is not a new guest, verifier registration, or public-network profile.
Neither feature is enabled by default.

* `host-sha256-prefix` caches the chaining value after the public seed block,
  then directly pads short tails (and streams larger aggregations), as in the
  portable V33 guest experiment. Processor-specific scalar SHA dispatch remains
  RustCrypto's. The SHRINCS transcripts are not changed.
* `host-sha256-wots-lanes` additionally interleaves SHA-NI operations for two
  independent WOTS chains within one signature on supported x86-64 hosts.
  The public chain indices drive the refill schedule, and one leftover chain
  is finished with scalar SHA. Every original chain endpoint is independently
  recovered and aggregated in its original index order. Other machines use
  the cached scalar implementation. No cross-transaction batching, thread
  affinity, verification shortcuts, or changes to signer state are added.

Both optimized backends are compiled out of the RV32 verifier. Keep the
registered/pinned guest unchanged: this is a host-side experiment, not a
qualification that rebuilt guest binaries reproduce the current identity.

## Reproduce

```sh
cargo test --locked --release -p dev-shrincs --features host-sha256-wots-lanes
cargo test --locked --release -p dev-shrincs --features host-sha256-wots-lanes \
  --lib benchmark_31337_frame_verification -- --ignored --nocapture
cargo test --locked --release -p zksync_os_api \
  --features dev-frame-inspection,host-sha256-wots-lanes \
  --test dev_frame cross_client_hashes_and_live_admission
```

The microbenchmark extracts the public signature, digest and key from the
four checked-in private-chain payment/claim fixtures already used by
`api/tests/dev_frame.rs`. It exercises the fixed verifier only, not node
admission, proving, Pali signing, settlement, or throughput under load.
Record machine features and compare full-prefix, cached scalar, and cached
paired medians on the same host before choosing a server feature.
