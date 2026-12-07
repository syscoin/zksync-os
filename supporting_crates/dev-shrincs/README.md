# Development SHRINCS claim verifier

This local copy comes from [the pinned AppliedPQC/shrincs-rs revision](https://github.com/AppliedPQC/shrincs-rs/tree/0ba917d9f0a9989d033d9fc2a31b97de9e1de35f). It carries the no_std/alloc changes and the eight zero bytes before the counter in H_grind from the corrected guest implementation, aligned with [draft 0dc3bf32](https://github.com/SHRINCS/shrincs-bip/tree/0dc3bf328c2e20527e726a8b09f76b4613740c7e). The feature only exposes the SHA-256 suite. The vendored sources are CC0.

The opt-in dev-shrincs-claim feature registers the native development hook at 0x0102. Its input is a 32-byte public-key alias, a 32-byte already-resolved message, a 48-byte raw SHRINCS public key and one raw draft signature. The key alias must equal SHA256(raw_pk). The signature verifies the supplied 32 bytes with the empty draft context. Stateful and stateless signatures follow the draft discriminator and length checks. Success returns zero bytes. A malformed claim, mismatched alias or failed signature is a typed interface error and produces a failed EVM call.

Account ownership must be established separately. The hook has no account, frame, transaction or rollover state and cannot resolve a zero-message sentinel. Its ordinary-call registration exists for development testing. EIP-8141 protocol addresses require dedicated claim-only dispatch. The local fixed price of 250,000 gas and 100,000,000 native units is a test setting. Production metering requires a worst-case guest bound. The hook calls the fixed-parameter verifier in src/fixed.rs. Its working arrays have draft-defined bounds and its verification paths perform no heap allocation. The generic implementation remains available for reference and test signing.

## Private payment block

The separate `zksync_os_api/dev-frame-payment` feature exposes
`zksync_os_api::dev_frame::block::run_development_payment_block`. A private
node passes one raw RLP transaction, its trusted block context, and flat state
and preimage readers at the parent block. This runner uses zkOS's native
transaction oracle, fee balances, nonce, storage journal, and cache flush.
An accepted block returns the payment result, flat writes, and associated
preimages. The caller must apply these atomically to the same parent snapshot.
A validation error returns no writes. The fee payer is always the signed
sender. The private API rejects contract, delegated, and reserved payment
targets. The normal V32 block entry and the public network do not dispatch
this runner. The development hook for ordinary EVM calls is a separate feature.

The supported type-6 payment carries PROOF, VERIFY, and SENDER frames. The
signed VERIFY data is the current salt and successor commitment. The native
approval extension updates the sender's nonce and installed key in the
bootloader's reserved storage. An action revert keeps the authorization and
fee effects. The published EIP executes VERIFY in a static context and
restricts its state changes to APPROVE's specified effects. This metadata
update requires a zkSYS extension for both birth and subsequent transactions.
It is outside the ordinary public mempool rules for VERIFY.

The proof needs 100 gas for its warm target entry in addition to the 250,000 verifier charge. The block runner uses a provisional 25,000 execution-gas native approval, including its warm sender entry, and
charges 97,920 state gas for its first commitment slot. Development uses a
fixed state-byte price of 1,530. A transfer creating a recipient costs
183,600 state gas. The sender prepays the signed maximum cost and receives
the balance after actual fees. The native block exposes a private payment
result and state diff. Consensus headers, EIP-7708 transfer logs and frame
receipts, multi-transaction two-dimensional block accounting, guest batch
proving of this block entry, RPC admission and a network activation remain
unimplemented.


### Reproduce the private guest

From the OS workspace, using the pinned nightly and its LLVM tools, run

```sh
python3 scripts/development/build-private-payment-guest.py /tmp/private-shrincs-payment
SHRINCS_PRIVATE_PAYMENT_GUEST=/tmp/private-shrincs-payment ZKSYNC_USE_CUDA_STUBS=1 \
  cargo +nightly-2026-02-10 test --offline --locked --release -p zksync_os_api \
  --features dev-frame-payment --test dev_payment --test dev_frame -- --nocapture
```

The binary named `private_shrincs_payment` takes exactly one raw type-6
transaction and the proof-environment IO witness. It verifies the parent
flat-tree accesses, replays the writes, and computes the child commitment.
The caller checks the eight public output words against the commitment of
the expected chain configuration, parent timestamp, block context, parent
root and next slot, transaction ID, child root and next slot, action status,
gas and fees. The tests apply the forward runner's diffs independently, then
compare the native prover-input and RV32 outputs to that expectation for an
ordinary birth, a stateless successor and an action revert. An external
verifier needs the trusted parent and the identity of this separate guest.
The simulator run does not generate a STARK or a V32 settlement proof.
