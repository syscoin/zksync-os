# zkSYS 5757 release guest candidate

The release inputs are recorded in [zksys-5757.toml](zksys-5757.toml). Use the pinned compiler, public SDK and filesystem layout from [the reproduction recipe](private-frame.md). From a detached checkout of `guest_source`, build the guest with:

```sh
python3 zksync_os/reproduce/private_frame_guest.py --deployment 5757 "$PWD"
cd zksync_os/dist/canonical_frame_5757
sha256sum app.bin app.text app.elf
```

A direct batch on this program requires chain 5757, the committed bootloader marker, full pubdata and Syscoin PoDA. The first GenesisUpgrade initializes SystemContext slot zero with 57. The guest checks that value at the end of every block. Genesis and deployment addresses are inputs to settlement qualification. They are independent of the compiled program's identity.

Check out the worker revision in the pin file and set `FSV_DIR` to its tracked `tools/gkr_verifier/full_statement_verifiers` directory. Use the published worker CLI to generate the pinned machine setups from the guest bytes:

```sh
cli trusted-params --bin "$GUEST/app.bin" --text "$GUEST/app.text" \
    --soundness-mode pessimistic-conjecture --target l1 --output trusted.json
sha256sum trusted.json
```

The production candidate uses zero optional unrolled-prefix layers and the pinned worker's pessimistic L1 schedule. The worker test `l1_tests::derive_pessimistic_l1_hash_without_unrolled_prefix` derives the recorded recursion identity using `SYSCOIN_GUEST_BIN`, `SYSCOIN_GUEST_TEXT` and `FSV_DIR`. The settlement contract must bind that identity and the complete batch statement. The synthetic EELS wallets and balances under `api/tests/fixtures` belong only to wallet conformance tests.
