# zkSYS 5757 RC1 development guest

The experimental Compact64 inputs are recorded in [zksys-5757.toml](zksys-5757.toml). Use the pinned compiler, public SDK and filesystem layout from [the reproduction recipe](private-frame.md). From a detached checkout of `guest_source`, build the guest with:

```sh
python3 zksync_os/reproduce/private_frame_guest.py --deployment 5757 "$PWD"
cd zksync_os/dist/canonical_frame_5757
sha256sum app.bin app.text app.elf
```

A direct batch on this program requires chain 5757, the committed bootloader marker, full pubdata and Syscoin PoDA. The first GenesisUpgrade initializes SystemContext slot zero with 57. The guest checks that value at the end of every block. Genesis and deployment addresses are inputs to settlement qualification. They are independent of the compiled program's identity.

Check out the worker revision in the pin file and set `FSV_DIR` to its tracked `tools/gkr_verifier/full_statement_verifiers` directory. Build the pinned CLI with AB_V33_WRAP22_BENCH=1, AB_V33_COMPACT64_BENCH=1 and AB_V33_POW32_21_BENCH=1. Generate the machine setups from the guest bytes.

```sh
cli trusted-params --bin "$GUEST/app.bin" --text "$GUEST/app.text" \
    --soundness-mode pessimistic-conjecture --target compression --backend cpu --nevm-recursion-hash --output trusted.json
sha256sum trusted.json
```

The benchmark uses the plain exit and zero optional unrolled layers. Compare the printed hash with the zero-prefix entry from `cli l1-chain-hashes --bin "$GUEST/app.bin" --text "$GUEST/app.text" --target l1 --soundness-mode pessimistic-conjecture --json`. These pins are for offline qualification only. The synthetic EELS wallets and balances under `api/tests/fixtures` belong only to wallet conformance tests.
