# zkSYS 5757 native settlement rehearsal

Use [zksys-5757.toml](zksys-5757.toml) for the guest and Airbender revisions.
The chain ID is 5757. The guest checks the bootloader marker, full pubdata,
Syscoin PoDA and SystemContext settlement chain 57. The prepaid Frame profile
requires the existing gas tank address and runtime. Genesis, adapter and payout
qualification are separate checks.

## Reproduce the guest

Use a fresh Linux x86-64 environment with Python 3.11+, Git, Clang and Rustup.
Rust embeds source paths, so the release paths must be physical directories.
Use a detached checkout of `guest_source` at the path below. The toolchain file pins the
nightly, Rust sources and LLVM tools. The helper also checks the compiler,
SDK and install locations.

```sh
cd /home/runner/work/zksync-os/zksync-os
export CARGO_HOME=/home/runner/.cargo RUSTUP_HOME=/home/runner/.rustup
export PATH="$CARGO_HOME/bin:$PATH"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_DEBUG=false ZKSYNC_USE_CUDA_STUBS=true
sdk=$(python3 -c 'import tomllib; print(tomllib.load(open("zksync_os/Cargo.toml","rb"))["dependencies"]["airbender"]["rev"])')
cargo install cargo-binutils --version 0.4.0 --locked
cargo install cargo-airbender --git https://github.com/syscoin/airbender-platform --rev "$sdk" --locked --no-default-features
python3 zksync_os/reproduce/private_frame_guest.py --deployment 5757 "$PWD"
export GUEST="$PWD/zksync_os/dist/canonical_frame_5757"
(cd "$GUEST" && sha256sum app.bin app.text app.elf)
export ZKSYS_5757_GUEST="$GUEST" ZKOS_CANONICAL_FRAME_GUEST="$GUEST"
cargo test --release --locked -p zksync_os_api --features zksys-5757 \
    --test zksys_mainnet_profile --test canonical_frame_blocks -- --test-threads=1
```

Match all three artifact hashes. CI also compares the manifest from two builds
of the same commit. The manifest records checkout provenance, so its digest
can change when only the documentation changes.

## Recompute the native parameters

In a clean syscoin/zksync-airbender checkout at `worker.revision`, keep
`GUEST` set to the absolute directory above. Use the checked-in verifiers.

```sh
export FSV_DIR="$PWD/tools/gkr_verifier/full_statement_verifiers" RUST_MIN_STACK=134217728
git rev-parse HEAD:tools/gkr_verifier/full_statement_verifiers
cargo build --locked --profile release-thin -p cli
cli=target/release-thin/cli
"$cli" trusted-params --bin "$GUEST/app.bin" --text "$GUEST/app.text" \
    --target recursion-unified --backend cpu --soundness-mode ethproofs-soundcalc \
    --nevm-recursion-hash --output trusted.json
sha256sum trusted.json
```

Compare the verifier tree, printed recursion identity and trusted file digest
with the worker pins. Native Ext6 NC1 includes one unrolled pass and stops
at a unified machine and delegation pair. Any change in executable bytes
requires fresh parameters, proof and settlement qualification.
