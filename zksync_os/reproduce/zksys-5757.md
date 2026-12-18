# zkSYS 5757 development qualification

Use [zksys-5757.toml](zksys-5757.toml) for the guest and Airbender revisions.
The chain ID is 5757. The guest checks the bootloader marker, full pubdata,
Syscoin PoDA and SystemContext settlement chain 57. The prepaid Frame profile
requires the existing gas tank address and runtime. Genesis, adapter and payout
qualification are separate checks.

## Reproduce the guest

Use a fresh Linux x86-64 environment with Python 3.11+, Git, Clang and Rustup.
Rust embeds source paths, so the release paths must be physical directories.
Start from a clean checkout of this candidate at the path below. Build at
`guest_source` and return to the candidate before replay so the worker checks
use the paired pins. The helper checks the compiler, SDK and install locations.

```sh
set -eu
cd /home/runner/work/zksync-os/zksync-os
candidate=$(git rev-parse HEAD)
guest_source=$(python3 -c 'import tomllib; print(tomllib.load(open("zksync_os/reproduce/zksys-5757.toml","rb"))["guest_source"])')
git switch --detach "$guest_source"
export CARGO_HOME=/home/runner/.cargo RUSTUP_HOME=/home/runner/.rustup
export PATH="$CARGO_HOME/bin:$PATH"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_DEBUG=false ZKSYNC_USE_CUDA_STUBS=true
sdk=$(python3 -c 'import tomllib; print(tomllib.load(open("zksync_os/Cargo.toml","rb"))["dependencies"]["airbender"]["rev"])')
cargo install cargo-binutils --version 0.4.0 --locked
cargo install cargo-airbender --git https://github.com/syscoin/airbender-platform --rev "$sdk" --locked --no-default-features
python3 zksync_os/reproduce/private_frame_guest.py --deployment 5757 "$PWD"
export GUEST="$PWD/zksync_os/dist/canonical_frame_5757"
(cd "$GUEST" && sha256sum app.bin app.text app.elf)
git switch --detach "$candidate"
export ZKSYS_5757_GUEST="$GUEST" ZKOS_CANONICAL_FRAME_GUEST="$GUEST"
cargo test --release --locked -p zksync_os_api --features zksys-5757 \
    --test zksys_mainnet_profile --test canonical_frame_blocks -- --test-threads=1
```

Match all three artifact hashes. CI also compares the manifest from two builds
of the same commit. The manifest records checkout provenance, so its digest
can change when only the documentation changes.

## Recompute the native parameters

In a clean syscoin/zksync-airbender checkout at `worker.revision`, keep
`GUEST` set to the absolute directory above. This candidate pairs the guest
with the 4,095-component, ten-program verifier. The same guest with a
different verifier can produce a different recursion identity.

```sh
set -eu
worker_pin() {
    python3 -c 'import sys,tomllib; print(tomllib.load(open(sys.argv[1],"rb"))["worker"][sys.argv[2]])' \
        "$GUEST/../../reproduce/zksys-5757.toml" "$1"
}
test "$(git rev-parse HEAD)" = "$(worker_pin revision)"
fsv=tools/gkr_verifier/full_statement_verifiers
test "$(git rev-parse "HEAD:$fsv")" = "$(worker_pin full_statement_verifiers_git_tree)"
export FSV_DIR="$PWD/$fsv" RUST_MIN_STACK=134217728
cargo build --locked --profile release-thin -p cli --features embedded_fsv
cli=target/release-thin/cli
"$cli" trusted-params --bin "$GUEST/app.bin" --text "$GUEST/app.text" \
    --target recursion-unified --backend cpu --soundness-mode ethproofs-soundcalc \
    --nevm-recursion-hash --output trusted.json
printf '%s  trusted.json\n' "$(worker_pin trusted_params_sha256)" | sha256sum --check -
"$cli" check-native-profile --trusted-params trusted.json --backend cpu \
    --expected-recursion "$(worker_pin recursion_hash)"
```

Native Ext6 NC1 uses one unrolled pass and ends at a unified machine and
delegation pair. Use the same worker revision and trusted file for NC4 export.
Changing the guest or verifier requires fresh parameters, proof and settlement
qualification.
