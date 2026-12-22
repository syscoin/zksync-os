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

## Replay the 5757 wallet fixtures

The v1 account fixture comes from [Server run 51167317567](https://github.com/syscoin/zksync-os-server/actions/runs/51167317567)
at Server `282bd202` and Pali `07d51234`. The file
`eels-pali-5757-server-v1.json` is the unmodified `5757-node-fixture.json`
from [artifact 17594175379](https://github.com/syscoin/zksync-os-server/actions/runs/51167317567/artifacts/17594175379).
Its first signed transaction matches the registered Server payment. The four
blocks use 448,290, 406,826, 406,832 and 418,857 header gas. This reference
export gives each PROOF frame a 250,100 gas limit.

Two separate Pali `07d51234` pairs use the factory and account implementation
from the same Server allocation. Each line is a raw signed type-6 transaction
for offline tests only. The signatures are 548 bytes. The first payment deploys
the account with a 10,100 gas proof limit. The second uses 30,100 on the
deployed account without an approval key. Both pairs use a base fee of 1,000.

`pali-5757-ordinary-v1.hex` uses the [Guardian payment limits](https://github.com/syscoin/pali-wallet/blob/07d51234c16e7a579540f88d3a2209d16563c3f4/source/wallet/guardianSession.mjs)
with a deterministic test signer and no tank. The sender starts with 2.000807 SYS.
The test checks that the recipient gets 12,345 plus 321 wei, the sender pays
those amounts and the actual fees, the nonce reaches 3 and the owner rotates.

The prepaid sender starts with prepaid credit and no native balance.
The two lines in `pali-5757-prepaid-v1.hex` contain the signed raw transactions
from the [Pali tank payment test](https://github.com/syscoin/pali-wallet/blob/07d51234c16e7a579540f88d3a2209d16563c3f4/scripts/shrincs-dev/eip8141-tank-payment.test.mjs#L166-L200).
The test checks the tank debit, tip and refund using a test contract that adds
the transfer amounts. It also checks that an incorrect tank runtime prevents
payment.

```sh
echo '2a0da0d50310c037950126491bb68cc523fb745d63b2ec04bf8e7cf106c056c8  api/tests/fixtures/eels-pali-5757-server.json' | sha256sum --check
echo '20fe22514236d9f9e715dac5543c13f3b2e96a2b0a5776f2d2e539dd41275774  api/tests/fixtures/eels-pali-5757-server-v1.json' | sha256sum --check
echo '20e3cd3ff4e6d07dcde0736ad9b488dddcff9b2eacf2c8365b58a7912ee588c4  api/tests/fixtures/pali-5757-prepaid-v1.hex' | sha256sum --check
echo '0ae20107acdae386e7aa86315b94167e1ac4af6d11ddfe294a89725ed0a47fa8  api/tests/fixtures/pali-5757-ordinary-v1.hex' | sha256sum --check
```

To export a batch, set its variable below to a distinct existing directory
before running the tests with `ZKSYS_5757_GUEST`. Each export contains the
prover input `words.le32` and a 32-byte `public-input.bin`. CI checks the SHA-256
of that file after comparing the host and guest statements.

| Batch | Output directory variable | Public input (hex) |
| --- | --- | --- |
| Server v1 | `ZKSYS_SERVER_WALLET_V1_WITNESS_DIRECTORY` | `f3849b5e828c75c82c66e6478a4f98c3f8ba51decb1169bddb69c7cd01fa5dcb` |
| Ordinary SYS | `ZKSYS_ORDINARY_V1_WITNESS_DIRECTORY` | `cd9c273a7a81795a0c0f40543bc6b22ddf4dc33802af6a6ff36ea346f95abb93` |
| Prepaid zkSYS | `ZKSYS_PREPAID_V1_WITNESS_DIRECTORY` | `05b532a527fedbc8fb90aef4e3be190fca9881a33cf1ae1f90fcc70b4c167fb7` |

For the historical account, `ZKSYS_SERVER_WALLET_WITNESS_DIRECTORY` still
exports the batch from [Server run 50598159261](https://github.com/syscoin/zksync-os-server/actions/runs/50598159261)
(Server `6b98e408`, Pali `38922dc8`). Its four spends use 448,290, 406,785,
406,791 and 418,816 header gas. Its public input is
`cb0bbb8bf0328969db1eaa9ee9ca645aefc82a1f03347bfb615e7c90f6f25d3f`.
`ZKSYS_TEST_WITNESS_DIRECTORY` still selects the original
vector. Guest replay checks execution. Native proof generation and finalized
settlement require separate evidence.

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
