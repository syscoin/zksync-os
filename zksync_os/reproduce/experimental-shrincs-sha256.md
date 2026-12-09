# Experimental native SHRINCS SHA-256 rounds

These are opt-in 5757 guest candidates, not release profiles. Both features
are off by default:

- `experimental-shrincs-sha256-block-compression`: save the raw seed midstate
  and use one directly padded SHA-256 block for common suffixes, with
  RustCrypto `compress256` as the compressor.
- `experimental-shrincs-sha256-round-delegation`: identical midstate, block
  construction, and padding; replaces only the compressor with guest CSR
  rounds. Do not enable against the pinned stock Airbender worker.

Build candidates separately for apples-to-apples measurements. If both
features are selected, the delegated compressor takes precedence. Do not
replace any registered artifact or verifier with either candidate.

Only the fixed native SHRINCS tweakable-hash seed state and its suffixes use
the optional backend. SHA-256 public-key binding, SHRINCS message transcripts,
EVM SHA-256 and host RustCrypto behavior are unchanged. The
`0x7d0` round ABI is x10 (32-byte-aligned writable eight-word working state),
x11 (4-byte-aligned read-only expanded word), and x12 (numeric round
constant). The stricter state alignment is specific to this V33 candidate. The
message schedule, feed-forward addition, and FIPS 180-4 padding are computed
in the guest. The imported backend comes from Syscoin zkOS
`44cf35dbfa308096dbd8ec17bd16e41aa3fcba2f` and remains MIT OR Apache-2.0
under the repository license texts.

V33's existing KeccakSpecial5 keeps `0x7cb`. The stock worker does not admit
`0x7d0`. Do not run this feature or reuse older experimental guest binaries
until a matching SHA-enabled worker and verifier are built and qualified.

Host differential entry points:

```sh
cargo test --locked -p dev-shrincs --features sha256-block-compression --release
cargo test --locked -p dev-shrincs --features sha256-round-delegation --release
```

Both check raw midstate against full SHA-256 including the packed
`10 + 32 + 8 + 2` grinding tail, padding boundaries and each native signature
mode. The delegation suite uses a portable emulation of the delegated round
transition; it does not exercise the RISC-V CSR or prover constraints.

Promotion requires a separately reviewed V33 SHA round circuit and worker,
exact feature-enabled guest artifact identity and matching verifier setup,
and matched ordinary/guest statement and gas/resource equivalence on
both SHRINCS signature paths. Measure raw cycles, delegation count, and
CPU/CUDA prover wall time on the same witness bytes before selecting it.
