# Private frame guest reproduction

The funded guest and the cached SHA-256 guest are separate RISC-V programs. Each has its own executable hash and verification parameters. Compare rebuilt `app.bin` and `app.text` to the selected hosted image before using either for qualification.

Use the Linux x86_64 toolchain in `rust-toolchain.toml` with `rust-src` and `llvm-tools-preview`, cargo-binutils 0.4.0, and the public cargo-airbender revision `aedd616f8dd49d448099271c284e9df21d489e49`. The guest target is `riscv32im-risc0-zkvm-elf`; its own locked dependency graph is in `zksync_os/Cargo.lock`. The hosted reference used rustc `771916f9028e7fe56d2685f2c4f698de5d7d6a45` and LLVM 23.1.0.

Run this script from the checkout containing the recipe and supply a clean checkout of the selected source.

```bash
python3 zksync_os/reproduce/private_frame_guest.py /absolute/path/to/source
cd /absolute/path/to/source/zksync_os/dist/canonical_frame_private
sha256sum app.bin app.text app.elf
```

| Source | Published app.bin SHA-256 | Published app.text SHA-256 |
| --- | --- | --- |
| Funded `2b7a82e7` | `cbae84f5e989a000f9c8bd0242a1aae0c3b490f0b3e0fe7d9e1a5ef29fb18a52` | `7400463a25714a45f8803b96afd9a2777a04f487e2ee28cfc89ff55dd4898ff6` |
| Cached `e98c93ae` | `0a566c439562d8c8f9d0651e663fb79c3c9c06a37a827fb5a47420c2641d8dfe` | `9804da977ad925dc07eb98e798874d139702e54b1d3b0b8a0a9ef793fb00c322` |

Compiler panic messages embed checkout, Cargo registry and git dependency, and Rust toolchain source paths in the executable. The recipe remaps them to the paths used by the published images. It preserves the guest’s target-specific compiler and linker options. Cargo registry identity, repository source identity, compiler version and target must still match. The generated manifest records the Git revision and checkout state separately. A workflow merge commit with the same Git tree can therefore have a different manifest hash.

The original guest artifacts contain executable, text, ELF, manifest and `SHA256SUMS`. [Funded image](https://github.com/syscoin/zksync-os/actions/runs/47965119966) · [Cached image](https://github.com/syscoin/zksync-os/actions/runs/47967932555)
