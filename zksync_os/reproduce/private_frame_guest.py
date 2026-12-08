"""Rebuild the pinned private-frame program from a clean Linux checkout."""
import argparse
import json
import os
import subprocess
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path, help="OS checkout containing zksync_os/")
    root = parser.parse_args().checkout.resolve(strict=True)
    guest = root / "zksync_os"
    rustc = subprocess.check_output(["rustc", "-vV"], cwd=guest, text=True)
    if not all(s in rustc for s in ("commit-hash: 771916f9028e7fe56d2685f2c4f698de5d7d6a45", "host: x86_64-unknown-linux-gnu")):
        raise SystemExit("Expected the pinned nightly-2026-08-09 Linux x86_64 toolchain")
    sysroot = Path(subprocess.check_output(["rustc", "--print", "sysroot"], cwd=guest, text=True).strip()).resolve()
    cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")).expanduser().resolve()

    # The qualified images embed these panic locations. Preserve the existing
    # target and link options in zksync_os/.cargo/config.toml when remapping.
    paths = {
        root: "/home/runner/work/zksync-os/zksync-os",
        cargo_home: "/home/runner/.cargo",
        sysroot: "/home/runner/.rustup/toolchains/nightly-2026-08-09-x86_64-unknown-linux-gnu",
    }
    flags = [f"--remap-path-prefix={source}={target}" for source, target in paths.items() if str(source) != target]
    config = ["--config", "build.rustflags=" + json.dumps(flags)] if flags else []
    env = os.environ.copy()
    for name in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS", "CARGO_TARGET_RISCV32IM_RISC0_ZKVM_ELF_RUSTFLAGS"):
        env.pop(name, None)
    command = [
        "cargo", "airbender", "build", "--app-name", "canonical_frame_private", "--release", "--",
        "--locked", "--features", "proving,production,multiblock-batch,dev-frame-vm", *config,
    ]
    subprocess.run(command, cwd=guest, env=env, check=True)


if __name__ == "__main__":
    main()
