"""Build the pinned private-frame guest inside a clean release environment."""
import argparse
import os
import subprocess
import tomllib
from pathlib import Path


RELEASE_ROOT = Path("/home/runner/work/zksync-os/zksync-os")
RELEASE_CARGO = Path("/home/runner/.cargo")
RELEASE_SYSROOT = Path("/home/runner/.rustup/toolchains/nightly-2026-08-09-x86_64-unknown-linux-gnu")
COMPILER = "771916f9028e7fe56d2685f2c4f698de5d7d6a45"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path, help="OS checkout at its release mount point")
    parser.add_argument("--deployment", choices=("private", "5757"), default="private")
    args = parser.parse_args()
    root = args.checkout.resolve(strict=True)
    guest = root / "zksync_os"

    rustc = subprocess.check_output(["rustc", "-vV"], cwd=guest, text=True).splitlines()
    if f"commit-hash: {COMPILER}" not in rustc or "host: x86_64-unknown-linux-gnu" not in rustc:
        raise SystemExit("Use the pinned nightly-2026-08-09 Linux x86_64 toolchain")
    sysroot = Path(subprocess.check_output(["rustc", "--print", "sysroot"], cwd=guest, text=True).strip()).resolve()
    cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")).expanduser().resolve()

    # Compiler and linker output differ across checkout paths even when rustc
    # remaps panic strings. Use the published filesystem layout without adding
    # flags that change Cargo's crate fingerprints.
    for name, actual, expected in (("checkout", root, RELEASE_ROOT), ("Cargo home", cargo_home, RELEASE_CARGO), ("sysroot", sysroot, RELEASE_SYSROOT)):
        if actual != expected:
            raise SystemExit(f"{name} must resolve to {expected}, found {actual}")

    packages = subprocess.check_output(["cargo", "install", "--list"], cwd=guest, text=True).splitlines()
    with (guest / "Cargo.toml").open("rb") as manifest:
        sdk = tomllib.load(manifest)["dependencies"]["airbender"]
    with (guest / "Cargo.lock").open("rb") as lock:
        packages_in_lock = tomllib.load(lock)["package"]
    source = f"git+{sdk['git']}?rev={sdk['rev']}#{sdk['rev']}"
    [version] = [p["version"] for p in packages_in_lock if p["name"] == "airbender-sdk" and p.get("source") == source]
    required = (
        "cargo-binutils v0.4.0:",
        f"cargo-airbender v{version} ({sdk['git']}?rev={sdk['rev']}#{sdk['rev'][:8]}):",
    )
    for package in required:
        if package not in packages:
            raise SystemExit(f"Missing qualified build tool: {package}")

    env = os.environ.copy()
    for option in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS", "CARGO_TARGET_RISCV32IM_RISC0_ZKVM_ELF_RUSTFLAGS", "CARGO_TARGET_DIR"):
        env.pop(option, None)
    env.update({"CARGO_INCREMENTAL": "0", "CARGO_PROFILE_RELEASE_DEBUG": "false", "ZKSYNC_USE_CUDA_STUBS": "true"})
    # SYSCOIN: Keep a distinct artifact name and feature set for each settlement domain.
    app, feature = {
        "private": ("canonical_frame_private", "dev-frame-vm"),
        "5757": ("canonical_frame_5757", "zksys-5757"),
    }[args.deployment]
    subprocess.run([
        "cargo", "airbender", "build", "--app-name", app, "--release", "--",
        "--locked", "--features", "proving,production,multiblock-batch," + feature,
    ], cwd=guest, env=env, check=True)


if __name__ == "__main__":
    main()
