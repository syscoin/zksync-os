"""Build the separate, development-only RV32 executable into a runner directory."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess

from guest_source import guest_source

repo = Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("destination", type=Path)
mode = parser.add_mutually_exclusive_group()
mode.add_argument("--ordinary-block", action="store_true", help="build the marked-chain ordinary local type-6 block guest")
mode.add_argument("--direct-hook", action="store_true", help="build the direct EVM claim test guest")
parser.add_argument("--production-output", action="store_true",
                    help="build the ordinary-block guest with production multiblock output")
args = parser.parse_args()
if args.production_output and not args.ordinary_block:
    parser.error("--production-output requires --ordinary-block")
destination = args.destination.resolve()
target = Path(os.environ.get("CARGO_TARGET_DIR", destination / "target")).resolve()
toolchain = "+nightly-2026-02-10"
triple = "riscv32im-risc0-zkvm-elf"
program, feature = (("zksync_os", "dev-frame-block") if args.ordinary_block else
                    ("zksync_os", "dev-shrincs-claim") if args.direct_hook
                    else ("private_shrincs_payment", "dev-frame-payment"))


build_features = ",".join(("proving", "production,multiblock-batch" if args.production_output else "for_tests", feature))


def output(args):
    return subprocess.check_output(args, cwd=repo, text=True).strip()


sysroot = Path(output(["rustc", toolchain, "--print", "sysroot"])).resolve()
cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")).resolve()
# Keep path-specific arguments out of Cargo's crate disambiguators. Cargo
# hashes RUSTFLAGS when deriving local crate identities, before rustc remaps
# paths. Inject just the remapping options at the compiler boundary instead.
# The manifest schema includes a base revision for staged development overlays.
# Capture it before compilation, then report whether its tree is the actual input.
branch = output(["git", "branch", "--show-current"])
revision = output(["git", "rev-parse", "HEAD"])
with guest_source(repo) as (tree, snapshot):
    wrapper = snapshot / "scripts/development/remap-guest-rustc.py"
    # Cargo does not invalidate artifacts when a RUSTC_WRAPPER changes in place.
    # Separate these outputs from ordinary (unmapped) builds and older wrappers.
    recipe = sha256(wrapper.read_bytes() + (snapshot / "scripts/development/build-private-payment-guest.py").read_bytes()).hexdigest()[:16]
    target = target / f"private-guest-{recipe}-{tree}"
    env = {**os.environ, "CARGO_TARGET_DIR": str(target), "RUSTC_WRAPPER": str(wrapper),
           "SHRINCS_SOURCE_PATHS": json.dumps([str(snapshot), str(cargo_home), str(sysroot), str(target)])}
    subprocess.run(
        ["cargo", toolchain, "build", "--release", "--locked", "--offline", "--features",
         build_features, "--bin", program],
        cwd=snapshot / "zksync_os", env=env, check=True,
    )
destination.mkdir(parents=True, exist_ok=True)
elf = destination / "app.elf"
shutil.copyfile(target / triple / "release" / program, elf)
host = next(line.split(": ", 1)[1] for line in output(["rustc", toolchain, "-vV"]).splitlines()
            if line.startswith("host: "))
objcopy = sysroot / "lib" / "rustlib" / host / "bin" / "llvm-objcopy"
for name, flags in [("bin", []), ("text", ["--only-section=.text"])]:
    subprocess.run([objcopy, "-O", "binary", *flags, elf, destination / ("app." + name)], check=True)
manifest = [f'package = "{program}"', 'manifest = "v1"', 'codec = "v0"', f'target = "{triple}"']
for kind in ["bin", "elf", "text"]:
    name = f"app.{kind}"
    digest = sha256((destination / name).read_bytes()).hexdigest()
    manifest.extend([f"[{kind}]", f'path = "{name}"', f'sha256 = "{digest}"'])
dirty = tree != output(["git", "rev-parse", revision + "^{tree}"])
manifest.extend(["[build]", 'profile = "release"', "git_branch = " + json.dumps(branch),
                 f'git_commit = "{revision}"', f'source_tree = "{tree}"', f'is_dirty = {str(dirty).lower()}'])
(destination / "manifest.toml").write_text("\n".join(manifest) + "\n")
