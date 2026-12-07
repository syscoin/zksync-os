#!/usr/bin/env python3
"""Compiler wrapper for a reproducible development RV32 guest."""
from hashlib import sha256
import json
from pathlib import Path
import os
import sys

compiler, *args = sys.argv[1:]
sources = json.loads(os.environ["SHRINCS_SOURCE_PATHS"])
destinations = ["/src/os", "/src/cargo", "/src/rust", "/build"]
flags = [f"--remap-path-prefix={src}={dst}" for src, dst in zip(sources, destinations)]
# Cargo's default crate disambiguators vary with checkout paths and build
# host, including for alloc and registry crates. Stabilize only guest targets.
# The pinned guest lock uniquely identifies every external crate by name and version.
manifest = Path(os.environ.get("CARGO_MANIFEST_DIR", "/"))
if "--crate-name" in args and "--target" in args and os.environ.get("CARGO_PKG_NAME"):
    location = (manifest.relative_to(sources[0]).as_posix() if manifest.is_relative_to(sources[0])
                else os.environ["CARGO_PKG_NAME"])
    identity = [location, os.environ["CARGO_PKG_VERSION"]]
    for option in ("--crate-name", "--crate-type", "--target", "--cfg"):
        identity.extend(sorted(args[i + 1] for i, arg in enumerate(args) if arg == option))
    digest = sha256(json.dumps(identity).encode()).hexdigest()[:16]
    args = [f"metadata={digest}" if arg.startswith("metadata=") else arg for arg in args]
os.execv(compiler, [compiler, *args, *flags])
