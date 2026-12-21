"""Private TLS lab snapshots. Transforms are applied only to the fresh copy."""

import difflib
import hashlib
import json
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parents[2]
LAB = Path("tools/tls_bundle_lab")
BUNDLE = Path("crates/l2tunnel-runtime/src/bundle")


def replace(src, old, new):
    if src.count(old) != 1:
        raise ValueError(f"expected a unique source anchor: {old!r}")
    return src.replace(old, new)


def generate(destination, transforms, patch_name):
    """Copy the private build inputs and print the exact generated file hashes."""
    destination = Path(destination).resolve()
    if ROOT / "work" not in destination.parents:
        raise ValueError("create a fresh private directory under work/")
    patch_name = Path(patch_name)
    if len(patch_name.parts) != 1 or patch_name.name == "..":
        raise ValueError("patch name must be one file in the snapshot root")
    transforms = {Path(path): fn for path, fn in transforms.items()}
    for path in transforms:
        if (
            path.is_absolute()
            or ".." in path.parts
            or not (ROOT / path).resolve().is_relative_to(ROOT)
        ):
            raise ValueError("transform paths must be relative to the project root")
    sources = {p: (ROOT / p).read_text() for p in transforms}
    generated = {p: transform(sources[p]) for p, transform in transforms.items()}
    destination.mkdir(mode=0o700, exist_ok=False)
    for name in ("apps", "crates", "third_party", str(LAB)):
        shutil.copytree(
            ROOT / name,
            destination / name,
            ignore=shutil.ignore_patterns("target", "__pycache__", ".ruff_cache"),
        )
    for name in (
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        "rustfmt.toml",
        ".cargo/config.toml",
        "tools/benchmark_setup.py",
        "tools/benchmark_stream.py",
        "tools/common_lab_credentials.py",
        "tools/common_native_netem_seed.py",
        "clients/android/app/src/main/res/raw/default_common_plan.json",
    ):
        output = destination / name
        output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / name, output)
    patch = []
    for path, code in generated.items():
        dest = destination / path
        if dest.read_text() != sources[path]:
            raise ValueError(f"source changed while copying {path}")
        dest.write_text(code)
        patch.extend(
            difflib.unified_diff(
                sources[path].splitlines(True),
                code.splitlines(True),
                fromfile=f"a/{path}",
                tofile=f"b/{path}",
            )
        )
    with (destination / patch_name).open("x") as output:
        output.write("".join(patch))
    hashes = {
        str(path): hashlib.sha256(code.encode()).hexdigest()
        for path, code in generated.items()
    }
    print(json.dumps(dict(test_only=True, root=str(destination), sha256=hashes)))
