#!/usr/bin/env python3
"""Fail if a workspace package declares a target (lib, bin, test, bench, example) whose source file is missing.

A `[[bin]]`, `[[test]]`, `[[bench]]` or `[[example]]` entry that names no `path` and has no file makes Cargo refuse to
load the whole workspace, which stops every other developer and agent. `cargo metadata --no-deps` still succeeds in
that state and leaves the target out, so this script reads each member's manifest itself. An entry with a `path`
whose file is missing loads, and fails only when that target is built; Cargo's metadata reports it and the script
checks it too.

    check-targets.py [WORKSPACE_DIR]     # default: the repository this script lives in; works from any directory

Exit status: 0 when every target has its file, 1 when one is missing, 2 when Cargo cannot read the manifests.
Read-only: it runs `cargo metadata --no-deps --offline`.
"""
import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path

# Where Cargo looks for a target that names no path: {name} is the target's name.
DEFAULTS = {
    "bin": ["src/bin/{name}.rs", "src/bin/{name}/main.rs", "src/main.rs", "src/{name}.rs"],
    "test": ["tests/{name}.rs", "tests/{name}/main.rs"],
    "bench": ["benches/{name}.rs", "benches/{name}/main.rs"],
    "example": ["examples/{name}.rs", "examples/{name}/main.rs"],
}


def workspace_root(argv: list[str]) -> Path:
    if len(argv) > 1:
        return Path(argv[1]).resolve()
    return (Path(__file__).resolve().parent / "../../../..").resolve()


def declared_without_file(package: str, manifest: Path) -> list[str]:
    """Targets written in the manifest whose file does not exist."""
    data = tomllib.loads(manifest.read_text(encoding="utf-8"))
    crate_dir = manifest.parent
    missing = []
    lib = data.get("lib")
    if isinstance(lib, dict):
        path = lib.get("path", "src/lib.rs")
        if not (crate_dir / path).exists():
            missing.append(f"{package}: lib -> {crate_dir / path}")
    for kind, defaults in DEFAULTS.items():
        for entry in data.get(kind) or []:
            name = entry.get("name", "?")
            candidates = [entry["path"]] if "path" in entry else [d.format(name=name) for d in defaults]
            if not any((crate_dir / c).exists() for c in candidates):
                missing.append(f"{package}: {kind} `{name}` -> {crate_dir / candidates[0]}")
    return missing


def main() -> int:
    root = workspace_root(sys.argv)
    try:
        out = subprocess.run(
            ["cargo", "metadata", "--no-deps", "--offline", "--format-version", "1"],
            cwd=root, capture_output=True, text=True,
            env={**os.environ, "PATH": f"{Path.home()}/.cargo/bin:{os.environ.get('PATH', '')}"},
        )
    except OSError as e:
        print(f"cannot run cargo in {root}: {e}", file=sys.stderr)
        return 2
    if out.returncode != 0:
        print(out.stderr.strip(), file=sys.stderr)
        return 2
    missing = set()
    for pkg in json.loads(out.stdout)["packages"]:
        try:
            missing.update(declared_without_file(pkg["name"], Path(pkg["manifest_path"])))
        except (OSError, tomllib.TOMLDecodeError) as e:
            print(f'{pkg["manifest_path"]}: {e}', file=sys.stderr)
            return 2
        for target in pkg["targets"]:
            if not os.path.exists(target["src_path"]):
                kind = ",".join(target["kind"])
                kind = "lib" if kind in ("lib", "rlib", "staticlib", "cdylib", "proc-macro") else kind
                name = "" if kind == "lib" else f' `{target["name"]}`'
                missing.add(f'{pkg["name"]}: {kind}{name} -> {target["src_path"]}')
    if missing:
        print("targets declared without source files (create the file in the same change as the manifest entry):")
        for m in sorted(missing):
            print("  " + m)
        return 1
    print("all declared targets have source files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
