#!/usr/bin/env python3
"""The dependency rule of the hopak workspace, checked on the crate graph (DESIGN.md section 12.1).

Every workspace package has a ring, 0 being the innermost. The rules, each checked on normal dependencies only
(dev-dependencies and build-dependencies are not architecture; Cargo already forbids cycles):

  1. A dependency on another hopak crate points to the same ring or to an inner one.
  2. Inside ring 0 only two edges exist: hopak-trust -> hopak-proto and hopak-policy -> hopak-proto.
  3. Rings 0 and 1 are sans-IO. They link no async runtime and no crate that opens sockets, starts threads or
     draws randomness from the operating system. Other framework crates are linked from the ring that owns them
     outwards (FRAMEWORKS), and some features have a lowest ring of their own (FEATURES).
  4. The crates built for Apple targets (APPLE) never depend on the Linux-only crates (LINUX_ONLY).
  5. Each crate in rings 0 and 1 carries a clippy.toml that forbids std's clocks, sockets, files and threads
     (SANS_IO_STD), so that clippy, and with it the gate, rejects those calls in the crate's own code. A
     crate-level clippy.toml replaces the root one, so its doc-valid-idents must repeat the root file's.

    check-layers.py [WORKSPACE_DIR]     # default: the repository this script lives in; works from any directory

Prints one line per violation. Exit status: 0 when the graph follows the rules, 1 on any violation or on a
package without a ring, 2 when Cargo cannot read the manifests. Read-only: it runs
`cargo metadata --no-deps --offline`, so it sees direct dependencies and not what they pull in.
"""
import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path

RING = {
    # 0 kernel: wire formats, signed state, policy. Pure functions of their inputs.
    "hopak-proto": 0, "hopak-trust": 0, "hopak-policy": 0,
    # 1 use cases and their ports: the sans-IO core and common admin domain module.
    "hopak-core": 1, "hopak-admin": 1,
    # 2 adapters that own a platform or a framework: netlink, the Linux host, TPM/keystore, PKI/CSR codecs, the userspace engines.
    "hopak-kernel": 2, "hopak-keystore": 2, "hopak-host": 2, "hopak-pki": 2, "hopak-engine": 2, "hopak-quinn": 2,
    # 3 composition and delivery: the coordinator, the C ABI, the simulator, the updater, the web/MCP admin servers and the binaries.
    "hopak-coord": 3, "hopak-ffi": 3, "hopak-sim": 3, "hopak-update": 3, "hopak-web": 3, "hopak-mcp": 3, "hopakd": 3, "hopak": 3,
}
NAMES = {0: "pure kernel", 1: "sans-IO core", 2: "adapter", 3: "composition/delivery"}

# Rings whose internal edges are listed one by one; in any other ring a same-ring dependency is allowed.
SAME_RING = {0: {("hopak-trust", "hopak-proto"), ("hopak-policy", "hopak-proto")}}

# Lowest ring allowed to link each crate directly.
FRAMEWORKS = {
    # Runtimes, sockets, threads and operating-system randomness: nothing sans-IO links them.
    "tokio": 2, "tokio-util": 2, "tokio-stream": 2, "async-std": 2, "smol": 2, "mio": 2, "socket2": 2, "rayon": 2,
    "getrandom": 2, "rand": 2,
    # Platform and framework crates owned by an adapter.
    "netlink-packet-wireguard": 2, "nl-wireguard": 2, "rtnetlink": 2, "gotatun": 2, "smoltcp": 2, "tun-rs": 2,
    "portmapper": 2, "quinn": 2, "quinn-proto": 2, "rustls": 2, "rustls-pki-types": 2, "rustls-webpki": 2,
    "tokio-rustls": 2, "tss-esapi": 2, "bytes": 2,
    # The coordinator's store and the web admin server stack.
    "rusqlite": 3, "axum": 3, "hyper": 3, "hyper-util": 3, "tower": 3,
}
# (crate, feature) -> lowest ring allowed to enable it; None = never.
FEATURES = {
    ("tokio", "full"): None,
    # A multi-thread runtime is built by a composition root, never by a library that is handed a runtime.
    ("tokio", "rt-multi-thread"): 3,
    # rand_core is traits only until one of these lets it reach the operating system.
    ("rand_core", "os_rng"): 2, ("rand_core", "getrandom"): 2,
}
# The engines, common admin module, and C ABI are built for Apple targets, where netlink crates do not build.
APPLE = {"hopak-admin", "hopak-engine", "hopak-ffi", "hopak-pki", "hopak-quinn"}
LINUX_ONLY = {"hopak-kernel", "hopak-host", "netlink-packet-wireguard", "nl-wireguard", "rtnetlink", "tss-esapi"}

# Rings whose crates are sans-IO, and what each one's clippy.toml must forbid: std is no dependency, so the
# graph cannot show these calls. Key: the clippy.toml list that holds the paths.
SANS_IO_RINGS = {0, 1}
SANS_IO_STD = {
    "disallowed-methods": {
        "std::time::Instant::now", "std::time::Instant::elapsed",
        "std::time::SystemTime::now", "std::time::SystemTime::elapsed",
        "std::thread::spawn", "std::thread::scope", "std::thread::sleep",
        "std::fs::read", "std::fs::read_to_string", "std::fs::write",
    },
    "disallowed-types": {
        "std::net::UdpSocket", "std::net::TcpStream", "std::net::TcpListener",
        "std::os::unix::net::UnixStream", "std::os::unix::net::UnixDatagram", "std::os::unix::net::UnixListener",
        "std::fs::File", "std::fs::OpenOptions", "std::thread::Builder",
    },
}


def workspace_root(argv: list[str]) -> Path:
    if len(argv) > 1:
        return Path(argv[1]).resolve()
    return (Path(__file__).resolve().parent / "../../../..").resolve()


def allowed_from(lowest: int) -> str:
    outward = " outward" if lowest < max(RING.values()) else " only"
    return f"ring {lowest} ({NAMES[lowest]}){outward}"


def violations(name: str, ring: int, dep: dict) -> list[str]:
    dname = dep["name"]
    opt = " (optional)" if dep.get("optional") else ""
    found = []
    target = RING.get(dname)
    if target is not None:
        if target > ring:
            found.append(f"{name} [ring {ring}] -> {dname} [ring {target}]{opt}: points outward")
        elif target == ring and ring in SAME_RING and (name, dname) not in SAME_RING[ring]:
            found.append(f"{name} -> {dname}{opt}: not an allowed edge inside ring {ring} ({NAMES[ring]})")
    lowest = FRAMEWORKS.get(dname)
    if lowest is not None and lowest > ring:
        found.append(f"{name} [ring {ring}] links {dname}{opt}: allowed from {allowed_from(lowest)}")
    for feat in dep.get("features") or []:
        if (dname, feat) in FEATURES:
            lowest = FEATURES[(dname, feat)]
            if lowest is None:
                found.append(f"{name}: {dname} feature `{feat}` is never allowed")
            elif lowest > ring:
                found.append(
                    f"{name} [ring {ring}] enables {dname} feature `{feat}`: allowed from {allowed_from(lowest)}"
                )
    if name in APPLE and dname in LINUX_ONLY:
        found.append(f"{name} -> {dname}{opt}: {name} is built for Apple targets and {dname} is Linux-only")
    return found


def clippy_conf(path: Path):
    """The parsed clippy.toml at `path`: None when there is no file, an error text when it does not parse."""
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, tomllib.TOMLDecodeError) as e:
        return str(e)


def sans_io_violations(name: str, ring: int, crate_dir: Path, root: Path) -> list[str]:
    conf = clippy_conf(crate_dir / "clippy.toml")
    if conf is None:
        return [f"{name} [ring {ring}] is sans-IO and has no clippy.toml: copy the one another sans-IO crate has"]
    if isinstance(conf, str):
        return [f"{name}: clippy.toml cannot be read: {conf}"]
    found = []
    for key, required in SANS_IO_STD.items():
        entries = conf.get(key) or []
        listed = {e.get("path") if isinstance(e, dict) else e for e in entries}
        missing = sorted(required - listed)
        if missing:
            found.append(f"{name}: clippy.toml `{key}` lacks {', '.join(missing)}: a sans-IO crate forbids them")
    root_conf = clippy_conf(root / "clippy.toml")
    root_idents = root_conf.get("doc-valid-idents") if isinstance(root_conf, dict) else None
    if conf.get("doc-valid-idents") != root_idents:
        found.append(
            f"{name}: clippy.toml `doc-valid-idents` differs from the root clippy.toml, which it replaces for "
            "this crate: make the two lists equal"
        )
    return found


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
    packages = sorted(json.loads(out.stdout)["packages"], key=lambda p: p["name"])
    found = []
    for pkg in packages:
        name = pkg["name"]
        ring = RING.get(name)
        if ring is None:
            found.append(f"{name}: no ring assigned; add it to RING in {Path(__file__).name}")
            continue
        for dep in pkg["dependencies"]:
            if dep["kind"] is None:  # normal dependencies only
                found += violations(name, ring, dep)
        if ring in SANS_IO_RINGS:
            found += sans_io_violations(name, ring, Path(pkg["manifest_path"]).parent, root)
    for line in found:
        print(f"VIOLATION  {line}")
    if found:
        print(f"\n{len(found)} layering violation(s). For a dependency: move the shared type inward, or invert the")
        print("edge with a trait owned by the inner crate; do not add the outer crate as a dependency.")
        return 1
    print(f"layers ok ({len(packages)} package(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
