#!/usr/bin/env python3
"""Instant check of newly written Rust against the wgmesh lint wall and conventions.

Two modes:
  * Claude Code PostToolUse hook (JSON on stdin, for Edit, Write and MultiEdit): checks only the text the edit
    introduced, prints the findings to stderr and exits 2 so the agent sees them at once. The edit has already
    happened.
  * CLI: `lint-edit.py FILE...` checks whole files and prints the findings; exit 1 if any is at error level.

It is a fast grep with a rough brace tracker, not a compiler: `gate.sh` (clippy -D warnings) stays the authority.
An error is something the gate rejects. A note is a project convention: the sans-IO rule (clippy also rejects
its std calls, through the clippy.toml of each inner crate), the secret and newtype rules, the error conventions,
and the Tokio hazards that panic, and so abort in release, where no lint can see them.
"""
import json
import re
import sys
from pathlib import Path

ERR, NOTE = "error", "note"

ROOT = (Path(__file__).resolve().parent / "../../../..").resolve()
# Crates that never open a socket, read a clock, start a thread or task, or draw randomness.
SANS_IO = {"wgmesh-proto", "wgmesh-trust", "wgmesh-policy", "wgmesh-core"}
# The only crates that may hold unsafe code: the C ABI, and the two Linux adapters where a system call needs it.
UNSAFE_OK = {"wgmesh-ffi", "wgmesh-host", "wgmesh-kernel"}
PACKAGE = re.compile(r"/(crates|bin)/([a-z0-9][a-z0-9_-]*)/(?=src/|tests/|benches/|examples/|fuzz/|build\.rs$)")
# Files Cargo compiles as a crate of their own. `tests/common/mod.rs` is a module, so it does not match.
CRATE_ROOT = re.compile(r"/(?:src/(?:lib|main)\.rs|build\.rs|(?:src/bin|tests|benches|examples)/[^/]+(?:/main)?\.rs)$")
CRATE_DOC = re.compile(r"^\s*(?://!|#!\[doc\b)", re.M)


def max_width() -> int:
    """The column limit of rustfmt.toml: rustfmt wraps code to it, and leaves comments and literals alone."""
    try:
        m = re.search(r"^max_width\s*=\s*(\d+)", (ROOT / "rustfmt.toml").read_text(), re.M)
    except OSError:
        m = None
    return int(m.group(1)) if m else 110


MAX_WIDTH = max_width()


def package(p: str):
    """("crates" or "bin", directory name) of the workspace package a path belongs to, else (None, None)."""
    m = PACKAGE.search(p)
    return (m.group(1), m.group(2)) if m else (None, None)


def is_binary(p: str) -> bool:
    return package(p)[0] == "bin" or "/src/bin/" in p or p.endswith("/src/main.rs")


def lib_src(p: str) -> bool:
    return "/src/" in p and not is_binary(p)


def is_test_file(p: str) -> bool:
    return any(s in p for s in ("/tests/", "/benches/", "/fuzz/", "/examples/"))


def non_test(p: str) -> bool:
    return not is_test_file(p) and not p.endswith("build.rs")


def print_denied(p: str) -> bool:
    """clippy::print_stdout covers libraries and tests; it leaves build scripts alone, and a binary may opt out."""
    return not is_binary(p) and not p.endswith("build.rs")


def sans_io(p: str) -> bool:
    return package(p)[1] in SANS_IO and non_test(p)


def sans_io_crate(p: str) -> bool:
    """Any file of a sans-IO crate, tests and build script included: the crate's clippy.toml covers them all."""
    return package(p)[1] in SANS_IO and "/fuzz/" not in p


def not_composition_root(p: str) -> bool:
    """A Tokio runtime is built by a binary's `main`, or by wgmesh-ffi for the iOS engine, and by nothing else."""
    return non_test(p) and not is_binary(p) and package(p)[1] != "wgmesh-ffi"


SANS_IO_WHY = "this crate is sans-IO (wgmesh-proto, -trust, -policy and -core are)"
# An expression followed by `[`: a name, a tuple field, a call or another index. `[..]` cannot panic.
INDEX = r"(?:\b\w+|[)\]])\[(?!\.\.\])"

# (severity, regex, message, where, skip_in_tests). `where` is None for every file, or a test of the path.
# `skip_in_tests` leaves out `#[cfg(test)]` modules and the files under tests/, benches/, examples/ and fuzz/.
# `{m}` in a message is the matched text.
CHECKS = [
    # The lint wall.
    (ERR, r"\.unwrap\(\)", "`.unwrap()` is denied in non-test code (clippy::unwrap_used): use `?`, `let … else` or `.ok_or(…)?`", None, True),
    (ERR, r"\bpanic!\s*\(", "`panic!` is denied in non-test code (clippy::panic): return a `Result`; release builds abort on a panic", None, True),
    (ERR, r"\b(todo|unimplemented|dbg)!\s*\(", "`{m}!` is denied everywhere, tests included: finish the code or record the gap in ISSUES.md", None, False),
    (NOTE, r"\bunreachable!\s*\(", "`unreachable!` panics, and a panic aborts the process: restructure so the case cannot occur, or return an error", None, True),
    (ERR, INDEX, "indexing or slicing with `[…]` panics when out of range, and clippy::indexing_slicing fails the gate (a constant index into a fixed-size array is the one form it accepts): use `.get(…)`, `split_first_chunk`, a slice pattern or an iterator", None, True),
    (ERR, r"\bprintln!\s*\(|\bprint!\s*\(", "`print!`/`println!` fails clippy::print_stdout, in tests too: log with `tracing` and structured fields", print_denied, False),
    (NOTE, r"\bprintln!\s*\(|\bprint!\s*\(", "`print!`/`println!` fails clippy::print_stdout unless this binary opts out with `#![expect(clippy::print_stdout, reason = \"…\")]`; command output is the only use, diagnostics go through `tracing`", is_binary, False),
    (NOTE, r"\beprintln!\s*\(", "library diagnostics go through `tracing`, not stderr", lib_src, False),
    (ERR, r"[(,]\s*(mut\s+)?\w+\s*:\s*&(String\b|PathBuf\b|Vec<[^>]*>)", "`&String`/`&Vec<T>`/`&PathBuf` parameter fails clippy::ptr_arg: take `&str`/`&[T]`/`&Path`", None, False),
    # Conventions.
    (NOTE, r"\blazy_static!|\bonce_cell::", "use `std::sync::LazyLock` / `OnceLock` (std since 1.80 / 1.70)", None, False),
    (NOTE, r"\banyhow\b", "`anyhow` is for the binaries only: a library defines a `thiserror` enum", lib_src, False),
    (NOTE, r"Box<\s*dyn\s+(std::)?(error::)?Error", "a library's error is the crate's `thiserror` enum, not `Box<dyn Error>` (fine as a test's `TestResult`, or as `#[source] source: BoxError` inside a variant)", lib_src, True),
    (NOTE, r"Result<[^;{]*,\s*String\s*>", "`Result<_, String>` loses structure: return the crate's `thiserror` enum", non_test, True),
    (NOTE, r"Arc<\s*(std::sync::|tokio::sync::|parking_lot::)?Mutex<", "`Arc<Mutex<…>>` in a shared API is a design smell here: give the state one owner (the sans-IO core is driven by one task) and send it messages", None, True),
    (NOTE, r"\bstd::env::set_var|\benv::set_var|\benv::remove_var", "`env::set_var` is unsafe in edition 2024 and races other tests: pass configuration explicitly", None, False),
    (NOTE, r"^\s*_\s*=>\s*(\{\s*\}|\(\))\s*,?\s*$", "empty catch-all arm: if the enum is ours, list the variants so a new one fails to compile instead of being ignored", None, True),
    (NOTE, r"\bcatch_unwind\b", "release builds use panic = \"abort\": `catch_unwind` contains nothing there; validate the input instead (fine as a test aid)", non_test, False),
    (NOTE, r"\b(std::)?process::(exit|abort)\s*\(", "a library never ends the process: return an error and let the binary's `main` decide; nothing received from the network may make a daemon exit", lib_src, True),
    (NOTE, r"#\[from\]\s*(std::)?(io::Error|serde_json::Error|rusqlite::Error|toml::de::Error|prost::DecodeError)", "`#[from]` on a general-purpose error lets `?` convert with no context (which file, which peer, which row?): use `#[source] source: …` beside context fields and `map_err(|source| …)`", None, False),
    (NOTE, r":\s*(std::backtrace::)?Backtrace\b", "no `Backtrace` fields: thiserror needs a nightly feature for them (E0658 on stable); locate failures with context fields and tracing spans", None, False),
    # Sans-IO (DESIGN.md section 12.2): time, seeds and bytes come in as function inputs. Each sans-IO crate's
    # clippy.toml makes clippy reject std's clocks, sockets, files and threads, in tests too. Only the clock check
    # here matches those lists exactly, so it alone is at error level; the others stay notes.
    (ERR, r"\b(Instant|SystemTime)::now\s*\(", SANS_IO_WHY + " and never reads a clock, in tests either (clippy::disallowed_methods, from the crate's clippy.toml): take the monotonic or wall-clock time as a parameter", sans_io_crate, False),
    (NOTE, r"\b(UdpSocket|TcpStream|TcpListener|UnixStream|UnixDatagram|UnixListener)\b|\bstd::fs::|(?<![\w:])fs::(read|write|File|create_dir|remove|rename|copy|metadata)\b", SANS_IO_WHY + " and never opens a socket or a file: take bytes in and hand bytes or actions back to the driver", sans_io, True),
    (NOTE, r"\bthread::(spawn|sleep|Builder|scope)\b|\btokio::|#\[tokio::", SANS_IO_WHY + ": it starts no thread or task and does not depend on tokio; the driver in an outer crate owns the runtime", sans_io, True),
    (NOTE, r"\b(thread_rng|OsRng|SysRng|getrandom|from_os_rng|from_entropy)\b|\brand::(rng|random)\b", SANS_IO_WHY + " and never draws randomness: take a seed as a parameter", sans_io, True),
    # Domain newtypes and secrets.
    (NOTE, r"\bpub\s+(?:const\s+)?(?:async\s+)?fn\s+(?!\w*bytes)\w+[^{;]*\[u8;\s*32\](?!.*\bSelf\b)", "a bare `[u8; 32]` in a public signature: if it is a key, a PSK or an id, take its newtype (`WgPublicKey`, `WgSecretKey`, `Psk`, `NodeId`, `MeshId`, `KeyId`), so two of them cannot be swapped", lib_src, True),
    # Tokio.
    (NOTE, r"\bRuntime::new\s*\(|\bBuilder::new_(multi_thread|current_thread)\s*\(|#\[tokio::main\b", "a Tokio runtime is built only by a composition root (a binary's `main`, or wgmesh-ffi for the iOS engine): a library takes a `Handle`, or is sans-IO and needs none", not_composition_root, False),
    (NOTE, r"\bunbounded_channel\b", "bound every queue and write down what happens when it is full", None, False),
    (NOTE, r"\btokio::spawn\s*\(|\btokio::task::spawn\s*\(", "`tokio::spawn` needs a runtime context (it panics without one), and a dropped JoinHandle hides panics and outlives shutdown: spawn through a `JoinSet` or a `Handle`, and keep the handle", None, True),
    # Toolchain: the gate runs the current stable (1.100) and the minimum is 1.95. Clippy's incompatible_msrv
    # checks std APIs, not macros or syntax; `gate.sh --msrv` checks everything.
    (ERR, r"\.fetch_update\s*\(", "`fetch_update` is deprecated on the stable toolchain and the gate denies warnings: call `try_update`, which takes the same arguments and exists on 1.95", None, False),
    (NOTE, r"\b(?:debug_)?assert!\s*\(\s*!?\s*[\w.:&*()\[\]]+\.is_empty\(\)\s*\)", "if this is a slice, `Vec`, `str` or `String`, clippy::assert_is_empty fails the gate (maps and sets pass): write `assert_eq!(v, [])` or `assert_eq!(s, \"\")` (`assert_ne!` for non-empty), or add a message that prints the value", None, False),
    (NOTE, r"\b(?:debug_)?assert_matches!", "`assert_matches!` does not exist on the 1.95 minimum, and clippy does not check macros against it: write `assert!(matches!(…), \"{x:?}\")`", None, False),
    (NOTE, r"#\[\s*(?:std|core)::derive\b", "`std::derive` as a path does not exist on the 1.95 minimum: write `#[derive(…)]`", None, False),
    (NOTE, r",\s*!\s*>|<\s*!\s*>|=\s*!\s*;", "the `!` type outside `-> !` is unstable on the 1.95 minimum, and clippy does not check it: use `std::convert::Infallible`", None, False),
]

# Matched against the raw line, with comments and string literal contents kept.
RAW_CHECKS = [
    (NOTE, r"\b(TODO|FIXME|XXX)\b", "no TODO or FIXME comments: finish it, or record it in ISSUES.md", None, False),
    (NOTE, r"map_err\(\s*\|(\w+)\|.*(\b\1\.to_string\(\)|format!\(\s*\"[^\"]*\{\1\}[^\"]*\"\s*\))", "a cause flattened into a `String` loses its kind and chain: keep it as `#[source]` (a `BoxError`, or `Arc<E>` if the error must be `Clone`)", lib_src, True),
]
# DESIGN.md section 5.2 defines `WgError::Other(String)`, so flattening into it is by design.
FLATTEN_BY_DESIGN = "WgError::Other"

COMMENT = re.compile(r"^\s*//")
STRING = re.compile(r'"(?:[^"\\]|\\.)*"')
CHAR = re.compile(r"'(?:\\.|[^'\\])'")
SECRET_NAME = re.compile(r"Secret|PrivateKey|Psk|Token$")
NOT_A_SECRET = re.compile(r"(Error|Commit|Fingerprint|Id|Kind)$")


def expect_calls(code: str):
    """Positions of Option/Result `.expect(…)` calls. A call followed by `?` is a custom method that returns a
    Result (a parser cursor's `expect("field")?`, say), which the lint does not cover."""
    for m in re.finditer(r"\.expect\(", code):
        depth, i = 1, m.end()
        while i < len(code) and depth:
            depth += {"(": 1, ")": -1}.get(code[i], 0)
            i += 1
        if not code[i:].lstrip().startswith("?"):
            yield m.start()


def unsafe_findings(path: str, full_text: str, first_line: int, last_line: int):
    """`unsafe` in a crate that must forbid it, and `unsafe {` or `unsafe impl` without a `// SAFETY:` comment on
    the same line, in the comment block directly above, or within the three lines above (clippy accepts these)."""
    lines = full_text.splitlines()
    name = package(path)[1]
    out = []
    for i in range(max(first_line, 1), min(last_line, len(lines)) + 1):
        line = lines[i - 1]
        if COMMENT.match(line):
            continue
        code = STRING.sub('""', line)
        in_crate = name is not None and name not in UNSAFE_OK and "/src/" in path
        if in_crate and re.search(r"\bunsafe\s*(\{|impl\b|fn\b|extern\b)", code):
            out.append((i, ERR, f"`unsafe` in {name}, which carries `#![forbid(unsafe_code)]`: only wgmesh-ffi, and wgmesh-host and wgmesh-kernel with a written reason, hold unsafe code"))
        if re.search(r"\bunsafe\s*(\{|impl\b)", code):
            window = lines[max(0, i - 4): i]
            j = i - 2  # the comment block directly above, however long
            while j >= 0 and (COMMENT.match(lines[j]) or not lines[j].strip()):
                window.append(lines[j])
                j -= 1
            if not any("SAFETY:" in w for w in window):
                out.append((i, ERR, "`unsafe` without a `// SAFETY:` comment naming its invariants (clippy::undocumented_unsafe_blocks is denied)"))
    return out


TEST_EXEMPTION = re.compile(r"clippy::unwrap_used")


def is_fuzz(path: str) -> bool:
    return "/fuzz/" in path  # fuzz targets are their own crates: a panic there is the crash report


def crate_lib(path: str):
    parts = Path(path).parts
    if "src" in parts:
        root = Path(*parts[: parts.index("src")])
        lib = root / "src" / "lib.rs"
        return lib if lib.exists() else None
    return None


def allow_findings(text: str, start_line: int, test_ctx: bool):
    """`#[allow(` in non-test code without a `reason` (tests use the standard exemption block)."""
    out = []
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if re.search(r"#!?\[allow\(", line) and not test_ctx and not COMMENT.match(line):
            window = "\n".join(lines[i: i + 8])
            if "reason" not in window:
                out.append((start_line + i, NOTE, "prefer `#[expect(lint, reason = \"why\")]` on the smallest item; an `allow` needs a `reason` and is for lints that may or may not fire"))
    return out


def secret_findings(text: str, start_line: int):
    """A derived `Debug` prints a secret's bytes, and a derived `Copy` leaves copies that are never wiped."""
    out = []
    lines = text.splitlines()
    for i, line in enumerate(lines):
        m = re.match(r"\s*#\[derive\(([^)]*)\)", line)
        if not m or COMMENT.match(line):
            continue
        derived = {d.strip().rsplit("::", 1)[-1] for d in m.group(1).split(",")}
        risky = sorted(derived & {"Debug", "Copy"})
        if not risky:
            continue
        for nxt in lines[i + 1: i + 7]:
            item = re.match(r"\s*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum)\s+(\w+)", nxt)
            if item:
                if SECRET_NAME.search(item.group(1)) and not NOT_A_SECRET.search(item.group(1)):
                    out.append((start_line + i, NOTE, f"`{item.group(1)}` looks like a secret and derives {' and '.join(risky)}: a secret type wipes itself on drop (zeroize), is not `Copy`, and writes `Debug` by hand so that it prints a short fingerprint, never the value"))
                break
            if not re.match(r"\s*(#\[|///|//)", nxt):
                break
    return out


def first_test_line(full_text: str):
    for i, l in enumerate(full_text.splitlines(), start=1):
        if l.strip().startswith("#[cfg(test)]"):
            return i
    return None


def strip_code(full_text: str):
    """Per line: the code with string and char literals emptied and comments removed (block comments tracked)."""
    out, in_block = [], False
    for line in full_text.splitlines():
        s = STRING.sub('""', line)
        s = CHAR.sub("' '", s)
        buf, i = [], 0
        while i < len(s):
            if in_block:
                end = s.find("*/", i)
                if end < 0:
                    i = len(s)
                else:
                    in_block, i = False, end + 2
                continue
            if s.startswith("//", i):
                break
            if s.startswith("/*", i):
                in_block, i = True, i + 2
                continue
            buf.append(s[i])
            i += 1
        out.append("".join(buf))
    return out


def analyse(full_text: str):
    """Rough async-context and brace-depth map, indexed by 0-based line: whether any part of the line is in async
    code, whether the line starts in async code, and the brace depth at its end.

    A `{` opens an async region after `async` (fn, block or closure), a sync region after a non-async `fn` or a
    closure's `|…|`, and otherwise inherits its parent. `;` cancels a pending `async`/`fn` (trait declarations)."""
    code = strip_code(full_text)
    stack = []  # kinds: "async", "sync" or None (inherit)
    pending = None
    is_async, starts_async, depth_end = [], [], []

    def ctx():
        for k in reversed(stack):
            if k is not None:
                return k == "async"
        return False

    for line in code:
        line_async = ctx()
        starts_async.append(line_async)
        i = 0
        while i < len(line):
            at_word = i == 0 or not (line[i - 1].isalnum() or line[i - 1] == "_")
            m = re.match(r"\b(async|fn)\b", line[i:]) if at_word else None
            if m:
                word = m.group(1)
                if word == "async":
                    pending = "async"
                elif pending != "async":
                    pending = "sync"
                i += len(word)
                continue
            c = line[i]
            if c == ";":
                pending = None
            elif c == "{":
                if pending is not None:
                    kind, pending = pending, None
                elif re.search(r"\|\s*(->\s*[^{|]*)?$", line[:i]):
                    kind = "sync"
                else:
                    kind = None
                stack.append(kind)
                line_async = line_async or ctx()
            elif c == "}":
                if stack:
                    stack.pop()
            i += 1
        is_async.append(line_async)
        depth_end.append(len(stack))
    return is_async, starts_async, depth_end, code


def async_findings(path: str, full_text: str, first_line: int, last_line: int, test_ctx_at):
    """Tokio hazards that depend on being inside async code, and guards held across `.await`."""
    is_async, starts_async, depth_end, code = analyse(full_text)
    out = []
    uses_tokio = "tokio" in full_text
    has_tick_policy = "set_missed_tick_behavior" in full_text
    lines = full_text.splitlines()
    for n in range(max(first_line, 1), min(last_line, len(code)) + 1):
        line, a = code[n - 1], is_async[n - 1]
        if not line.strip():
            continue
        if re.search(r"\bblock_on\s*\(", line):
            if starts_async[n - 1]:  # `block_on(async { … })` opens its own async block on the same line
                out.append((n, NOTE, "`block_on` inside async code panics (\"Cannot start a runtime from within a runtime\"), and a panic aborts: `.await` the future instead"))
            elif not test_ctx_at(n) and not_composition_root(path):
                out.append((n, NOTE, "`block_on` panics on a runtime thread: only the composition root that owns the runtime calls it, from a thread Tokio does not own"))
        if a and re.search(r"\.blocking_(send|recv|lock|read|write)\s*\(", line):
            out.append((n, NOTE, "`blocking_*` on a runtime thread panics (\"Cannot block the current thread from within a runtime\"): `.await` it, or use it only on threads Tokio does not own"))
        if re.search(r"\bthread::sleep\b", line):
            if a:
                out.append((n, NOTE, "`thread::sleep` in async code blocks a Tokio worker and every task queued on it (the agent has one thread): `tokio::time::sleep(…).await`, or paused time in tests"))
            elif not (test_ctx_at(n) and re.search(r"deadline|Instant::now\(\)\s*<", "\n".join(code[max(0, n - 4): n]))):
                out.append((n, NOTE, "`thread::sleep` delays shutdown and makes tests flaky: wait on a channel with a timeout (poll with a deadline in tests)"))
        # A closure without braces opens no region of its own, so `spawn_blocking(move || std::fs::read(p))` on one
        # line still counts as async here: skip the line that hands the call to the blocking pool.
        if a and not test_ctx_at(n) and "spawn_blocking" not in line and re.search(r"\bstd::fs::|(?<![\w:])fs::(read|write|File|create_dir|remove|rename|copy|metadata)\b|\brusqlite::", line):
            out.append((n, NOTE, "blocking I/O on a Tokio worker stalls every task queued on it: run file and SQLite work in `spawn_blocking`"))
        if re.search(r"\btokio::sync::(Mutex|RwLock)\b", line):
            above = "\n".join(lines[max(0, n - 4): n])
            if not re.search(r"(?i)await|across", above):
                out.append((n, NOTE, "`tokio::sync::Mutex` only when a guard must cross `.await` for an I/O resource (say so in a comment); plain data sits behind a sync mutex that is locked briefly between awaits"))
        if uses_tokio and not has_tick_policy and re.search(r"(?<![\w.])(time::)?interval(_at)?\s*\(", line) \
                and not re.search(r"\bfn\s+interval", line):
            out.append((n, NOTE, "a Tokio `interval` defaults to `MissedTickBehavior::Burst`, which fires every missed tick after the host or the iOS extension was suspended: call `set_missed_tick_behavior(MissedTickBehavior::Skip)` (or `Delay` for pacing)"))
        m = re.search(r"\blet\s+(mut\s+)?(\w+)\s*=\s*(?![\s*])[^;]*\.(lock|read|write)\(\)(\.unwrap\(\))?\s*;", line)
        if a and m and ".await" not in line:
            name, depth = m.group(2), depth_end[n - 1]
            for k in range(n, min(len(code), n + 60)):
                later = code[k]
                if re.search(rf"\bdrop\(\s*{re.escape(name)}\s*\)", later):
                    break
                if ".await" in later:
                    out.append((n, NOTE, f"lock guard `{name}` is still alive at the `.await` on line {k + 1}: a sync guard across `.await` makes the future `!Send` and can deadlock; copy out and drop it first (clippy::await_holding_lock)"))
                    break
                if depth_end[k] < depth:
                    break
    return out


def error_attr_findings(text: str, start_line: int):
    """`#[error("… {0} …")]` or `{source}` on a variant that wraps a cause prints the cause twice in a chain."""
    out = []
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if "#[error(" not in line or COMMENT.match(line):
            continue
        m = re.search(r"\{(0|source)(:[^}]*)?\}", line)
        if not m:
            continue
        variant = [line]
        for nxt in lines[i + 1: i + 4]:
            if nxt.strip().startswith(("///", "#[error", "}")):
                break
            variant.append(nxt)
        wraps = m.group(1) == "source" or re.search(r"#\[(from|source)\]", "\n".join(variant))
        if wraps:
            out.append((start_line + i, NOTE, "this message prints the wrapped cause, which `source()` also returns, so a chained report shows it twice: describe this layer only, and render the whole chain where the error is logged"))
    for i, line in enumerate(lines):
        if re.match(r"\s*#\[non_exhaustive\]", line) and re.search(r"\benum\s+\w*Error\b", "\n".join(lines[i: i + 3])):
            out.append((start_line + i, NOTE, "`#[non_exhaustive]` on a workspace error enum forces a `_ =>` arm on every other crate that matches it (the C ABI's mapping, for one), which hides the next variant: leave it off"))
    return out


def check_text(path: str, text: str, full_text: str, start_line: int):
    findings = []
    cfg_test = first_test_line(full_text)
    test_file = is_test_file(path)

    def test_ctx_at(line_no: int) -> bool:
        return test_file or (cfg_test is not None and line_no > cfg_test)

    def applies(where, skip_in_tests: bool, line_no: int) -> bool:
        if skip_in_tests and test_ctx_at(line_no):
            return False
        return where is None or where(path)

    test_ctx = test_ctx_at(start_line)
    raw_lines = text.splitlines()
    if CRATE_ROOT.search(path) and start_line == 1 and package(path)[1] and not is_fuzz(path) \
            and not CRATE_DOC.search(full_text):
        findings.append((1, ERR, "this file is a crate of its own (lib.rs, main.rs, each file in src/bin, tests/, benches/ and examples/, and build.rs are) and has no `//!` crate doc: `missing_docs` fails the gate with \"missing documentation for the crate\"; open the file with a `//!` line that says what it holds"))
    panics_in_tests = [
        start_line + i for i, line in enumerate(raw_lines)
        if test_ctx_at(start_line + i) and not COMMENT.match(line) and re.search(r"\.(unwrap|expect)\(|\bpanic!\s*\(", line)
    ]
    if panics_in_tests and not is_fuzz(path):
        if "/tests/common/" in path or path.endswith("/common.rs"):
            exempt = True  # shared test modules inherit the including test file's exemption block
        elif is_test_file(path):
            exempt = bool(TEST_EXEMPTION.search(full_text))
        else:
            lib = crate_lib(path)
            lib_text = lib.read_text() if lib else ""
            in_lib = re.search(r"cfg_attr\(\s*test[\s\S]{0,200}clippy::unwrap_used", lib_text)
            exempt = bool(in_lib) or bool(TEST_EXEMPTION.search(full_text))
        if not exempt:
            findings.append((panics_in_tests[0], ERR, "test code uses unwrap/expect/panic but this file (or the crate's lib.rs `cfg_attr(test, …)`) has no exemption block: copy the block a sibling test file uses, or return `TestResult` and use `?`"))
    findings += allow_findings(text, start_line, test_ctx)
    findings += secret_findings(text, start_line)
    for offset, (line, code) in enumerate(zip(raw_lines, strip_code(text))):
        n = start_line + offset
        if len(line) > MAX_WIDTH:
            findings.append((n, NOTE, f"line is {len(line)} columns wide and the limit is {MAX_WIDTH}: rustfmt does not wrap comments, string literals or attribute text, so wrap this one by hand"))
        for sev, rx, msg, where, skip_in_tests in RAW_CHECKS:
            by_design = "map_err" in rx and FLATTEN_BY_DESIGN in line
            if applies(where, skip_in_tests, n) and not by_design and re.search(rx, line):
                findings.append((n, sev, msg))
        if not code.strip():
            continue
        for sev, rx, msg, where, skip_in_tests in CHECKS:
            if not applies(where, skip_in_tests, n):
                continue
            m = re.search(rx, code)
            if m:
                found = m.group(1) if m.groups() and m.group(1) else m.group(0)
                findings.append((n, sev, msg.replace("{m}", found)))
        if not test_ctx_at(n) and any(True for _ in expect_calls(code)):
            findings.append((n, ERR, "`.expect(…)` is denied in non-test code (clippy::expect_used): return an error with context instead"))
    end_line = start_line + max(0, len(raw_lines) - 1)
    findings += unsafe_findings(path, full_text, start_line, end_line)
    findings += async_findings(path, full_text, start_line, end_line, test_ctx_at)
    findings += error_attr_findings(text, start_line)
    return sorted(set(findings))


def report(path: str, findings, stream, limit=None) -> None:
    errors = sum(1 for f in findings if f[1] == ERR)
    print(f"rust-dev lint: {len(findings)} finding(s) in {path} ({errors} at error level: the gate rejects them)", file=stream)
    for line, sev, msg in findings[:limit]:
        print(f"  L{line:<5} {sev:<5} {msg}", file=stream)
    if limit is not None and len(findings) > limit:
        print(f"  … {len(findings) - limit} more", file=stream)


def hook_mode(payload: dict) -> int:
    if not isinstance(payload, dict):
        return 0
    tool = payload.get("tool_name", "")
    inp = payload.get("tool_input") or {}
    if not isinstance(inp, dict):
        return 0
    path = inp.get("file_path") or ""
    if not isinstance(path, str) or not path.endswith(".rs") or tool not in ("Edit", "Write", "MultiEdit"):
        return 0
    try:
        full = Path(path).read_text()
    except OSError:
        return 0
    if tool == "Write":
        pieces = [inp.get("content") or ""]
    elif tool == "Edit":
        pieces = [inp.get("new_string") or ""]
    else:
        pieces = [e.get("new_string") or "" for e in inp.get("edits") or []]
    findings = []
    for piece in pieces:
        if not piece.strip():
            continue
        idx = full.find(piece)
        start = full.count("\n", 0, idx) + 1 if idx >= 0 else 1
        findings += check_text(path, piece, full, start)
    findings = sorted(set(findings))
    if not findings:
        return 0
    report(path, findings, sys.stderr, limit=25)
    print("Fix these now (they are cheaper to fix than to build on); gate.sh stays the authority.", file=sys.stderr)
    return 2


def cli_mode(files) -> int:
    worst = 0
    for f in files:
        path = str(Path(f).resolve())
        try:
            text = Path(path).read_text()
        except OSError as e:
            print(f"{f}: {e}", file=sys.stderr)
            worst = 1
            continue
        findings = check_text(path, text, text, 1)
        if findings:
            report(f, findings, sys.stdout)
            if any(s == ERR for _, s, _ in findings):
                worst = 1
    return worst


if __name__ == "__main__":
    if len(sys.argv) > 1:
        sys.exit(cli_mode(sys.argv[1:]))
    raw = sys.stdin.read()
    try:
        sys.exit(hook_mode(json.loads(raw) if raw.strip() else {}))
    except (json.JSONDecodeError, KeyError, AttributeError, TypeError):
        sys.exit(0)
