#!/usr/bin/env bash
# Rust quality gate for the hopak workspace. It gates the repository it lives in and works from any directory.
#
#   gate.sh hopak-proto hopak-core     # the crates you touched: fmt, clippy -D warnings, tests, doctests, rustdoc
#   gate.sh --workspace                # the same for every crate; also what a run without arguments does
#   gate.sh --msrv hopak-core          # add `cargo +<rust-version> check`: catches the macros and syntax newer than
#                                      # the minimum version, which clippy's incompatible_msrv does not check
#   gate.sh --miri hopak-ffi           # add Miri (nightly, tree borrows, strict provenance) for the named crates;
#                                      # without crate names, for every crate that does not forbid unsafe code
#   gate.sh --workspace --offline      # pass --offline to cargo invocations (including ios/spoke-engine)
#
# The target check, the ring check and cargo-deny cover the whole workspace on every run. With --workspace, crate
# names only choose the Miri targets.
#
# Prints one line per step: PASS, FAIL (followed by the step's output, or its first errors and its tail) or SKIP.
# SKIP means the step did not run, because its tool is not installed (the line gives the install command) or
# because it had nothing to check; it is not a pass. Exit status: 0 when no step failed, 1 when a step failed,
# 2 on a usage error. It uses the normal target directory, so it reuses build artifacts; another cargo's lock
# only delays it.
set -uo pipefail
self="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"  # follow a symlink to the script
here="$(cd "$(dirname "$self")" && pwd)"
root="$(cd "$here/../../../.." && pwd)"
export PATH="$HOME/.cargo/bin:$PATH" CARGO_TERM_COLOR=never
cd "$root" || exit 2

passed=0; failures=0; skipped=0
run() { # run <label> <command...>
    local label="$1"; shift
    local log; log="$(mktemp)"
    if "$@" >"$log" 2>&1; then
        printf 'PASS  %s\n' "$label"; passed=$((passed + 1))
    else
        printf 'FAIL  %s\n' "$label"
        if (( $(wc -l <"$log") <= 40 )); then
            sed 's/^/      /' "$log"
        else
            grep -E '^(error|warning)(\[|:)' "$log" | sort | uniq -c | sort -rn | head -n 15 | sed 's/^/      /'
            if grep -q -E '^error(\[|:)' "$log"; then
                echo '      --- first errors:'
                grep -E -A 9 '^error(\[|:)' "$log" | head -n 40 | sed 's/^/      /'
            fi
            echo '      --- last lines:'; tail -n 20 "$log" | sed 's/^/      /'
        fi
        failures=$((failures + 1))
    fi
    rm -f "$log"
}
skip() { # skip <label> <reason...>
    local label="$1"; shift
    printf 'SKIP  %s (%s)\n' "$label" "$*"; skipped=$((skipped + 1))
}
has_toolchain() { # has_toolchain <name>: true when rustup lists it; never installs anything
    local name
    while read -r name _; do
        [[ "$name" == "$1"-* ]] && return 0
    done < <(rustup toolchain list 2>/dev/null)
    return 1
}
# One line per workspace package: "<name> <unsafe> <lib>". <unsafe> is 1 when a crate root lacks
# #![forbid(unsafe_code)], <lib> is 1 when the package has a library target.
members() {
    cargo metadata --no-deps --offline --format-version 1 2>/dev/null | python3 -c '
import json, sys
LIB = {"lib", "rlib", "staticlib", "cdylib", "dylib", "proc-macro"}
for p in sorted(json.load(sys.stdin)["packages"], key=lambda p: p["name"]):
    unsafe, lib = 0, 0
    for t in p["targets"]:
        kinds = set(t["kind"])
        lib |= bool(kinds & LIB)
        if kinds & (LIB | {"bin"}):
            try:
                has_forbid = any(
                    line.strip().startswith("#![forbid(unsafe_code)]")
                    for line in open(t["src_path"], encoding="utf-8")
                )
                unsafe |= not has_forbid
            except OSError:
                pass
    print(p["name"], int(unsafe), int(lib))
' 2>/dev/null
}

miri=0; msrv=0; workspace=0; offline=(); crates=()
for a in "$@"; do
    case "$a" in
        --miri) miri=1 ;;
        --msrv) msrv=1 ;;
        --workspace) workspace=1 ;;
        --offline) offline=(--offline) ;;
        -h|--help) sed -n '2,/^set -uo/p' "$self" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
        -*) echo "gate.sh: unknown flag $a (flags: --workspace --msrv --miri --offline)" >&2; exit 2 ;;
        *) crates+=("$a") ;;
    esac
done
[[ ${#crates[@]} -eq 0 ]] && workspace=1

member_list="$(members)"
if [[ -n "$member_list" ]]; then  # empty when Cargo cannot read the manifests: the first step reports that
    for c in "${crates[@]}"; do
        if ! awk -v c="$c" '$1 == c { found = 1 } END { exit !found }' <<<"$member_list"; then
            echo "gate.sh: no workspace crate named $c; the crates are:" \
                "$(cut -d' ' -f1 <<<"$member_list" | tr '\n' ' ')" >&2
            exit 2
        fi
    done
fi

run "declared targets have sources" python3 "$here/check-targets.py"
run "crate rings" python3 "$here/check-layers.py"

if [[ $workspace == 1 ]]; then
    scope=(--workspace); what="workspace"
    run "rustfmt ($what)" cargo fmt --all -- --check --color never
else
    scope=(); for c in "${crates[@]}"; do scope+=(-p "$c"); done; what="${crates[*]}"
    run "rustfmt ($what)" cargo fmt "${scope[@]}" -- --check --color never
fi
run "clippy ($what, all targets, -D warnings)" cargo clippy "${offline[@]}" "${scope[@]}" --all-targets -- -D warnings
# Cargo refuses --lib and --doc when none of the chosen packages has a library (a run on binaries only).
any_lib=0
while read -r name _ has_lib; do
    [[ "$has_lib" == 1 ]] && { [[ $workspace == 1 ]] || [[ " ${crates[*]} " == *" $name "* ]]; } && any_lib=1
done <<<"$member_list"
if [[ $any_lib == 1 || -z "$member_list" ]]; then
    run "tests ($what)" cargo test "${offline[@]}" "${scope[@]}" --lib --bins --tests
    run "doctests ($what)" cargo test "${offline[@]}" "${scope[@]}" --doc
else
    run "tests ($what)" cargo test "${offline[@]}" "${scope[@]}" --bins --tests
    skip "doctests ($what)" "no library target: nothing to run"
fi
run "rustdoc ($what, -D warnings)" env RUSTDOCFLAGS="-D warnings" cargo doc "${offline[@]}" "${scope[@]}" --no-deps
# ISSUES #60: ios/spoke-engine and android/rust-bridge are standalone Cargo projects outside the root workspace.
if [[ $workspace == 1 && -f ios/spoke-engine/Cargo.toml ]]; then
    run "rustfmt (ios/spoke-engine)" cargo fmt --manifest-path ios/spoke-engine/Cargo.toml -- --check --color never
    run "clippy (ios/spoke-engine, all targets, -D warnings)" \
        cargo clippy "${offline[@]}" --manifest-path ios/spoke-engine/Cargo.toml --all-targets -- -D warnings
    run "tests (ios/spoke-engine)" \
        cargo test "${offline[@]}" --manifest-path ios/spoke-engine/Cargo.toml --lib --tests
fi
if [[ $workspace == 1 && -f android/rust-bridge/Cargo.toml ]]; then
    run "rustfmt (android/rust-bridge)" \
        cargo fmt --manifest-path android/rust-bridge/Cargo.toml -- --check --color never
    run "clippy (android/rust-bridge, all targets, -D warnings)" \
        cargo clippy "${offline[@]}" --manifest-path android/rust-bridge/Cargo.toml --all-targets -- -D warnings
    run "tests (android/rust-bridge)" \
        cargo test "${offline[@]}" --manifest-path android/rust-bridge/Cargo.toml --lib --tests
fi
# Licences and advisories are workspace-wide and quick, so a new dependency cannot slip by a per-crate run.
if command -v cargo-deny >/dev/null 2>&1; then
    run "cargo-deny (licences, advisories, bans, sources)" cargo deny "${offline[@]}" check
    if [[ -f ios/spoke-engine/Cargo.toml ]]; then
        run "cargo-deny (ios/spoke-engine)" \
            cargo deny "${offline[@]}" --config "$root/deny.toml" --manifest-path "$root/ios/spoke-engine/Cargo.toml" check
    fi
    if [[ -f android/rust-bridge/Cargo.toml ]]; then
        run "cargo-deny (android/rust-bridge)" \
            cargo deny "${offline[@]}" --config "$root/deny.toml" --manifest-path "$root/android/rust-bridge/Cargo.toml" check
    fi
else
    skip "cargo-deny (licences, advisories, bans, sources)" "not installed: cargo install cargo-deny --locked"
fi

# C ABI header parity check for crates/hopak-ffi, ios/spoke-engine, and android/rust-bridge.
run "C ABI header parity (hopak-ffi, ios/spoke-engine, android/rust-bridge)" python3 -c '
import pathlib, re, sys
pairs = [
    ("crates/hopak-ffi/src/ffi.rs", "crates/hopak-ffi/include/hopak_ffi.h", r"\bhpk_member_[a-z_]+\b"),
    ("ios/spoke-engine/src/ffi.rs", "ios/spoke-engine/include/hpk_spoke.h", r"\bhpk_[a-z_]+\b"),
]
ok = True
bridge_src = pathlib.Path("android/rust-bridge/src/lib.rs").read_text(encoding="utf-8")
for rs_path, h_path, pat in pairs:
    rs_src = pathlib.Path(rs_path).read_text(encoding="utf-8")
    h_src = pathlib.Path(h_path).read_text(encoding="utf-8")
    exported = sorted(set(re.findall(r"pub\s+(?:unsafe\s+)?extern\s+\"C\"\s+fn\s+(" + pat + r")\s*\(", rs_src)))
    declared = sorted(set(re.findall(r"(?:int32_t|void|char\s*\*)\s*(" + pat + r")\s*\(", h_src)))
    if exported != declared:
        print(f"mismatch between {rs_path} ({exported}) and {h_path} ({declared})", file=sys.stderr)
        ok = False
    reexported = sorted(set(re.findall(pat, bridge_src)) & set(declared))
    if reexported != declared:
        print(f"android/rust-bridge/src/lib.rs missing re-exports for {h_path}: have {reexported}, want {declared}", file=sys.stderr)
        ok = False
sys.exit(0 if ok else 1)
'
if [[ -f crates/hopak-ffi/cbindgen.toml ]]; then
    if command -v cbindgen >/dev/null 2>&1; then
        run "cbindgen --verify (hopak-ffi)" \
            cbindgen --config "$root/crates/hopak-ffi/cbindgen.toml" --crate hopak-ffi \
            --verify --output "$root/crates/hopak-ffi/include/hopak_ffi.h"
    else
        skip "cbindgen --verify (hopak-ffi)" "not installed: cargo install cbindgen --locked"
    fi
fi

if [[ $msrv == 1 ]]; then
    ver="$(sed -n 's/^rust-version *= *"\([0-9.]*\)".*/\1/p' Cargo.toml | head -n 1)"
    if [[ -z "$ver" ]]; then
        printf 'FAIL  MSRV (no rust-version in %s/Cargo.toml)\n' "$root"; failures=$((failures + 1))
    elif ! has_toolchain "$ver"; then
        skip "MSRV $ver (cargo +$ver check: $what, all targets)" \
            "toolchain not installed: rustup toolchain install $ver --profile minimal"
    else
        run "MSRV $ver (cargo +$ver check: $what, all targets)" cargo "+$ver" check "${offline[@]}" "${scope[@]}" --all-targets
        if [[ $workspace == 1 && -f ios/spoke-engine/Cargo.toml ]]; then
            run "MSRV $ver (ios/spoke-engine)" \
                cargo "+$ver" check "${offline[@]}" --manifest-path ios/spoke-engine/Cargo.toml --all-targets
        fi
        if [[ $workspace == 1 && -f android/rust-bridge/Cargo.toml ]]; then
            run "MSRV $ver (android/rust-bridge)" \
                cargo "+$ver" check "${offline[@]}" --manifest-path android/rust-bridge/Cargo.toml --all-targets
        fi
    fi
fi

if [[ $miri == 1 ]]; then
    targets=("${crates[@]}")
    if [[ ${#targets[@]} -eq 0 ]]; then
        while read -r name allows_unsafe _; do
            [[ "$allows_unsafe" == 1 ]] && targets+=("$name")
        done <<<"$member_list"
    fi
    if [[ -z "$member_list" ]]; then
        skip "miri" "Cargo cannot read the workspace: see the first step"
    elif [[ ${#targets[@]} -eq 0 ]]; then
        skip "miri" "every workspace crate forbids unsafe code: nothing to run"
    elif ! has_toolchain nightly ||
        ! rustup component list --toolchain nightly --installed 2>/dev/null | grep -q '^miri'; then
        skip "miri (${targets[*]})" "nightly toolchain with Miri not installed:" \
            "rustup toolchain install nightly --profile minimal --component miri"
    else
        for c in "${targets[@]}"; do
            run "miri ($c)" env MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" \
                cargo +nightly miri test "${offline[@]}" -p "$c"
        done
    fi
fi

if (( failures > 0 )); then
    printf '\n%d gate step(s) failed. Fix the cause; do not silence lints or skip tests to get green.\n' "$failures"
    exit 1
fi
if (( skipped > 0 )); then
    printf '\n%d gate step(s) passed, %d skipped. A skipped step was not checked: see its SKIP line.\n' \
        "$passed" "$skipped"
else
    printf '\nall %d gate steps passed\n' "$passed"
fi
