#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <crate-name> [--mutants] [--miri] [--deny]"
  exit 1
fi

CRATE="$1"
shift
RUN_MUTANTS=false
RUN_MIRI=false
RUN_DENY=false

for arg in "$@"; do
  case "$arg" in
    --mutants) RUN_MUTANTS=true ;;
    --miri)    RUN_MIRI=true ;;
    --deny)    RUN_DENY=true ;;
    *) echo "Unknown flag: $arg" >&2; exit 1 ;;
  esac
done

echo "==> [Tier 1] Formatting check"
cargo fmt --all -- --check

echo "==> [Tier 1] Strict Clippy check (-p $CRATE)"
cargo clippy -p "$CRATE" --all-targets --all-features -- -D warnings

echo "==> [Tier 2] Behavioral tests and doctests (-p $CRATE)"
if command -v cargo-nextest >/dev/null 2>&1; then
  cargo nextest run -p "$CRATE" --all-features
else
  cargo test -p "$CRATE" --all-features
fi
cargo test -p "$CRATE" --doc --all-features

if [[ "$RUN_MUTANTS" == true ]]; then
  echo "==> [Tier 3] Diff-scoped mutation testing (-p $CRATE)"
  DIFF_FILE="$(mktemp)"
  trap 'rm -f "$DIFF_FILE"' EXIT
  git diff HEAD > "$DIFF_FILE"
  if [[ -s "$DIFF_FILE" ]]; then
    if command -v cargo-nextest >/dev/null 2>&1; then
      cargo mutants --package "$CRATE" --in-diff "$DIFF_FILE" --test-tool nextest --cap-lints=true
    else
      cargo mutants --package "$CRATE" --in-diff "$DIFF_FILE" --cap-lints=true
    fi
  else
    echo "No git diff against HEAD; skipping diff-scoped mutation test."
  fi
fi

if [[ "$RUN_MIRI" == true ]]; then
  echo "==> [Tier 4] Miri soundness checks (Stacked Borrows & Tree Borrows)"
  if command -v cargo-nextest >/dev/null 2>&1; then
    cargo +nightly miri nextest run -p "$CRATE"
  else
    cargo +nightly miri test -p "$CRATE"
  fi
  MIRIFLAGS="-Zmiri-tree-borrows" cargo +nightly miri test -p "$CRATE"
fi

if [[ "$RUN_DENY" == true ]]; then
  echo "==> [Tier 4] Supply-chain hygiene (cargo-deny)"
  cargo deny check
fi

echo "==> All requested verification tiers passed for $CRATE."
