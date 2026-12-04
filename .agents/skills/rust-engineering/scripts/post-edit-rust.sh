#!/usr/bin/env bash
set -euo pipefail

# Claude Code PostToolUse hook for Write|Edit on Rust files.
# Reads tool payload from stdin if available; formats edited .rs files and runs a fast Clippy check.

if ! command -v cargo >/dev/null 2>&1; then
  exit 0
fi

PAYLOAD="$(cat || true)"
FILE_PATH=""
if command -v jq >/dev/null 2>&1 && [[ -n "$PAYLOAD" ]]; then
  FILE_PATH="$(printf '%s' "$PAYLOAD" | jq -r '.tool_input.file_path // .tool_input.path // empty' 2>/dev/null || true)"
fi

if [[ -n "$FILE_PATH" && "$FILE_PATH" != *.rs && "$(basename "$FILE_PATH")" != "Cargo.toml" ]]; then
  exit 0
fi

if [[ -n "$FILE_PATH" && "$FILE_PATH" == *.rs && -f "$FILE_PATH" ]] && command -v rustfmt >/dev/null 2>&1; then
  rustfmt --edition 2024 "$FILE_PATH" || true
fi

if [[ -f "Cargo.toml" ]]; then
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets -- -D warnings
fi
