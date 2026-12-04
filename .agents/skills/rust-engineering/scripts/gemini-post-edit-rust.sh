#!/usr/bin/env bash
set -euo pipefail

# Gemini CLI AfterTool hook for write_file|replace on Rust files.
# Golden Rule: stdout MUST contain ONLY valid JSON; all logs and diagnostics go to stderr.

if ! command -v cargo >/dev/null 2>&1 || [[ ! -f "Cargo.toml" ]]; then
  printf '{}\n'
  exit 0
fi

PAYLOAD="$(cat || true)"
FILE_PATH=""
if command -v jq >/dev/null 2>&1 && [[ -n "$PAYLOAD" ]]; then
  FILE_PATH="$(printf '%s' "$PAYLOAD" | jq -r '.tool_input.file_path // .tool_input.path // empty' 2>/dev/null || true)"
fi

if [[ -n "$FILE_PATH" && "$FILE_PATH" != *.rs && "$(basename "$FILE_PATH")" != "Cargo.toml" ]]; then
  printf '{}\n'
  exit 0
fi

if [[ -n "$FILE_PATH" && "$FILE_PATH" == *.rs && -f "$FILE_PATH" ]] && command -v rustfmt >/dev/null 2>&1; then
  rustfmt --edition 2024 "$FILE_PATH" >&2 || true
fi

if ! cargo fmt --all -- --check >&2; then
  printf '{"decision":"block","reason":"cargo fmt check failed; see stderr diagnostics."}\n'
  exit 2
fi

if ! cargo clippy --workspace --all-targets -- -D warnings >&2; then
  printf '{"decision":"block","reason":"cargo clippy failed with warnings/errors; see stderr diagnostics."}\n'
  exit 2
fi

printf '{}\n'
