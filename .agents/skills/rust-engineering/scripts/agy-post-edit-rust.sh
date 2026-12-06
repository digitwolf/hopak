#!/usr/bin/env bash
set -euo pipefail

# Antigravity PostToolUse hook for write_file|edit_file on Rust files.
# Working directory at invocation is .agents/; stdout MUST be valid JSON only.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd)"

PAYLOAD="$(cat || true)"

{
  IFS= read -r WORKSPACE_DIR
  IFS= read -r FILE_PATH
  IFS= read -r TOOL_ERR
} < <(
  PAYLOAD_ENV="$PAYLOAD" DEFAULT_ROOT_ENV="$DEFAULT_ROOT" python3 -c '
import json, os
raw = os.environ.get("PAYLOAD_ENV", "")
root = os.environ.get("DEFAULT_ROOT_ENV", "")
path = ""
err = ""
if raw.strip():
    try:
        data = json.loads(raw)
        root = data.get("cwd") or (data.get("workspacePaths") or [root])[0] or root
        err = data.get("error") or ""
        args = (data.get("toolCall") or {}).get("args") or {}
        path = args.get("Path") or args.get("path") or args.get("file_path") or ""
    except Exception:
        pass
print(root)
print(path)
print("1" if err else "0")
' 2>/dev/null || printf '%s\n\n0\n' "$DEFAULT_ROOT"
)

if [[ "$TOOL_ERR" == "1" ]] || [[ ! -d "$WORKSPACE_DIR" ]] || [[ ! -f "$WORKSPACE_DIR/Cargo.toml" ]]; then
  printf '{}\n'
  exit 0
fi

cd "$WORKSPACE_DIR"

if [[ -n "$FILE_PATH" && "$FILE_PATH" != *.rs && "$(basename "$FILE_PATH")" != "Cargo.toml" ]]; then
  printf '{}\n'
  exit 0
fi

if [[ -n "$FILE_PATH" && "$FILE_PATH" == *.rs && -f "$FILE_PATH" ]] && command -v rustfmt >/dev/null 2>&1; then
  rustfmt --edition 2024 "$FILE_PATH" >&2 || true
fi

if command -v cargo >/dev/null 2>&1; then
  if ! cargo fmt --all -- --check >&2; then
    printf '{"overwriteResult":"File updated, but `cargo fmt --all -- --check` reported formatting/syntax errors (see hook stderr). Fix syntax and run `./.agents/skills/rust-engineering/scripts/verify-rust.sh`."}\n'
    exit 0
  fi
fi

printf '{}\n'
