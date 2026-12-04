#!/usr/bin/env bash
set -euo pipefail

# Antigravity SessionStart hook injecting rust-engineering + Hopak workspace invariants.
cat >/dev/null || true

cat <<'EOF'
{
  "injectSteps": [
    {
      "systemMessage": {
        "systemMessage": "Rust invariants active (rust-engineering + Hopak): (1) Run verify-rust.sh / gate.sh before completing Rust edits; (2) Never use bare #[allow] — use narrow #[expect(..., reason = \"...\")]; (3) Preserve 4-ring sans-IO boundaries (hopak-{proto,trust,policy,core}), panic=\"abort\" safety, and ZeroizeOnDrop secrets."
      }
    }
  ]
}
EOF
