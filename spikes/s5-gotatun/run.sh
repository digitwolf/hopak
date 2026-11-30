#!/bin/sh
# Runs one S5 script inside a fresh unprivileged user + network namespace, as spikes/s2-nested/run.sh does.
# The hosts are nested `unshare -n` namespaces inside it; nothing reaches the host's network namespace,
# firewall or sysctls, and nothing needs sudo. Build the harness first (outside the namespace):
#   (cd ../../ios/spoke-engine && cargo build -j 4 --release --example spoke-smoke)
set -eu
cd "$(dirname "$0")"
exec unshare -Urn python3 "$@"
