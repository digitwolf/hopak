#!/bin/sh
# Runs one S2 test script inside a fresh unprivileged user + network namespace (the "internet" namespace I).
# Hosts A, R and B are nested `unshare -n` namespaces inside it; nothing reaches the host's network namespace,
# firewall or sysctls. The user namespace maps the caller to root and, where /etc/subuid allows it, a block of
# subordinate ids to 1..65536 so that test_c.py can send from a non-root uid (the output skuid rule).
set -eu
cd "$(dirname "$0")"
if unshare -rn --map-users=1:100000:65536 --map-groups=1:100000:65536 true 2>/dev/null; then
    exec unshare -rn --map-users=1:100000:65536 --map-groups=1:100000:65536 python3 "$@"
fi
exec unshare -Urn python3 "$@"
