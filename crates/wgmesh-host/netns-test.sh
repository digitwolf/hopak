#!/usr/bin/env bash
# Runs the namespace tests of wgmesh-host (tests/netns.rs), each in a fresh unprivileged user, network, mount
# and PID namespace with its own /proc, made by `unshare -Urnmpf --mount-proc`. The namespace's root owns
# them and nothing of the host's, so the tests cannot change the host's interfaces, routes, sysctls, mounts
# or ruleset; the mount namespace and the /proc of its own let a test make /proc/sys read-only, as a
# container runtime does. No root, no sudo.
#
# Needs: util-linux `unshare`, `mount` and `umount`, iproute2 `ip`, nftables `nft`, python3, and a kernel
# that allows unprivileged user, mount and PID namespaces. Run from anywhere: crates/wgmesh-host/netns-test.sh
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
cd "$repo"

# Build outside the namespace, which has no network for cargo.
bin=$(cargo test -p wgmesh-host --test netns --no-run --message-format=json 2>/dev/null \
    | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | tail -n 1)
if [ -z "$bin" ]; then
    echo "netns-test: building the test binary failed; run: cargo test -p wgmesh-host --test netns --no-run" >&2
    exit 1
fi

names=$("$bin" --ignored --list 2>/dev/null | sed -n 's/: test$//p')
log=$(mktemp)
trap 'rm -f "$log"' EXIT
failed=0
for name in $names; do
    if WGMESH_NETNS_TEST=1 unshare -Urnmpf --mount-proc "$bin" --ignored --exact "$name" --test-threads=1 \
        >"$log" 2>&1; then
        echo "PASS  $name"
    else
        echo "FAIL  $name"
        cat "$log"
        failed=1
    fi
done
exit "$failed"
