#!/usr/bin/env bash
# Runs the agent's namespace tests (the `netns` unit tests of src/devices.rs and src/peers.rs), each in a
# fresh unprivileged user, network, mount and PID namespace with its own /proc, made by
# `unshare -Urnmpf --mount-proc`: kernel WireGuard, rtnetlink, nftables and the forwarding flags as the agent
# drives them, and the in-band socket and the sync listener on real sockets between that namespace and a
# second one it makes, which the test enters with `nsenter` to play the other agent. The namespace's root
# owns them and nothing of the host's, so the tests cannot change the host's interfaces, routes, sysctls,
# mounts or ruleset, nor bind a port of the host's; a test may make its own /proc/sys read-only, as a
# container runtime does. No root, no sudo.
#
# Needs: util-linux `unshare`, `nsenter`, `mount` and `umount`, iproute2 `ip`, nftables `nft`, the wireguard
# module, and a kernel that allows unprivileged user, mount and PID namespaces. Run from anywhere:
# bin/wgmeshd/netns-test.sh
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
cd "$repo"

# Build outside the namespace, which has no network for cargo.
bin=$(cargo test -p wgmeshd --lib --no-run --message-format=json 2>/dev/null \
    | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | tail -n 1)
if [ -z "$bin" ]; then
    echo "netns-test: building the test binary failed; run: cargo test -p wgmeshd --lib --no-run" >&2
    exit 1
fi

names=$("$bin" --ignored --list 2>/dev/null | sed -n 's/: test$//p' | grep '::netns::' || true)
if [ -z "$names" ]; then
    echo "netns-test: no namespace test found in $bin" >&2
    exit 1
fi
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
