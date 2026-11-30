#!/bin/sh
# Runs the kernel backend's namespace tests (tests/netns.rs) against real kernel WireGuard devices.
#
# `unshare -Urn` starts the tests as root of a new, unprivileged user namespace that owns a new network
# namespace: CAP_NET_ADMIN there lets them create and configure WireGuard links, and nothing they do reaches
# the host's interfaces. It needs no sudo, only unprivileged user namespaces and the wireguard module, which
# the kernel loads when a WireGuard link is first created anywhere. Each test refuses to run outside such a
# namespace. Extra arguments go to the test harness, e.g. a test name.
#
# The build runs first, outside the namespace, which has no network for Cargo; the tests then run offline.
set -eu
cd "$(dirname "$0")/../../.."
cargo test -p wgmesh-kernel --test netns --no-run
exec unshare -Urn cargo test --offline -p wgmesh-kernel --test netns -- --ignored "$@"
