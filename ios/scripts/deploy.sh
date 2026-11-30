#!/bin/sh
# Build, sign and install wgmesh (app and packet-tunnel extension) from Linux (DESIGN.md section 11.2).
# Usage: scripts/deploy.sh                   (same as `xtool dev`: build, sign, install, launch)
#        scripts/deploy.sh build ...         (any `xtool dev` subcommand, e.g. `build --sign --ipa`)
# Env:   XTOOL   the xtool binary; default the patched build that maps the Network Extension
#                entitlement (branch wgmesh-networkextension). Stock xtool cannot sign this app.
set -e
cd "$(dirname "$0")/.."
XTOOL="${XTOOL:-$HOME/.local/opt/xtool-wgmesh/xtool}"
if [ ! -x "$XTOOL" ]; then
    echo "error: patched xtool not found at $XTOOL (set XTOOL=...)" >&2
    exit 1
fi
if [ ! -f CWgmeshProbe.xcframework/ios-arm64/libwgm_probe.a ]; then
    echo "error: CWgmeshProbe.xcframework missing; run rust-probe/build-ios.sh first" >&2
    exit 1
fi
# The shim first: it adds `--build-system native` to `swift build`.
export PATH="$PWD/scripts/shims:$HOME/.local/share/swiftly/bin:$HOME/.local/bin:$PATH"
exec "$XTOOL" dev "$@"
