#!/bin/sh
# Build, sign and install wgmesh (app and packet-tunnel extension) from Linux (DESIGN.md section 11.2).
# Usage: scripts/deploy.sh                   (same as `xtool dev`: build, sign, install, launch)
#        scripts/deploy.sh build ...         (any `xtool dev` subcommand, e.g. `build --sign --ipa`)
# Env:   XTOOL   the xtool binary; default the patched 1.24.0 build (branch wgmesh-ne-1.24) that
#                maps the Network Extension entitlement and signs the extension with its own
#                entitlements, not the app's. Stock xtool cannot sign this app.
set -e
cd "$(dirname "$0")/.."
XTOOL="${XTOOL:-$HOME/.local/opt/xtool-wgmesh-1.24/xtool}"
if [ ! -x "$XTOOL" ]; then
    echo "error: patched xtool not found at $XTOOL (set XTOOL=...)" >&2
    exit 1
fi
if [ ! -f CWgmeshSpoke.xcframework/ios-arm64/libwgm_spoke.a ]; then
    echo "error: CWgmeshSpoke.xcframework missing; run spoke-engine/build-ios.sh first" >&2
    exit 1
fi
# The installed Darwin SDK was built by an older xtool. Unpatched 1.24 would re-install it from an
# Xcode.xip (it is shared with other projects) and build with swiftbuild, which needs a
# toolset-swb.json the SDK lacks. These two variables exist only in the patched build: keep the
# SDK as it is and use SwiftPM's native build system, as with xtool 1.19.
export XTOOL_SKIP_SDK_CHECK=1 XTOOL_BUILD_SYSTEM=native
# The shim first: it adds `--build-system native` to `swift build`.
export PATH="$PWD/scripts/shims:$HOME/.local/share/swiftly/bin:$HOME/.local/bin:$PATH"
exec "$XTOOL" dev "$@"
