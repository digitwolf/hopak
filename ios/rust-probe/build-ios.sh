#!/usr/bin/env bash
# Spike S4: cross-compile the probe crate for aarch64-apple-ios on Linux (no Xcode) and wrap the
# static library in a hand-made XCFramework that ios/Package.swift consumes as the binary target
# CWgmeshProbe (DESIGN.md section 11.2, build steps 3 and 4).
#
#   ios/CWgmeshProbe.xcframework/            gitignored build product
#     Info.plist                             CFBundlePackageType XFWK, one library: ios-arm64
#     ios-arm64/libwgm_probe.a               aarch64-apple-ios staticlib, release
#     ios-arm64/Headers/{wgm_probe.h,module.modulemap}
#
# Usage: ios/rust-probe/build-ios.sh        (idempotent)
# Needs: rustup target add aarch64-apple-ios; swiftly's Swift 6.4 toolchain (clang, llvm-ar,
#        llvm-objdump, llvm-nm); the xtool iOS SDK in ~/.swiftpm/swift-sdks/darwin.artifactbundle.
set -euo pipefail

crate="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ios="$(cd "$crate/.." && pwd)"
export PATH="$HOME/.local/share/swiftly/bin:$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$crate/target}"
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-17.0}"
sdk="$HOME/.swiftpm/swift-sdks/darwin.artifactbundle/Developer/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk"
target=aarch64-apple-ios
var=aarch64_apple_ios
lib="$CARGO_TARGET_DIR/$target/release/libwgm_probe.a"
xcf="$ios/CWgmeshProbe.xcframework"

step() { printf '\n==> %s\n' "$*"; }
die() { echo "error: $*" >&2; exit 1; }

step "Check tools and SDK"
for tool in cargo clang llvm-ar llvm-nm llvm-objdump; do
    command -v "$tool" >/dev/null || die "$tool not found on PATH"
done
[[ -d "$sdk" ]] || die "missing iPhoneOS SDK at $sdk (xtool sdk install, then patch-sdk.sh)"
rustup target list --installed | grep -qx "$target" || die "rustup target add $target"
echo "iPhoneOS SDK: $(readlink -f "$sdk")"

# Without SDKROOT the cc crate (which builds ring's C and assembly) calls xcrun, which does not exist here.
step "Build the static library for $target (release)"
cd "$crate"
env SDKROOT="$sdk" "CC_$var=clang" "AR_$var=llvm-ar" \
    "CFLAGS_$var=-target arm64-apple-ios$IPHONEOS_DEPLOYMENT_TARGET -isysroot $sdk" \
    cargo rustc --lib --release --target "$target" --crate-type staticlib

step "Verify the archive: Mach-O arm64, platform ios, the C symbol present"
headers="$(llvm-objdump --macho --private-headers "$lib")"
members="$(llvm-ar t "$lib" | wc -l)"
arm64="$(grep -cE '^ *MH_MAGIC_64 +ARM64 ' <<<"$headers" || true)"
echo "archive members: $members, Mach-O 64-bit ARM64 objects: $arm64"
[[ "$arm64" == "$members" ]] || die "only $arm64 of $members members are ARM64 Mach-O objects"
grep -qE "platform (ios|2)$" <<<"$headers" || grep -qE 'cmd LC_VERSION_MIN_IPHONEOS' <<<"$headers" ||
    die "no iOS platform load command in $lib"
# llvm-nm exits non-zero for archive members without symbols; read its output, not its status.
syms="$(llvm-nm --defined-only "$lib" 2>/dev/null || true)"
grep -E ' T _wgm_probe_aead$' <<<"$syms" || die "_wgm_probe_aead not exported"
grep -E ' T _wgm_probe_runtime_start$' <<<"$syms" || die "_wgm_probe_runtime_start not exported"
echo "ring ChaCha20 symbols: $(grep -cE 'ring_core_.*chacha20' <<<"$syms" || true)"

step "Assemble $xcf by hand"
rm -rf "$xcf"
mkdir -p "$xcf/ios-arm64/Headers"
cp "$lib" "$xcf/ios-arm64/libwgm_probe.a"
cp "$crate/include/wgm_probe.h" "$crate/include/module.modulemap" "$xcf/ios-arm64/Headers/"
cat >"$xcf/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>AvailableLibraries</key>
	<array>
		<dict>
			<key>BinaryPath</key>
			<string>libwgm_probe.a</string>
			<key>HeadersPath</key>
			<string>Headers</string>
			<key>LibraryIdentifier</key>
			<string>ios-arm64</string>
			<key>LibraryPath</key>
			<string>libwgm_probe.a</string>
			<key>SupportedArchitectures</key>
			<array>
				<string>arm64</string>
			</array>
			<key>SupportedPlatform</key>
			<string>ios</string>
		</dict>
	</array>
	<key>CFBundlePackageType</key>
	<string>XFWK</string>
	<key>XCFrameworkFormatVersion</key>
	<string>1.0</string>
</dict>
</plist>
PLIST
find "$xcf" -type f | sort | sed "s|^$ios/||"
ls -l "$xcf/ios-arm64/libwgm_probe.a"
echo "done"
