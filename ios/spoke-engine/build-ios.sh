#!/usr/bin/env bash
# Spoke mode: cross-compile the spoke engine for aarch64-apple-ios on Linux (no Xcode) and wrap the static
# library in a hand-made XCFramework that ios/Package.swift can consume as the binary target CHopakSpoke
# (DESIGN.md section 11.2, build steps 3 and 4; modelled on ios/rust-probe/build-ios.sh).
#
#   ios/CHopakSpoke.xcframework/             gitignored build product (*.xcframework/)
#     Info.plist                             CFBundlePackageType XFWK, one library: ios-arm64
#     ios-arm64/libhpk_spoke.a               aarch64-apple-ios staticlib, release (LTO, panic = abort)
#     ios-arm64/Headers/{hpk_spoke.h,module.modulemap}
#
# Usage: ios/spoke-engine/build-ios.sh        (idempotent)
# Needs: rustup target add aarch64-apple-ios; swiftly's Swift 6.4 toolchain (clang, llvm-ar,
#        llvm-objdump, llvm-nm); the xtool iOS SDK and its ld64.lld in ~/.swiftpm/swift-sdks/darwin.artifactbundle.
#
# Why a linker although the product is a static archive: gotatun declares crate-type cdylib and staticlib
# besides rlib, so Cargo links a libgotatun.dylib for the target as a side product. That link needs a real
# Mach-O linker. The toolchain's own ld64.lld cannot load (it wants libxml2.so.2), so clang is pointed at the
# statically linked ld64.lld of the xtool bundle.
#
# Why `cargo rustc --crate-type staticlib` rather than `cargo build`: with both crate types of Cargo.toml
# (staticlib for iOS, rlib for the tests and the harness) Cargo cannot run LTO, and every object then carries
# its LLVM bitcode as well (37 MB, and llvm-nm 21 cannot read the symbols). Building the staticlib alone gets
# the release profile's fat LTO: one object for the crate graph, about 8 MB with std's objects.
set -euo pipefail

crate="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ios="$(cd "$crate/.." && pwd)"
export PATH="$HOME/.local/share/swiftly/bin:$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$crate/target}"
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-17.0}"
bundle="$HOME/.swiftpm/swift-sdks/darwin.artifactbundle"
sdk="$bundle/Developer/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk"
ld64="$bundle/toolset/bin/ld64.lld"
target=aarch64-apple-ios
var=aarch64_apple_ios
lib="$CARGO_TARGET_DIR/$target/release/libhpk_spoke.a"
xcf="$ios/CHopakSpoke.xcframework"
jobs="${JOBS:-4}"

step() { printf '\n==> %s\n' "$*"; }
die() { echo "error: $*" >&2; exit 1; }

step "Check tools and SDK"
for tool in cargo clang llvm-ar llvm-nm llvm-objdump; do
    command -v "$tool" >/dev/null || die "$tool not found on PATH"
done
[[ -d "$sdk" ]] || die "missing iPhoneOS SDK at $sdk (xtool sdk install, then patch-sdk.sh)"
[[ -x "$ld64" ]] || die "missing $ld64 (it comes with the xtool SDK bundle)"
rustup target list --installed | grep -qx "$target" || die "rustup target add $target"
echo "iPhoneOS SDK: $(readlink -f "$sdk")"

# Optional backend feature override, e.g.:
#   CARGO_FEATURES="--no-default-features --features backend-quinn" ./build-ios.sh
#   CARGO_FEATURES="--no-default-features --features backend-gotatun" ./build-ios.sh
read -r -a feature_args <<<"${CARGO_FEATURES:-}"

# Without SDKROOT the cc crate (which builds ring's C and assembly) calls xcrun, which does not exist here.
step "Build the static library for $target (release)"
cd "$crate"
env SDKROOT="$sdk" "CC_$var=clang" "AR_$var=llvm-ar" \
    "CFLAGS_$var=-target arm64-apple-ios$IPHONEOS_DEPLOYMENT_TARGET -isysroot $sdk" \
    CARGO_TARGET_AARCH64_APPLE_IOS_LINKER=clang \
    CARGO_TARGET_AARCH64_APPLE_IOS_RUSTFLAGS="-C link-arg=-fuse-ld=lld -C link-arg=--ld-path=$ld64 -C link-arg=-isysroot -C link-arg=$sdk" \
    cargo rustc -j "$jobs" --lib --release --locked --target "$target" --crate-type staticlib "${feature_args[@]}"

step "Verify the archive: Mach-O arm64, platform ios, the C symbols present"
headers="$(llvm-objdump --macho --private-headers "$lib")"
# The listing is captured once and tested as a string: `llvm-ar t | grep -q` under pipefail can lose
# llvm-ar to SIGPIPE when grep matches early, and a negated pipeline would then pass exactly when it
# should fail.
listing="$(llvm-ar t "$lib")"
members="$(wc -l <<<"$listing")"
arm64="$(grep -cE '^ *MH_MAGIC_64 +ARM64 ' <<<"$headers" || true)"
echo "archive members: $members, Mach-O 64-bit ARM64 objects: $arm64"
[[ "$arm64" == "$members" ]] || die "only $arm64 of $members members are ARM64 Mach-O objects"
# After fat LTO the crate graph is one object; std's prebuilt objects stay separate (and carry bitcode).
if grep -qE '^(gotatun|tokio)' <<<"$listing"; then
    die "per-crate objects in the archive: LTO did not run"
fi
grep -qE "platform (ios|2)$" <<<"$headers" || grep -qE 'cmd LC_VERSION_MIN_IPHONEOS' <<<"$headers" ||
    die "no iOS platform load command in $lib"
# llvm-nm exits non-zero for archive members without symbols; read its output, not its status.
syms="$(llvm-nm --defined-only --extern-only "$lib" 2>/dev/null || true)"
# Every function the header declares must be exported, and nothing else may carry our prefixes.
declared="$(grep -oE '\bhpk_[a-z_]+\(' "$crate/include/hpk_spoke.h" | tr -d '(' | sort -u)"
[[ -n "$declared" ]] || die "no functions found in include/hpk_spoke.h"
for fn in $declared; do
    grep -qE " T _$fn\$" <<<"$syms" || die "_$fn is declared in hpk_spoke.h but not exported"
done
exported="$(grep -oE ' T _hpk_[a-z_]+$' <<<"$syms" | sed 's/ T _//' | sort -u)"
[[ "$exported" == "$declared" ]] || die "exported hpk_ symbols differ from the header: $(diff <(echo "$declared") <(echo "$exported") | tr '\n' ' ')"
echo "exported: $(tr '\n' ' ' <<<"$exported")"
echo "ring ChaCha20 symbols: $(grep -cE 'ring_core_.*chacha20' <<<"$syms" || true)"

step "Assemble $xcf by hand"
rm -rf "$xcf"
mkdir -p "$xcf/ios-arm64/Headers"
cp "$lib" "$xcf/ios-arm64/libhpk_spoke.a"
cp "$crate/include/hpk_spoke.h" "$crate/include/module.modulemap" "$xcf/ios-arm64/Headers/"
cat >"$xcf/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>AvailableLibraries</key>
	<array>
		<dict>
			<key>BinaryPath</key>
			<string>libhpk_spoke.a</string>
			<key>HeadersPath</key>
			<string>Headers</string>
			<key>LibraryIdentifier</key>
			<string>ios-arm64</string>
			<key>LibraryPath</key>
			<string>libhpk_spoke.a</string>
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
ls -l "$xcf/ios-arm64/libhpk_spoke.a"
echo "done"
