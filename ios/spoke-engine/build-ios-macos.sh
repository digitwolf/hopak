#!/usr/bin/env bash
# Build the Hopak iOS spoke engine (`libhpk_spoke.a`) on macOS (Xcode + Rust) and package it as
# `ios/CHopakSpoke.xcframework` for XcodeGen / TestFlight / App Store builds.
#
# Usage: ios/spoke-engine/build-ios-macos.sh
# Needs: Xcode command-line tools, rustup target `aarch64-apple-ios`, `protoc`, and `cmake`.
set -euo pipefail

crate="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ios="$(cd "$crate/.." && pwd)"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$crate/target}"
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-17.0}"
target="aarch64-apple-ios"
lib="$CARGO_TARGET_DIR/$target/release/libhpk_spoke.a"
xcf="$ios/CHopakSpoke.xcframework"

step() { printf '\n==> %s\n' "$*"; }
die() { echo "error: $*" >&2; exit 1; }

step "Check macOS tools and iPhoneOS SDK"
[[ "$(uname -s)" == "Darwin" ]] || die "this script runs on macOS; on Linux use build-ios.sh"
for tool in cargo rustup xcrun xcodebuild protoc nm lipo; do
    command -v "$tool" >/dev/null || die "$tool not found on PATH"
done
sdk="$(xcrun --sdk iphoneos --show-sdk-path)"
[[ -d "$sdk" ]] || die "iPhoneOS SDK not found via xcrun"
rustup target list --installed | grep -qx "$target" || die "run: rustup target add $target"
echo "iPhoneOS SDK: $sdk"

step "Build static library for $target (release, LTO)"
cd "$crate"
# Do not override SDKROOT globally: host build.rs / proc-macro crates compile for macOS
# while cc-rs and clang select iPhoneOS.sdk automatically for aarch64-apple-ios via xcrun.
if [[ -n "${CARGO_FEATURES:-}" ]]; then
    read -r -a feature_args <<<"$CARGO_FEATURES"
    IPHONEOS_DEPLOYMENT_TARGET="$IPHONEOS_DEPLOYMENT_TARGET" \
        cargo rustc --lib --release --locked --target "$target" --crate-type staticlib "${feature_args[@]}"
else
    IPHONEOS_DEPLOYMENT_TARGET="$IPHONEOS_DEPLOYMENT_TARGET" \
        cargo rustc --lib --release --locked --target "$target" --crate-type staticlib
fi

step "Verify Mach-O architecture and exported C ABI symbols"
lipo -info "$lib" | grep -q "arm64" || die "$lib is not arm64"
syms="$(nm -gU "$lib" 2>/dev/null || true)"
declared="$(grep -oE '\bhpk_[a-z_]+\(' "$crate/include/hpk_spoke.h" | tr -d '(' | sort -u)"
[[ -n "$declared" ]] || die "no hpk_* functions found in include/hpk_spoke.h"
for fn in $declared; do
    grep -qE " T _$fn\$" <<<"$syms" || die "_$fn is declared in hpk_spoke.h but not exported"
done
exported="$(grep -oE ' T _hpk_[a-z_]+$' <<<"$syms" | sed 's/ T _//' | sort -u)"
[[ "$exported" == "$declared" ]] || die "exported hpk_ symbols differ from header: $(diff <(echo "$declared") <(echo "$exported") | tr '\n' ' ')"
echo "exported: $(tr '\n' ' ' <<<"$exported")"

step "Create $xcf with xcodebuild"
rm -rf "$xcf"
xcodebuild -create-xcframework \
    -library "$lib" \
    -headers "$crate/include" \
    -output "$xcf"

ls -lh "$xcf/ios-arm64/libhpk_spoke.a"
echo "done"
