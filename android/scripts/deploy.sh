#!/usr/bin/env bash
# Build, verify, and deploy the Hopak Android client from Linux (designs/android-tablet-client.md).
#
# Usage:
#   android/scripts/deploy.sh                # build Rust + APK, verify 16 KiB ELF alignment, install & launch on connected tablet
#   android/scripts/deploy.sh build          # build Rust + APK + run unit tests without touching a connected device
#   ANDROID_SERIAL=<serial> android/scripts/deploy.sh
set -euo pipefail

android_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$android_dir"

export PATH="$HOME/.cargo/bin:$HOME/.local/share/mise/shims:$HOME/.local/bin:$PATH"
sdk_root="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
export ANDROID_HOME="$sdk_root"
export ANDROID_SDK_ROOT="$sdk_root"

step() { printf '\n==> %s\n' "$*"; }
die() { echo "error: $*" >&2; exit 1; }

[[ -d "$sdk_root" ]] || die "Android SDK not found at $sdk_root"

# Generate gitignored local.properties dynamically so no user home path is ever committed.
printf 'sdk.dir=%s\n' "$sdk_root" >"$android_dir/local.properties"

if [[ ! -f "$android_dir/app/src/main/jniLibs-static/arm64-v8a/libhopak_mobile.a" ]]; then
    step "Cross-compiling Rust mobile static archive (libhopak_mobile.a)"
    "$android_dir/rust-bridge/build-android.sh"
fi

step "Running JVM unit tests and assembling Debug APK"
./gradlew testDebugUnitTest assembleDebug

apk="$android_dir/app/build/outputs/apk/debug/app-debug.apk"
[[ -f "$apk" ]] || die "APK not produced at $apk"

step "Verifying 16 KiB ELF LOAD segment alignment on libhopak_jni.so (Android 15+ requirement)"
so_file="$(find "$android_dir/app/build/intermediates/merged_native_libs/debug" -name "libhopak_jni.so" | head -n 1)"
if [[ -n "$so_file" ]] && command -v llvm-readelf >/dev/null 2>&1; then
    align_lines="$(llvm-readelf -l "$so_file" | awk '$1 == "LOAD" {print $NF}')"
    echo "LOAD segment alignments: $(tr '\n' ' ' <<<"$align_lines")"
    for al in $align_lines; do
        if [[ "$al" != "0x4000" && "$al" != "0x10000" ]]; then
            die "libhopak_jni.so LOAD alignment $al is smaller than 16 KiB (0x4000)"
        fi
    done
fi
ls -lh "$apk"

if [[ "${1:-}" == "build" ]]; then
    echo "Build complete (skipping device install)."
    exit 0
fi

step "Deploying and launching on connected Android device"
serial="${ANDROID_SERIAL:-}"
if [[ -z "$serial" ]]; then
    serial="$(adb devices | awk 'NR>1 && $2=="device" {print $1; exit}')"
fi
[[ -n "$serial" ]] || die "no online Android device found via adb devices"

if command -v android >/dev/null 2>&1; then
    android install --device="$serial" --apks="$apk"
else
    adb -s "$serial" install -r "$apk"
fi
adb -s "$serial" shell am start -n org.hopak.app/.MainActivity
echo "Launched org.hopak.app on connected device."
