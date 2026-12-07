#!/usr/bin/env bash
# Cross-compile the unified Hopak mobile engine (`libhopak_mobile.a`) for `aarch64-linux-android`
# (arm64-v8a, API 29+) on Linux using the Android NDK LLVM toolchain, and verify ELF architecture
# and exported C ABI symbol parity with `hpk_spoke.h` and `hopak_ffi.h`.
#
# Usage: android/rust-bridge/build-android.sh
set -euo pipefail

crate="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
android_dir="$(cd "$crate/.." && pwd)"
repo_root="$(cd "$android_dir/.." && pwd)"

export PATH="$HOME/.cargo/bin:$HOME/.local/share/mise/shims:$HOME/.local/bin:$PATH"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$crate/target}"

sdk_root="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
[[ -d "$sdk_root" ]] || { echo "error: Android SDK not found at $sdk_root" >&2; exit 1; }

if [[ -n "${ANDROID_NDK_HOME:-}" && -d "${ANDROID_NDK_HOME}" ]]; then
    ndk="$ANDROID_NDK_HOME"
else
    ndk="$(find "$sdk_root/ndk" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort -V | tail -n 1)"
fi
[[ -n "$ndk" && -d "$ndk" ]] || { echo "error: Android NDK not found under $sdk_root/ndk" >&2; exit 1; }

ndk_bin="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
api="${ANDROID_API_LEVEL:-29}"
target="aarch64-linux-android"
cc_bin="$ndk_bin/aarch64-linux-android${api}-clang"
cxx_bin="$ndk_bin/aarch64-linux-android${api}-clang++"
ar_bin="$ndk_bin/llvm-ar"
nm_bin="$ndk_bin/llvm-nm"
readelf_bin="$ndk_bin/llvm-readelf"
ranlib_bin="$ndk_bin/llvm-ranlib"

step() { printf '\n==> %s\n' "$*"; }
die() { echo "error: $*" >&2; exit 1; }

step "Verify Android NDK toolchain and Rust target"
for bin in "$cc_bin" "$cxx_bin" "$ar_bin" "$nm_bin" "$readelf_bin" "$ranlib_bin"; do
    [[ -x "$bin" ]] || die "missing NDK binary: $bin"
done
command -v cmake >/dev/null || die "cmake not found on PATH"
command -v protoc >/dev/null || die "protoc not found on PATH"
rustup target list --installed | grep -qx "$target" || die "run: rustup target add $target"
echo "Android NDK: $ndk (API $api)"

read -r -a feature_args <<<"${CARGO_FEATURES:-}"
jobs="${JOBS:-4}"

step "Build release staticlib ($target, LTO, panic=abort)"
cd "$crate"
env \
    ANDROID_NDK_HOME="$ndk" \
    ANDROID_NDK_ROOT="$ndk" \
    CC_aarch64_linux_android="$cc_bin" \
    CXX_aarch64_linux_android="$cxx_bin" \
    AR_aarch64_linux_android="$ar_bin" \
    RANLIB_aarch64_linux_android="$ranlib_bin" \
    CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$cc_bin" \
    CARGO_TARGET_AARCH64_LINUX_ANDROID_AR="$ar_bin" \
    CMAKE_TOOLCHAIN_FILE_aarch64_linux_android="$ndk/build/cmake/android.toolchain.cmake" \
    ANDROID_ABI="arm64-v8a" \
    ANDROID_PLATFORM="android-${api}" \
    cargo rustc -j "$jobs" --lib --release --target "$target" --crate-type staticlib "${feature_args[@]}"

lib="$CARGO_TARGET_DIR/$target/release/libhopak_mobile.a"
[[ -f "$lib" ]] || die "expected archive not produced at $lib"

step "Verify ELF AArch64 objects and C ABI symbol parity"
headers="$("$readelf_bin" -h "$lib" 2>/dev/null)"
aarch64_count="$(grep -c 'Machine:.*AArch64' <<<"$headers" || true)"
[[ "$aarch64_count" -gt 0 ]] || die "no ELF AArch64 objects found in $lib"
echo "ELF AArch64 archive members: $aarch64_count"

syms="$("$nm_bin" --defined-only --extern-only "$lib" 2>/dev/null || true)"
spoke_decl="$(grep -oE '\bhpk_[a-z_]+\(' "$repo_root/ios/spoke-engine/include/hpk_spoke.h" | tr -d '(' | sort -u)"
member_decl="$(grep -oE '\bhpk_member_[a-z_]+\(' "$repo_root/crates/hopak-ffi/include/hopak_ffi.h" | tr -d '(' | sort -u)"
expected="$(printf '%s\n%s\n' "$spoke_decl" "$member_decl" | sort -u)"

for fn in $expected; do
    grep -qE " T ${fn}\$" <<<"$syms" || die "symbol '$fn' declared in header but missing from $lib"
done
echo "Verified exported C ABI symbols ($(wc -w <<<"$expected" | tr -d ' ')): $(tr '\n' ' ' <<<"$expected")"

out_dir="$android_dir/app/src/main/jniLibs-static/arm64-v8a"
mkdir -p "$out_dir"
cp "$lib" "$out_dir/libhopak_mobile.a"
chmod +x "$crate/build-android.sh" 2>/dev/null || true
ls -lh "$out_dir/libhopak_mobile.a"
echo "done"
