cmake_minimum_required(VERSION 3.22.1)
project(hopak_jni LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

set(REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../../../..")
set(STATIC_LIB "${CMAKE_CURRENT_SOURCE_DIR}/../jniLibs-static/${ANDROID_ABI}/libhopak_mobile.a")

if(NOT EXISTS "${STATIC_LIB}")
    message(FATAL_ERROR "Missing ${STATIC_LIB}; run android/rust-bridge/build-android.sh first.")
endif()

add_library(hopak_mobile STATIC IMPORTED)
set_target_properties(hopak_mobile PROPERTIES IMPORTED_LOCATION "${STATIC_LIB}")

add_library(hopak_jni SHARED hopak_jni.c)

target_include_directories(hopak_jni PRIVATE
    "${REPO_ROOT}/ios/spoke-engine/include"
    "${REPO_ROOT}/crates/hopak-ffi/include"
)

target_compile_options(hopak_jni PRIVATE
    -Wall
    -Wextra
    -Werror
    -fvisibility=hidden
)

# Enforce 16 KiB ELF segment alignment for Android 15+ (API 35+) ARM64 compatibility
# and strip unused sections from the static Rust archive.
target_link_options(hopak_jni PRIVATE
    "-Wl,-z,max-page-size=16384"
    "-Wl,--gc-sections"
)

find_library(ANDROID_LOG_LIB log REQUIRED)

target_link_libraries(hopak_jni PRIVATE
    hopak_mobile
    ${ANDROID_LOG_LIB}
    dl
    m
)
