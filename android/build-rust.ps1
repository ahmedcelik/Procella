# Builds the shared Rust CryFS core (`crates/android-ffi`) into Android jniLibs.
# Prerequisites:
#   1. Android NDK installed (Android Studio -> SDK Manager -> SDK Tools -> NDK)
#   2. rustup target add aarch64-linux-android x86_64-linux-android
#   3. cargo install cargo-ndk
$ErrorActionPreference = "Stop"
Push-Location (Join-Path $PSScriptRoot "..")
try {
    cargo ndk -t arm64-v8a -t x86_64 -o android/app/src/main/jniLibs build -p android-ffi --release
    Write-Host "Built libandroid_ffi.so into android/app/src/main/jniLibs/" -ForegroundColor Green
} finally {
    Pop-Location
}
