#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo ndk -t arm64-v8a -t x86_64 -o android/app/src/main/jniLibs build -p android-ffi --release
echo "Built libandroid_ffi.so into android/app/src/main/jniLibs/"
