#!/usr/bin/env bash
# בונה את libfwcore.so לכל הארכיטקטורות של אנדרואיד ומניח אותו ב-jniLibs.
# דרישות חד-פעמיות:
#   rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
#   cargo install cargo-ndk
#   export ANDROID_NDK_HOME=/path/to/ndk
set -euo pipefail
cd "$(dirname "$0")/core"
cargo ndk \
  -t arm64-v8a -t armeabi-v7a -t x86_64 \
  -o ../android/app/src/main/jniLibs \
  build --release
echo "נבנה: android/app/src/main/jniLibs/"
