#!/usr/bin/env bash
# Build the Android APK (android/app/build/outputs/apk/release/app-release.apk).
#
# Needs: Android SDK (ANDROID_HOME) with platform 35, the NDK (ANDROID_NDK_HOME),
#   rustup target add aarch64-linux-android x86_64-linux-android
#   cargo install cargo-ndk
# and Gradle 8.11 or newer.
set -euo pipefail
cd "$(dirname "$0")/.."
ABIS=${ABIS:-"arm64-v8a x86_64"}
args=()
for a in $ABIS; do args+=(-t "$a"); done
cargo ndk "${args[@]}" -P 26 -o android/app/src/main/jniLibs build --release -p yy-network-android
cd android
${GRADLE:-gradle} --no-daemon assembleRelease
ls -la app/build/outputs/apk/release/
