#!/usr/bin/env bash
# Builds the core for Android with the NDK (docs/phones.md, "The core on
# phones"), or builds its tests and runs them on a device or emulator over adb.
#
#   tools/android-core.sh build [abi...]   # libpassbundle_core.so into app/android/app/src/main/jniLibs/<abi>/,
#                                          # and the certificate checks' Kotlin half (checked) into app/android/rustls-maven
#   tools/android-core.sh test [abi]       # the core's tests, on the device adb sees
#
# ABIs: arm64-v8a (phones) and x86_64 (the emulator); both by default for a
# build, x86_64 for tests. Needs the NDK (ANDROID_NDK_HOME, or the newest in
# $ANDROID_HOME/ndk) and the Rust targets (rustup target add
# aarch64-linux-android x86_64-linux-android).
set -euo pipefail
cd "$(dirname "$0")/.."

# Android 10, the oldest the apps support.
API=29

ndk="${ANDROID_NDK_HOME:-}"
if [ -z "$ndk" ]; then
  sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}}"
  ndk=$(ls -d "$sdk"/ndk/*/ 2> /dev/null | sort -V | tail -1)
fi
[ -d "$ndk" ] || { echo "No Android NDK: set ANDROID_NDK_HOME." >&2; exit 1; }
case "$(uname -s)" in
  Darwin) host=darwin-x86_64 ;;
  *) host=linux-x86_64 ;;
esac
toolchain="$ndk/toolchains/llvm/prebuilt/$host/bin"

triple() {
  case "$1" in
    arm64-v8a) echo aarch64-linux-android ;;
    x86_64) echo x86_64-linux-android ;;
    *) echo "Unknown ABI: $1 (arm64-v8a or x86_64)" >&2; exit 1 ;;
  esac
}

# The NDK's compiler and linker for one target, as cargo and cc-rs read them.
use_ndk() {
  local t=$1 upper
  upper=$(echo "$t" | tr 'a-z-' 'A-Z_')
  export "CC_${t//-/_}=$toolchain/$t$API-clang"
  export "AR_${t//-/_}=$toolchain/llvm-ar"
  export "CARGO_TARGET_${upper}_LINKER=$toolchain/$t$API-clang"
}

command=${1:-build}
shift || true
case "$command" in
  build)
    abis=("$@")
    [ ${#abis[@]} -gt 0 ] || abis=(arm64-v8a x86_64)
    for abi in "${abis[@]}"; do
      t=$(triple "$abi")
      use_ndk "$t"
      (cd core && cargo build --locked --release --features ffi --target "$t")
      out="app/android/app/src/main/jniLibs/$abi"
      mkdir -p "$out"
      cp "core/target/$t/release/libpassbundle_core.so" "$out/"
      echo "$out/libpassbundle_core.so: $(wc -c < "$out/libpassbundle_core.so") bytes"
    done
    # Android's certificate checks have a Kotlin half, which the project
    # publishes on its own Maven branch. The app's Gradle build takes it from
    # here, at the version Cargo.lock has, only if it's the file pinned in
    # app/android/rustls-platform-verifier.sha256.
    version=$(grep -A1 '^name = "rustls-platform-verifier-android"$' core/Cargo.lock | sed -n 's/^version = "\(.*\)"$/\1/p')
    [ -n "$version" ] || { echo "rustls-platform-verifier-android isn't in core/Cargo.lock" >&2; exit 1; }
    repo="app/android/rustls-maven/org/rustls/rustls-platform-verifier/$version"
    base="https://github.com/rustls/rustls-platform-verifier/raw/maven-archive/android-release-support/maven/org/rustls/rustls-platform-verifier/$version"
    rm -rf app/android/rustls-maven
    mkdir -p "$repo"
    for file in "rustls-platform-verifier-$version.aar" "rustls-platform-verifier-$version.pom"; do
      pinned=$(awk -v v="$version" -v f="$file" '$1 == v && $2 == f { print $3 }' app/android/rustls-platform-verifier.sha256)
      [ -n "$pinned" ] || { echo "No pinned checksum for $file in app/android/rustls-platform-verifier.sha256" >&2; exit 1; }
      curl -fsSL -o "$repo/$file" "$base/$file"
      got=$(shasum -a 256 "$repo/$file" | cut -d' ' -f1)
      [ "$got" = "$pinned" ] || { echo "$file isn't the pinned file (got $got)" >&2; rm -rf app/android/rustls-maven; exit 1; }
    done
    ;;
  test)
    abi=${1:-x86_64}
    t=$(triple "$abi")
    use_ndk "$t"
    # The test programs, as cargo lists them.
    programs=$(cd core && cargo test --locked --features ffi --target "$t" --no-run --message-format=json 2> /dev/null |
      python3 -c 'import json, sys
for line in sys.stdin:
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and m.get("executable") and m["profile"]["test"]:
        print(m["executable"])')
    dir=/data/local/tmp/passbundle-core-tests
    adb shell "rm -rf $dir && mkdir -p $dir"
    failed=0
    for program in $programs; do
      name=$(basename "$program")
      adb push "$program" "$dir/$name" > /dev/null
      echo "== $name"
      # Run from the core's folder layout: the tests read their vectors at build time.
      if ! adb shell "cd $dir && TMPDIR=$dir ./$name"; then
        failed=1
      fi
      # Each program goes once it has run: debug builds are about 200 MB
      # each, and together they're more than the emulator's storage.
      adb shell "rm -f $dir/$name"
    done
    adb shell "rm -rf $dir"
    exit $failed
    ;;
  *)
    echo "Usage: $0 build [abi...] | test [abi]" >&2
    exit 1
    ;;
esac
