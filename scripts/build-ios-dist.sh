#!/usr/bin/env bash
# Canonical iOS staticlib cross-compiler, header bundler, SHA256SUMS generator,
# and host-path native auditor for Project StrongHold (used by CI and offload wrapper).
set -euo pipefail

cd "$(dirname "$0")/.."

target_dir="$(python3 -I -B -c 'import json, subprocess; print(json.loads(subprocess.check_output(["cargo", "metadata", "--format-version", "1", "--no-deps"], text=True))["target_directory"])')"
[[ -n "$target_dir" ]] || { echo "build-ios-dist: failed to resolve Cargo target_directory" >&2; exit 1; }

SEP="$(printf '\x1f')"
FLAGS="--remap-path-prefix=${PWD}=/stronghold${SEP}--remap-path-prefix=${HOME}/.cargo=/cargo${SEP}--remap-path-prefix=${HOME}/.rustup=/rustup"
if [[ "$target_dir" != "${PWD}/target" ]]; then
  FLAGS="--remap-path-prefix=${target_dir}=/stronghold/target${SEP}${FLAGS}"
fi

CARGO_ENCODED_RUSTFLAGS="$FLAGS" \
  cargo rustc --release --locked -p stronghold-ffi --target aarch64-apple-ios --crate-type staticlib
CARGO_ENCODED_RUSTFLAGS="$FLAGS" \
  cargo rustc --release --locked -p stronghold-ffi --target aarch64-apple-ios-sim --crate-type staticlib

rm -rf dist/ios && mkdir -p dist/ios/iphoneos dist/ios/iphonesimulator
cp -f "$target_dir/aarch64-apple-ios/release/libstronghold_ffi.a" dist/ios/libstronghold_ffi.a
cp -f "$target_dir/aarch64-apple-ios/release/libstronghold_ffi.a" dist/ios/iphoneos/libstronghold_ffi.a
cp -f "$target_dir/aarch64-apple-ios-sim/release/libstronghold_ffi.a" dist/ios/iphonesimulator/libstronghold_ffi.a
cp -f mobile/ios/Sources/CStrongHoldFfi/include/stronghold_ffi.h dist/ios/stronghold_ffi.h

python3 -I -B scripts/audit-native.py \
  dist/ios/libstronghold_ffi.a \
  dist/ios/iphoneos/libstronghold_ffi.a \
  dist/ios/iphonesimulator/libstronghold_ffi.a

(
  cd dist/ios
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum \
      libstronghold_ffi.a \
      iphoneos/libstronghold_ffi.a \
      iphonesimulator/libstronghold_ffi.a \
      stronghold_ffi.h > SHA256SUMS
  else
    shasum -a 256 \
      libstronghold_ffi.a \
      iphoneos/libstronghold_ffi.a \
      iphonesimulator/libstronghold_ffi.a \
      stronghold_ffi.h > SHA256SUMS
  fi
)

echo "build-ios-dist OK (dist/ios/{libstronghold_ffi.a,iphoneos/*,iphonesimulator/*,stronghold_ffi.h,SHA256SUMS})"
