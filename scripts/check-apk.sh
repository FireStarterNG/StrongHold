#!/usr/bin/env bash
# Audits a signed StrongHold Android release APK:
# 1. `aapt2 dump badging` package/version verification against `mobile/android/app/build.gradle.kts` (Single Source of Truth).
# 2. `zipalign -c -P 16 4` (16 KiB uncompressed `.so` page alignment inside the ZIP).
# 3. `scripts/audit-native.py` (`arm64-v8a` & `x86_64` presence, `ZIP_STORED`, ELF `PT_LOAD >= 0x4000`, 0 host paths).
# 4. Exact 3-permission `aapt2` manifest allowlist with explicit `0` `INTERNET` check.
# 5. `apksigner` v2/v3 verification + SHA-256 certificate pin against `.release-cert.sha256` when `CHECK_RELEASE_CERT=1`.
set -euo pipefail

cd "$(dirname "$0")/.."

if [[ $# -lt 1 ]]; then
  echo "Usage: scripts/check-apk.sh <path-to-apk>" >&2
  exit 1
fi

apk="$1"
[[ -f "$apk" ]] || { echo "check-apk: APK not found: $apk" >&2; exit 1; }
: "${ANDROID_HOME:?ANDROID_HOME must be set}"

bt="$ANDROID_HOME/build-tools/36.0.0"
[[ -d "$bt" ]] || { echo "check-apk: Android build-tools 36.0.0 missing at $bt" >&2; exit 1; }

ndk_dir="${ANDROID_NDK_HOME:-$ANDROID_HOME/ndk/27.0.12077973}"
default_readelf="$ndk_dir/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf"
if [[ -z "${READELF:-}" && -x "$default_readelf" ]]; then
  export READELF="$default_readelf"
fi

gradle_file="mobile/android/app/build.gradle.kts"
expected_vcode="$(sed -nE 's/^[[:space:]]*versionCode[[:space:]]*=[[:space:]]*([0-9]+).*/\1/p' "$gradle_file" | head -n 1)"
expected_vname="$(sed -nE 's/^[[:space:]]*versionName[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' "$gradle_file" | head -n 1)"
[[ -n "$expected_vcode" && -n "$expected_vname" ]] || {
  echo "check-apk: unable to parse versionCode/versionName from $gradle_file" >&2
  exit 1
}

badging_out="$("$bt/aapt2" dump badging "$apk")"
package_line="${badging_out%%$'\n'*}"
expected_prefix="package: name='org.stronghold.vault' versionCode='${expected_vcode}' versionName='${expected_vname}'"
if [[ "$package_line" != "${expected_prefix}"* ]]; then
  echo "check-apk: APK package/version mismatch! Expected prefix: ${expected_prefix}" >&2
  echo "check-apk: Actual badging line: ${package_line}" >&2
  exit 1
fi
printf '%s\n' "$package_line"

"$bt/zipalign" -c -P 16 4 "$apk"
python3 -I -B scripts/audit-native.py "$apk"

raw_perms="$("$bt/aapt2" dump permissions "$apk")"
if printf '%s\n' "$raw_perms" | grep -qi "android\.permission\.INTERNET"; then
  echo "check-apk: FATAL — android.permission.INTERNET detected in APK!" >&2
  exit 1
fi

expected_perms="$(printf '%s\n' \
  "android.permission.USE_BIOMETRIC" \
  "android.permission.USE_FINGERPRINT" \
  "org.stronghold.vault.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION" | sort)"
actual_perms="$(printf '%s\n' "$raw_perms" | sed -nE "s/^uses-permission: name='([^']+)'.*/\1/p" | sort)"

if [[ "$actual_perms" != "$expected_perms" ]]; then
  echo "check-apk: permission set mismatch!" >&2
  diff -u <(printf '%s\n' "$expected_perms") <(printf '%s\n' "$actual_perms") >&2 || true
  exit 1
fi

"$bt/apksigner" verify --verbose "$apk" >/dev/null

if [[ "${CHECK_RELEASE_CERT:-1}" == "1" ]]; then
  [[ -s .release-cert.sha256 ]] || { echo "check-apk: .release-cert.sha256 missing" >&2; exit 1; }
  expected_cert="$(tr -d '[:space:]' < .release-cert.sha256 | tr '[:upper:]' '[:lower:]')"
  actual_cert="$("$bt/apksigner" verify --print-certs "$apk" 2>/dev/null \
    | sed -nE 's/^Signer #1 certificate SHA-256 digest:[[:space:]]*//p' \
    | head -n 1 \
    | tr -d '[:space:]' \
    | tr '[:upper:]' '[:lower:]')"
  if [[ -z "$actual_cert" || "$actual_cert" != "$expected_cert" ]]; then
    echo "check-apk: release certificate SHA-256 mismatch (expected $expected_cert, got ${actual_cert:-<empty>})" >&2
    exit 1
  fi
fi

echo "apk OK ($apk)"
