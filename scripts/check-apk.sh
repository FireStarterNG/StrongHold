#!/usr/bin/env bash
# Audits a signed StrongHold Android release APK:
# 1. `aapt2 dump badging` package/version verification against `mobile/android/app/build.gradle.kts` (Single Source of Truth).
# 2. `zipalign -c -P 16 4` (16 KiB uncompressed `.so` page alignment inside the ZIP).
# 3. `scripts/audit-native.py` (`arm64-v8a` & `x86_64` presence, `ZIP_STORED`, ELF `PT_LOAD >= 0x4000`, 0 host paths).
# 4. Compiled `AndroidManifest.xml` security flags (`debuggable` absent/false, `testOnly` absent/false, `<application android:memtagMode="sync">`).
# 5. Exact 3-permission `aapt2` manifest allowlist with explicit `0` `INTERNET` check.
# 6. `apksigner` v2/v3 verification + SHA-256 certificate pin against `.release-cert.sha256` when `CHECK_RELEASE_CERT=1`.
# 7. `100%` per-ZIP-entry `(file_size, compress_type, sha256)` equivalence against unsigned / Gradle reference APK when present or `UNSIGNED_REFERENCE_APK` is set.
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

xmltree_out="$("$bt/aapt2" dump xmltree "$apk" --file AndroidManifest.xml)"
python3 -I -B - "$xmltree_out" <<'PY'
import re
import sys

xmltree = sys.argv[1]
elem_re = re.compile(r"^(\s*)E:\s+([A-Za-z0-9_.-]+)\b")
attr_re = re.compile(
    r"^\s*A:\s+(?:http://schemas\.android\.com/apk/res/android:|android:)"
    r"(debuggable|testOnly|memtagMode)(?:\(0x[0-9a-fA-F]+\))?=(.+)$"
)
type_re = re.compile(r"^\(type\s+0x[0-9a-fA-F]+\)\s*")

FALSE_VALS = {"false", "0", "0x0", "0x00000000"}
SYNC_VALS = {"2", "0x2", "0x00000002", '"sync"', "sync"}

stack: list[tuple[int, str]] = []
saw_application = False
app_memtag: str | None = None
app_memtag_raw: str | None = None

for line in xmltree.splitlines():
    em = elem_re.match(line)
    if em:
        indent = len(em.group(1))
        tag = em.group(2)
        while stack and stack[-1][0] >= indent:
            stack.pop()
        stack.append((indent, tag))
        if tag == "application":
            saw_application = True
        continue

    am = attr_re.match(line)
    if am:
        attr_name, raw_rhs = am.group(1), am.group(2).strip()
        current_elem = stack[-1][1] if stack else "<root>"
        norm = raw_rhs.split(" (Raw:", 1)[0].strip()
        norm = type_re.sub("", norm).strip().lower()

        if attr_name in ("debuggable", "testOnly"):
            if norm not in FALSE_VALS:
                raise SystemExit(
                    f"check-apk: FATAL — android:{attr_name} is enabled/non-false on <{current_elem}> ({raw_rhs})"
                )
        elif attr_name == "memtagMode":
            if current_elem == "application":
                app_memtag = norm
                app_memtag_raw = raw_rhs
            elif norm not in SYNC_VALS:
                raise SystemExit(
                    f"check-apk: FATAL — <{current_elem}> overrides android:memtagMode away from sync ({raw_rhs})"
                )

if not saw_application:
    raise SystemExit("check-apk: FATAL — <application> element missing in compiled AndroidManifest.xml")
if app_memtag not in SYNC_VALS:
    raise SystemExit(
        f'check-apk: FATAL — <application> must set android:memtagMode="sync" (got {app_memtag_raw or "<absent>"})'
    )
PY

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

ref_apk=""
if [[ -n "${UNSIGNED_REFERENCE_APK:-}" ]]; then
  [[ -f "$UNSIGNED_REFERENCE_APK" ]] || {
    echo "check-apk: UNSIGNED_REFERENCE_APK not found: $UNSIGNED_REFERENCE_APK" >&2
    exit 1
  }
  ref_apk="$UNSIGNED_REFERENCE_APK"
elif [[ -f "mobile/android/app/build/outputs/apk/release/app-release-unsigned.apk" ]]; then
  ref_apk="mobile/android/app/build/outputs/apk/release/app-release-unsigned.apk"
else
  echo "apk-entry-equivalence NOT RUN (no unsigned reference)" >&2
fi

if [[ -n "$ref_apk" ]]; then
  if cmp -s "$ref_apk" "$apk" || "$bt/apksigner" verify "$ref_apk" >/dev/null 2>&1; then
    echo "check-apk: expected a separate unsigned reference APK, got a self-copy or signed APK" >&2
    exit 1
  fi
  python3 -I -B - "$ref_apk" "$apk" <<'PY'
import hashlib
import sys
import zipfile


def collect_zip_entries(path: str) -> dict[str, tuple[int, int, str]]:
    entries: dict[str, tuple[int, int, str]] = {}
    with zipfile.ZipFile(path, "r") as zf:
        infos = zf.infolist()
        if not infos:
            raise SystemExit(f"check-apk: empty ZIP archive: {path}")
        for info in infos:
            if info.filename in entries:
                raise SystemExit(f"check-apk: duplicate ZIP entry '{info.filename}' in {path}")
            digest = hashlib.sha256()
            total = 0
            with zf.open(info, "r") as stream:
                while True:
                    chunk = stream.read(65536)
                    if not chunk:
                        break
                    digest.update(chunk)
                    total += len(chunk)
            if total != info.file_size:
                raise SystemExit(
                    f"check-apk: size mismatch reading '{info.filename}' in {path} "
                    f"(header={info.file_size}, actual={total})"
                )
            entries[info.filename] = (info.file_size, info.compress_type, digest.hexdigest())
    return entries


ref_path, signed_path = sys.argv[1], sys.argv[2]
ref_entries = collect_zip_entries(ref_path)
signed_entries = collect_zip_entries(signed_path)

ref_names = set(ref_entries)
signed_names = set(signed_entries)
if ref_names != signed_names:
    missing = sorted(ref_names - signed_names)
    extra = sorted(signed_names - ref_names)
    raise SystemExit(
        f"check-apk: ZIP entry set mismatch between reference '{ref_path}' and '{signed_path}' "
        f"(missing={missing}, extra={extra})"
    )

mismatches: list[str] = []
for name in sorted(signed_names):
    if ref_entries[name] != signed_entries[name]:
        mismatches.append(f"{name}: ref={ref_entries[name]} != signed={signed_entries[name]}")
if mismatches:
    preview = "; ".join(mismatches[:5])
    raise SystemExit(
        f"check-apk: {len(mismatches)} ZIP entry equivalence mismatch(es) between '{ref_path}' and '{signed_path}': "
        f"{preview}"
    )

required_keys = (
    "classes.dex",
    "lib/arm64-v8a/libstronghold_ffi.so",
    "lib/x86_64/libstronghold_ffi.so",
)
for req in required_keys:
    if req not in signed_entries:
        raise SystemExit(f"check-apk: required entry '{req}' missing from '{signed_path}'")

n = len(signed_entries)
dex_sha = signed_entries["classes.dex"][2][:16]
arm64_sha = signed_entries["lib/arm64-v8a/libstronghold_ffi.so"][2][:16]
x86_64_sha = signed_entries["lib/x86_64/libstronghold_ffi.so"][2][:16]
print(
    f"apk-entry-equivalence OK ({n}/{n} ZIP entries byte-identical, "
    f"classes.dex={dex_sha}, arm64_so={arm64_sha}, x86_64_so={x86_64_sha})"
)
PY
fi

echo "apk OK ($apk)"
