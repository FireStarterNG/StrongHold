#!/usr/bin/env bash
# Unified verification gate for local development, `.githooks/pre-commit` (`--fast`), and CI.
# Usage: scripts/verify.sh [--fast] [--force]
# - `--fast`: skips artifact/Lean/Gradle packaging steps; if `.git/.verified-tree` (full gate) matches
#   `full_key` or `.git/.verified-fast-tree` matches `fast_code_key` (all non-doc/non-root-markdown
#   files + `dist/*` + denylist + toolchains, computed via throwaway `GIT_OBJECT_DIRECTORY` so `0`
#   loose objects enter `.git/objects`) and `git diff --quiet` holds, runs `check_version_parity` +
#   `check-clean-room.sh` without recompiling unchanged Rust crates.
# - `--force`: runs all applicable checks unconditionally (bypassing both verification stamps).
# - Full mode fails closed on missing Lean/Android-unit/APK/iOS-lib checks unless explicitly listed
#   in `VERIFY_ALLOW_NOT_RUN` (comma-separated: `lean,android-unit,apk,ios-lib`), writes
#   `VERIFY_STATUS.md` from real exit codes, and stamps `.git/.verified-tree` only when
#   `pre_full_key == post_full_key`, `VERIFY_ALLOW_NOT_RUN` is empty,
#   `CLEAN_ROOM_ALLOW_NO_DENYLIST != 1`, `CLEAN_ROOM_DENYLIST` is empty, and
#   `CHECK_RELEASE_CERT == 1`.
set -uo pipefail

cd "$(dirname "$0")/.." || exit 1

fast_mode=0
force_mode=0
for arg in "$@"; do
  case "$arg" in
    --fast) fast_mode=1 ;;
    --force) force_mode=1 ;;
    *)
      echo "Usage: scripts/verify.sh [--fast] [--force]" >&2
      exit 2
      ;;
  esac
done

workspace_version="$(sed -nE 's/^version[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' Cargo.toml | head -n 1)"
expected_apk="dist/stronghold-v${workspace_version}.apk"

check_version_parity() {
  local gradle_ver gradle_code ios_ver ios_code plist_ver plist_code
  gradle_ver="$(sed -nE 's/^[[:space:]]*versionName[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' mobile/android/app/build.gradle.kts | head -n 1)"
  gradle_code="$(sed -nE 's/^[[:space:]]*versionCode[[:space:]]*=[[:space:]]*([0-9]+).*/\1/p' mobile/android/app/build.gradle.kts | head -n 1)"
  ios_ver="$(sed -nE 's/^[[:space:]]*MARKETING_VERSION:[[:space:]]*"?([^"[:space:]]+)"?.*/\1/p' mobile/ios/project.yml | head -n 1)"
  ios_code="$(sed -nE 's/^[[:space:]]*CURRENT_PROJECT_VERSION:[[:space:]]*"?([0-9]+)"?.*/\1/p' mobile/ios/project.yml | head -n 1)"
  plist_ver="$(awk '/<key>CFBundleShortVersionString<\/key>/{getline; gsub(/.*<string>|<\/string>.*/, ""); print; exit}' mobile/ios/Info.plist)"
  plist_code="$(awk '/<key>CFBundleVersion<\/key>/{getline; gsub(/.*<string>|<\/string>.*/, ""); print; exit}' mobile/ios/Info.plist)"
  if [[ -z "$workspace_version" || "$workspace_version" != "$gradle_ver" || "$workspace_version" != "$ios_ver" || "$workspace_version" != "$plist_ver" ]]; then
    echo "version parity mismatch: Cargo.toml='$workspace_version', build.gradle.kts='$gradle_ver', project.yml='$ios_ver', Info.plist='$plist_ver'" >&2
    return 1
  fi
  if [[ -z "$gradle_code" || "$gradle_code" != "$ios_code" || "$gradle_code" != "$plist_code" ]]; then
    echo "build-number parity mismatch: build.gradle.kts='$gradle_code', project.yml='$ios_code', Info.plist='$plist_code'" >&2
    return 1
  fi
  echo "version parity OK ($workspace_version / build $gradle_code)"
}

check_ios_dist() {
  python3 -I -B scripts/audit-native.py \
    dist/ios/libstronghold_ffi.a \
    dist/ios/iphoneos/libstronghold_ffi.a \
    dist/ios/iphonesimulator/libstronghold_ffi.a || return 1
  (
    set -euo pipefail
    cd dist/ios
    local expected_entries actual_entries
    expected_entries="$(printf '%s\n' iphoneos/libstronghold_ffi.a iphonesimulator/libstronghold_ffi.a libstronghold_ffi.a stronghold_ffi.h)"
    actual_entries="$(awk 'NF>=2 {sub(/^\*/, "", $2); print $2}' SHA256SUMS | sort)"
    if [[ "$actual_entries" != "$expected_entries" ]]; then
      echo "dist/ios/SHA256SUMS entry set mismatch!" >&2
      exit 1
    fi
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum -c SHA256SUMS
    else
      shasum -a 256 -c SHA256SUMS
    fi
  )
}

# Prints "<full_key> <fast_code_key>" on stdout using a throwaway GIT_OBJECT_DIRECTORY.
compute_verification_keys() {
  [[ -d .git ]] || return 1
  local tmp_idx tmp_objs full_tree="" code_tree="" extras
  tmp_idx="$(mktemp)"
  tmp_objs="$(mktemp -d)"
  if [[ -f .git/index ]]; then
    cp .git/index "$tmp_idx"
  else
    rm -f "$tmp_idx"
  fi
  if GIT_INDEX_FILE="$tmp_idx" GIT_OBJECT_DIRECTORY="$tmp_objs" \
     GIT_ALTERNATE_OBJECT_DIRECTORIES="$PWD/.git/objects" \
     git add -A >/dev/null 2>&1; then
    full_tree="$(GIT_INDEX_FILE="$tmp_idx" GIT_OBJECT_DIRECTORY="$tmp_objs" \
      GIT_ALTERNATE_OBJECT_DIRECTORIES="$PWD/.git/objects" \
      git write-tree 2>/dev/null || true)"
    GIT_INDEX_FILE="$tmp_idx" GIT_OBJECT_DIRECTORY="$tmp_objs" \
      GIT_ALTERNATE_OBJECT_DIRECTORIES="$PWD/.git/objects" \
      git rm -rf --cached --ignore-unmatch -- 'docs' ':(top)*.md' ':(top)LICENSE*' >/dev/null 2>&1 || true
    code_tree="$(GIT_INDEX_FILE="$tmp_idx" GIT_OBJECT_DIRECTORY="$tmp_objs" \
      GIT_ALTERNATE_OBJECT_DIRECTORIES="$PWD/.git/objects" \
      git write-tree 2>/dev/null || true)"
  fi
  rm -rf "$tmp_idx" "$tmp_objs"
  [[ -n "$full_tree" && -n "$code_tree" ]] || return 1
  extras="$({
    find dist -type f -print0 2>/dev/null | sort -z | xargs -0r sha256sum
    sha256sum "${STRONGHOLD_DENYLIST:-$HOME/.config/stronghold/clean-room-denylist}" 2>/dev/null || true
    rustc -V 2>/dev/null || true
    lake --version 2>/dev/null || true
  } | sha256sum | cut -c1-16)"
  printf '%s+%s %s+%s\n' "$full_tree" "$extras" "$code_tree" "$extras"
}

stamp_file=".git/.verified-tree"
fast_stamp_file=".git/.verified-fast-tree"
pre_full_key=""
pre_code_key=""
read -r pre_full_key pre_code_key < <(compute_verification_keys || true)

if [[ "$fast_mode" -eq 1 && "$force_mode" -eq 0 && -n "$pre_full_key" && -n "$pre_code_key" ]] && git diff --quiet; then
  matched_stamp=""
  if [[ -f "$stamp_file" && "$(cat "$stamp_file" 2>/dev/null || true)" == "$pre_full_key" ]]; then
    matched_stamp="$stamp_file ($pre_full_key)"
  elif [[ -f "$fast_stamp_file" && "$(cat "$fast_stamp_file" 2>/dev/null || true)" == "$pre_code_key" ]]; then
    matched_stamp="$fast_stamp_file ($pre_code_key)"
  fi
  if [[ -n "$matched_stamp" ]]; then
    echo "verify.sh (--fast): matched $matched_stamp; running version-parity & clean-room checks only."
    check_version_parity || exit 1
    exec scripts/check-clean-room.sh
  fi
fi

overall_status=0
rows=()

run_check() {
  local label="$1"
  shift
  printf '\n== %s ==\n' "$label"
  if "$@"; then
    rows+=("| $label | PASS |")
  else
    rows+=("| $label | **FAIL** |")
    overall_status=1
  fi
}

skip_check() {
  local label="$1"
  local reason="$2"
  rows+=("| $label | NOT RUN ($reason) |")
}

gated_skip() {
  local key="$1" label="$2" reason="$3"
  if [[ ",${VERIFY_ALLOW_NOT_RUN:-}," == *",$key,"* ]]; then
    skip_check "$label" "$reason; allowed by VERIFY_ALLOW_NOT_RUN"
  else
    printf '\n== %s ==\nFAIL (missing required check: %s; set VERIFY_ALLOW_NOT_RUN=%s to opt out)\n' "$label" "$reason" "$key" >&2
    rows+=("| $label | **FAIL** (missing: $reason) |")
    overall_status=1
  fi
}

run_check "version parity (Cargo / Android / iOS)" check_version_parity
run_check "rustfmt" cargo fmt --all -- --check
run_check "clippy (--locked -D warnings)" cargo clippy --workspace --all-targets --locked -- -D warnings
run_check "cargo test (debug)" cargo test --workspace --locked
run_check "cargo test (release, panic=unwind)" cargo test --workspace --locked --release
run_check "ios swift/ffi static contract audit" python3 -I -B scripts/check-ios-static.py
run_check "clean-room & host-path hygiene" scripts/check-clean-room.sh

if [[ "$fast_mode" -eq 0 ]]; then
  if command -v lake >/dev/null 2>&1; then
    run_check "lean4 build + Audit.lean (collectAxioms)" bash -c 'cd formal && lake build && lake env lean Audit.lean'
  else
    gated_skip lean "lean4 build + Audit.lean (collectAxioms)" "lake toolchain not installed on host"
  fi

  if [[ ",${VERIFY_ALLOW_NOT_RUN:-}," == *",android-unit,"* ]]; then
    skip_check "android jvm unit tests (testDebugUnitTest)" "skipped via VERIFY_ALLOW_NOT_RUN=android-unit"
  elif [[ -x mobile/android/gradlew && -n "${ANDROID_HOME:-}" ]] && { [[ -n "${JAVA_HOME:-}" ]] || command -v java >/dev/null 2>&1; }; then
    run_check "android jvm unit tests (testDebugUnitTest)" bash -c 'cd mobile/android && ./gradlew testDebugUnitTest --no-daemon'
  else
    gated_skip android-unit "android jvm unit tests (testDebugUnitTest)" "ANDROID_HOME or JDK not present"
  fi

  if [[ -f "$expected_apk" && -n "${ANDROID_HOME:-}" ]]; then
    run_check "android apk audit (16 KiB ELF, zipalign, perms, cert, entry comparison)" \
      env UNSIGNED_REFERENCE_APK="${UNSIGNED_REFERENCE_APK:-mobile/android/app/build/outputs/apk/release/app-release-unsigned.apk}" \
      scripts/check-apk.sh "$expected_apk"
  else
    gated_skip apk "android apk audit (16 KiB ELF, zipalign, perms, cert, entry comparison)" "$expected_apk or ANDROID_HOME not present"
  fi

  if [[ -f dist/ios/libstronghold_ffi.a \
     && -f dist/ios/iphoneos/libstronghold_ffi.a \
     && -f dist/ios/iphonesimulator/libstronghold_ffi.a \
     && -f dist/ios/stronghold_ffi.h \
     && -f dist/ios/SHA256SUMS ]]; then
    run_check "ios staticlib host-path & SHA256SUMS audit" check_ios_dist
  else
    gated_skip ios-lib "ios staticlib host-path & SHA256SUMS audit" "complete 4-file dist/ios/ bundle + SHA256SUMS not present"
  fi

  if [[ "$(uname -s)" == "Darwin" ]] && command -v xcodegen >/dev/null 2>&1 && command -v xcodebuild >/dev/null 2>&1; then
    run_check "macOS Xcode arm64 simulator build" bash -c 'cd mobile/ios && xcodegen generate && xcodebuild -project StrongHold.xcodeproj -scheme StrongHold -configuration Release -sdk iphonesimulator -arch arm64 CODE_SIGNING_ALLOWED=NO build'
  else
    skip_check "macOS Xcode arm64 simulator build" "requires macOS + Xcode toolchain (not present on Linux host)"
  fi

  skip_check "physical device execution & forensic extraction" "requires physical Android/iOS hardware rig"

  git_rev="$(git rev-parse --short HEAD 2>/dev/null || echo uncommitted)"
  utc_ts="$(date -u +%FT%TZ)"
  {
    echo "# Verification Status ($utc_ts, commit \`$git_rev\`)"
    echo
    echo "| Verification Check | Result |"
    echo "| :--- | :--- |"
    printf '%s\n' "${rows[@]}"
  } > VERIFY_STATUS.md

  echo
  cat VERIFY_STATUS.md
fi

if [[ "$overall_status" -eq 0 ]]; then
  post_full_key=""
  post_code_key=""
  read -r post_full_key post_code_key < <(compute_verification_keys || true)
  if [[ -n "$post_full_key" && "$post_full_key" == "$pre_full_key" && -n "$post_code_key" && "$post_code_key" == "$pre_code_key" && -d .git ]]; then
    printf '%s\n' "$post_code_key" > "$fast_stamp_file"
    if [[ "$fast_mode" -eq 0 \
       && -z "${VERIFY_ALLOW_NOT_RUN:-}" \
       && "${CLEAN_ROOM_ALLOW_NO_DENYLIST:-0}" != "1" \
       && -z "${CLEAN_ROOM_DENYLIST:-}" \
       && "${CHECK_RELEASE_CERT:-1}" == "1" ]]; then
      printf '%s\n' "$post_full_key" > "$stamp_file"
    elif [[ "$fast_mode" -eq 0 ]] || [[ -f "$stamp_file" && "$(cat "$stamp_file" 2>/dev/null || true)" != "$post_full_key" ]]; then
      rm -f "$stamp_file" 2>/dev/null || true
    fi
  else
    rm -f "$stamp_file" "$fast_stamp_file" 2>/dev/null || true
  fi
else
  rm -f "$stamp_file" "$fast_stamp_file" 2>/dev/null || true
fi

exit "$overall_status"
