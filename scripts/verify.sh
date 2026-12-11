#!/usr/bin/env bash
# Unified verification gate for local development, `.githooks/pre-commit` (`--fast`), and CI.
# Usage: scripts/verify.sh [--fast] [--force]
# - `--fast`: skips artifact/Lean packaging steps; skips duplicate back-to-back runs if `.git/.verified-tree`
#   already matches the current working-tree hash.
# - `--force`: runs all applicable checks unconditionally (bypassing `.git/.verified-tree`).
# - Full mode writes `VERIFY_STATUS.md` directly from real command exit codes and stamps `.git/.verified-tree`.
set -uo pipefail

cd "$(dirname "$0")/.." || exit 1

export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-6}"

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

compute_working_tree_hash() {
  [[ -d .git ]] || return 1
  local tmp_idx
  tmp_idx="$(mktemp)"
  if [[ -f .git/index ]]; then
    cp .git/index "$tmp_idx"
  else
    rm -f "$tmp_idx"
  fi
  local tree_hash=""
  if GIT_INDEX_FILE="$tmp_idx" git add -A >/dev/null 2>&1; then
    tree_hash="$(GIT_INDEX_FILE="$tmp_idx" git write-tree 2>/dev/null || true)"
  fi
  rm -f "$tmp_idx"
  [[ -n "$tree_hash" ]] || return 1
  printf '%s\n' "$tree_hash"
}

stamp_file=".git/.verified-tree"
pre_tree_hash="$(compute_working_tree_hash || true)"
if [[ "$fast_mode" -eq 1 && "$force_mode" -eq 0 && -n "$pre_tree_hash" && -f "$stamp_file" ]]; then
  recorded_hash="$(cat "$stamp_file" 2>/dev/null || true)"
  if [[ "$recorded_hash" == "$pre_tree_hash" ]]; then
    echo "verify.sh (--fast): working tree $pre_tree_hash already verified; skipping duplicate run."
    exit 0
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

run_check "rustfmt" cargo fmt --all -- --check
run_check "clippy (--locked -D warnings)" cargo clippy --workspace --all-targets --locked -- -D warnings
run_check "cargo test (debug)" cargo test --workspace --locked
run_check "cargo test (release, panic=unwind)" cargo test --workspace --locked --release
run_check "ios swift/ffi static contract audit" python3 scripts/check-ios-static.py
run_check "clean-room & host-path hygiene" scripts/check-clean-room.sh

if [[ "$fast_mode" -eq 0 ]]; then
  if command -v lake >/dev/null 2>&1; then
    run_check "lean4 build + Audit.lean (collectAxioms)" bash -c 'cd formal && lake build && lake env lean Audit.lean'
  else
    skip_check "lean4 build + Audit.lean (collectAxioms)" "lake toolchain not installed on host"
  fi

  if [[ -f dist/stronghold-v0.2.1.apk && -n "${ANDROID_HOME:-}" ]]; then
    run_check "android apk audit (16 KiB ELF, zipalign, perms, cert)" scripts/check-apk.sh dist/stronghold-v0.2.1.apk
  else
    skip_check "android apk audit (16 KiB ELF, zipalign, perms, cert)" "dist/stronghold-v0.2.1.apk or ANDROID_HOME not present"
  fi

  shopt -s nullglob
  ios_archives=(dist/ios/*.a dist/ios/*/*.a)
  shopt -u nullglob
  if [[ ${#ios_archives[@]} -gt 0 ]]; then
    run_check "ios staticlib host-path audit" python3 scripts/audit-native.py "${ios_archives[@]}"
  else
    skip_check "ios staticlib host-path audit" "dist/ios/*.a not present"
  fi

  if [[ "$(uname -s)" == "Darwin" ]] && command -v xcodegen >/dev/null 2>&1 && command -v xcodebuild >/dev/null 2>&1; then
    run_check "macos xcode .ipa compilation" bash -c 'cd mobile/ios && xcodegen generate && xcodebuild -project StrongHold.xcodeproj -scheme StrongHold -configuration Release -sdk iphonesimulator -arch arm64 CODE_SIGNING_ALLOWED=NO build'
  else
    skip_check "macos xcode .ipa compilation" "requires macOS + Xcode (executed in macos-15 CI job)"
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
  post_tree_hash="$(compute_working_tree_hash || true)"
  if [[ -n "$post_tree_hash" && -d .git ]]; then
    printf '%s\n' "$post_tree_hash" > "$stamp_file"
  fi
else
  rm -f "$stamp_file" 2>/dev/null || true
fi

exit "$overall_status"
