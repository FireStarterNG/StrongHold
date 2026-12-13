#!/usr/bin/env bash
# Scans tracked/hidden repository sources (including binary files), full compiled artifacts
# (`dist/*.apk` / `dist/*.ipa` contents + ZIP entry names, `dist/ios/**/*.{a,h}`), ALL Git objects (`git cat-file
# --batch-all-objects`), `.git/` metadata files (`FETCH_HEAD`, `ORIG_HEAD`, `config`, `logs/`, refs),
# and commit author/committer timezone offsets (must be `+0000` UTC) — failing closed on scanner
# errors and reporting match counts only (never echoing matched denylist strings or filenames).
set -euo pipefail

cd "$(dirname "$0")/.."

command -v rg >/dev/null 2>&1 || {
  echo "clean-room: ripgrep (rg) is required on PATH" >&2
  exit 1
}

scratch="$(mktemp -d)"
cleanup() {
  rm -rf -- "$scratch"
}
trap cleanup EXIT

active_list=""
if [[ -n "${CLEAN_ROOM_DENYLIST+x}" && -n "${CLEAN_ROOM_DENYLIST}" ]]; then
  printf '%s\n' "$CLEAN_ROOM_DENYLIST" | sed -E '/^[[:space:]]*(#|$)/d' > "$scratch/denylist.patterns"
  if [[ -s "$scratch/denylist.patterns" ]]; then
    active_list="$scratch/denylist.patterns"
  elif [[ "${CLEAN_ROOM_ALLOW_NO_DENYLIST:-}" == "1" ]]; then
    echo "clean-room: CLEAN_ROOM_ALLOW_NO_DENYLIST=1; running host-path & UTC checks without external denylist"
  else
    echo "clean-room: CLEAN_ROOM_DENYLIST contained zero active patterns after stripping whitespace/comments" >&2
    exit 1
  fi
else
  default_list="${STRONGHOLD_DENYLIST:-$HOME/.config/stronghold/clean-room-denylist}"
  if [[ -f "$default_list" ]]; then
    sed -E '/^[[:space:]]*(#|$)/d' "$default_list" > "$scratch/denylist.patterns"
  fi
  if [[ -s "$scratch/denylist.patterns" ]]; then
    active_list="$scratch/denylist.patterns"
  elif [[ "${CLEAN_ROOM_ALLOW_NO_DENYLIST:-}" == "1" ]]; then
    echo "clean-room: CLEAN_ROOM_ALLOW_NO_DENYLIST=1; running host-path & UTC checks without external denylist"
  else
    echo "clean-room: external denylist missing or empty ($default_list); set CLEAN_ROOM_ALLOW_NO_DENYLIST=1 to opt out explicitly" >&2
    exit 1
  fi
fi

exclude_globs=(
  -g '!.git/**'
  -g '!target/**'
  -g '!formal/.lake/**'
  -g '!dist/**'
  -g '!.dist-stage-*/**'
  -g '!**/build/**'
  -g '!**/.gradle/**'
  -g '!.gradle-user-home/**'
  -g '!mobile/android/local.properties'
  -g '!mobile/ios/*.xcodeproj/**'
  -g '!.signing/**'
  -g '!.offload.lock'
  -g '!.last-verified-manifest.json'
  -g '!*.log'
  -g '!VERIFY_STATUS.md'
)

host_path_patterns=(
  -e '/home/[a-zA-Z0-9_.-]*/'
  -e '/Users/[a-zA-Z0-9_.-]*/'
  -e '/srv/[w]orkspaces'
  -e '/private/[v]ar/folders/'
  -e '/[r]oot/'
  -e '[A-Za-z]:\\[U]sers\\'
)

# rg exit code 0 = match found (fail); exit code 1 = zero matches (pass); exit code >= 2 = scanner/regex error (fail closed!).
reject_matches() {
  local label="$1" hits status
  shift
  if hits="$(rg --count-matches --no-filename "$@" 2>/dev/null)"; then
    local total
    total="$(awk '{n += $1} END {print n+0}' <<< "$hits")"
    printf 'clean-room: %s (%s match(es))\n' "$label" "$total" >&2
    exit 1
  else
    status=$?
    if [[ "$status" -ne 1 ]]; then
      printf 'clean-room: scanner error during %s (rg exit status %s)\n' "$label" "$status" >&2
      exit 1
    fi
  fi
}

scan_file_blob() {
  local label="$1" target_file="$2"
  reject_matches "$label host paths" -a -i "${host_path_patterns[@]}" "$target_file"
  if [[ -n "$active_list" ]]; then
    reject_matches "$label denylist terms" -a -i -f "$active_list" "$target_file"
  fi
}

# 1 & 2. Scan all repository files + relative file paths for host paths and denylist terms
reject_matches "repository source host paths" -a --hidden --no-ignore "${exclude_globs[@]}" "${host_path_patterns[@]}" .
if [[ -n "$active_list" ]]; then
  reject_matches "repository source denylist terms" -a -i --hidden --no-ignore "${exclude_globs[@]}" -f "$active_list" .
fi
rg --files --hidden --no-ignore "${exclude_globs[@]}" . > "$scratch/repo_paths"
scan_file_blob "repository file paths" "$scratch/repo_paths"

# 3. Scan ENTIRE unzipped `.apk` / `.ipa` archives (entry payloads + ZIP filenames) and iOS `.a` / `.h` artifacts
shopt -s nullglob
binary_targets=(dist/*.apk dist/*.ipa dist/ios/*.a dist/ios/*/*.a dist/ios/*.h dist/ios/*/*.h)
shopt -u nullglob
for artifact in "${binary_targets[@]}"; do
  [[ -f "$artifact" ]] || continue
  printf '%s\n' "$artifact" >> "$scratch/artifact_names"
  if [[ "$artifact" == *.apk ]]; then
    unzip -p "$artifact" > "$scratch/apk_blob"
    unzip -Z -1 "$artifact" >> "$scratch/apk_blob"
    strings -n 6 "$scratch/apk_blob" > "$scratch/apk_strings"
    scan_file_blob "Android APK archive" "$scratch/apk_strings"
    rm -f "$scratch/apk_blob" "$scratch/apk_strings"
  elif [[ "$artifact" == *.ipa ]]; then
    unzip -p "$artifact" > "$scratch/ipa_blob"
    unzip -Z -1 "$artifact" >> "$scratch/ipa_blob"
    strings -n 6 "$scratch/ipa_blob" > "$scratch/ipa_strings"
    scan_file_blob "iOS IPA archive" "$scratch/ipa_strings"
    rm -f "$scratch/ipa_blob" "$scratch/ipa_strings"
  elif [[ "$artifact" == *.a ]]; then
    strings -n 6 "$artifact" > "$scratch/ar_strings"
    scan_file_blob "iOS static archive" "$scratch/ar_strings"
    rm -f "$scratch/ar_strings"
  else
    scan_file_blob "iOS C header" "$artifact"
  fi
done
if [[ -f "$scratch/artifact_names" ]]; then
  scan_file_blob "dist artifact paths" "$scratch/artifact_names"
fi

# 4. Scan EVERY Git object, resolved Git metadata directory, ref names, AND UTC (`+0000`) commit offsets
if git_dir="$(git rev-parse --git-dir 2>/dev/null)" && git rev-parse --verify HEAD >/dev/null 2>&1; then
  git cat-file --batch-all-objects --batch --unordered | strings -n 6 > "$scratch/git_objects_strings"
  scan_file_blob "git object store" "$scratch/git_objects_strings"
  rm -f "$scratch/git_objects_strings"

  git for-each-ref --format='%(refname)' > "$scratch/git_refs"
  scan_file_blob "git ref names" "$scratch/git_refs"

  non_utc="$(git log --all --format='%h %ai %ci' | awk '$4 != "+0000" || $7 != "+0000" {count++} END {print count+0}')"
  if [[ "$non_utc" -gt 0 ]]; then
    printf 'clean-room: non-UTC commit timestamp offset detected (%s commit(s) not +0000; commit with TZ=UTC)\n' "$non_utc" >&2
    exit 1
  fi

  find "$git_dir" \
    \( -path "$git_dir/objects" -o -path "$git_dir/hooks" \) -prune \
    -o -type f ! -name 'index' ! -name '.verified-tree' ! -name '.verified-fast-tree' ! -name '*.pack' ! -name '*.idx' -print0 \
    > "$scratch/meta_list"

  meta_files=()
  while IFS= read -r -d '' mf; do
    meta_files+=("$mf")
  done < "$scratch/meta_list"
  if [[ ${#meta_files[@]} -gt 0 ]]; then
    if [[ "${GITHUB_ACTIONS:-}" == "true" ]]; then
      grep -aEv '/(home|Users)/runner/' "${meta_files[@]}" > "$scratch/git_meta_ci" || true
      reject_matches ".git metadata host paths" -a -i "${host_path_patterns[@]}" "$scratch/git_meta_ci"
    else
      reject_matches ".git metadata host paths" -a -i "${host_path_patterns[@]}" "${meta_files[@]}"
    fi
    if [[ -n "$active_list" ]]; then
      reject_matches ".git metadata denylist terms" -a -i -f "$active_list" "${meta_files[@]}"
    fi
  fi
fi

echo "clean-room OK"
