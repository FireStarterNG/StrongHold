#!/usr/bin/env bash
# Scans tracked/hidden repository sources, full compiled artifacts (`dist/*.apk`, `dist/ios/**/*.a`),
# and complete Git history across all refs (`git log --all -p`) for host filesystem paths and
# external OpSec denylist terms — WITHOUT ever printing matched denylist strings or lines.
#
# Denylist resolution:
# 1. `$CLEAN_ROOM_DENYLIST` environment variable (newline-separated regexes, used in CI secrets).
# 2. `${STRONGHOLD_DENYLIST:-$HOME/.config/stronghold/clean-room-denylist}` external file.
# 3. In CI (`CI=true` or `GITHUB_ACTIONS=true`) when `CLEAN_ROOM_DENYLIST` is unset, skips private-term
#    matching gracefully while STILL enforcing host-path checks across sources, binaries, and git history.
set -euo pipefail

cd "$(dirname "$0")/.."

tmp_list=""
cleanup() {
  if [[ -n "$tmp_list" && -f "$tmp_list" ]]; then
    rm -f "$tmp_list"
  fi
}
trap cleanup EXIT

active_list=""
if [[ -n "${CLEAN_ROOM_DENYLIST:-}" ]]; then
  tmp_list="$(mktemp)"
  printf '%s\n' "$CLEAN_ROOM_DENYLIST" | sed '/^[[:space:]]*$/d' > "$tmp_list"
  if [[ -s "$tmp_list" ]]; then
    active_list="$tmp_list"
  fi
else
  default_list="${STRONGHOLD_DENYLIST:-$HOME/.config/stronghold/clean-room-denylist}"
  if [[ -s "$default_list" ]]; then
    active_list="$default_list"
  elif [[ "${CI:-}" == "true" || "${GITHUB_ACTIONS:-}" == "true" ]]; then
    echo "clean-room: CLEAN_ROOM_DENYLIST secret unset in CI; skipping external denylist terms (running host-path checks)"
  else
    echo "clean-room: external denylist missing ($default_list)" >&2
    exit 1
  fi
fi

exclude_globs=(
  -g '!.git/**'
  -g '!target/**'
  -g '!formal/.lake/**'
  -g '!dist/**'
  -g '!**/build/**'
  -g '!**/.gradle/**'
  -g '!.gradle-user-home/**'
  -g '!.signing/**'
  -g '!.offload.lock'
  -g '!*.log'
  -g '!VERIFY_STATUS.md'
)

host_path_patterns=(
  -e '/home/[a-zA-Z0-9_.-]*/'
  -e '/Users/[a-zA-Z0-9_.-]*/'
  -e '/srv/[w]orkspaces'
  -e '/private/[v]ar/folders/'
)

# 1. Block embedded developer/runner host paths in repository files (print filenames only, never lines)
host_src_files="$(rg -l --hidden --no-ignore "${exclude_globs[@]}" "${host_path_patterns[@]}" . || true)"
if [[ -n "$host_src_files" ]]; then
  printf '%s\n' "$host_src_files" >&2
  echo "clean-room: embedded host path detected in repository source file(s) above" >&2
  exit 1
fi

# 2. Scan repository files against external OpSec denylist (print filenames only, never matched lines)
if [[ -n "$active_list" ]]; then
  deny_src_files="$(rg -l -i --hidden --no-ignore "${exclude_globs[@]}" -f "$active_list" . || true)"
  if [[ -n "$deny_src_files" ]]; then
    printf '%s\n' "$deny_src_files" >&2
    echo "clean-room: forbidden denylist term detected in repository source file(s) above" >&2
    exit 1
  fi
fi

# 3. Scan ENTIRE unzipped `.apk` archives (`classes.dex`, resources, manifest, and `lib/*/*.so`)
#    plus iOS static archives via `strings` (using `--count-matches` so matched text is never echoed
#    and producers never receive SIGPIPE under `set -o pipefail`).
shopt -s nullglob
binary_targets=(dist/*.apk dist/ios/*.a dist/ios/*/*.a)
shopt -u nullglob
for artifact in "${binary_targets[@]}"; do
  [[ -f "$artifact" ]] || continue
  stream_cmd() {
    if [[ "$artifact" == *.apk ]]; then
      unzip -p "$artifact" 2>/dev/null
    else
      cat "$artifact"
    fi
  }

  bin_host_hits="$(stream_cmd | strings -n 6 | rg --count-matches -i "${host_path_patterns[@]}" || true)"
  if [[ "${bin_host_hits:-0}" -gt 0 ]]; then
    echo "clean-room: embedded host path leaked inside binary artifact $artifact ($bin_host_hits hit(s))" >&2
    exit 1
  fi

  if [[ -n "$active_list" ]]; then
    bin_deny_hits="$(stream_cmd | strings -n 6 | rg --count-matches -i -f "$active_list" || true)"
    if [[ "${bin_deny_hits:-0}" -gt 0 ]]; then
      echo "clean-room: denylist term leaked inside binary artifact $artifact ($bin_deny_hits hit(s))" >&2
      exit 1
    fi
  fi
done

# 4. Scan full Git commit history & diffs across all refs (`git log --all -p`) without echoing matches
if [[ -d .git ]] && git rev-parse --verify HEAD >/dev/null 2>&1; then
  git_host_hits="$(git log --all -p --no-color --no-ext-diff | rg --count-matches -i "${host_path_patterns[@]}" || true)"
  if [[ "${git_host_hits:-0}" -gt 0 ]]; then
    echo "clean-room: embedded host path detected in git commit history ($git_host_hits hit(s))" >&2
    exit 1
  fi

  if [[ -n "$active_list" ]]; then
    git_deny_hits="$(git log --all -p --no-color --no-ext-diff | rg --count-matches -i -f "$active_list" || true)"
    if [[ "${git_deny_hits:-0}" -gt 0 ]]; then
      echo "clean-room: forbidden denylist term detected in git commit history ($git_deny_hits hit(s))" >&2
      exit 1
    fi
  fi
fi

echo "clean-room OK"
