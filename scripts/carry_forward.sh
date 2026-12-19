#!/usr/bin/env bash
# Safely carry forward a completed stage folder into the next stage folder.
#
# Guarantees:
#   1. Refuses to overwrite an already-existing non-empty destination directory.
#   2. Copies all source files cleanly (including dotfiles) without creating nested gitlinks.
#   3. Force-removes every nested `.git` directory or file at any depth inside destination.
#   4. Checks `RUN.md` and reminds/warns when stage labels or build commands need updating.
#
# Usage:
#   scripts/carry_forward.sh <src_stage_dir> <dst_stage_dir>
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/carry_forward.sh <src_stage_dir> <dst_stage_dir>

Safely copies <src_stage_dir> into <dst_stage_dir>, strips any nested .git
entries, refuses to overwrite an existing non-empty destination, and checks
RUN.md for stage-update reminders.
EOF
}

if [[ $# -eq 1 && ( "${1}" == "-h" || "${1}" == "--help" ) ]]; then
  usage
  exit 0
fi

if [[ $# -ne 2 ]]; then
  usage >&2
  exit 2
fi

SRC_RAW="${1}"
DST_RAW="${2}"

if [[ ! -d "${SRC_RAW}" ]]; then
  echo "error: source stage directory does not exist or is not a directory: ${SRC_RAW}" >&2
  exit 1
fi

if [[ -e "${DST_RAW}" && ! -d "${DST_RAW}" ]]; then
  echo "error: destination exists and is not a directory: ${DST_RAW}" >&2
  exit 1
fi

# Canonical path check (prevent self-copy or copying into a subdirectory of source).
read -r SRC_ABS DST_ABS < <(python3 -c '
import pathlib, sys
src = pathlib.Path(sys.argv[1]).expanduser().resolve()
dst = pathlib.Path(sys.argv[2]).expanduser().resolve()
print(src, dst)
' "${SRC_RAW}" "${DST_RAW}")

if [[ "${SRC_ABS}" == "${DST_ABS}" ]]; then
  echo "error: source and destination refer to the same directory: ${SRC_ABS}" >&2
  exit 1
fi

case "${DST_ABS}" in
  "${SRC_ABS}"/*)
    echo "error: destination cannot be inside source directory (${DST_ABS} inside ${SRC_ABS})" >&2
    exit 1
    ;;
esac

if [[ -d "${DST_ABS}" ]]; then
  if [[ -n "$(ls -A "${DST_ABS}")" ]]; then
    echo "error: refusing to overwrite existing non-empty destination directory: ${DST_ABS}" >&2
    exit 1
  fi
fi

mkdir -p "${DST_ABS}"

# Copy contents including dotfiles using Python stdlib (deterministic across macOS/Linux,
# ignores .git entries at copy time and handles empty directories cleanly).
python3 -c '
import os, pathlib, shutil, sys

src = pathlib.Path(sys.argv[1])
dst = pathlib.Path(sys.argv[2])

def ignore_git(_dir, names):
    return [n for n in names if n == ".git"]

for item in src.iterdir():
    if item.name == ".git":
        continue
    target = dst / item.name
    if item.is_dir() and not item.is_symlink():
        shutil.copytree(item, target, symlinks=True, ignore=ignore_git)
    else:
        shutil.copy2(item, target, follow_symlinks=False)
' "${SRC_ABS}" "${DST_ABS}"

# Belt-and-suspenders: force-remove any nested .git file or directory if somehow present.
removed_git=0
while IFS= read -r -d '' git_entry; do
  rm -rf "${git_entry}"
  removed_git=$((removed_git + 1))
done < <(find "${DST_ABS}" -name ".git" -prune -print0)

# Verify zero .git entries remain anywhere inside destination.
remaining_git="$(find "${DST_ABS}" -name ".git" -print | wc -l | tr -d ' ')"
if [[ "${remaining_git}" != "0" ]]; then
  echo "error: nested .git entries still present in ${DST_ABS}" >&2
  exit 1
fi

SRC_BASE="$(basename "${SRC_ABS}")"
DST_BASE="$(basename "${DST_ABS}")"

echo "CARRY_FORWARD_OK: ${SRC_ABS} -> ${DST_ABS} (nested .git stripped: yes, post-scan removed: ${removed_git})"

if [[ ! -f "${DST_ABS}/Dockerfile" ]]; then
  echo "WARN: ${DST_ABS}/Dockerfile is missing."
fi

if [[ ! -f "${DST_ABS}/RUN.md" ]]; then
  echo "ACTION_REQUIRED: ${DST_ABS}/RUN.md is missing; create RUN.md for ${DST_BASE} before finalizing."
else
  if grep -Fq "${SRC_BASE}" "${DST_ABS}/RUN.md"; then
    echo "ACTION_REQUIRED: ${DST_ABS}/RUN.md still references '${SRC_BASE}'; update it for '${DST_BASE}'."
  else
    echo "RUN_MD_CHECK: ${DST_ABS}/RUN.md present; confirm build/run commands match '${DST_BASE}'."
  fi
fi
