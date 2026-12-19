#!/usr/bin/env bash
# Reset factory state and verify clean isolation before starting a new Dark Factory run.
#
# Guarantees:
#   1. Archives/moves old challenge artifacts out of seat-accessible paths (--archive-path / --archive-existing).
#   2. Cleans isolated Claude factory memory (`<claude-home>/projects/*/memory/`) while hard-refusing
#      to touch the user's real `~/.claude`.
#   3. Cleans configurable isolated Antigravity working/memory state (`<agy-home>`) while preserving
#      auth/config files and hard-refusing to touch real `~/.gemini/antigravity-cli`.
#   4. Verifies `--run-root` exists, is completely empty, and has zero leftover state.
#
# Usage:
#   scripts/reset_factory_state.sh --run-root <dir> [options]
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

usage() {
  cat <<'EOF'
Usage: scripts/reset_factory_state.sh --run-root <dir> [options]

Options:
  --run-root <dir>         Target new run/result repository directory (required).
  --archive-path <path>    Old artifact/repo path to move out of reach (repeatable).
  --archive-existing       If --run-root already has files, move them to --archive-dir first.
  --archive-dir <dir>      Destination outside seat reach for archived artifacts
                           (default: ${TMPDIR:-/tmp}/ninjaforge-factory-archive-<timestamp>).
  --claude-home <dir>      Isolated Claude config dir (default: ${CLAUDE_CONFIG_DIR:-~/.claude-factory}).
                           Refuses ~/.claude.
  --agy-home <dir>         Isolated Antigravity data dir (default: ${AGY_FACTORY_DIR:-~/.gemini/antigravity-factory}).
                           Refuses ~/.gemini/antigravity-cli and ~/.gemini.
  --dry-run                Print planned actions without modifying the filesystem.
  -h, --help               Show this help.
EOF
}

RUN_ROOT=""
ARCHIVE_EXISTING=0
ARCHIVE_DIR=""
CLAUDE_HOME="${CLAUDE_CONFIG_DIR:-${HOME}/.claude-factory}"
AGY_HOME="${AGY_FACTORY_DIR:-${HOME}/.gemini/antigravity-factory}"
DRY_RUN=0
ARCHIVE_PATHS=()

while [[ $# -gt 0 ]]; do
  case "${1}" in
    --run-root)
      [[ $# -ge 2 ]] || { echo "error: --run-root requires a value" >&2; exit 2; }
      RUN_ROOT="${2}"; shift 2 ;;
    --archive-path)
      [[ $# -ge 2 ]] || { echo "error: --archive-path requires a value" >&2; exit 2; }
      ARCHIVE_PATHS+=("${2}"); shift 2 ;;
    --archive-existing)
      ARCHIVE_EXISTING=1; shift ;;
    --archive-dir)
      [[ $# -ge 2 ]] || { echo "error: --archive-dir requires a value" >&2; exit 2; }
      ARCHIVE_DIR="${2}"; shift 2 ;;
    --claude-home)
      [[ $# -ge 2 ]] || { echo "error: --claude-home requires a value" >&2; exit 2; }
      CLAUDE_HOME="${2}"; shift 2 ;;
    --agy-home)
      [[ $# -ge 2 ]] || { echo "error: --agy-home requires a value" >&2; exit 2; }
      AGY_HOME="${2}"; shift 2 ;;
    --dry-run)
      DRY_RUN=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "error: unknown option: ${1}" >&2
      usage >&2
      exit 2 ;;
  esac
done

if [[ -z "${RUN_ROOT}" ]]; then
  echo "error: --run-root is required" >&2
  usage >&2
  exit 2
fi

if [[ -z "${ARCHIVE_DIR}" ]]; then
  ARCHIVE_DIR="${TMPDIR:-/tmp}/ninjaforge-factory-archive-$(date +%Y%m%d-%H%M%S)"
fi

canon() {
  python3 -c 'import pathlib, sys; print(pathlib.Path(sys.argv[1]).expanduser().resolve())' "${1}"
}

RUN_ROOT_ABS="$(canon "${RUN_ROOT}")"
ARCHIVE_DIR_ABS="$(canon "${ARCHIVE_DIR}")"
CLAUDE_HOME_ABS="$(canon "${CLAUDE_HOME}")"
AGY_HOME_ABS="$(canon "${AGY_HOME}")"
REAL_CLAUDE_ABS="$(canon "${HOME}/.claude")"
REAL_GEMINI_ABS="$(canon "${HOME}/.gemini")"
REAL_AGY_ABS="$(canon "${HOME}/.gemini/antigravity-cli")"
HOME_ABS="$(canon "${HOME}")"
WORKSPACE_ABS="$(canon "${WORKSPACE_ROOT}")"

# Ironclad safety guards.
if [[ "${CLAUDE_HOME_ABS}" == "${REAL_CLAUDE_ABS}" ]]; then
  echo "error: refusing to clean real personal Claude directory: ${CLAUDE_HOME_ABS}" >&2
  exit 1
fi
if [[ "${AGY_HOME_ABS}" == "${REAL_AGY_ABS}" || "${AGY_HOME_ABS}" == "${REAL_GEMINI_ABS}" ]]; then
  echo "error: refusing to clean real personal Antigravity/Gemini directory: ${AGY_HOME_ABS}" >&2
  exit 1
fi
if [[ "${RUN_ROOT_ABS}" == "/" || "${RUN_ROOT_ABS}" == "${HOME_ABS}" || "${RUN_ROOT_ABS}" == "${WORKSPACE_ABS}" ]]; then
  echo "error: refusing unsafe --run-root target: ${RUN_ROOT_ABS}" >&2
  exit 1
fi
case "${ARCHIVE_DIR_ABS}" in
  "${RUN_ROOT_ABS}"|"${RUN_ROOT_ABS}"/*)
    echo "error: --archive-dir (${ARCHIVE_DIR_ABS}) must be outside --run-root (${RUN_ROOT_ABS})" >&2
    exit 1
    ;;
esac

archived_count=0
claude_mem_removed=0
agy_items_removed=0

archive_item() {
  local src="${1}"
  local label="${2}"
  if [[ ! -e "${src}" && ! -L "${src}" ]]; then
    echo "SKIP_ARCHIVE (missing): ${src}"
    return 0
  fi
  local dest="${ARCHIVE_DIR_ABS}/${label}"
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "DRY_RUN: archive ${src} -> ${dest}"
  else
    mkdir -p "$(dirname "${dest}")"
    mv "${src}" "${dest}"
    echo "ARCHIVED: ${src} -> ${dest}"
  fi
  archived_count=$((archived_count + 1))
}

# 1. Archive explicit old artifact paths out of seat reach.
idx=0
for old_path in "${ARCHIVE_PATHS[@]+"${ARCHIVE_PATHS[@]}"}"; do
  [[ -n "${old_path}" ]] || continue
  old_abs="$(canon "${old_path}")"
  if [[ "${old_abs}" == "/" || "${old_abs}" == "${HOME_ABS}" || "${old_abs}" == "${WORKSPACE_ABS}" ]]; then
    echo "error: refusing to archive protected path: ${old_abs}" >&2
    exit 1
  fi
  idx=$((idx + 1))
  base_name="$(basename "${old_abs}")"
  archive_item "${old_abs}" "artifact-${idx}-${base_name}"
done

# 2. Prepare / verify clean --run-root.
if [[ -e "${RUN_ROOT_ABS}" && ! -d "${RUN_ROOT_ABS}" ]]; then
  echo "error: --run-root exists and is not a directory: ${RUN_ROOT_ABS}" >&2
  exit 1
fi

if [[ -d "${RUN_ROOT_ABS}" && -n "$(ls -A "${RUN_ROOT_ABS}")" ]]; then
  if [[ "${ARCHIVE_EXISTING}" -eq 1 ]]; then
    archive_item "${RUN_ROOT_ABS}" "previous-run-root-$(basename "${RUN_ROOT_ABS}")"
    if [[ "${DRY_RUN}" -eq 0 ]]; then
      mkdir -p "${RUN_ROOT_ABS}"
    fi
  else
    echo "error: target --run-root is not empty: ${RUN_ROOT_ABS} (pass --archive-existing to archive it first)" >&2
    ls -la "${RUN_ROOT_ABS}" >&2
    exit 1
  fi
else
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "DRY_RUN: ensure empty directory ${RUN_ROOT_ABS}"
  else
    mkdir -p "${RUN_ROOT_ABS}"
  fi
fi

# 3. Clean isolated Claude factory project memories (never ~/.claude).
if [[ -d "${CLAUDE_HOME_ABS}/projects" ]]; then
  while IFS= read -r -d '' mem_dir; do
    while IFS= read -r -d '' entry; do
      if [[ "${DRY_RUN}" -eq 1 ]]; then
        echo "DRY_RUN: remove claude memory entry ${entry}"
      else
        rm -rf "${entry}"
      fi
      claude_mem_removed=$((claude_mem_removed + 1))
    done < <(find "${mem_dir}" -mindepth 1 -maxdepth 1 -print0)
  done < <(find "${CLAUDE_HOME_ABS}/projects" -mindepth 2 -maxdepth 2 -type d -name "memory" -print0)
fi

# 4. Clean isolated Antigravity working/memory data (preserving auth/settings).
AGY_EPHEMERAL_ITEMS=(
  "brain"
  "conversations"
  "implicit"
  "annotations"
  "cache"
  "crashes"
  "log"
  "presence"
  "conversation_summaries.db"
  "conversation_summaries.db-shm"
  "conversation_summaries.db-wal"
  "history.jsonl"
  "jetbox_summaries_proto.pb"
  "jetski_state.pbtxt"
)

if [[ -d "${AGY_HOME_ABS}" ]]; then
  for item in "${AGY_EPHEMERAL_ITEMS[@]}"; do
    target="${AGY_HOME_ABS}/${item}"
    if [[ -e "${target}" || -L "${target}" ]]; then
      if [[ "${DRY_RUN}" -eq 1 ]]; then
        echo "DRY_RUN: remove isolated agy state ${target}"
      else
        rm -rf "${target}"
      fi
      agy_items_removed=$((agy_items_removed + 1))
    fi
  done
fi

# 5. Final clean-state verification (non-dry-run).
if [[ "${DRY_RUN}" -eq 0 ]]; then
  if [[ ! -d "${RUN_ROOT_ABS}" ]]; then
    echo "error: verification failed: ${RUN_ROOT_ABS} does not exist" >&2
    exit 1
  fi
  if [[ -n "$(ls -A "${RUN_ROOT_ABS}")" ]]; then
    echo "error: verification failed: ${RUN_ROOT_ABS} is not empty after reset" >&2
    exit 1
  fi
  if [[ -d "${CLAUDE_HOME_ABS}/projects" ]]; then
    leftover_mem="$(find "${CLAUDE_HOME_ABS}/projects" -mindepth 3 -path "*/memory/*" -print | wc -l | tr -d ' ')"
    if [[ "${leftover_mem}" != "0" ]]; then
      echo "error: verification failed: ${leftover_mem} leftover Claude memory item(s) in ${CLAUDE_HOME_ABS}" >&2
      exit 1
    fi
  fi
  if [[ -d "${AGY_HOME_ABS}" ]]; then
    for item in "${AGY_EPHEMERAL_ITEMS[@]}"; do
      if [[ -e "${AGY_HOME_ABS}/${item}" ]]; then
        echo "error: verification failed: leftover Antigravity state ${AGY_HOME_ABS}/${item}" >&2
        exit 1
      fi
    done
  fi
fi

status_label="CLEAN"
[[ "${DRY_RUN}" -eq 1 ]] && status_label="DRY_RUN"

echo "RESET_FACTORY_STATE=${status_label}"
echo "RUN_ROOT=${RUN_ROOT_ABS}"
echo "CLAUDE_HOME=${CLAUDE_HOME_ABS} (memory_entries_cleared=${claude_mem_removed})"
echo "AGY_HOME=${AGY_HOME_ABS} (ephemeral_items_cleared=${agy_items_removed})"
echo "ARCHIVED_ITEMS=${archived_count} (archive_dir=${ARCHIVE_DIR_ABS})"
