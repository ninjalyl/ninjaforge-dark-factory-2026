#!/usr/bin/env bash
# Wrapper for macOS GUI-launched BAND Desktop seats.
#
# Solves three known macOS Dark Factory pitfalls without modifying the user's real ~/.claude:
#   1. GUI apps / jamd launch with a minimal PATH (/usr/bin:/bin), missing ~/.local/bin (agy,
#      band), Homebrew, Docker, and workspace-local opencode (.tools/npm/bin).
#   2. Claude Code seats inherit personal ~/.claude hooks/MCPs/prompts unless isolated via
#      CLAUDE_CONFIG_DIR="$HOME/.claude-factory".
#   3. Shared worktree commits need distinct per-seat Git author/committer identities exported
#      deterministically via SEAT_GIT_NAME / SEAT_GIT_EMAIL.
#
# Usage:
#   scripts/seat_env_wrapper.sh --print-env
#   scripts/seat_env_wrapper.sh --git-name=module --git-email=module@ninjaforge.local --print-env
#   SEAT_GIT_NAME="lead" SEAT_GIT_EMAIL="lead@ninjaforge.local" scripts/seat_env_wrapper.sh --print-env
#   scripts/seat_env_wrapper.sh claude --strict-mcp-config ...
#   scripts/seat_env_wrapper.sh agy acp --stdio --dangerously-skip-permissions --include-default-customizations=false
set -euo pipefail

# Parse optional leading seat-identity flags before the target command or --print-env.
while [[ $# -gt 0 ]]; do
  case "${1}" in
    --git-name=*)
      SEAT_GIT_NAME="${1#*=}"; shift ;;
    --git-name)
      [[ $# -ge 2 ]] || { echo "error: --git-name requires a value" >&2; exit 2; }
      SEAT_GIT_NAME="${2}"; shift 2 ;;
    --git-email=*)
      SEAT_GIT_EMAIL="${1#*=}"; shift ;;
    --git-email)
      [[ $# -ge 2 ]] || { echo "error: --git-email requires a value" >&2; exit 2; }
      SEAT_GIT_EMAIL="${2}"; shift 2 ;;
    --)
      shift; break ;;
    *)
      break ;;
  esac
done

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

# Prepend essential tool paths while preserving existing PATH entries (deduplicated).
EXTRA_PATHS=(
  "${WORKSPACE_ROOT}/.tools/npm/bin"
  "${WORKSPACE_ROOT}/.venv/bin"
  "${HOME}/.local/bin"
  "/Applications/Band.app/Contents/MacOS"
  "/opt/homebrew/bin"
  "/opt/homebrew/sbin"
  "/usr/local/bin"
)

NEW_PATH="${PATH:-/usr/bin:/bin:/usr/sbin:/sbin}"
for (( idx=${#EXTRA_PATHS[@]}-1 ; idx>=0 ; idx-- )); do
  dir="${EXTRA_PATHS[$idx]}"
  if [[ -d "${dir}" ]]; then
    case ":${NEW_PATH}:" in
      *":${dir}:"*) ;;
      *) NEW_PATH="${dir}:${NEW_PATH}" ;;
    esac
  fi
done
export PATH="${NEW_PATH}"

# Isolated Claude Code configuration template (leaves user's real ~/.claude untouched).
export CLAUDE_CONFIG_DIR="${CLAUDE_CONFIG_DIR:-${HOME}/.claude-factory}"

# Recommended Dark Factory runtime guardrails for Claude Code seats.
export CLAUDE_CODE_AUTO_COMPACT_WINDOW="${CLAUDE_CODE_AUTO_COMPACT_WINDOW:-400000}"
export CLAUDE_CODE_DISABLE_BACKGROUND_TASKS="${CLAUDE_CODE_DISABLE_BACKGROUND_TASKS:-1}"
export API_TIMEOUT_MS="${API_TIMEOUT_MS:-300000}"
export CLAUDE_ENABLE_STREAM_WATCHDOG="${CLAUDE_ENABLE_STREAM_WATCHDOG:-1}"
export CLAUDE_STREAM_IDLE_TIMEOUT_MS="${CLAUDE_STREAM_IDLE_TIMEOUT_MS:-180000}"
export CLAUDE_STREAM_FIRST_BYTE_TIMEOUT_MS="${CLAUDE_STREAM_FIRST_BYTE_TIMEOUT_MS:-120000}"

# Per-seat Git identity (prevents shared-worktree author collisions in git log).
if [[ -n "${SEAT_GIT_NAME:-}" ]]; then
  export GIT_AUTHOR_NAME="${SEAT_GIT_NAME}"
  export GIT_COMMITTER_NAME="${SEAT_GIT_NAME}"
fi
if [[ -n "${SEAT_GIT_EMAIL:-}" ]]; then
  export GIT_AUTHOR_EMAIL="${SEAT_GIT_EMAIL}"
  export GIT_COMMITTER_EMAIL="${SEAT_GIT_EMAIL}"
fi

if [[ $# -eq 0 || "${1}" == "--print-env" ]]; then
  echo "WORKSPACE_ROOT=${WORKSPACE_ROOT}"
  echo "PATH=${PATH}"
  echo "CLAUDE_CONFIG_DIR=${CLAUDE_CONFIG_DIR}"
  echo "CLAUDE_CODE_AUTO_COMPACT_WINDOW=${CLAUDE_CODE_AUTO_COMPACT_WINDOW}"
  echo "CLAUDE_CODE_DISABLE_BACKGROUND_TASKS=${CLAUDE_CODE_DISABLE_BACKGROUND_TASKS}"
  echo "API_TIMEOUT_MS=${API_TIMEOUT_MS}"
  echo "CLAUDE_ENABLE_STREAM_WATCHDOG=${CLAUDE_ENABLE_STREAM_WATCHDOG}"
  echo "CLAUDE_STREAM_IDLE_TIMEOUT_MS=${CLAUDE_STREAM_IDLE_TIMEOUT_MS}"
  echo "CLAUDE_STREAM_FIRST_BYTE_TIMEOUT_MS=${CLAUDE_STREAM_FIRST_BYTE_TIMEOUT_MS}"
  echo "SEAT_GIT_NAME=${SEAT_GIT_NAME:-}"
  echo "SEAT_GIT_EMAIL=${SEAT_GIT_EMAIL:-}"
  echo "GIT_AUTHOR_NAME=${GIT_AUTHOR_NAME:-}"
  echo "GIT_AUTHOR_EMAIL=${GIT_AUTHOR_EMAIL:-}"
  echo "GIT_COMMITTER_NAME=${GIT_COMMITTER_NAME:-}"
  echo "GIT_COMMITTER_EMAIL=${GIT_COMMITTER_EMAIL:-}"
  for bin in band agy opencode docker uv node python3 claude; do
    resolved="$(command -v "${bin}" 2>/dev/null || echo 'NOT_FOUND')"
    echo "BIN_${bin}=${resolved}"
  done
  exit 0
fi

exec "$@"
