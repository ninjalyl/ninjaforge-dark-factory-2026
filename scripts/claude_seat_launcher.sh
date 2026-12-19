#!/usr/bin/env bash
# Thin launcher for BAND-hosted Claude Code seats (`--transport claude-code-cli --spawn-command`).
# Delegates to seat_env_wrapper.sh so every Claude seat inherits:
#   - full macOS PATH (including ~/.local/bin, .venv/bin, docker, band)
#   - isolated CLAUDE_CONFIG_DIR="${HOME}/.claude-factory" (never touching ~/.claude)
#   - CLAUDE_CODE_AUTO_COMPACT_WINDOW=400000, API_TIMEOUT_MS=300000, CLAUDE_ENABLE_STREAM_WATCHDOG=1,
#     CLAUDE_STREAM_IDLE_TIMEOUT_MS=180000, CLAUDE_STREAM_FIRST_BYTE_TIMEOUT_MS=120000,
#     CLAUDE_CODE_DISABLE_BACKGROUND_TASKS=1, DISABLE_AUTOUPDATER=1
#   - per-seat GIT_AUTHOR_* / GIT_COMMITTER_* identity, taken from (first match wins):
#       1. a leading `--seat-role=<role>` argument (stripped before Claude Code starts), or
#       2. the invoked file name `claude-<role>.sh` (e.g. a local symlink claude-lead.sh -> this file), or
#       3. the SEAT_ROLE environment variable.
# The Claude Code binary is CLAUDE_BIN, defaulting to the first `claude` on PATH.
set -euo pipefail

export DISABLE_AUTOUPDATER=1

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
INVOKED_NAME="$(basename -- "$0")"

if [[ $# -ge 1 && "$1" == --seat-role=* ]]; then
  SEAT_ROLE="${1#--seat-role=}"
  shift
else
  case "${INVOKED_NAME}" in
    claude-*.sh)
      SEAT_ROLE="${INVOKED_NAME#claude-}"
      SEAT_ROLE="${SEAT_ROLE%.sh}"
      ;;
  esac
fi

if [[ -n "${SEAT_ROLE:-}" ]]; then
  export SEAT_GIT_NAME="${SEAT_GIT_NAME:-${SEAT_ROLE}}"
  export SEAT_GIT_EMAIL="${SEAT_GIT_EMAIL:-${SEAT_ROLE}@ninjaforge.local}"
fi

CLAUDE_BIN="${CLAUDE_BIN:-$(command -v claude || echo /opt/homebrew/bin/claude)}"
exec "${SCRIPT_DIR}/seat_env_wrapper.sh" "${CLAUDE_BIN}" "$@"
