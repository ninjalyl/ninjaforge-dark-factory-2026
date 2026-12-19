#!/usr/bin/env bash
# Switch the BAND `nf-backend` seat parked template between:
#   - claude-code  (default v3.3.1: Claude Code CLI via scripts/claude_seat_launcher.sh --seat-role=backend + API_TIMEOUT_MS=300000, stream watchdog 180s/120s, autoCompactWindow=400000)
#   - antigravity  (hot fallback: Antigravity ACP + claude-opus-5-5, thought_level=high)
#   - status       (inspect current parked template)
#
# Usage:
#   scripts/switch_backend_runtime.sh status
#   scripts/switch_backend_runtime.sh antigravity [--add-dir /path/to/public-kit]... [--dry-run]
#   scripts/switch_backend_runtime.sh claude-code [--dry-run]
#
# Notes:
#   - Launch changes apply to NEW room sessions by default (does not kill live rooms).
#   - Never allows adding `upstream/` into ACP `--add-dir`.
#   - Update `mandates/backend.md` Header (Harness / Model / Provider) to match the active runtime
#     before starting a graded run.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
# Override with your own Band account prefix and the directory that holds result repositories.
SEAT_HANDLE="${SEAT_HANDLE:-${BAND_OWNER:-<band-owner>}/nf-backend}"
RUNS_CWD="${RUNS_CWD:-${FACTORY_ROOT:-.}}"
AGY_BIN="${AGY_BIN:-${HOME}/.local/bin/agy}"

usage() {
  cat >&2 <<'EOF'
Usage:
  scripts/switch_backend_runtime.sh status
  scripts/switch_backend_runtime.sh antigravity [--add-dir <dir>]... [--dry-run]
  scripts/switch_backend_runtime.sh claude-code [--dry-run]
EOF
  exit 2
}

[[ $# -ge 1 ]] || usage
MODE="$1"
shift

DRY_RUN=0
EXTRA_ADD_DIRS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1; shift ;;
    --add-dir=*)
      EXTRA_ADD_DIRS+=("${1#*=}"); shift ;;
    --add-dir)
      [[ $# -ge 2 ]] || { echo "error: --add-dir requires a value" >&2; exit 2; }
      EXTRA_ADD_DIRS+=("$2"); shift 2 ;;
    -h|--help)
      usage ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage ;;
  esac
done

validate_add_dir() {
  local raw="$1"
  local norm="${raw%/}"
  local upstream_root="${WORKSPACE_ROOT}/upstream"
  case "${norm}" in
    "${upstream_root}"|"${upstream_root}"/*|*/upstream|*/upstream/*)
      echo "error: refusing to expose upstream directory via --add-dir: ${raw}" >&2
      exit 2
      ;;
  esac
}

run_or_print() {
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    printf 'DRY_RUN:'
    for arg in "$@"; do
      printf ' %q' "$arg"
    done
    printf '\n'
  else
    "$@"
  fi
}

case "${MODE}" in
  status)
    band status --as "${SEAT_HANDLE}" --json | python3 -c '
import json, sys
d = json.load(sys.stdin)
p = d.get("data", d).get("peer", d)
hs = [x for x in p.get("host_sessions", []) if x.get("id") == "default"]
if not hs:
    print("no default parked template found")
    sys.exit(1)
rt = hs[0]["runtime"]
print(json.dumps({
    "seat": p.get("handle") or hs[0].get("id"),
    "transport": rt.get("transport"),
    "command": rt.get("spawn", {}).get("command"),
    "args": rt.get("spawn", {}).get("args"),
    "cwd": rt.get("spawn", {}).get("cwd"),
    "thread": rt.get("thread"),
    "claude_code": rt.get("claude_code"),
    "git_commit": rt.get("git_commit"),
}, indent=2))
'
    ;;

  antigravity)
    CMD=(
      band runtime template set --as "${SEAT_HANDLE}"
      --transport acp
      --spawn-command "${SCRIPT_DIR}/seat_env_wrapper.sh"
      --spawn-arg=--git-name=backend
      --spawn-arg=--git-email=backend@ninjaforge.local
      "--spawn-arg=${AGY_BIN}"
      --spawn-arg=acp
      --spawn-arg=--stdio
      --spawn-arg=--dangerously-skip-permissions
      --spawn-arg=--include-default-customizations=false
      --spawn-arg=--app-data-dir=antigravity-factory
      "--spawn-arg=--add-dir=${SCRIPT_DIR}"
    )
    if [[ "${#EXTRA_ADD_DIRS[@]}" -gt 0 ]]; then
      for dir in "${EXTRA_ADD_DIRS[@]}"; do
        validate_add_dir "${dir}"
        CMD+=("--spawn-arg=--add-dir=${dir}")
      done
    fi
    CMD+=(
      --spawn-cwd "${RUNS_CWD}"
      --runtime-model claude-opus-5-5
      --runtime-effort ""
      --runtime-approval approve-all
      --acp-mode auto
      --acp-options '{"thought_level":"high"}'
      --git-author-name backend
      --git-author-email backend@ninjaforge.local
    )
    run_or_print "${CMD[@]}"
    echo "BACKEND_RUNTIME=antigravity (claude-opus-5-5, thought_level=high)"
    echo "REMINDER: ensure mandates/backend.md declares Harness: Antigravity / Model: claude-opus-5-5-high / Effort: high / Provider: Antigravity"
    ;;

  claude-code)
    CMD=(
      band runtime template set --as "${SEAT_HANDLE}"
      --transport claude-code-cli
      --spawn-command "${SCRIPT_DIR}/claude_seat_launcher.sh"
      --spawn-arg=--seat-role=backend
      --spawn-cwd "${RUNS_CWD}"
      --claude-context-mode local_config
      --claude-permission-mode bypassPermissions
      --claude-strict-mcp-config
      --runtime-model claude-opus-5-5
      --runtime-effort high
      --git-author-name backend
      --git-author-email backend@ninjaforge.local
    )
    run_or_print "${CMD[@]}"
    echo "BACKEND_RUNTIME=claude-code (scripts/claude_seat_launcher.sh --seat-role=backend, claude-opus-5-5, effort=high, API_TIMEOUT_MS=300000, CLAUDE_ENABLE_STREAM_WATCHDOG=1, CLAUDE_STREAM_IDLE_TIMEOUT_MS=180000, CLAUDE_STREAM_FIRST_BYTE_TIMEOUT_MS=120000, AUTO_COMPACT=400000)"
    echo "REMINDER: ensure mandates/backend.md declares Harness: Claude Code / Model: claude-opus-5-5 / Effort: high"
    ;;

  *)
    echo "error: unknown mode '${MODE}' (expected status | antigravity | claude-code)" >&2
    usage
    ;;
esac
