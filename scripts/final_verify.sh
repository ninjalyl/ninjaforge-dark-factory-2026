#!/usr/bin/env bash
# Single-command submission-grade final verification for a Dark Factory result repository.
#
# Steps performed:
#   1. Clone --repo into a brand-new temporary directory (proves committed state, catches gitlinks).
#   2. Run official `python -m harness check <clone> --track <track>`.
#   3. Run official `python -m harness run --track <track> --repo <clone> --all --mode isolated`.
#   4. If `<harness-dir>/harness/usage.py` exists, run `python -m harness usage <repo> --home <claude-home>`.
#   5. Scan the cloned repository for common credential patterns (never echoing secret values).
#   6. Print a structured PASS/FAIL summary (and optionally save JSON summary to --out-dir).
#
# Usage:
#   scripts/final_verify.sh --repo <path> --harness-dir <path> --track <track> [--claude-home ~/.claude-factory]
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

usage() {
  cat <<'EOF'
Usage: scripts/final_verify.sh --repo <path> --harness-dir <path> --track <track> [options]

Options:
  --repo <path>          Path to the result git repository (required).
  --harness-dir <path>   Path to the official harness checkout containing harness/ (required).
  --track <track>        Track name passed to harness (e.g., toy, tablekeeper, dispatch) (required).
  --claude-home <dir>    Isolated Claude config dir for usage.py (default: ${CLAUDE_CONFIG_DIR:-~/.claude-factory}).
  --python <bin>         Python executable for running harness (default: .venv/bin/python or python3).
  --out-dir <dir>        Directory to save logs, usage.json, and final_verify_summary.json.
  --keep-tmp             Keep temporary clone workspace for inspection.
  -h, --help             Show this help.
EOF
}

REPO=""
HARNESS_DIR=""
TRACK=""
CLAUDE_HOME="${CLAUDE_CONFIG_DIR:-${HOME}/.claude-factory}"
PYTHON_BIN=""
OUT_DIR=""
KEEP_TMP=0

while [[ $# -gt 0 ]]; do
  case "${1}" in
    --repo)
      [[ $# -ge 2 ]] || { echo "error: --repo requires a value" >&2; exit 2; }
      REPO="${2}"; shift 2 ;;
    --harness-dir)
      [[ $# -ge 2 ]] || { echo "error: --harness-dir requires a value" >&2; exit 2; }
      HARNESS_DIR="${2}"; shift 2 ;;
    --track)
      [[ $# -ge 2 ]] || { echo "error: --track requires a value" >&2; exit 2; }
      TRACK="${2}"; shift 2 ;;
    --claude-home)
      [[ $# -ge 2 ]] || { echo "error: --claude-home requires a value" >&2; exit 2; }
      CLAUDE_HOME="${2}"; shift 2 ;;
    --python)
      [[ $# -ge 2 ]] || { echo "error: --python requires a value" >&2; exit 2; }
      PYTHON_BIN="${2}"; shift 2 ;;
    --out-dir)
      [[ $# -ge 2 ]] || { echo "error: --out-dir requires a value" >&2; exit 2; }
      OUT_DIR="${2}"; shift 2 ;;
    --keep-tmp)
      KEEP_TMP=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "error: unknown option: ${1}" >&2
      usage >&2
      exit 2 ;;
  esac
done

if [[ -z "${REPO}" || -z "${HARNESS_DIR}" || -z "${TRACK}" ]]; then
  echo "error: --repo, --harness-dir, and --track are required" >&2
  usage >&2
  exit 2
fi

if [[ -z "${PYTHON_BIN}" ]]; then
  if [[ -x "${WORKSPACE_ROOT}/.venv/bin/python" ]]; then
    PYTHON_BIN="${WORKSPACE_ROOT}/.venv/bin/python"
  else
    PYTHON_BIN="$(command -v python3)"
  fi
fi

canon() {
  "${PYTHON_BIN}" -c 'import pathlib, sys; print(pathlib.Path(sys.argv[1]).expanduser().resolve())' "${1}"
}

REPO_ABS="$(canon "${REPO}")"
HARNESS_ABS="$(canon "${HARNESS_DIR}")"
CLAUDE_HOME_ABS="$(canon "${CLAUDE_HOME}")"

if [[ ! -d "${REPO_ABS}" ]]; then
  echo "error: --repo does not exist or is not a directory: ${REPO_ABS}" >&2
  exit 2
fi
if [[ ! -d "${HARNESS_ABS}/harness" ]]; then
  echo "error: --harness-dir does not contain harness/: ${HARNESS_ABS}" >&2
  exit 2
fi

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/ninjaforge-final-verify.XXXXXX")"
cleanup() {
  if [[ "${KEEP_TMP}" -eq 0 ]]; then
    rm -rf "${TMP_ROOT}"
  fi
}
trap cleanup EXIT

if [[ -n "${OUT_DIR}" ]]; then
  OUT_ABS="$(canon "${OUT_DIR}")"
  mkdir -p "${OUT_ABS}"
else
  OUT_ABS="${TMP_ROOT}/out"
  mkdir -p "${OUT_ABS}"
fi

CLONE_DIR="${TMP_ROOT}/repo-clone"

# Check if source repo has uncommitted changes (informational warning).
DIRTY_WARNING=""
if git -C "${REPO_ABS}" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  dirty_lines="$(git -C "${REPO_ABS}" status --porcelain || true)"
  if [[ -n "${dirty_lines}" ]]; then
    DIRTY_WARNING="source repo has uncommitted changes; fresh clone verifies committed HEAD only"
  fi
fi

# Step 1: Clone into fresh temp directory.
CLONE_STATUS="FAIL"
CLONE_DETAIL=""
if git clone --no-hardlinks "${REPO_ABS}" "${CLONE_DIR}" >"${OUT_ABS}/clone.log" 2>&1; then
  # Also ensure no nested .git exists inside stage-* folders in the fresh clone.
  nested_git="$(find "${CLONE_DIR}" -mindepth 2 -name ".git" -print | wc -l | tr -d ' ')"
  if [[ "${nested_git}" == "0" ]]; then
    CLONE_STATUS="PASS"
    CLONE_DETAIL="cloned HEAD $(git -C "${CLONE_DIR}" rev-parse --short HEAD 2>/dev/null || echo 'unknown')"
  else
    CLONE_STATUS="FAIL"
    CLONE_DETAIL="found ${nested_git} nested .git entry/entries in cloned repo"
  fi
else
  CLONE_STATUS="FAIL"
  CLONE_DETAIL="git clone failed (see ${OUT_ABS}/clone.log)"
fi

# Step 2: Official harness check.
CHECK_STATUS="SKIPPED"
CHECK_DETAIL=""
if [[ "${CLONE_STATUS}" == "PASS" ]]; then
  if PYTHONPATH="${HARNESS_ABS}" "${PYTHON_BIN}" -m harness check "${CLONE_DIR}" --track "${TRACK}" >"${OUT_ABS}/harness-check.log" 2>&1; then
    CHECK_STATUS="PASS"
    CHECK_DETAIL="$(tail -n 1 "${OUT_ABS}/harness-check.log" | tr -d '\r')"
  else
    CHECK_STATUS="FAIL"
    CHECK_DETAIL="$(tail -n 5 "${OUT_ABS}/harness-check.log" | tr '\n' ' ' | sed 's/  */ /g')"
  fi
fi

# Step 3: Official harness run --all --mode isolated.
RUN_STATUS="SKIPPED"
RUN_DETAIL=""
if [[ "${CLONE_STATUS}" == "PASS" ]]; then
  if PYTHONPATH="${HARNESS_ABS}" "${PYTHON_BIN}" -m harness run \
      --track "${TRACK}" \
      --repo "${CLONE_DIR}" \
      --all \
      --mode isolated \
      --out "${OUT_ABS}/harness-run" >"${OUT_ABS}/harness-run.log" 2>&1; then
    RUN_STATUS="PASS"
    RUN_DETAIL="$(tail -n 6 "${OUT_ABS}/harness-run.log" | tr '\n' '; ' | sed 's/; *$//')"
  else
    RUN_STATUS="FAIL"
    RUN_DETAIL="$(tail -n 6 "${OUT_ABS}/harness-run.log" | tr '\n' '; ' | sed 's/; *$//')"
  fi
fi

# Step 4: Usage summary (only when harness/usage.py exists).
USAGE_STATUS="SKIPPED"
USAGE_DETAIL="usage.py not present in harness-dir"
USAGE_JSON="${OUT_ABS}/usage.json"
if [[ "${CLONE_STATUS}" == "PASS" && -f "${HARNESS_ABS}/harness/usage.py" ]]; then
  if PYTHONPATH="${HARNESS_ABS}" "${PYTHON_BIN}" -m harness usage \
      "${REPO_ABS}" \
      --home "${CLAUDE_HOME_ABS}" \
      --out "${USAGE_JSON}" >"${OUT_ABS}/harness-usage.log" 2>&1; then
    USAGE_STATUS="PASS"
    USAGE_DETAIL="$(PYTHONPATH="${HARNESS_ABS}" "${PYTHON_BIN}" -c '
import json, pathlib, sys
usage_doc = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
models = sorted((usage_doc.get("models") or {}).keys())
sessions = usage_doc.get("sessions", 0)
msg = f"sessions={sessions}, models={models}"
try:
    from harness import check as ck, usage as ug
    clone_dir = pathlib.Path(sys.argv[2])
    if (clone_dir / "mandates").is_dir():
        declared = ck.declared_models(clone_dir)
        rev = ug.review(usage_doc, declared, ())
        flags = rev.get("model_flags")
        cost = rev.get("model_cost_usd")
        if flags:
            msg += f", flags={flags}"
        if cost != "":
            msg += f", est_usd={cost}"
except Exception:
    pass
print(msg)
' "${USAGE_JSON}" "${CLONE_DIR}")"
  else
    USAGE_STATUS="FAIL"
    USAGE_DETAIL="$(tail -n 3 "${OUT_ABS}/harness-usage.log" | tr '\n' ' ')"
  fi
fi

# Step 5: Credential feature scan across cloned repository (never echoes secrets).
CRED_STATUS="SKIPPED"
CRED_DETAIL=""
if [[ "${CLONE_STATUS}" == "PASS" ]]; then
  if "${PYTHON_BIN}" -c '
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "target", "dist"}
TEXT_SUFFIXES = {
    ".md", ".py", ".txt", ".json", ".jsonl", ".yml", ".yaml", ".toml",
    ".env", ".cfg", ".ini", ".js", ".ts", ".sh", ".go", ".rb", ".rs", ".java",
    ".html", ".css",
}
TEXT_NAMES = {"Dockerfile", ".env", ".envrc", "Makefile"}
CONFIG_SUFFIXES = {".env", ".yml", ".yaml", ".toml", ".cfg", ".ini"}
ROOM_RE = re.compile(r"^room(?:-[1-4])?\.json$")

PATTERNS = [
    ("bearer-token", r"(?i)\bbearer\s+(?=[A-Za-z0-9._\-]*\d)[A-Za-z0-9._\-]{20,}", False),
    ("api-key-sk", r"\bsk-[A-Za-z0-9._\-]{16,}", False),
    ("aws-access-key", r"\bAKIA[0-9A-Z]{16}\b", False),
    ("github-token", r"\bgh[pousr]_[A-Za-z0-9]{20,}\b", False),
    ("private-key-pem", r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", False),
    ("url-credentials", r"""(?<=://)[^/\s:@"\x27\\]+:(?!\[redacted\]@)[^/\s@"\x27\\]+(?=@)""", False),
    ("env-assignment", r"(?i)\b[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD)\s*=\s*\S+", True),
]

hits = []
for path in sorted(root.rglob("*")):
    rel = path.relative_to(root)
    if not path.is_file() or (SKIP_DIRS & set(rel.parts)):
        continue
    if path.suffix.lower() not in TEXT_SUFFIXES and path.name not in TEXT_NAMES:
        continue
    is_config = (
        (path.suffix.lower() in CONFIG_SUFFIXES or path.name in TEXT_NAMES)
        and not ROOM_RE.match(str(rel))
    )
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        continue
    for rule, regex, config_only in PATTERNS:
        if config_only and not is_config:
            continue
        if re.search(regex, text):
            hits.append(f"{rel}:{rule}")
            break

if hits:
    print("FINDINGS:" + ",".join(hits))
    sys.exit(1)
print("0 credential findings")
' "${CLONE_DIR}" >"${OUT_ABS}/credential-scan.log" 2>&1; then
    CRED_STATUS="PASS"
    CRED_DETAIL="$(cat "${OUT_ABS}/credential-scan.log")"
  else
    CRED_STATUS="FAIL"
    CRED_DETAIL="$(cat "${OUT_ABS}/credential-scan.log")"
  fi
fi

# Compute overall verdict.
OVERALL="PASS"
for st in "${CLONE_STATUS}" "${CHECK_STATUS}" "${RUN_STATUS}" "${CRED_STATUS}"; do
  if [[ "${st}" != "PASS" ]]; then
    OVERALL="FAIL"
  fi
done
if [[ "${USAGE_STATUS}" == "FAIL" ]]; then
  OVERALL="FAIL"
fi

# Emit structured JSON summary.
"${PYTHON_BIN}" -c '
import json, pathlib, sys
summary = {
    "overall": sys.argv[1],
    "repo": sys.argv[2],
    "harness_dir": sys.argv[3],
    "track": sys.argv[4],
    "claude_home": sys.argv[5],
    "dirty_warning": sys.argv[6],
    "checks": {
        "clone": {"status": sys.argv[7], "detail": sys.argv[8]},
        "harness_check": {"status": sys.argv[9], "detail": sys.argv[10]},
        "harness_run_isolated": {"status": sys.argv[11], "detail": sys.argv[12]},
        "usage": {"status": sys.argv[13], "detail": sys.argv[14]},
        "credential_scan": {"status": sys.argv[15], "detail": sys.argv[16]},
    },
}
out = pathlib.Path(sys.argv[17]) / "final_verify_summary.json"
out.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
' "${OVERALL}" "${REPO_ABS}" "${HARNESS_ABS}" "${TRACK}" "${CLAUDE_HOME_ABS}" "${DIRTY_WARNING}" \
  "${CLONE_STATUS}" "${CLONE_DETAIL}" \
  "${CHECK_STATUS}" "${CHECK_DETAIL}" \
  "${RUN_STATUS}" "${RUN_DETAIL}" \
  "${USAGE_STATUS}" "${USAGE_DETAIL}" \
  "${CRED_STATUS}" "${CRED_DETAIL}" \
  "${OUT_ABS}"

echo "=== FINAL VERIFY SUMMARY ==="
echo "OVERALL:              ${OVERALL}"
echo "REPO:                 ${REPO_ABS}"
echo "HARNESS_DIR:          ${HARNESS_ABS}"
echo "TRACK:                ${TRACK}"
if [[ -n "${DIRTY_WARNING}" ]]; then
  echo "WARNING:              ${DIRTY_WARNING}"
fi
echo "1. clone:             ${CLONE_STATUS} | ${CLONE_DETAIL}"
echo "2. harness_check:     ${CHECK_STATUS} | ${CHECK_DETAIL}"
echo "3. harness_isolated:  ${RUN_STATUS} | ${RUN_DETAIL}"
echo "4. usage:             ${USAGE_STATUS} | ${USAGE_DETAIL}"
echo "5. credential_scan:   ${CRED_STATUS} | ${CRED_DETAIL}"
if [[ -n "${OUT_DIR}" || "${KEEP_TMP}" -eq 1 ]]; then
  echo "SUMMARY_JSON:         ${OUT_ABS}/final_verify_summary.json"
fi

[[ "${OVERALL}" == "PASS" ]]
