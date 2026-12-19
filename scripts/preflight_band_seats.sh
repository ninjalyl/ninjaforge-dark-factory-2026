#!/usr/bin/env bash
# Deterministic, idempotent preflight check for all 4 NinjaForge BAND seats.
#
# Safety guarantees:
#   - NEVER sends any BAND room message.
#   - NEVER touches ~/.claude or modifies user personal configs.
#   - NEVER launches agent turns or triggers Claude/Antigravity API calls.
#   - Only invokes `band status --as <seat> --json` (read-only) and, strictly under
#     `--reclaim` (without `--dry-run`) when a stale client lock is detected,
#     `band reclaim --as <seat>` followed by status re-verification.
#
# Usage:
#   scripts/preflight_band_seats.sh [--check-only | --reclaim] [--dry-run] [--json] [--require-public-kit <dir>] [--seat <handle>]...
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

usage() {
  cat <<'EOF'
Usage: scripts/preflight_band_seats.sh [options]

Options:
  --check-only                Read-only check of all seats via `band status --as <seat> --json` (default).
                              Exits 0 iff all seats are connected and pass template hygiene checks.
  --reclaim                   Inspect all seats; only when a seat is non-connected due to a stale client
                              lock (e.g. "In use by another client"), run `band reclaim --as <seat>`
                              and re-verify it returns to stable connected state.
  --dry-run                   Never execute `band reclaim`; print planned `DRY_RUN:` reclaim commands
                              when stale locks are detected (read-only status queries still run).
  --json                      Emit machine-readable JSON report to stdout.
  --require-public-kit <dir>  Require <dir> to exist, be non-empty, not under upstream/, contain 0
                              symlinks and 0 *vocab*/*toy* entries, and be mounted via --add-dir on
                              every ACP seat.
  --seat <handle>             Check a specific seat handle (repeatable; defaults to the 4 nf-* seats).
  -h, --help                  Show this help.

Environment overrides:
  BAND_BIN                    Path to `band` CLI (defaults to `band` in PATH or Band.app binary).
  BAND_CMD_TIMEOUT            Per-invocation timeout in seconds for band status/reclaim (default: 15).
  PREFLIGHT_SEATS             Comma-separated seat handles if --seat is not supplied.
  RECLAIM_POLL_ATTEMPTS       Status re-check attempts after reclaim (default: 8).
  RECLAIM_POLL_INTERVAL       Seconds between post-reclaim status checks (default: 1).
  RECLAIM_STABLE_CONFIRM_SEC  Seconds to wait before secondary connected stability check (default: 1.5).
EOF
}

MODE=""
DRY_RUN=0
AS_JSON=0
REQUIRE_PUBLIC_KIT=""
SEATS=()

while [[ $# -gt 0 ]]; do
  case "${1}" in
    --check-only)
      if [[ "${MODE}" == "reclaim" ]]; then
        echo "error: --check-only and --reclaim are mutually exclusive" >&2
        exit 2
      fi
      MODE="check-only"; shift ;;
    --reclaim)
      if [[ "${MODE}" == "check-only" ]]; then
        echo "error: --check-only and --reclaim are mutually exclusive" >&2
        exit 2
      fi
      MODE="reclaim"; shift ;;
    --dry-run)
      DRY_RUN=1; shift ;;
    --json)
      AS_JSON=1; shift ;;
    --require-public-kit=*)
      REQUIRE_PUBLIC_KIT="${1#*=}"
      [[ -n "${REQUIRE_PUBLIC_KIT}" ]] || { echo "error: --require-public-kit requires a non-empty value" >&2; exit 2; }
      shift ;;
    --require-public-kit)
      [[ $# -ge 2 && -n "${2}" ]] || { echo "error: --require-public-kit requires a value" >&2; exit 2; }
      REQUIRE_PUBLIC_KIT="${2}"; shift 2 ;;
    --seat=*)
      SEATS+=("${1#*=}"); shift ;;
    --seat)
      [[ $# -ge 2 ]] || { echo "error: --seat requires a value" >&2; exit 2; }
      SEATS+=("${2}"); shift 2 ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "error: unknown option: ${1}" >&2
      usage >&2
      exit 2 ;;
  esac
done

if [[ -z "${MODE}" ]]; then
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    MODE="reclaim"
  else
    MODE="check-only"
  fi
fi

if [[ "${#SEATS[@]}" -eq 0 ]]; then
  if [[ -n "${PREFLIGHT_SEATS:-}" ]]; then
    IFS=',' read -r -a SEATS <<< "${PREFLIGHT_SEATS}"
  else
    # Seat handles are "<band-owner>/<seat>". Set BAND_OWNER (or PREFLIGHT_SEATS / --seat) for your account.
    BAND_OWNER="${BAND_OWNER:-<band-owner>}"
    if [[ "${BAND_OWNER}" == "<band-owner>" ]]; then
      echo "warning: BAND_OWNER is not set; using placeholder '<band-owner>' (set BAND_OWNER, PREFLIGHT_SEATS or --seat)" >&2
    fi
    SEATS=(
      "${BAND_OWNER}/nf-lead"
      "${BAND_OWNER}/nf-backend"
      "${BAND_OWNER}/nf-module"
      "${BAND_OWNER}/nf-examiner"
    )
  fi
fi

if [[ -n "${BAND_BIN:-}" ]]; then
  RESOLVED_BAND="${BAND_BIN}"
elif command -v band >/dev/null 2>&1; then
  RESOLVED_BAND="$(command -v band)"
elif [[ -x "/Applications/Band.app/Contents/MacOS/band" ]]; then
  RESOLVED_BAND="/Applications/Band.app/Contents/MacOS/band"
else
  echo "error: band CLI not found in PATH or /Applications/Band.app/Contents/MacOS/band" >&2
  exit 127
fi

RECLAIM_POLL_ATTEMPTS="${RECLAIM_POLL_ATTEMPTS:-8}"
RECLAIM_POLL_INTERVAL="${RECLAIM_POLL_INTERVAL:-1}"
RECLAIM_STABLE_CONFIRM_SEC="${RECLAIM_STABLE_CONFIRM_SEC:-1.5}"
BAND_CMD_TIMEOUT="${BAND_CMD_TIMEOUT:-15}"

python3 - "${RESOLVED_BAND}" "${MODE}" "${DRY_RUN}" "${AS_JSON}" "${WORKSPACE_ROOT}" "${RECLAIM_POLL_ATTEMPTS}" "${RECLAIM_POLL_INTERVAL}" "${RECLAIM_STABLE_CONFIRM_SEC}" "${BAND_CMD_TIMEOUT}" "${REQUIRE_PUBLIC_KIT}" "${SEATS[@]}" <<'PY'
from __future__ import annotations

import json
import os
import pathlib
import shlex
import subprocess
import sys
import time
from typing import Any

band_bin = sys.argv[1]
mode = sys.argv[2]
dry_run = sys.argv[3] == "1"
as_json = sys.argv[4] == "1"
workspace_root = pathlib.Path(sys.argv[5]).resolve()
poll_attempts = max(1, int(sys.argv[6]))
poll_interval = max(0.0, float(sys.argv[7]))
stable_confirm_sec = max(0.0, float(sys.argv[8]))
cmd_timeout = max(0.1, float(sys.argv[9]))
require_public_kit = sys.argv[10].strip()
seats = [s.strip() for s in sys.argv[11:] if s.strip()]

STALE_LOCK_MARKERS = (
    "in use by another client",
    "another client",
    "superseded",
    "stale lock",
    "residual lock",
    "client lock",
)


def normalize_dir_path(raw: str) -> str:
    expanded = os.path.expanduser(raw.strip())
    return os.path.realpath(expanded).rstrip("/") or "/"


def is_upstream_path(raw: str) -> bool:
    expanded = os.path.expanduser(raw)
    norm = os.path.normpath(expanded).rstrip("/")
    resolved = str(pathlib.Path(expanded).resolve(strict=False)).rstrip("/")
    upstream_root = str(workspace_root / "upstream")
    for candidate in (norm, resolved):
        if candidate == upstream_root or candidate.startswith(upstream_root + "/"):
            return True
        if "upstream" in pathlib.PurePosixPath(candidate).parts:
            return True
    return False


def validate_public_kit(raw_path: str) -> dict[str, Any]:
    expanded = os.path.expanduser(raw_path)
    cleaned = expanded.rstrip("/") or "/"
    canonical = normalize_dir_path(cleaned)
    errors: list[str] = []

    if is_upstream_path(cleaned):
        errors.append(f"public kit path must not be inside upstream/: {raw_path}")
    if os.path.islink(cleaned):
        errors.append(f"public kit root must not be a symlink: {raw_path}")
    if not os.path.exists(cleaned):
        errors.append(f"public kit directory does not exist: {raw_path}")
    elif not os.path.isdir(cleaned):
        errors.append(f"public kit path is not a directory: {raw_path}")
    else:
        entry_count = 0
        symlinks: list[str] = []
        forbidden: list[str] = []
        for dirpath, dirnames, filenames in os.walk(canonical, followlinks=False):
            rel_dir = os.path.relpath(dirpath, canonical)
            for name in list(dirnames) + list(filenames):
                entry_count += 1
                full = os.path.join(dirpath, name)
                rel = name if rel_dir == "." else os.path.join(rel_dir, name)
                if os.path.islink(full):
                    symlinks.append(rel)
                lower = name.lower()
                if "vocab" in lower or "toy" in lower:
                    forbidden.append(rel)
        if entry_count == 0:
            errors.append(f"public kit directory is empty: {raw_path}")
        if symlinks:
            sample = ", ".join(sorted(symlinks)[:5])
            errors.append(f"public kit contains {len(symlinks)} symlink(s): {sample}")
        if forbidden:
            sample = ", ".join(sorted(forbidden)[:5])
            errors.append(f"public kit contains {len(forbidden)} forbidden *vocab*/*toy* entry(s): {sample}")

    return {
        "path": raw_path,
        "resolved": canonical,
        "ok": len(errors) == 0,
        "errors": errors,
    }


def extract_add_dirs(args: list[str]) -> list[str]:
    dirs: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg.startswith("--add-dir="):
            dirs.append(arg.split("=", 1)[1])
            i += 1
        elif arg == "--add-dir" and i + 1 < len(args):
            dirs.append(args[i + 1])
            i += 2
        else:
            i += 1
    return dirs


def query_status(seat: str) -> tuple[bool, dict[str, Any] | None, str]:
    try:
        proc = subprocess.run(
            [band_bin, "status", "--as", seat, "--json"],
            capture_output=True,
            text=True,
            check=False,
            timeout=cmd_timeout,
        )
    except subprocess.TimeoutExpired:
        return False, None, f"band status timed out after {cmd_timeout:g}s"
    except OSError as exc:
        return False, None, f"band status execution error: {exc}"
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip() or f"band status exited {proc.returncode}"
        return False, None, err
    try:
        doc = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return False, None, f"invalid JSON from band status: {exc}"
    if isinstance(doc, dict) and doc.get("ok") is False:
        err = str(doc.get("error") or doc.get("message") or "band status returned ok=false")
        return False, None, err
    return True, doc, ""


required_kit_canonical = normalize_dir_path(require_public_kit) if require_public_kit else ""


def parse_seat_snapshot(seat: str, doc: dict[str, Any]) -> dict[str, Any]:
    data = doc.get("data", doc) if isinstance(doc, dict) else {}
    peer = data.get("peer", data) if isinstance(data, dict) else {}
    state = str(data.get("state") or "unknown").strip().lower()
    running = bool(data.get("running", False))
    warning = str(data.get("warning") or "").strip()

    host_sessions = peer.get("host_sessions") or []
    default_hs = next(
        (hs for hs in host_sessions if isinstance(hs, dict) and hs.get("id") == "default"),
        None,
    )

    template_errors: list[str] = []
    transport = ""
    command = ""
    cwd = ""
    model = ""
    effort = ""
    git_name = ""
    git_email = ""
    add_dirs: list[str] = []

    if default_hs is None:
        template_errors.append("missing default parked template")
    else:
        rt = default_hs.get("runtime") or {}
        transport = str(rt.get("transport") or "")
        spawn = rt.get("spawn") or {}
        command = str(spawn.get("command") or "")
        cwd = str(spawn.get("cwd") or "")
        args = [str(a) for a in (spawn.get("args") or [])]
        git_commit = rt.get("git_commit") or {}
        git_name = str(git_commit.get("author_name") or "")
        git_email = str(git_commit.get("author_email") or "")

        if not transport:
            template_errors.append("missing runtime.transport")
        if not command:
            template_errors.append("missing runtime.spawn.command")
        if not cwd:
            template_errors.append("missing runtime.spawn.cwd")
        if not git_name or not git_email:
            template_errors.append("missing runtime.git_commit author identity")

        if transport == "claude-code-cli":
            cc = rt.get("claude_code") or {}
            model = str(cc.get("model") or "")
            effort = str(cc.get("reasoning_effort") or "")
            if not model:
                template_errors.append("missing claude_code.model")
            if cc.get("context_mode") != "local_config":
                template_errors.append(
                    f"expected claude_code.context_mode=local_config (got {cc.get('context_mode')!r})"
                )
            if cc.get("permission_mode") != "bypassPermissions":
                template_errors.append(
                    f"expected claude_code.permission_mode=bypassPermissions (got {cc.get('permission_mode')!r})"
                )
            if cc.get("strict_mcp_config") is not True:
                template_errors.append("expected claude_code.strict_mcp_config=true")
        elif transport == "acp":
            th = rt.get("thread") or {}
            model = str(th.get("model") or "")
            acp_opts = th.get("acp_options") or {}
            effort = str(acp_opts.get("thought_level") or th.get("reasoning_effort") or "")
            if not model:
                template_errors.append("missing thread.model")
            add_dirs = extract_add_dirs(args)
            normalized_add_dirs: set[str] = set()
            for d in add_dirs:
                if is_upstream_path(d):
                    template_errors.append(f"forbidden upstream --add-dir: {d}")
                normalized_add_dirs.add(normalize_dir_path(d))
            if required_kit_canonical and required_kit_canonical not in normalized_add_dirs:
                template_errors.append(
                    f"missing required public kit --add-dir: {require_public_kit}"
                )
        else:
            template_errors.append(f"unexpected runtime.transport: {transport!r}")

    return {
        "seat": str(peer.get("handle") or seat),
        "state": state,
        "running": running,
        "warning": warning,
        "transport": transport,
        "model": model,
        "effort": effort,
        "command": command,
        "cwd": cwd,
        "git_commit": f"{git_name} <{git_email}>" if (git_name or git_email) else "",
        "add_dirs": add_dirs,
        "template_errors": template_errors,
    }


def is_stale_lock(snapshot: dict[str, Any]) -> bool:
    if snapshot["state"] == "connected":
        return False
    warn_lower = snapshot["warning"].lower()
    if any(marker in warn_lower for marker in STALE_LOCK_MARKERS):
        return True
    return False


results: list[dict[str, Any]] = []
dry_run_commands: list[str] = []
planned_reclaims = 0
failures = 0

public_kit_report: dict[str, Any] | None = None
if require_public_kit:
    public_kit_report = validate_public_kit(require_public_kit)
    if not public_kit_report["ok"]:
        failures += 1

for seat in seats:
    ok_q, doc, q_err = query_status(seat)
    if not ok_q or doc is None:
        failures += 1
        results.append({
            "seat": seat,
            "ok": False,
            "state": "error",
            "warning": q_err,
            "action": "status_failed",
            "template_errors": [],
        })
        continue

    snap = parse_seat_snapshot(seat, doc)
    action = "none"
    reclaim_error = ""

    if snap["state"] != "connected":
        stale = is_stale_lock(snap)
        if mode == "reclaim" and stale:
            cmd = [band_bin, "reclaim", "--as", seat]
            if dry_run:
                action = "dry_run_reclaim"
                planned_reclaims += 1
                dry_run_commands.append(
                    "DRY_RUN: " + " ".join(shlex.quote(c) for c in cmd)
                )
            else:
                reclaim_proc = None
                try:
                    reclaim_proc = subprocess.run(
                        cmd,
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=cmd_timeout,
                    )
                except subprocess.TimeoutExpired:
                    action = "reclaim_failed"
                    reclaim_error = f"band reclaim timed out after {cmd_timeout:g}s"
                except OSError as exc:
                    action = "reclaim_failed"
                    reclaim_error = f"band reclaim execution error: {exc}"

                if reclaim_proc is not None and reclaim_proc.returncode != 0:
                    action = "reclaim_failed"
                    reclaim_error = (
                        (reclaim_proc.stderr or reclaim_proc.stdout).strip()
                        or f"band reclaim exited {reclaim_proc.returncode}"
                    )
                elif reclaim_proc is not None:
                    # Re-verify seat transitions to connected and holds across stability check.
                    recovered = False
                    for attempt in range(poll_attempts):
                        ok_after, doc_after, err_after = query_status(seat)
                        if ok_after and doc_after is not None:
                            snap = parse_seat_snapshot(seat, doc_after)
                            if snap["state"] == "connected":
                                if stable_confirm_sec > 0:
                                    time.sleep(stable_confirm_sec)
                                ok_confirm, doc_confirm, err_confirm = query_status(seat)
                                if ok_confirm and doc_confirm is not None:
                                    snap = parse_seat_snapshot(seat, doc_confirm)
                                    if snap["state"] == "connected":
                                        recovered = True
                                        break
                                    warn_suffix = f" ({snap['warning']})" if snap["warning"] else ""
                                    reclaim_error = (
                                        f"stability confirmation bounced to state={snap['state']}{warn_suffix}"
                                    )
                                else:
                                    reclaim_error = err_confirm
                        else:
                            reclaim_error = err_after
                        if attempt + 1 < poll_attempts and poll_interval > 0:
                            time.sleep(poll_interval)
                    if recovered:
                        reclaim_error = ""
                    action = "reclaimed" if recovered else "reclaim_unverified"
        elif stale:
            action = "needs_reclaim"
        else:
            action = "not_connected"

    seat_ok = (
        len(snap["template_errors"]) == 0
        and (
            snap["state"] == "connected"
            or (mode == "reclaim" and dry_run and action == "dry_run_reclaim")
        )
    )
    if not seat_ok:
        failures += 1

    entry = {
        **snap,
        "ok": seat_ok,
        "action": action,
    }
    if reclaim_error:
        entry["reclaim_error"] = reclaim_error
    results.append(entry)

if failures > 0:
    overall = "FAIL"
    exit_code = 1
elif planned_reclaims > 0:
    overall = "DRY_RUN"
    exit_code = 0
else:
    overall = "OK"
    exit_code = 0

if as_json:
    payload: dict[str, Any] = {
        "mode": mode,
        "dry_run": dry_run,
        "overall": overall,
        "planned_reclaims": planned_reclaims,
        "dry_run_commands": dry_run_commands,
        "seats": results,
    }
    if public_kit_report is not None:
        payload["public_kit"] = public_kit_report
    print(json.dumps(payload, indent=2, ensure_ascii=False))
else:
    for cmd_line in dry_run_commands:
        print(cmd_line)
    if public_kit_report is not None:
        pk_tag = "OK" if public_kit_report["ok"] else "FAIL"
        print(
            f"[{pk_tag}] public_kit path={public_kit_report['path']} "
            f"resolved={public_kit_report['resolved']}"
        )
        for err in public_kit_report["errors"]:
            print(f"       public_kit_error: {err}")
    for r in results:
        status_tag = "OK" if r["ok"] else "FAIL"
        effort_part = f" effort={r['effort']}" if r.get("effort") else ""
        add_dir_part = (
            f" add_dirs={','.join(r['add_dirs'])}" if r.get("add_dirs") else ""
        )
        warn_part = f" warning={r['warning']!r}" if r.get("warning") else ""
        act_part = f" action={r['action']}" if r.get("action") not in ("", "none") else ""
        print(
            f"[{status_tag}] {r['seat']} state={r['state']} "
            f"transport={r.get('transport', '')} model={r.get('model', '')}"
            f"{effort_part} git={r.get('git_commit', '')!r}"
            f"{add_dir_part}{act_part}{warn_part}"
        )
        for err in r.get("template_errors", []):
            print(f"       template_error: {err}")
        if r.get("reclaim_error"):
            print(f"       reclaim_error: {r['reclaim_error']}")
        if r.get("action") == "needs_reclaim":
            print(f"       hint: re-run with --reclaim to recover stale client lock on {r['seat']}")
    print(f"PREFLIGHT_BAND_SEATS={overall}")

sys.exit(exit_code)
PY
