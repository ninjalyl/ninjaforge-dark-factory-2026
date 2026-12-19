#!/usr/bin/env python3
"""Fast, 100% deterministic in-repo starting-policy baseline denominator calculator.

Runs each stage's unmodified `app.py` with its optional optimized planner/policy module
stripped in a temporary copy (falling back to the stage's own `reference_policy.py` or
`baseline_policy.py`) through the exact official `world_1..4.World(...).play()` and
`world_1..4.audit()` inside `df-harness-runner:latest` (started by `run_eval.py baseline`
with the repository mounted read-only at /eval/repo and the public kit tests at /eval/test).

Because `start_loss` is pure deterministic integer math independent of disk fsync or TCP
Nagle delayed-ACK latency, this helper mounts data on tmpfs and enables `TCP_NODELAY` on
loopback ONLY for computing the `start_loss` denominator (about 20 min instead of about 4 h).
Real candidate evaluations (`run_eval.py`) NEVER use this path and always test unmodified
Dockerfiles on real container storage with `--cpus 2 --memory 3g --internal --limit 1.0`.
"""
from __future__ import annotations

import argparse
import importlib
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, "/eval/test")
sys.path.insert(0, "/eval/scripts")
from scenarios import SCENARIOS  # noqa: E402


def build_quarter(sim, sc: dict) -> dict:
    stage = sc["stage"]
    seed = sc["seed"]
    if sc.get("largest"):
        if stage in (1, 2):
            kw = sim.largest()
        else:
            kw = sim.largest(sc["profile"])
            kw["profile"] = sc["profile"]
    else:
        kw = dict(sc.get("kwargs", {}))
    return sim.make_quarter(seed, **kw)


def run_stage(repo_root: pathlib.Path, stage: int, strip_files: list[str]) -> list[dict]:
    tmp = pathlib.Path(tempfile.mkdtemp(prefix=f"inrepo-base-s{stage}-"))
    try:
        stage_dir = tmp / f"stage-{stage}"
        shutil.copytree(
            repo_root / f"stage-{stage}",
            stage_dir,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "data"),
        )
        for p in stage_dir.rglob("*"):
            try:
                p.chmod(p.stat().st_mode | 0o200)
            except OSError:
                pass
        stage_dir.chmod(stage_dir.stat().st_mode | 0o200)
        for f in strip_files:
            target = stage_dir / f
            if target.exists():
                target.unlink()

        data_dir = tmp / "data"
        data_dir.mkdir()

        # Wrapper injects TCP_NODELAY + no-op fsync in temp subprocess ONLY for deterministic start_loss
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()

        wrapper = tmp / "run_fast_baseline.py"
        wrapper.write_text(
            "import os, sys, http.server, runpy\n"
            "sys.path.insert(0, os.getcwd())\n"
            "os.fsync = lambda fd: None\n"
            "http.server.BaseHTTPRequestHandler.disable_nagle_algorithm = True\n"
            "runpy.run_path(os.path.join(os.getcwd(), 'app.py'), run_name='__main__')\n",
            encoding="utf-8",
        )
        env = dict(os.environ)
        env["PORT"] = str(port)
        env["DATA_DIR"] = str(data_dir)
        env["EXPOSURE_DATA_DIR"] = str(data_dir)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.Popen(
            [sys.executable, "-u", str(wrapper)],
            cwd=str(stage_dir),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        base_url = f"http://127.0.0.1:{port}"
        try:
            import httpx
            deadline = time.monotonic() + 20.0
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError(f"baseline server exited early: {proc.stderr.read()[:500]}")
                try:
                    if httpx.get(f"{base_url}/health", timeout=1.0).status_code == 200:
                        break
                except Exception:
                    time.sleep(0.05)
            else:
                proc.terminate()
                err_out = proc.stderr.read()[:500]
                raise RuntimeError(f"baseline server health timeout; stderr={err_out}")

            sim = importlib.import_module(f"world_{stage}")
            rows = []
            for sc in [x for x in SCENARIOS if x["stage"] == stage]:
                t0 = time.monotonic()
                q = build_quarter(sim, sc)
                svc = sim.Http(base_url, limit=30.0)
                entry = {
                    "id": sc["id"],
                    "stage": sc["stage"],
                    "seed": sc["seed"],
                    "profile": sc["profile"],
                    "days": sc["days"],
                    "deployments": sc["deployments"],
                    "audit_ok": False,
                    "loss": None,
                    "broke": None,
                    "calls": 0,
                    "elapsed_seconds": 0.0,
                }
                try:
                    played = sim.World(q, svc, stage)
                    played.play()
                    sim.audit(played)
                    entry["audit_ok"] = True
                    entry["loss"] = int(played.result.loss)
                except Exception as err:
                    entry["broke"] = f"{type(err).__name__}: {err}"[:400]
                finally:
                    entry["calls"] = int(svc.calls)
                    entry["elapsed_seconds"] = round(time.monotonic() - t0, 2)
                    svc.close()
                rows.append(entry)
                print(
                    f"[base s{stage}] {entry['id']} ({entry['seed']}) -> "
                    f"{'PASS' if entry['audit_ok'] else 'FAIL ' + str(entry['broke'])} | "
                    f"start_loss={entry['loss']} calls={entry['calls']} wall={entry['elapsed_seconds']}s",
                    flush=True,
                )
            return rows
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--strip-policy", action="append", default=[])
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    repo = pathlib.Path(args.repo)
    all_rows = []
    for st in (1, 2, 3, 4):
        all_rows.extend(run_stage(repo, st, args.strip_policy))
    pathlib.Path(args.out).write_text(json.dumps(all_rows, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
