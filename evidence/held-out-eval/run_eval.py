#!/usr/bin/env python3
"""Offline 22-quarter held-out evaluator for this repository's Exposure stages.

Self-estimate run by the operator after the room closed. Not the judges' score.

Subcommands (run from anywhere; paths default to this repository):
  baseline  Compute the in-repo starting-policy denominator (baseline_inrepo.json).
  run       Play all 22 quarters against each unmodified stage container (results.json).
  summary   Score results.json against baseline_inrepo.json (summary.json).
  ui        Start one stage container offline and run the browser checks (ui_stage<N>.json + PNGs).

Every container-side step runs inside the official harness runner image
(`df-harness-runner:latest`, built by `python -m harness run --mode isolated`) on a
`docker network create --internal` network (no route to the internet). Stage images are
built with `docker build --network=none` from a temporary copy, so the repository is never
modified. Candidate containers get `--cpus 2 --memory 3g`; the client fails any request
slower than `--limit` seconds (default 1.0).

The simulators (`world_1.py` .. `world_4.py`) come from the public Exposure kit's
`challenges/exposure/test/` directory; pass it with `--test-dir` or EXPOSURE_TEST_DIR.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent
sys.path.insert(0, str(SCRIPT_DIR))
from scenarios import SCENARIOS, STAGE_WEIGHTS  # noqa: E402

RUNNER_IMAGE = os.environ.get("RUNNER_IMAGE", "df-harness-runner:latest")
DEFAULT_NET = "df-heldout-eval-net"
# Optional optimized planner module; removing it from a temp copy makes each stage fall
# back to its own in-repo reference_policy.py (the starting-policy denominator).
DEFAULT_STRIP = ["planner.py"]


def run_cmd(cmd: list[str], *, check: bool = True, capture: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=check, text=True, capture_output=capture)


def ensure_internal_network(net_name: str) -> None:
    if run_cmd(["docker", "network", "inspect", net_name], check=False, capture=True).returncode != 0:
        run_cmd(["docker", "network", "create", "--internal", net_name])


def remove_network(net_name: str) -> None:
    run_cmd(["docker", "network", "rm", net_name], check=False, capture=True)


def rm_container(name: str) -> None:
    run_cmd(["docker", "rm", "-f", name], check=False, capture=True)


def rmi_image(tag: str) -> None:
    run_cmd(["docker", "rmi", "-f", tag], check=False, capture=True)


def resolve_test_dir(arg: str | None) -> pathlib.Path:
    raw = arg or os.environ.get("EXPOSURE_TEST_DIR")
    if not raw:
        sys.exit("error: pass --test-dir <public-kit>/challenges/exposure/test (or set EXPOSURE_TEST_DIR)")
    path = pathlib.Path(raw).expanduser().resolve()
    if not (path / "world_1.py").is_file():
        sys.exit(f"error: {path} does not contain world_1.py")
    return path


def copy_stage(repo: pathlib.Path, stage: int, dest_root: pathlib.Path, strip: list[str]) -> pathlib.Path:
    ctx = dest_root / f"stage-{stage}"
    shutil.copytree(repo / f"stage-{stage}", ctx, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "data"))
    for p in [ctx, *ctx.rglob("*")]:
        try:
            p.chmod(p.stat().st_mode | 0o200)
        except OSError:
            pass
    for fname in strip:
        target = ctx / fname
        if target.exists():
            target.unlink()
            print(f"[s{stage}] stripped {fname} (starting-policy baseline)", flush=True)
    return ctx


def quarter_score(loss: int | None, start_loss: int) -> float:
    if loss is None:
        return 0.0
    return round(100.0 * min(1.0, max(0.0, (start_loss - loss) / start_loss)), 1)


def start_stage(repo: pathlib.Path, stage: int, tmp_root: pathlib.Path, net: str, tag: str, svc: str) -> None:
    ctx = copy_stage(repo, stage, tmp_root, [])
    rm_container(svc)
    t0 = time.monotonic()
    run_cmd(["docker", "build", "--network=none", "-q", "-t", tag, str(ctx)])
    print(f"[s{stage}] built {tag} offline in {time.monotonic() - t0:.1f}s", flush=True)
    run_cmd(["docker", "run", "-d", "--name", svc, "--network", net,
             "--cpus", "2", "--memory", "3g", "-e", "PORT=8080", tag])


def cmd_run(args: argparse.Namespace) -> None:
    repo = pathlib.Path(args.repo).resolve()
    test_dir = resolve_test_dir(args.test_dir)
    out_json = pathlib.Path(args.out).resolve()
    stages = [int(x) for x in args.stages.split(",") if x.strip()]
    rows: list[dict] = []
    if out_json.exists():
        try:
            rows = [r for r in json.loads(out_json.read_text(encoding="utf-8")) if r["stage"] not in stages]
        except (ValueError, KeyError, TypeError):
            rows = []
    ensure_internal_network(args.net)
    tmp_root = pathlib.Path(tempfile.mkdtemp(prefix="df-heldout-"))
    try:
        for stage in stages:
            tag, svc, runner = f"df-heldout-s{stage}:tmp", f"df-heldout-s{stage}-svc", f"df-heldout-s{stage}-runner"
            try:
                start_stage(repo, stage, tmp_root, args.net, tag, svc)
                n = sum(1 for s in SCENARIOS if s["stage"] == stage)
                print(f"[s{stage}] playing {n} quarters serially (limit={args.limit}s)", flush=True)
                run_cmd(["docker", "run", "--rm", "--name", runner, "--network", args.net,
                         "-v", f"{test_dir}:/eval/test:ro", "-v", f"{SCRIPT_DIR}:/eval/scripts:ro",
                         "-v", f"{tmp_root}:/eval/out", "--entrypoint", "python3", RUNNER_IMAGE,
                         "/eval/scripts/worker_inside_runner.py", "--stage", str(stage),
                         "--base-url", f"http://{svc}:8080", "--limit", str(args.limit),
                         "--out", f"/eval/out/stage-{stage}-results.json"])
                rows.extend(json.loads((tmp_root / f"stage-{stage}-results.json").read_text(encoding="utf-8")))
                rows.sort(key=lambda r: (r["stage"], r["seed"]))
                out_json.write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
            finally:
                rm_container(svc)
                rm_container(runner)
                rmi_image(tag)
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)
        remove_network(args.net)


def cmd_baseline(args: argparse.Namespace) -> None:
    repo = pathlib.Path(args.repo).resolve()
    test_dir = resolve_test_dir(args.test_dir)
    out_json = pathlib.Path(args.out).resolve()
    strip = args.strip_policy or DEFAULT_STRIP
    out_dir = pathlib.Path(tempfile.mkdtemp(prefix="df-heldout-base-"))
    try:
        cmd = ["docker", "run", "--rm", "--network", "none",
               "-v", f"{repo}:/eval/repo:ro", "-v", f"{test_dir}:/eval/test:ro",
               "-v", f"{SCRIPT_DIR}:/eval/scripts:ro", "-v", f"{out_dir}:/eval/out",
               "--entrypoint", "python3", RUNNER_IMAGE, "/eval/scripts/compute_inrepo_baselines.py",
               "--repo", "/eval/repo", "--out", "/eval/out/baseline_inrepo.json"]
        for f in strip:
            cmd += ["--strip-policy", f]
        run_cmd(cmd)
        shutil.copyfile(out_dir / "baseline_inrepo.json", out_json)
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)


def score(rows_map: dict, denom_map: dict) -> dict:
    per_stage = {}
    weighted = 0.0
    for st in (1, 2, 3, 4):
        scs = [sc for sc in SCENARIOS if sc["stage"] == st]
        scores, passes, max_lat, calls = [], 0, 0.0, 0
        for sc in scs:
            r = rows_map[sc["id"]]
            scores.append(quarter_score(r["loss"] if r["audit_ok"] else None, denom_map[sc["id"]]["loss"]))
            passes += 1 if r["audit_ok"] else 0
            max_lat = max(max_lat, r["slowest_seconds"])
            calls += r["calls"]
        avg = round(sum(scores) / len(scores), 2)
        per_stage[str(st)] = {"pass": passes, "total": len(scs), "avg": avg, "max_lat": max_lat, "calls": calls}
        weighted += STAGE_WEIGHTS[st] * avg
    return {
        "weighted": round(weighted, 2),
        "per_stage": per_stage,
        "total_pass": sum(v["pass"] for v in per_stage.values()),
        "total_quarters": sum(v["total"] for v in per_stage.values()),
        "total_calls": sum(v["calls"] for v in per_stage.values()),
        "max_lat": max(v["max_lat"] for v in per_stage.values()),
    }


def cmd_summary(args: argparse.Namespace) -> None:
    base = {r["id"]: r for r in json.loads(pathlib.Path(args.baseline).read_text(encoding="utf-8"))}
    res = {r["id"]: r for r in json.loads(pathlib.Path(args.results).read_text(encoding="utf-8"))}
    summary = {
        "note": "Self-estimated held-out evaluation, run by the operator after the room closed. "
                "Not the judges' score: uncapped, unscaled, 22 quarters chosen by the operator.",
        "method": {
            "quarters": len(SCENARIOS),
            "seeds": "7101-7104, 7201-7204, 7301-7306, 7401-7408 (none appear in this repository)",
            "stage_weights": {str(k): v for k, v in STAGE_WEIGHTS.items()},
            "quarter_score": "100 * clamp((start_loss - loss) / start_loss, 0, 1); 0 if audit fails",
            "denominator": "baseline_inrepo.json (each stage with planner.py removed, falling back to its reference_policy.py)",
            "per_request_limit_seconds": 1.0,
            "container_limits": "--cpus 2 --memory 3g, docker network --internal, docker build --network=none",
            "runner_image": "df-harness-runner:latest",
        },
        "result": score(res, base),
    }
    print(json.dumps(summary, indent=2))
    pathlib.Path(args.out).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")


def cmd_ui(args: argparse.Namespace) -> None:
    repo = pathlib.Path(args.repo).resolve()
    test_dir = resolve_test_dir(args.test_dir)
    out_dir = pathlib.Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    st = args.stage
    tag, svc = f"df-heldout-ui-s{st}:tmp", f"df-heldout-ui-s{st}-svc"
    ensure_internal_network(args.net)
    tmp_root = pathlib.Path(tempfile.mkdtemp(prefix="df-heldout-ui-"))
    try:
        start_stage(repo, st, tmp_root, args.net, tag, svc)
        cmd = ["docker", "run", "--rm", "--network", args.net,
               "-v", f"{test_dir}:/eval/test:ro", "-v", f"{SCRIPT_DIR}:/eval/scripts:ro",
               "-v", f"{out_dir}:/eval/out", "--entrypoint", "python3", RUNNER_IMAGE,
               "/eval/scripts/verify_ui.py", "--stage", str(st), "--base-url", f"http://{svc}:8080",
               "--seed", str(args.seed), "--stop-day", str(args.stop_day),
               "--desktop-png", f"/eval/out/ui-stage{st}.png",
               "--out-json", f"/eval/out/ui_stage{st}.json"]
        if args.profile:
            cmd += ["--profile", args.profile]
        if args.mobile:
            cmd += ["--mobile-png", f"/eval/out/ui-stage{st}-mobile.png"]
        run_cmd(cmd)
    finally:
        rm_container(svc)
        rmi_image(tag)
        shutil.rmtree(tmp_root, ignore_errors=True)
        remove_network(args.net)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--repo", default=str(REPO_ROOT), help="repository root holding stage-1..4 (default: this repo)")
        p.add_argument("--test-dir", default=None, help="<public-kit>/challenges/exposure/test")

    p = sub.add_parser("baseline")
    common(p)
    p.add_argument("--strip-policy", action="append", default=[])
    p.add_argument("--out", default=str(SCRIPT_DIR / "baseline_inrepo.json"))
    p.set_defaults(func=cmd_baseline)

    p = sub.add_parser("run")
    common(p)
    p.add_argument("--out", default=str(SCRIPT_DIR / "results.json"))
    p.add_argument("--stages", default="1,2,3,4")
    p.add_argument("--limit", type=float, default=1.0)
    p.add_argument("--net", default=DEFAULT_NET)
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("summary")
    p.add_argument("--baseline", default=str(SCRIPT_DIR / "baseline_inrepo.json"))
    p.add_argument("--results", default=str(SCRIPT_DIR / "results.json"))
    p.add_argument("--out", default=str(SCRIPT_DIR / "summary.json"))
    p.set_defaults(func=cmd_summary)

    p = sub.add_parser("ui")
    common(p)
    p.add_argument("--stage", type=int, required=True)
    p.add_argument("--seed", type=int, required=True)
    p.add_argument("--stop-day", type=int, required=True)
    p.add_argument("--profile", default=None)
    p.add_argument("--mobile", action="store_true")
    p.add_argument("--out-dir", default=str(SCRIPT_DIR))
    p.add_argument("--net", default=DEFAULT_NET + "-ui")
    p.set_defaults(func=cmd_ui)

    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
