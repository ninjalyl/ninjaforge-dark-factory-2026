"""Runs inside df-harness-runner:latest on the --internal offline network."""
from __future__ import annotations

import argparse
import importlib
import json
import sys
import time
import httpx

sys.path.insert(0, "/eval/test")
sys.path.insert(0, "/eval/scripts")
from scenarios import SCENARIOS  # noqa: E402


def wait_health(base_url: str, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    last_err = None
    while time.monotonic() < deadline:
        try:
            r = httpx.get(f"{base_url}/health", timeout=1.0)
            if r.status_code == 200:
                return
            last_err = f"status={r.status_code}"
        except Exception as exc:
            last_err = str(exc)
        time.sleep(0.2)
    raise RuntimeError(f"Service at {base_url} did not become healthy: {last_err}")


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


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", type=int, required=True)
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--limit", type=float, default=1.0)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    wait_health(args.base_url)
    sim = importlib.import_module(f"world_{args.stage}")
    stage_scenarios = [sc for sc in SCENARIOS if sc["stage"] == args.stage]

    results = []
    for sc in stage_scenarios:
        t0 = time.monotonic()
        quarter = build_quarter(sim, sc)
        service = sim.Http(args.base_url, limit=args.limit)
        entry = {
            "id": sc["id"],
            "stage": sc["stage"],
            "seed": sc["seed"],
            "profile": sc["profile"],
            "days": sc["days"],
            "deployments": sc["deployments"],
            "limit_seconds": args.limit,
            "audit_ok": False,
            "loss": None,
            "broke": None,
            "calls": 0,
            "slowest_seconds": 0.0,
            "elapsed_seconds": 0.0,
        }
        try:
            played = sim.World(quarter, service, args.stage)
            played.play()
            sim.audit(played)
            entry["audit_ok"] = True
            entry["loss"] = int(played.result.loss)
        except Exception as err:
            entry["broke"] = f"{type(err).__name__}: {err}"[:400]
        finally:
            entry["calls"] = int(service.calls)
            entry["slowest_seconds"] = round(float(service.slowest), 4)
            entry["elapsed_seconds"] = round(time.monotonic() - t0, 2)
            service.close()
        results.append(entry)
        status = "PASS" if entry["audit_ok"] else f"FAIL ({entry['broke']})"
        print(
            f"[stage-{args.stage}] {entry['id']} (seed={entry['seed']}) -> {status} | "
            f"loss={entry['loss']} calls={entry['calls']} max={entry['slowest_seconds']:.4f}s "
            f"wall={entry['elapsed_seconds']:.1f}s",
            flush=True,
        )

    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2)


if __name__ == "__main__":
    main()
