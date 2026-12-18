"""Offline evaluator comparing planner.py against reference_policy.py on world_1.py."""
from __future__ import annotations

import importlib
import json
import pathlib
import random
import sys
import time

REPO_STAGE1 = pathlib.Path(__file__).resolve().parents[1]
KIT_TEST = pathlib.Path("/tmp/exposure-public-kit/challenges/exposure/test")
CACHE_PATH = pathlib.Path("/tmp/exposure_s1_ref_cache.json")
sys.path.insert(0, str(REPO_STAGE1))
sys.path.insert(0, str(KIT_TEST))

import world_1 as sim  # noqa: E402
import reference_policy as ref_pol  # noqa: E402


def _parse_ver(v: str | None) -> tuple[int, int, int] | None:
    return None if v is None else sim.version(v)


def _fmt_ver(v: tuple[int, int, int]) -> str:
    return f"{v[0]}.{v[1]}.{v[2]}"


class InProcessService:
    """Minimal exact Stage-1 service adapter for world_1.World to benchmark make_plan."""

    def __init__(self, plan_fn):
        self.plan_fn = plan_fn
        self.plan_times: list[float] = []
        self.reset_state()

    def reset_state(self):
        self.deployments: dict[str, dict] = {}
        self.running: dict[str, dict[str, tuple[int, int, int]]] = {}
        self.last_scan: dict[str, int | None] = {}
        self.releases: dict[str, list[tuple[int, int, int]]] = {}
        self.releases_set: dict[str, set[tuple[int, int, int]]] = {}
        self.advisories: dict[str, dict] = {}
        self.adv_by_pkg: dict[str, list[str]] = {}
        self.exposures: dict[tuple[str, str], dict] = {}
        self.exp_by_dep: dict[str, set[str]] = {}
        self.accepted_day: int = 0

    def reset(self, body: dict) -> None:
        self.reset_state()
        for d in body["deployments"]:
            did = d["deployment_id"]
            self.deployments[did] = {
                "deployment_id": did,
                "team_id": d["team_id"],
                "criticality": d["criticality"],
                "windows": list(d["windows"]),
            }
            self.running[did] = {}
            self.last_scan[did] = None
            self.exp_by_dep[did] = set()

    def _recompute_dep(self, dep_id: str, day: int) -> None:
        pkgs = self.running[dep_id]
        held = self.exp_by_dep[dep_id]
        for adv_id in list(held):
            adv = self.advisories[adv_id]
            cur = pkgs.get(adv["package"])
            if cur is None or not ref_pol.in_any(cur, adv["ranges"]):
                held.remove(adv_id)
                del self.exposures[(dep_id, adv_id)]
        for pkg, cur in pkgs.items():
            for adv_id in self.adv_by_pkg.get(pkg, ()):
                if adv_id in held:
                    continue
                adv = self.advisories[adv_id]
                if ref_pol.in_any(cur, adv["ranges"]):
                    held.add(adv_id)
                    self.exposures[(dep_id, adv_id)] = {
                        "deployment_id": dep_id,
                        "advisory_id": adv_id,
                        "package": pkg,
                        "opened_day": day,
                        "fix_by": sim.fix_by(day, adv["severity"]),
                    }

    def _build_fleet(self) -> dict:
        deps = {
            did: {
                "criticality": d["criticality"],
                "windows": list(d["windows"]),
                "packages": dict(self.running[did]),
            }
            for did, d in self.deployments.items()
        }
        releases = {pkg: list(vs) for pkg, vs in self.releases.items()}
        advisories = {
            aid: {
                "package": a["package"],
                "ranges": list(a["ranges"]),
                "severity": a["severity"],
                "likelihood": a["likelihood"],
                "published_day": a["published_day"],
                "exploited_day": a["exploited_day"],
            }
            for aid, a in self.advisories.items()
        }
        exps = [dict(self.exposures[k]) for k in sorted(self.exposures)]
        return {
            "deployments": deps,
            "releases": releases,
            "advisories": advisories,
            "exposures": exps,
        }

    def get(self, path: str, token: str, **params) -> dict:
        del token
        if path == "/exposures":
            rows = []
            for k in sorted(self.exposures):
                e = self.exposures[k]
                adv = self.advisories[e["advisory_id"]]
                cur = self.running[e["deployment_id"]][e["package"]]
                rows.append({
                    "deployment_id": e["deployment_id"],
                    "advisory_id": e["advisory_id"],
                    "package": e["package"],
                    "version": _fmt_ver(cur),
                    "opened_day": e["opened_day"],
                    "fix_by": e["fix_by"],
                    "exploited": adv["exploited_day"] is not None,
                    "overdue": self.accepted_day > e["fix_by"],
                })
            after = params.get("after")
            if after:
                ad, aa = after.split("/")
                rows = [r for r in rows if (r["deployment_id"], r["advisory_id"]) > (ad, aa)]
            limit = int(params.get("limit", 100))
            has_more = len(rows) > limit
            return {"exposures": rows[:limit], "has_more": has_more}
        if path.startswith("/deployments/"):
            did = path.split("/")[2]
            d = self.deployments[did]
            return {"deployment": {
                **d,
                "packages": [{"package": p, "version": _fmt_ver(v)}
                             for p, v in sorted(self.running[did].items())],
                "last_scan_day": self.last_scan[did],
            }}
        if path == "/summary":
            risk = 0
            overdue = 0
            exploited_open = 0
            for e in self.exposures.values():
                adv = self.advisories[e["advisory_id"]]
                dep = self.deployments[e["deployment_id"]]
                if adv["exploited_day"] is not None:
                    exploited_open += 1
                if self.accepted_day > e["fix_by"]:
                    overdue += 1
                risk += ref_pol.weight(dep["criticality"], adv, e, self.accepted_day)
            return {
                "day": self.accepted_day,
                "open_exposures": len(self.exposures),
                "overdue": overdue,
                "exploited_open": exploited_open,
                "risk": risk,
            }
        if path.startswith("/advisories/"):
            aid = path.split("/")[2]
            a = self.advisories[aid]
            return {"advisory": {
                "advisory_id": aid,
                "package": a["package"],
                "ranges": [{"introduced": _fmt_ver(lo) if lo is not None else None,
                            "fixed": _fmt_ver(hi) if hi is not None else None}
                           for lo, hi in a["ranges"]],
                "severity": a["severity"],
                "likelihood": a["likelihood"],
                "published_day": a["published_day"],
                "exploited_day": a["exploited_day"],
            }}
        raise ValueError(f"Unexpected GET {path}")

    def post(self, path: str, token: str, body: dict, key: str) -> tuple[int, dict]:
        del token, key
        day = body["day"]
        self.accepted_day = max(self.accepted_day, day)
        if path == "/releases":
            pkg = body["package"]
            v = sim.version(body["version"])
            s = self.releases_set.setdefault(pkg, set())
            if v not in s:
                s.add(v)
                lst = self.releases.setdefault(pkg, [])
                lst.append(v)
                lst.sort()
            return 201, {"release": body}
        if path == "/advisories":
            aid = body["advisory_id"]
            pkg = body["package"]
            ranges = [(_parse_ver(r["introduced"]), _parse_ver(r["fixed"])) for r in body["ranges"]]
            self.advisories[aid] = {
                "package": pkg,
                "ranges": ranges,
                "severity": body["severity"],
                "likelihood": body["likelihood"],
                "published_day": day,
                "exploited_day": None,
            }
            self.adv_by_pkg.setdefault(pkg, []).append(aid)
            for did, pkgs in self.running.items():
                if pkg in pkgs:
                    self._recompute_dep(did, day)
            return 201, {"advisory": body}
        if path.startswith("/advisories/") and path.endswith("/exploited"):
            aid = path.split("/")[2]
            self.advisories[aid]["exploited_day"] = day
            return 200, {"advisory": {"advisory_id": aid, "exploited_day": day}}
        if path.startswith("/deployments/") and path.endswith("/scans"):
            did = path.split("/")[2]
            self.running[did] = {p["package"]: sim.version(p["version"]) for p in body["packages"]}
            self.last_scan[did] = day
            self._recompute_dep(did, day)
            return 200, {"deployment": self.deployments[did]}
        if path.startswith("/deployments/") and path.endswith("/changes"):
            did = path.split("/")[2]
            if "criticality" in body:
                self.deployments[did]["criticality"] = body["criticality"]
            if "windows" in body:
                self.deployments[did]["windows"] = list(body["windows"])
            return 200, {"deployment": self.deployments[did]}
        if path == "/tokens":
            return 200, {"token": body}
        if path == "/plans":
            fleet = self._build_fleet()
            t0 = time.perf_counter()
            upgrades = self.plan_fn(day, body["slots"], fleet)
            dt = time.perf_counter() - t0
            self.plan_times.append(dt)
            out_upgrades = [
                {
                    "deployment_id": u["deployment_id"],
                    "package": u["package"],
                    "version": _fmt_ver(u["version"]),
                }
                for u in upgrades
            ]
            return 201, {"plan": {"day": day, "slots": body["slots"], "upgrades": out_upgrades}}
        raise ValueError(f"Unexpected POST {path}")


class FastWorld(sim.World):
    """Exact world_1.World including Rule 3/4 checks, skipping daily pagination compare()."""

    def compare(self) -> None:
        return


def quarter_score(loss: int, start_loss: int) -> float:
    if start_loss == 0:
        return 0.0 if loss == 0 else -100.0
    return round(100 * min(1.0, max(0.0, (start_loss - loss) / start_loss)), 1)


def run_quarter(quarter: dict, plan_fn, full_verify: bool = False) -> tuple[int, float, float]:
    svc = InProcessService(plan_fn)
    cls = sim.World if full_verify else FastWorld
    w = cls(quarter, svc, stage=1)
    res = w.play()
    if full_verify:
        sim.audit(w)
    max_ms = max(svc.plan_times, default=0.0) * 1000.0
    avg_ms = (sum(svc.plan_times) / max(1, len(svc.plan_times))) * 1000.0
    return res.loss, max_ms, avg_ms


def scale_slots(quarter: dict, factor: float) -> dict:
    return {
        "reset": quarter["reset"],
        "initial": quarter["initial"],
        "days": [
            {**d, "slots": max(1, int(round(d["slots"] * factor)))}
            for d in quarter["days"]
        ],
    }


def build_cases() -> list[tuple[str, dict]]:
    cases: list[tuple[str, dict]] = []
    for s in range(1, 11):
        cases.append((f"default_s{s}", sim.make_quarter(s)))
    for s in (101, 102, 103, 104):
        cases.append((f"small_s{s}", sim.make_quarter(
            s, deployments=40, teams=4, packages=20, advisories=100, days=60)))
    for s in (201, 202, 203, 204):
        q = sim.make_quarter(s, deployments=200, teams=8, packages=50, advisories=500, days=90)
        cases.append((f"tight_s{s}", scale_slots(q, 0.25)))
    for s in (301, 302, 303):
        q = sim.make_quarter(s, deployments=200, teams=8, packages=40, advisories=500, days=90)
        cases.append((f"xtight_s{s}", scale_slots(q, 0.1)))
    for s in (401, 402):
        cases.append((f"largest_s{s}", sim.make_quarter(s, **sim.largest())))
    return cases


def max_volume_latency_check(plan_fn) -> tuple[float, int]:
    """Synthetic max-volume stress test: 300 deps x 30 pkgs, 100 pkgs, 3000 releases, 600 advs, 1000 slots."""
    rng = random.Random(42)
    pkgs = [f"lib{i:03}" for i in range(100)]
    releases = {p: [(1, j // 10, j % 10) for j in range(30)] for p in pkgs}
    advisories = {}
    adv_by_pkg: dict[str, list[str]] = {}
    for i in range(600):
        p = pkgs[i % 100]
        vers = releases[p]
        lo_i = rng.randrange(0, 20)
        hi_i = rng.randrange(lo_i + 1, 30)
        ranges = [(vers[lo_i], vers[hi_i])]
        if i % 7 == 0 and hi_i < 27:
            ranges.append((vers[hi_i + 1], vers[min(29, hi_i + 3)]))
        aid = f"ADV-{i:04}"
        advisories[aid] = {
            "package": p,
            "ranges": ranges,
            "severity": rng.randint(10, 100),
            "likelihood": rng.randint(1, 900),
            "published_day": rng.randint(0, 100),
            "exploited_day": rng.randint(1, 100) if rng.random() < 0.1 else None,
        }
        adv_by_pkg.setdefault(p, []).append(aid)

    deployments = {}
    exposures = []
    day = 100
    for i in range(300):
        did = f"d{i:03}"
        chosen = rng.sample(pkgs, 30)
        running = {p: releases[p][rng.randrange(0, 28)] for p in chosen}
        deployments[did] = {
            "criticality": rng.randint(1, 5),
            "windows": [day % 7] if i % 2 == 0 else list(range(7)),
            "packages": running,
        }
        for p, v in running.items():
            for aid in adv_by_pkg.get(p, ()):
                adv = advisories[aid]
                if ref_pol.in_any(v, adv["ranges"]):
                    opened = max(adv["published_day"], rng.randint(0, day))
                    exposures.append({
                        "deployment_id": did,
                        "advisory_id": aid,
                        "package": p,
                        "opened_day": opened,
                        "fix_by": sim.fix_by(opened, adv["severity"]),
                    })
    exposures.sort(key=lambda e: (e["deployment_id"], e["advisory_id"]))
    fleet = {
        "deployments": deployments,
        "releases": releases,
        "advisories": advisories,
        "exposures": exposures,
    }
    times = []
    last_out = []
    for _ in range(5):
        t0 = time.perf_counter()
        last_out = plan_fn(day, 1000, fleet)
        times.append((time.perf_counter() - t0) * 1000.0)
    return max(times), len(last_out)


def evaluate(planner_module_name: str = "planner", full_verify: bool = False) -> None:
    cand_mod = importlib.import_module(planner_module_name)
    importlib.reload(cand_mod)
    cand_fn = cand_mod.make_plan

    cache: dict[str, int] = {}
    if CACHE_PATH.exists():
        cache = json.loads(CACHE_PATH.read_text(encoding="utf-8"))

    cases = build_cases()
    cache_dirty = False
    print(f"{'Case':<16} {'RefLoss':>12} {'CandLoss':>12} {'Score':>7} {'Ratio':>7} {'MaxMs':>7} {'AvgMs':>7}")
    print("-" * 76)
    scores_by_group: dict[str, list[float]] = {}
    regressions = 0
    worst_max_ms = 0.0
    for name, q in cases:
        if name not in cache:
            ref_loss, _, _ = run_quarter(q, ref_pol.make_plan, full_verify=False)
            cache[name] = ref_loss
            CACHE_PATH.write_text(json.dumps(cache, indent=2), encoding="utf-8")
        else:
            ref_loss = cache[name]
        cand_loss, max_ms, avg_ms = run_quarter(q, cand_fn, full_verify=full_verify)
        sc = quarter_score(cand_loss, ref_loss)
        ratio = cand_loss / ref_loss if ref_loss else 1.0
        if cand_loss > ref_loss:
            regressions += 1
        worst_max_ms = max(worst_max_ms, max_ms)
        grp = name.split("_")[0]
        scores_by_group.setdefault(grp, []).append(sc)
        print(f"{name:<16} {ref_loss:>12,} {cand_loss:>12,} {sc:>6.1f}% {ratio:>6.3f}x {max_ms:>6.2f} {avg_ms:>6.2f}", flush=True)

    if cache_dirty:
        CACHE_PATH.write_text(json.dumps(cache, indent=2), encoding="utf-8")

    print("-" * 76)
    for grp, vals in scores_by_group.items():
        print(f"Group {grp:<10}: mean score = {sum(vals)/len(vals):.2f}% (min {min(vals):.1f}%, max {max(vals):.1f}%)")
    all_scores = [v for vals in scores_by_group.values() for v in vals]
    print(f"OVERALL         : mean score = {sum(all_scores)/len(all_scores):.2f}%, regressions = {regressions}, worst max_ms = {worst_max_ms:.2f} ms")

    mv_ms, mv_len = max_volume_latency_check(cand_fn)
    print(f"MAX-VOLUME (300x30, 3000 rel, 600 adv, 1000 slots): max_ms = {mv_ms:.2f} ms, upgrades = {mv_len}")


if __name__ == "__main__":
    args = sys.argv[1:]
    verify = "--verify" in args
    args = [a for a in args if a != "--verify"]
    mod = args[0] if args else "planner"
    evaluate(mod, full_verify=verify)
