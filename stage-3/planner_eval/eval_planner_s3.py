"""Offline evaluator comparing Stage 3 planner.py against the Stage 3 starting policy on world_3.py."""
from __future__ import annotations

from bisect import bisect_left, bisect_right
import importlib
import json
import pathlib
import random
import sys
import time

REPO_STAGE3 = pathlib.Path(__file__).resolve().parents[1]
KIT_TEST = pathlib.Path("/tmp/exposure-public-kit/challenges/exposure/test")
CACHE_PATH = pathlib.Path("/tmp/exposure_s3_ref_cache.json")
sys.path.insert(0, str(REPO_STAGE3))
sys.path.insert(0, str(KIT_TEST))

import depsolve  # noqa: E402
import reference_policy as ref_pol  # noqa: E402
import versions as ver_mod  # noqa: E402
import world_3 as sim  # noqa: E402


def _in_any(v, ranges) -> bool:
    for lo, hi in ranges:
        if (lo is None or v >= lo) and (hi is None or v < hi):
            return True
    return False


def _frozen(dep: dict, day: int) -> bool:
    for f, u in dep.get("freezes", ()):
        if f <= day <= u:
            return True
    return False


def _weight(crit: int, adv: dict, exp: dict, day: int) -> int:
    w = crit * adv["severity"]
    ex = adv["exploited_day"]
    if ex is not None and ex <= day:
        w *= 10
    if day > exp["fix_by"]:
        w *= 5
    return w


def stage3_starting_policy(day: int, slots: int, fleet: dict) -> list[dict]:
    """Exact Stage 3 starting policy per Stage 3 spec."""
    if slots <= 0:
        return []
    deps = fleet["deployments"]
    releases = fleet["releases"]
    advs = fleet["advisories"]
    requires = fleet["requires"]
    wd = day % 7

    # Rank open exposures on eligible deployments by weight on `day`, then dep_id, then adv_id.
    ranked = []
    for exp in fleet["exposures"]:
        did = exp["deployment_id"]
        dep = deps.get(did)
        if dep is None or wd not in dep["windows"] or _frozen(dep, day):
            continue
        pk = exp["package"]
        cur = dep["packages"].get(pk)
        if cur is None:
            continue
        adv = advs[exp["advisory_id"]]
        vers = releases.get(pk, [])
        closing = [v for v in vers[bisect_right(vers, cur):] if not _in_any(v, adv["ranges"])]
        if not closing:
            continue
        ranked.append((-_weight(dep["criticality"], adv, exp, day), did, exp["advisory_id"], pk, adv["ranges"], closing))
    ranked.sort(key=lambda c: (c[0], c[1], c[2]))

    planned: dict[str, dict] = {}
    paid: set[tuple] = set()
    slots_used = 0
    out: list[dict] = []

    while slots_used < slots:
        # Phase 1: walk list for a single upgrade allowed by Rule 3.
        added_single = False
        for _, did, _aid, pk, _ranges, closing in ranked:
            dep_plan = planned.setdefault(did, {})
            if pk in dep_plan:
                continue
            running = deps[did]["packages"]
            for v in closing:
                need = 1 if pk[0] == "plain" or (pk, v) not in paid else 0
                if slots_used + need > slots:
                    continue
                trial = dict(dep_plan)
                trial[pk] = v
                if depsolve.allowed(running, requires, trial):
                    dep_plan[pk] = v
                    if pk[0] != "plain":
                        paid.add((pk, v))
                    slots_used += need
                    out.append({"deployment_id": did, "package": pk, "version": v})
                    added_single = True
                    break
            if added_single:
                break
        if added_single:
            continue

        # Phase 2: no single upgrade worked; find first exposure closed by a multi-upgrade set (fewest upgrades).
        added_multi = False
        for _, did, _aid, pk, ranges, _closing in ranked:
            dep_plan = planned.setdefault(did, {})
            if pk in dep_plan:
                continue
            running = deps[did]["packages"]
            s = depsolve.closing_set(
                running, releases, requires, ranges, pk, dep_plan, paid, slots - slots_used
            )
            if s is not None:
                for spk, sv in sorted(s.items()):
                    need = 1 if spk[0] == "plain" or (spk, sv) not in paid else 0
                    dep_plan[spk] = sv
                    if spk[0] != "plain":
                        paid.add((spk, sv))
                    slots_used += need
                    out.append({"deployment_id": did, "package": spk, "version": sv})
                added_multi = True
                break
        if not added_multi:
            break

    return out


class InProcessServiceS3:
    """Exact Stage-3 service adapter for world_3.World to benchmark make_plan."""

    def __init__(self, plan_fn):
        self.plan_fn = plan_fn
        self.plan_times: list[float] = []
        self.reset_state()

    def reset_state(self):
        self.deployments: dict[str, dict] = {}
        self.running: dict[str, dict[tuple[str, str], tuple[str, tuple]]] = {}
        self.freezes: dict[str, list[tuple[int, int]]] = {}
        self.last_scan: dict[str, int | None] = {}
        self.releases_all: dict[tuple[str, str], dict[tuple, str]] = {}
        self.requires: dict[tuple[str, str], dict[tuple, list]] = {}
        self.yanked: dict[tuple[str, str], set[tuple]] = {}
        self.active_releases: dict[tuple[str, str], list[tuple]] = {}
        self.advisories: dict[str, dict] = {}
        self.adv_by_pkg: dict[tuple[str, str], list[str]] = {}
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
            self.freezes[did] = []
            self.last_scan[did] = None
            self.exp_by_dep[did] = set()

    def _recompute_dep(self, dep_id: str, day: int) -> None:
        pkgs = self.running[dep_id]
        held = self.exp_by_dep[dep_id]
        for adv_id in list(held):
            adv = self.advisories[adv_id]
            cur = pkgs.get(adv["package"])
            if cur is None or not _in_any(cur[1], adv["ranges"]):
                held.remove(adv_id)
                del self.exposures[(dep_id, adv_id)]
        for pk, (_, cur_key) in pkgs.items():
            for adv_id in self.adv_by_pkg.get(pk, ()):
                if adv_id in held:
                    continue
                adv = self.advisories[adv_id]
                if _in_any(cur_key, adv["ranges"]):
                    held.add(adv_id)
                    self.exposures[(dep_id, adv_id)] = {
                        "deployment_id": dep_id,
                        "advisory_id": adv_id,
                        "package": pk,
                        "opened_day": day,
                        "fix_by": sim.fix_by(day, adv["severity"]),
                    }

    def _build_fleet(self) -> dict:
        deps = {
            did: {
                "criticality": d["criticality"],
                "windows": list(d["windows"]),
                "packages": {pk: kv[1] for pk, kv in self.running[did].items()},
                "freezes": list(self.freezes[did]),
            }
            for did, d in self.deployments.items()
        }
        releases = {pk: list(vs) for pk, vs in self.active_releases.items()}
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
            "requires": self.requires,
        }

    def get(self, path: str, token: str, **params) -> dict:
        raise NotImplementedError(f"FastWorldS3 skips GET {path}")

    def post(self, path: str, token: str, body: dict, key: str) -> tuple[int, dict]:
        del token, key
        day = body["day"]
        self.accepted_day = max(self.accepted_day, day)
        if path == "/releases":
            eco = body.get("ecosystem", "plain")
            pk = (eco, body["package"])
            vkey = ver_mod.parse(eco, body["version"])
            all_r = self.releases_all.setdefault(pk, {})
            if vkey not in all_r:
                all_r[vkey] = body["version"]
                req_list = []
                for r in body.get("requires", ()):
                    rng = r["range"]
                    lo = None if rng["introduced"] is None else ver_mod.parse(eco, rng["introduced"])
                    hi = None if rng["fixed"] is None else ver_mod.parse(eco, rng["fixed"])
                    req_list.append(((eco, r["package"]), lo, hi))
                self.requires.setdefault(pk, {})[vkey] = req_list
                if vkey not in self.yanked.get(pk, ()):
                    lst = self.active_releases.setdefault(pk, [])
                    lst.insert(bisect_left(lst, vkey), vkey)
            return 201, {"release": {**body, "ecosystem": eco}}
        if path == "/yanks":
            eco = body.get("ecosystem", "plain")
            pk = (eco, body["package"])
            vkey = ver_mod.parse(eco, body["version"])
            self.yanked.setdefault(pk, set()).add(vkey)
            lst = self.active_releases.get(pk)
            if lst is not None:
                i = bisect_left(lst, vkey)
                if i < len(lst) and lst[i] == vkey:
                    lst.pop(i)
            return 200, {"yank": {"ecosystem": eco, "package": pk[1],
                                  "version": self.releases_all[pk][vkey], "day": day}}
        if path == "/freezes":
            did = body["deployment_id"]
            self.freezes[did].append((body["from"], body["until"]))
            return 201, {"freeze": body}
        if path == "/advisories":
            aid = body["advisory_id"]
            eco = body.get("ecosystem", "plain")
            pk = (eco, body["package"])
            ranges = [
                (None if r["introduced"] is None else ver_mod.parse(eco, r["introduced"]),
                 None if r["fixed"] is None else ver_mod.parse(eco, r["fixed"]))
                for r in body["ranges"]
            ]
            self.advisories[aid] = {
                "package": pk,
                "ranges": ranges,
                "severity": body["severity"],
                "likelihood": body["likelihood"],
                "published_day": day,
                "exploited_day": None,
            }
            self.adv_by_pkg.setdefault(pk, []).append(aid)
            for did, pkgs in self.running.items():
                if pk in pkgs:
                    self._recompute_dep(did, day)
            return 201, {"advisory": {**body, "ecosystem": eco}}
        if path.startswith("/advisories/") and path.endswith("/exploited"):
            aid = path.split("/")[2]
            self.advisories[aid]["exploited_day"] = day
            return 200, {"advisory": {"advisory_id": aid, "exploited_day": day}}
        if path.startswith("/deployments/") and path.endswith("/scans"):
            did = path.split("/")[2]
            self.running[did] = {
                (p.get("ecosystem", "plain"), p["package"]): (
                    p["version"], ver_mod.parse(p.get("ecosystem", "plain"), p["version"])
                )
                for p in body["packages"]
            }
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
                    "ecosystem": u["package"][0],
                    "package": u["package"][1],
                    "version": self.releases_all[u["package"]][u["version"]],
                }
                for u in upgrades
            ]
            return 201, {"plan": {"day": day, "slots": body["slots"], "upgrades": out_upgrades}}
        raise ValueError(f"Unexpected POST {path}")


class FastWorldS3(sim.World):
    """Exact world_3.World including Rule 3/4, requirements, closing(), freezes, yanks; skips GET compare()."""

    def compare(self) -> None:
        return

    def step(self) -> bool:
        return sim.world_2.World.step(self)


def quarter_score(loss: int, start_loss: int) -> float:
    if start_loss == 0:
        return 0.0 if loss == 0 else -100.0
    return round(100 * min(1.0, max(0.0, (start_loss - loss) / start_loss)), 1)


def run_quarter(quarter: dict, plan_fn) -> tuple[int, float, float]:
    svc = InProcessServiceS3(plan_fn)
    w = FastWorldS3(quarter, svc, stage=3)
    res = w.play()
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
    # 1. Standard profile (5 seeds)
    for s in range(1, 6):
        cases.append((f"std_s{s}", sim.make_quarter(s, profile="standard")))
    # 2. Shared bundle-wave profile (5 seeds)
    for s in range(11, 16):
        cases.append((f"shared_s{s}", sim.make_quarter(s, profile="shared")))
    # 3. Staggered bundle-wave profile (5 seeds)
    for s in range(21, 26):
        cases.append((f"stag_s{s}", sim.make_quarter(s, profile="staggered")))
    # 4. Small quarters (standard + shared)
    for s, prof in ((101, "standard"), (102, "shared"), (103, "staggered")):
        cases.append((f"small_{prof[:3]}_{s}", sim.make_quarter(
            s, deployments=40, teams=4, packages=20, advisories=100, days=60, profile=prof)))
    # 5. Tight slots (standard + shared)
    for s, prof in ((201, "standard"), (202, "shared")):
        q = sim.make_quarter(s, deployments=200, teams=8, packages=50, advisories=450, days=90, profile=prof)
        cases.append((f"tight_{prof[:3]}_{s}", scale_slots(q, 0.4)))
    # 6. Largest quarters across all 3 profiles
    for s, prof in ((301, "standard"), (302, "shared"), (303, "staggered")):
        cases.append((f"largest_{prof[:3]}_{s}", sim.make_quarter(s, profile=prof, **sim.largest(prof))))
    return cases


def max_volume_latency_check(plan_fn) -> tuple[float, int]:
    """Max-volume Stage 3 stress: 300 deps x 30 pkgs, 100 pkgs, 3000 releases with requires, 600 advs, 1000 slots."""
    rng = random.Random(42)
    ecos = ver_mod.ECOSYSTEMS
    pkgs = [(ecos[i % 4], f"lib{i:03}") for i in range(100)]
    releases = {}
    requires = {}
    for idx_p, (eco, name) in enumerate(pkgs):
        pk = (eco, name)
        if eco in ("plain", "wren"):
            vs = [ver_mod.parse(eco, f"1.{j // 10}.{j % 10}") for j in range(30)]
        elif eco == "heron":
            vs = [ver_mod.parse(eco, f"1.{j}") for j in range(30)]
        else:
            vs = [ver_mod.parse(eco, f"1.{j}-1") for j in range(30)]
        releases[pk] = sorted(vs)
        requires[pk] = {}

    # Add realistic same-ecosystem requirements (each pkg can require up to 2 earlier same-eco pkgs)
    for idx_p, pk in enumerate(pkgs):
        peers = [pkgs[j] for j in range(idx_p) if pkgs[j][0] == pk[0]]
        deps_chosen = rng.sample(peers, min(2, len(peers))) if peers and idx_p % 2 == 1 else []
        for j, v in enumerate(releases[pk]):
            reqs = []
            for dp in deps_chosen:
                dvers = releases[dp]
                lo = dvers[0] if j < 15 else dvers[10]
                hi = dvers[min(29, j + 5)] if j < 22 else None
                reqs.append((dp, lo, hi))
            requires[pk][v] = reqs

    advisories = {}
    adv_by_pkg: dict[tuple[str, str], list[str]] = {}
    for i in range(600):
        pk = pkgs[i % 100]
        vers = releases[pk]
        lo_i = rng.randrange(0, 20)
        hi_i = rng.randrange(lo_i + 1, 30)
        aid = f"ADV-{i:04}"
        advisories[aid] = {
            "package": pk,
            "ranges": [(vers[lo_i], vers[hi_i])],
            "severity": rng.randint(10, 100),
            "likelihood": rng.randint(1, 900),
            "published_day": rng.randint(0, 100),
            "exploited_day": rng.randint(1, 100) if rng.random() < 0.1 else None,
        }
        adv_by_pkg.setdefault(pk, []).append(aid)

    deployments = {}
    exposures = []
    day = 100
    for i in range(300):
        did = f"d{i:03}"
        chosen = rng.sample(pkgs, 30)
        running = {pk: releases[pk][rng.randrange(0, 26)] for pk in chosen}
        deployments[did] = {
            "criticality": rng.randint(1, 5),
            "windows": [day % 7] if i % 2 == 0 else list(range(7)),
            "packages": running,
            "freezes": [(day + 1, day + 6)] if i % 10 == 0 else [],
        }
        for pk, v in running.items():
            for aid in adv_by_pkg.get(pk, ()):
                adv = advisories[aid]
                if _in_any(v, adv["ranges"]):
                    opened = max(adv["published_day"], rng.randint(0, day))
                    exposures.append({
                        "deployment_id": did,
                        "advisory_id": aid,
                        "package": pk,
                        "opened_day": opened,
                        "fix_by": sim.fix_by(opened, adv["severity"]),
                    })
    exposures.sort(key=lambda e: (e["deployment_id"], e["advisory_id"]))
    fleet = {
        "deployments": deployments,
        "releases": releases,
        "advisories": advisories,
        "exposures": exposures,
        "requires": requires,
    }
    times = []
    last_out = []
    for _ in range(3):
        t0 = time.perf_counter()
        last_out = plan_fn(day, 1000, fleet)
        times.append((time.perf_counter() - t0) * 1000.0)
    return max(times), len(last_out)


def evaluate(planner_module_name: str = "planner") -> None:
    if planner_module_name == "starting_policy":
        cand_fn = stage3_starting_policy
    else:
        cand_mod = importlib.import_module(planner_module_name)
        importlib.reload(cand_mod)
        cand_fn = cand_mod.make_plan

    cache: dict[str, int] = {}
    if CACHE_PATH.exists():
        cache = json.loads(CACHE_PATH.read_text(encoding="utf-8"))

    cases = build_cases()
    print(f"{'Case':<20} {'RefLoss':>12} {'CandLoss':>12} {'Score':>7} {'Ratio':>7} {'MaxMs':>7} {'AvgMs':>7}", flush=True)
    print("-" * 80, flush=True)
    scores_by_group: dict[str, list[float]] = {}
    regressions = 0
    worst_max_ms = 0.0
    for name, q in cases:
        if name not in cache:
            ref_loss, _, _ = run_quarter(q, ref_pol.make_plan)
            cache[name] = ref_loss
            CACHE_PATH.write_text(json.dumps(cache, indent=2), encoding="utf-8")
        else:
            ref_loss = cache[name]
        cand_loss, max_ms, avg_ms = run_quarter(q, cand_fn)
        sc = quarter_score(cand_loss, ref_loss)
        ratio = cand_loss / ref_loss if ref_loss else 1.0
        if cand_loss > ref_loss:
            regressions += 1
        worst_max_ms = max(worst_max_ms, max_ms)
        grp = name.split("_")[0]
        scores_by_group.setdefault(grp, []).append(sc)
        print(f"{name:<20} {ref_loss:>12,} {cand_loss:>12,} {sc:>6.1f}% {ratio:>6.3f}x {max_ms:>6.2f} {avg_ms:>6.2f}", flush=True)

    print("-" * 80, flush=True)
    for grp, vals in scores_by_group.items():
        print(f"Group {grp:<10}: mean score = {sum(vals)/len(vals):.2f}% (min {min(vals):.1f}%, max {max(vals):.1f}%)")
    all_scores = [v for vals in scores_by_group.values() for v in vals]
    print(f"OVERALL         : mean score = {sum(all_scores)/len(all_scores):.2f}%, regressions = {regressions}, worst max_ms = {worst_max_ms:.2f} ms")

    mv_ms, mv_len = max_volume_latency_check(cand_fn)
    print(f"MAX-VOLUME (300x30, 3000 rel+reqs, 600 adv, 1000 slots): max_ms = {mv_ms:.2f} ms, upgrades = {mv_len}")


if __name__ == "__main__":
    mod = sys.argv[1] if len(sys.argv) > 1 else "planner"
    evaluate(mod)
