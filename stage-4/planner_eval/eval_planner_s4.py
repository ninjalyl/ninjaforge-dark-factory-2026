"""Fast offline evaluator for Stage 4 planner against Stage 4 starting policy on world_4.py.

Covers all four Stage 4 profiles (standard, shared, staggered, interrupted) across
default, small, tight, and largest sizes, plus Stage 4 max-volume latency check.
"""
from __future__ import annotations

from bisect import bisect_left, bisect_right
import importlib
import json
from pathlib import Path
import random
import sys
import time

KIT_TEST = Path("/tmp/exposure-public-kit/challenges/exposure/test")
STAGE4_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(KIT_TEST))
sys.path.insert(0, str(STAGE4_DIR))

import depsolve  # noqa: E402
import reference_policy as ref_pol  # noqa: E402
import versions as ver_mod  # noqa: E402
import world_1  # noqa: E402
import world_4 as sim  # noqa: E402

CACHE_PATH = Path("/tmp/exposure_s4_ref_cache.json")


def _in_any(v, ranges) -> bool:
    for lo, hi in ranges:
        if (lo is None or v >= lo) and (hi is None or v < hi):
            return True
    return False


def stage4_starting_policy(day: int, slots: int, fleet: dict) -> list[dict]:
    """Exact Stage 4 starting policy: Stage 3 starting policy with accepted exposures left off."""
    if slots <= 0:
        return []
    wd = day % 7
    deps = fleet["deployments"]
    releases = fleet["releases"]
    requires = fleet.get("requires", {})
    advs = fleet["advisories"]

    def is_frozen(did: str) -> bool:
        for f, u in deps[did].get("freezes", ()):
            if f <= day <= u:
                return True
        return False

    # Build eligible unaccepted exposure list
    items = []
    for e in fleet["exposures"]:
        if e.get("accepted_until") is not None:
            continue
        did = e["deployment_id"]
        d = deps[did]
        if wd not in d["windows"] or is_frozen(did):
            continue
        aid = e["advisory_id"]
        adv = advs.get(aid)
        if adv is None:
            continue
        pk = e["package"]
        cur = d["packages"].get(pk)
        vers = releases.get(pk)
        if cur is None or not vers:
            continue
        i = bisect_right(vers, cur)
        if i >= len(vers):
            continue
        ranges = adv["ranges"]
        # Must have some newer live version closing it
        if not any(not _in_any(v, ranges) for v in vers[i:]):
            continue
        w = d["criticality"] * adv["severity"]
        ex = adv["exploited_day"]
        if ex is not None and ex <= day:
            w *= 10
        if day > e["fix_by"]:
            w *= 5
        items.append((-w, did, aid, pk, ranges))
    items.sort()

    planned: dict[str, dict] = {}
    paid: set[tuple] = set()
    used = 0
    out: list[dict] = []

    closer_cache: dict[tuple, list] = {}
    unsat_any: set[tuple] = set()

    def get_closers(pk, cur, aid, ranges):
        ck = (pk, cur, aid)
        c = closer_cache.get(ck)
        if c is None:
            vers = releases[pk]
            c = [v for v in vers[bisect_right(vers, cur):] if not _in_any(v, ranges)]
            closer_cache[ck] = c
        return c

    while True:
        added = False
        for _, did, aid, pk, ranges in items:
            dplan = planned.get(did, {})
            if pk in dplan:
                continue
            running = deps[did]["packages"]
            closers = get_closers(pk, running[pk], aid, ranges)
            chosen = None
            for v in closers:
                need = 1 if pk[0] == "plain" or (pk, v) not in paid else 0
                if used + need > slots:
                    continue
                trial = dict(dplan)
                trial[pk] = v
                if depsolve.allowed(running, requires, trial):
                    chosen = (v, need)
                    break
            if chosen is not None:
                v, need = chosen
                planned.setdefault(did, {})[pk] = v
                if pk[0] != "plain":
                    paid.add((pk, v))
                used += need
                out.append({"deployment_id": did, "package": pk, "version": v})
                added = True
        if added:
            continue

        # Multi-upgrade fallback step
        found_multi = False
        rem_slots = slots - used
        for _, did, aid, pk, ranges in items:
            dplan = planned.get(did, {})
            if pk in dplan:
                continue
            if rem_slots == 0 and pk[0] == "plain":
                continue
            uk = (did, pk, aid, len(dplan))
            if uk in unsat_any:
                continue
            running = deps[did]["packages"]
            sol = depsolve.closing_set(running, releases, requires, ranges, pk, dplan, paid, rem_slots)
            if sol is not None:
                dp = planned.setdefault(did, {})
                for spk, sv in sorted(sol.items()):
                    need = 1 if spk[0] == "plain" or (spk, sv) not in paid else 0
                    dp[spk] = sv
                    if spk[0] != "plain":
                        paid.add((spk, sv))
                    used += need
                    out.append({"deployment_id": did, "package": spk, "version": sv})
                found_multi = True
                break
            else:
                if rem_slots >= 30:
                    unsat_any.add(uk)
        if not found_multi:
            break
    return out


class FastInProcessServiceS4:
    """In-process Stage 4 service backend mirroring world_4 semantics for fast planner eval."""

    def __init__(self, plan_fn):
        self.plan_fn = plan_fn
        self.plan_times: list[float] = []
        self.reset_state()

    def reset_state(self):
        self.accepted_day = 0
        self.seq = 0
        self.deployments: dict[str, dict] = {}
        self.running: dict[str, dict[tuple[str, str], tuple[str, tuple]]] = {}
        self.scans: dict[str, list[tuple[int, int, dict]]] = {}
        self.ran_pkgs: dict[str, set[tuple[str, str]]] = {}
        self.freezes: dict[str, list[tuple[int, int]]] = {}
        self.releases_all: dict[tuple[str, str], dict[tuple, str]] = {}
        self.active_releases: dict[tuple[str, str], list[tuple]] = {}
        self.requires: dict[tuple[str, str], dict[tuple, list[tuple]]] = {}
        self.yanked: dict[tuple[str, str], set[tuple]] = {}
        self.advisories: dict[str, dict] = {}
        self.adv_revs: dict[str, list[tuple[int, int, list, int]]] = {}
        self.adv_gone: dict[str, tuple[int, int]] = {}
        self.adv_by_pkg: dict[tuple[str, str], list[str]] = {}
        self.acceptances: dict[tuple[str, str], list[tuple[int, int]]] = {}
        # Per-deployment live exposure tracking: did -> {aid: opened_day}
        self.open_exp: dict[str, dict[str, int]] = {}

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
            self.scans[did] = []
            self.ran_pkgs[did] = set()
            self.freezes[did] = []
            self.open_exp[did] = {}

    def _covering(self, aid: str, at: tuple[int, int]):
        g = self.adv_gone.get(aid)
        if g is not None and g <= at:
            return None
        revs = self.adv_revs.get(aid)
        if not revs:
            return None
        chosen = None
        for r in revs:
            if (r[0], r[1]) <= at:
                chosen = r
            else:
                break
        return (chosen[2], chosen[3]) if chosen is not None else None

    def _rebuild_dep(self, did: str) -> None:
        moments = [(d, s, pkgs, None) for d, s, pkgs in self.scans[did]]
        for pk in self.ran_pkgs[did]:
            for aid in self.adv_by_pkg.get(pk, ()):
                for d, s, _, _ in self.adv_revs[aid]:
                    moments.append((d, s, None, aid))
                if aid in self.adv_gone:
                    g = self.adv_gone[aid]
                    moments.append((g[0], g[1], None, aid))
        moments.sort(key=lambda m: (m[0], m[1]))
        cur_run = None
        held: dict[str, int] = {}
        for d, s, pkgs, aid_one in moments:
            if pkgs is not None:
                cur_run = pkgs
                check = {a for pk in cur_run for a in self.adv_by_pkg.get(pk, ())}
                check |= set(held)
            else:
                if cur_run is None:
                    continue
                check = (aid_one,)
            for aid in check:
                pk = self.advisories[aid]["package"]
                v_pair = cur_run.get(pk)
                cov = self._covering(aid, (d, s))
                if v_pair is None or cov is None or not _in_any(v_pair[1], cov[0]):
                    held.pop(aid, None)
                else:
                    if aid not in held:
                        held[aid] = d
        self.open_exp[did] = held
        if cur_run is not None:
            self.running[did] = cur_run

    def _update_moment_dep(self, did: str, day: int, seq: int, new_pkgs=None, aid_one=None) -> None:
        if new_pkgs is not None:
            self.running[did] = new_pkgs
            check = {a for pk in new_pkgs for a in self.adv_by_pkg.get(pk, ())}
            check |= set(self.open_exp[did])
        else:
            if not self.scans[did]:
                return
            check = (aid_one,)
        cur_run = self.running[did]
        held = self.open_exp[did]
        for aid in check:
            pk = self.advisories[aid]["package"]
            v_pair = cur_run.get(pk)
            cov = self._covering(aid, (day, seq))
            if v_pair is None or cov is None or not _in_any(v_pair[1], cov[0]):
                held.pop(aid, None)
            else:
                if aid not in held:
                    held[aid] = day

    def _accepted_until(self, did: str, aid: str, day: int) -> int | None:
        best = None
        for f, u in self.acceptances.get((did, aid), ()):
            if f <= day <= u:
                if best is None or u > best:
                    best = u
        return best

    def _build_fleet(self, day: int) -> dict:
        deps = {}
        for did, d in self.deployments.items():
            deps[did] = {
                "criticality": d["criticality"],
                "windows": list(d["windows"]),
                "packages": {pk: vp[1] for pk, vp in self.running[did].items()},
                "freezes": list(self.freezes[did]),
            }
        releases = {pk: list(vs) for pk, vs in self.active_releases.items()}
        advisories = {}
        for aid, a in self.advisories.items():
            if aid in self.adv_gone:
                continue
            advisories[aid] = {
                "package": a["package"],
                "ranges": list(a["ranges"]),
                "severity": a["severity"],
                "likelihood": a["likelihood"],
                "published_day": a["published_day"],
                "exploited_day": a["exploited_day"],
            }
        exps = []
        for did in sorted(self.open_exp):
            for aid in sorted(self.open_exp[did]):
                if aid in self.adv_gone:
                    continue
                opened = self.open_exp[did][aid]
                adv = self.advisories[aid]
                exps.append({
                    "deployment_id": did,
                    "advisory_id": aid,
                    "package": adv["package"],
                    "opened_day": opened,
                    "fix_by": sim.fix_by(opened, adv["severity"]),
                    "accepted_until": self._accepted_until(did, aid, day),
                })
        return {
            "deployments": deps,
            "releases": releases,
            "requires": self.requires,
            "advisories": advisories,
            "exposures": exps,
        }

    def get(self, path: str, token: str, **params) -> dict:
        raise NotImplementedError(path)

    def post(self, path: str, token: str, body: dict, key: str) -> tuple[int, dict]:
        del token, key
        self.seq += 1
        seq = self.seq
        day = body["day"]
        if day > self.accepted_day:
            self.accepted_day = day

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
            self.freezes[body["deployment_id"]].append((body["from"], body["until"]))
            return 201, {"freeze": body}

        if path == "/acceptances":
            did, aid = body["deployment_id"], body["advisory_id"]
            self.acceptances.setdefault((did, aid), []).append((day, body["until"]))
            return 201, {"acceptance": {"deployment_id": did, "advisory_id": aid,
                                        "from": day, "until": body["until"]}}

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
            self.adv_revs[aid] = [(day, seq, ranges, body["severity"])]
            self.adv_by_pkg.setdefault(pk, []).append(aid)
            for did, pkgs in self.running.items():
                if pk in pkgs:
                    self._update_moment_dep(did, day, seq, aid_one=aid)
            return 201, {"advisory": {**body, "ecosystem": eco}}

        if path.startswith("/advisories/") and path.endswith("/amendments"):
            aid = path.split("/")[2]
            adv = self.advisories[aid]
            eco = adv["package"][0]
            if "ranges" in body:
                adv["ranges"] = [
                    (None if r["introduced"] is None else ver_mod.parse(eco, r["introduced"]),
                     None if r["fixed"] is None else ver_mod.parse(eco, r["fixed"]))
                    for r in body["ranges"]
                ]
            if "severity" in body:
                adv["severity"] = body["severity"]
            self.adv_revs[aid].append((day, seq, adv["ranges"], adv["severity"]))
            pk = adv["package"]
            for did, pkgs in self.running.items():
                if pk in pkgs or aid in self.open_exp[did]:
                    self._update_moment_dep(did, day, seq, aid_one=aid)
            return 200, {"advisory": {"advisory_id": aid}}

        if path.startswith("/advisories/") and path.endswith("/withdrawal"):
            aid = path.split("/")[2]
            self.adv_gone[aid] = (day, seq)
            for did in self.open_exp:
                self.open_exp[did].pop(aid, None)
            return 200, {"advisory": {"advisory_id": aid, "withdrawn_day": day}}

        if path.startswith("/advisories/") and path.endswith("/exploited"):
            aid = path.split("/")[2]
            self.advisories[aid]["exploited_day"] = body.get("since", day)
            return 200, {"advisory": {"advisory_id": aid, "exploited_day": body.get("since", day)}}

        if path.startswith("/deployments/") and path.endswith("/scans"):
            did = path.split("/")[2]
            pkgs = {
                (p.get("ecosystem", "plain"), p["package"]): (
                    p["version"], ver_mod.parse(p.get("ecosystem", "plain"), p["version"])
                )
                for p in body["packages"]
            }
            self.scans[did].append((day, seq, pkgs))
            self.ran_pkgs[did].update(pkgs)
            if day < self.accepted_day:
                self._rebuild_dep(did)
            else:
                self._update_moment_dep(did, day, seq, new_pkgs=pkgs)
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
            fleet = self._build_fleet(day)
            t0 = time.perf_counter()
            ups = self.plan_fn(day, body["slots"], fleet)
            dt = (time.perf_counter() - t0) * 1000.0
            self.plan_times.append(dt)
            resp_ups = []
            for u in ups:
                pk = u["package"]
                ver_text = self.releases_all[pk][u["version"]]
                resp_ups.append({
                    "deployment_id": u["deployment_id"],
                    "ecosystem": pk[0],
                    "package": pk[1],
                    "version": ver_text,
                })
            return 201, {"plan": {"day": day, "slots": body["slots"], "upgrades": resp_ups}}

        raise AssertionError(f"Unhandled POST {path}")


class FastWorldS4(sim.World):
    def compare(self) -> None:
        return


def run_quarter(quarter: dict, plan_fn) -> tuple[int, float, float]:
    svc = FastInProcessServiceS4(plan_fn)
    w = FastWorldS4(quarter, svc, stage=4)
    res = w.play()
    max_ms = max(svc.plan_times) if svc.plan_times else 0.0
    avg_ms = sum(svc.plan_times) / len(svc.plan_times) if svc.plan_times else 0.0
    return res.loss, max_ms, avg_ms


def quarter_score(cand_loss: int, ref_loss: int) -> float:
    if ref_loss <= 0:
        return 0.0
    return 100.0 * (ref_loss - cand_loss) / ref_loss


def build_cases(filter_prefix: str = "") -> list[tuple[str, dict]]:
    specs = []
    for s in (1, 2, 3, 4):
        specs.append((f"std_s{s}", (s, dict(profile="standard"))))
    for s in (11, 12, 13, 14):
        specs.append((f"shared_s{s}", (s, dict(profile="shared"))))
    for s in (21, 22, 23, 24):
        specs.append((f"stag_s{s}", (s, dict(profile="staggered"))))
    for s in (31, 32, 33, 34):
        specs.append((f"intr_s{s}", (s, dict(profile="interrupted"))))
    specs.append(("small_sta_101", (101, dict(deployments=30, teams=4, packages=15, advisories=50, days=60, profile="standard"))))
    specs.append(("small_int_102", (102, dict(deployments=30, teams=4, packages=15, advisories=50, days=60, profile="interrupted"))))
    specs.append(("tight_sta_201", (201, dict(deployments=250, teams=10, packages=50, advisories=500, days=90, profile="standard"))))
    specs.append(("tight_int_202", (202, dict(deployments=250, teams=10, packages=50, advisories=500, days=90, profile="interrupted"))))
    specs.append(("largest_sta_301", (301, dict(deployments=300, teams=20, packages=100, advisories=600, days=180, profile="standard"))))
    specs.append(("largest_sha_302", (302, dict(deployments=300, teams=20, packages=100, advisories=600, days=180, profile="shared"))))
    specs.append(("largest_int_303", (303, dict(deployments=300, teams=20, packages=100, advisories=600, days=180, profile="interrupted"))))
    cases = []
    for name, (seed, kw) in specs:
        if filter_prefix and not name.startswith(filter_prefix):
            continue
        cases.append((name, sim.make_quarter(seed, **kw)))
    return cases


def max_volume_latency_check(plan_fn) -> tuple[float, int]:
    """Examiner-style 54,000-exposure max-volume check with broken reqs & accepted exposures."""
    ecos = ["plain", "wren", "heron", "crane"]
    pkgs = [(ecos[p % 4], f"pkg-{p:03}") for p in range(100)]
    releases = {}
    requires = {}
    for p, pk in enumerate(pkgs):
        eco = pk[0]
        vers = [ver_mod.parse(eco, f"1.{j}.0") for j in range(30)]
        releases[pk] = vers
        req_list = [((eco, f"pkg-{p-4:03}"), vers[0], None)] if p >= 4 else []
        requires[pk] = {v: req_list for v in vers}
    advisories = {}
    for p, pk in enumerate(pkgs):
        vers = releases[pk]
        for a in range(6):
            advisories[f"ADV-{p:03}-{a}"] = {
                "package": pk,
                "ranges": [(vers[0], vers[25])],
                "severity": 20 + a * 14,
                "likelihood": 500,
                "published_day": 0,
                "exploited_day": None,
            }
    deployments = {}
    exposures = []
    for d in range(300):
        did = f"d{d:03}"
        running = {}
        for k in range(30):
            pk = pkgs[(d + k) % 100]
            running[pk] = releases[pk][0]
            for a in range(6):
                aid = f"ADV-{(d+k)%100:03}-{a}"
                adv = advisories[aid]
                exposures.append({
                    "deployment_id": did,
                    "advisory_id": aid,
                    "package": pk,
                    "opened_day": 0,
                    "fix_by": sim.fix_by(0, adv["severity"]),
                    "accepted_until": 30 if (a == 0 and d % 3 == 0) else None,
                })
        deployments[did] = {
            "criticality": (d % 5) + 1,
            "windows": list(range(7)),
            "packages": running,
            "freezes": [],
        }
    exposures.sort(key=lambda e: (e["deployment_id"], e["advisory_id"]))
    fleet = {
        "deployments": deployments,
        "releases": releases,
        "requires": requires,
        "advisories": advisories,
        "exposures": exposures,
    }
    times = []
    last = []
    for _ in range(3):
        t0 = time.perf_counter()
        last = plan_fn(0, 1000, fleet)
        times.append((time.perf_counter() - t0) * 1000.0)
    return max(times), len(last)


def evaluate(planner_module_name: str = "planner", filter_prefix: str = "") -> None:
    if planner_module_name == "starting_policy":
        cand_fn = stage4_starting_policy
    else:
        cand_mod = importlib.import_module(planner_module_name)
        importlib.reload(cand_mod)
        cand_fn = cand_mod.make_plan

    cache: dict[str, int] = {}
    if CACHE_PATH.exists():
        cache = json.loads(CACHE_PATH.read_text(encoding="utf-8"))

    cases = build_cases(filter_prefix)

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
    print(f"MAX-VOLUME-54K  : max_ms = {mv_ms:.2f} ms, upgrades = {mv_len}")


if __name__ == "__main__":
    mod = sys.argv[1] if len(sys.argv) > 1 else "planner"
    flt = sys.argv[2] if len(sys.argv) > 2 else ""
    evaluate(mod, flt)
