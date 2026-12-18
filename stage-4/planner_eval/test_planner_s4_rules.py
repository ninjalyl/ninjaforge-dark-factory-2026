"""Edge-case and Stage 4 Rule 3/4 contract tests for stage-4/planner.py."""
from __future__ import annotations

import copy
from pathlib import Path
import random
import sys

STAGE4 = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(STAGE4))

import depsolve  # noqa: E402
import planner  # noqa: E402
import versions  # noqa: E402


def _v(eco: str, text: str):
    return versions.parse(eco, text)


def _in_any(v, ranges) -> bool:
    for lo, hi in ranges:
        if (lo is None or v >= lo) and (hi is None or v < hi):
            return True
    return False


def verify_plan_stage4(day: int, slots: int, fleet: dict, ups: list[dict]) -> int:
    """Strictly verify Stage 4 Rule 3 & Rule 4 (ignoring accepted exposures in Rule 4)."""
    wd = day % 7
    deps = fleet["deployments"]
    releases = fleet["releases"]
    requires = fleet.get("requires", {})
    advs = fleet["advisories"]

    def frozen(did: str) -> bool:
        return any(f <= day <= u for f, u in deps[did].get("freezes", ()))

    seen = set()
    paid = set()
    by_dep: dict[str, dict] = {}
    used = 0
    for u in ups:
        did, pk, ver = u["deployment_id"], u["package"], u["version"]
        assert did in deps, f"unknown dep {did}"
        assert wd in deps[did]["windows"], f"{did} not in window on day {day}"
        assert not frozen(did), f"{did} frozen on day {day}"
        assert pk in deps[did]["packages"], f"{did} doesn't run {pk}"
        assert (did, pk) not in seen, f"duplicate {(did, pk)}"
        seen.add((did, pk))
        assert ver in releases.get(pk, ()), f"{pk} {ver} not live release"
        assert ver > deps[did]["packages"][pk], f"{pk} {ver} not newer"
        by_dep.setdefault(did, {})[pk] = ver
        if pk[0] == "plain":
            used += 1
        elif (pk, ver) not in paid:
            paid.add((pk, ver))
            used += 1

    assert used <= slots, f"slots {used} > {slots}"
    for did, upg in by_dep.items():
        assert depsolve.allowed(deps[did]["packages"], requires, upg), f"Rule 3 violated on {did}: {upg}"

    if used < slots:
        rem = slots - used
        for e in fleet["exposures"]:
            if e.get("accepted_until") is not None:
                continue  # Stage 4: Rule 4 ignores accepted exposures!
            did, aid, pk = e["deployment_id"], e["advisory_id"], e["package"]
            if aid not in advs:
                continue
            if wd not in deps[did]["windows"] or frozen(did):
                continue
            dplan = by_dep.get(did, {})
            if pk in dplan:
                continue
            sol = depsolve.closing_set(
                deps[did]["packages"], releases, requires, advs[aid]["ranges"], pk, dplan, paid, rem
            )
            assert sol is None, f"Rule 4 violated: {did} {aid} closable by {sol} within {rem} slots"
    return used


def test_accepted_exposure_prioritization_and_rule4_exemption():
    p1 = ("plain", "liba")
    p2 = ("plain", "libb")
    v10, v11 = _v("plain", "1.0.0"), _v("plain", "1.1.0")
    fleet = {
        "deployments": {
            "d1": {"criticality": 5, "windows": [0], "packages": {p1: v10, p2: v10}, "freezes": []},
        },
        "releases": {p1: [v10, v11], p2: [v10, v11]},
        "requires": {},
        "advisories": {
            "A_ACC": {"package": p1, "ranges": [(None, v11)], "severity": 95, "likelihood": 900, "published_day": 0, "exploited_day": 0},
            "A_OWED": {"package": p2, "ranges": [(None, v11)], "severity": 30, "likelihood": 0, "published_day": 0, "exploited_day": None},
        },
        "exposures": [
            {"deployment_id": "d1", "advisory_id": "A_ACC", "package": p1, "opened_day": 0, "fix_by": 7, "accepted_until": 30},
            {"deployment_id": "d1", "advisory_id": "A_OWED", "package": p2, "opened_day": 0, "fix_by": 180, "accepted_until": None},
        ],
    }
    snap = copy.deepcopy(fleet)
    # With 1 slot, planner MUST pick A_OWED (not A_ACC which has weight 0 and is exempt from Rule 4!)
    ups = planner.make_plan(7, 1, fleet)
    assert fleet == snap, "fleet mutated!"
    verify_plan_stage4(7, 1, fleet, ups)
    assert len(ups) == 1 and ups[0]["package"] == p2, f"expected p2 (owed), got {ups}"


def test_only_accepted_exposure_valid_and_no_forced_rule4():
    p1 = ("plain", "liba")
    v10, v11 = _v("plain", "1.0.0"), _v("plain", "1.1.0")
    fleet = {
        "deployments": {
            "d1": {"criticality": 2, "windows": [0], "packages": {p1: v10}, "freezes": []},
        },
        "releases": {p1: [v10, v11]},
        "requires": {},
        "advisories": {
            "A_ACC": {"package": p1, "ranges": [(None, v11)], "severity": 30, "likelihood": 0, "published_day": 0, "exploited_day": None},
        },
        "exposures": [
            {"deployment_id": "d1", "advisory_id": "A_ACC", "package": p1, "opened_day": 0, "fix_by": 180, "accepted_until": 40},
        ],
    }
    ups = planner.make_plan(7, 1, fleet)
    verify_plan_stage4(7, 1, fleet, ups)


def test_nonplain_zero_slot_piggyback_on_accepted():
    pk = ("wren", "libz")
    v10, v11 = _v("wren", "1.0.0"), _v("wren", "1.1.0")
    fleet = {
        "deployments": {
            "d1": {"criticality": 5, "windows": [0], "packages": {pk: v10}, "freezes": []},
            "d2": {"criticality": 5, "windows": [0], "packages": {pk: v10}, "freezes": []},
        },
        "releases": {pk: [v10, v11]},
        "requires": {},
        "advisories": {
            "A1": {"package": pk, "ranges": [(None, v11)], "severity": 35, "likelihood": 100, "published_day": 0, "exploited_day": None},
        },
        "exposures": [
            {"deployment_id": "d1", "advisory_id": "A1", "package": pk, "opened_day": 0, "fix_by": 180, "accepted_until": None},
            {"deployment_id": "d2", "advisory_id": "A1", "package": pk, "opened_day": 0, "fix_by": 180, "accepted_until": 30},
        ],
    }
    ups = planner.make_plan(7, 1, fleet)
    used = verify_plan_stage4(7, 1, fleet, ups)
    assert used == 1
    # d1 closes owed A1; d2 can piggyback for 0 extra slots!
    assert any(u["deployment_id"] == "d1" for u in ups)


def test_partial_failed_bundle_recovery():
    libz = ("wren", "libz")
    api = ("wren", "api")
    wrk = ("wren", "worker")
    v10, v11, v20 = _v("wren", "1.0.0"), _v("wren", "1.1.0"), _v("wren", "2.0.0")
    reqs = {
        api: {v10: [(libz, None, v11)], v20: [(libz, v11, None)]},
        wrk: {v10: [(libz, None, v11)], v20: [(libz, v11, v20)]},
    }
    # d1: api+wrk already moved to 2.0 (libz failed -> 1-slot fix!)
    # d2: only wrk moved to 2.0 (api+libz failed -> 2-slot fix!)
    fleet = {
        "deployments": {
            "d1": {"criticality": 4, "windows": [0], "packages": {libz: v10, api: v20, wrk: v20}, "freezes": []},
            "d2": {"criticality": 4, "windows": [0], "packages": {libz: v10, api: v10, wrk: v20}, "freezes": []},
        },
        "releases": {libz: [v10, v11, v20], api: [v10, v20], wrk: [v10, v20]},
        "requires": reqs,
        "advisories": {
            "A1": {"package": libz, "ranges": [(None, v11)], "severity": 95, "likelihood": 800, "published_day": 0, "exploited_day": None},
        },
        "exposures": [
            {"deployment_id": "d1", "advisory_id": "A1", "package": libz, "opened_day": 0, "fix_by": 7, "accepted_until": None},
            {"deployment_id": "d2", "advisory_id": "A1", "package": libz, "opened_day": 0, "fix_by": 7, "accepted_until": None},
        ],
    }
    # 1 slot -> fixes d1 only (libz -> 1.1.0)
    u1 = planner.make_plan(7, 1, fleet)
    verify_plan_stage4(7, 1, fleet, u1)
    assert len(u1) == 1 and u1[0]["deployment_id"] == "d1" and u1[0]["version"] == v11
    # 2 slots -> fixes BOTH d1 and d2 via shared (libz->1.1.0, api->2.0.0)!
    u2 = planner.make_plan(7, 2, fleet)
    verify_plan_stage4(7, 2, fleet, u2)
    assert len(u2) == 3, f"expected 3 upgrades in 2 shared slots, got {u2}"


def test_late_exploit_posterior_prefers_high_likelihood():
    p1 = ("plain", "liba")
    p2 = ("plain", "libb")
    v10, v11 = _v("plain", "1.0.0"), _v("plain", "1.1.0")
    fleet = {
        "deployments": {
            "d1": {"criticality": 5, "windows": [3], "packages": {p1: v10, p2: v10}, "freezes": []},
        },
        "releases": {p1: [v10, v11], p2: [v10, v11]},
        "requires": {},
        "advisories": {
            "A_LOW": {"package": p1, "ranges": [(None, v11)], "severity": 80, "likelihood": 10, "published_day": 0, "exploited_day": None},
            "A_HIGH": {"package": p2, "ranges": [(None, v11)], "severity": 80, "likelihood": 950, "published_day": 0, "exploited_day": None},
        },
        "exposures": [
            {"deployment_id": "d1", "advisory_id": "A_LOW", "package": p1, "opened_day": 0, "fix_by": 30, "accepted_until": None},
            {"deployment_id": "d1", "advisory_id": "A_HIGH", "package": p2, "opened_day": 0, "fix_by": 30, "accepted_until": None},
        ],
    }
    ups = planner.make_plan(3, 1, fleet)
    verify_plan_stage4(3, 1, fleet, ups)
    assert len(ups) == 1 and ups[0]["package"] == p2


def test_withdrawn_advisory_guard_and_zero_slots():
    p1 = ("plain", "liba")
    v10, v11 = _v("plain", "1.0.0"), _v("plain", "1.1.0")
    fleet = {
        "deployments": {"d1": {"criticality": 3, "windows": [0], "packages": {p1: v10}, "freezes": []}},
        "releases": {p1: [v10, v11]},
        "requires": {},
        "advisories": {},
        "exposures": [
            {"deployment_id": "d1", "advisory_id": "A_GONE", "package": p1, "opened_day": 0, "fix_by": 30, "accepted_until": None},
        ],
    }
    assert planner.make_plan(0, 0, fleet) == []
    ups = planner.make_plan(0, 5, fleet)
    verify_plan_stage4(0, 5, fleet, ups)


def test_randomized_stage4_rule3_rule4_fuzz():
    rng = random.Random(2026)
    ecos = ["plain", "wren", "heron", "crane"]
    for _ in range(40):
        pkgs = [(ecos[i % 4], f"p{i}") for i in range(8)]
        rels = {}
        reqs = {}
        for pk in pkgs:
            eco = pk[0]
            vs = [versions.parse(eco, f"1.{j}.0") for j in range(5)]
            yanked = {vs[rng.randrange(1, 4)]} if rng.random() < 0.3 else set()
            rels[pk] = [v for v in vs if v not in yanked]
            reqs[pk] = {}
            for v in vs:
                same_eco = [q for q in pkgs if q[0] == eco and q != pk]
                if same_eco and rng.random() < 0.45:
                    dp = rng.choice(same_eco)
                    dvs = [versions.parse(eco, f"1.{k}.0") for k in range(5)]
                    lo = dvs[rng.randrange(0, 3)] if rng.random() < 0.7 else None
                    hi = dvs[rng.randrange(3, 5)] if rng.random() < 0.4 else None
                    reqs[pk][v] = [(dp, lo, hi)]
                else:
                    reqs[pk][v] = []
        advs = {}
        for a in range(10):
            pk = rng.choice(pkgs)
            eco = pk[0]
            vs = [versions.parse(eco, f"1.{k}.0") for k in range(5)]
            lo_i = rng.randrange(0, 3)
            hi_i = rng.randrange(lo_i + 1, 5)
            advs[f"A{a}"] = {
                "package": pk,
                "ranges": [(vs[lo_i], vs[hi_i])],
                "severity": rng.choice([20, 35, 55, 80, 95]),
                "likelihood": rng.choice([0, 100, 500, 950]),
                "published_day": rng.randint(0, 15),
                "exploited_day": rng.randint(1, 15) if rng.random() < 0.2 else None,
            }
        deps = {}
        exps = []
        day = 20
        for d in range(8):
            did = f"d{d}"
            chosen = rng.sample(pkgs, rng.randint(2, 6))
            run = {pk: versions.parse(pk[0], f"1.{rng.randrange(0, 4)}.0") for pk in chosen}
            deps[did] = {
                "criticality": rng.randint(1, 5),
                "windows": rng.sample(range(7), rng.randint(1, 7)),
                "packages": run,
                "freezes": [(18, 22)] if rng.random() < 0.2 else [],
            }
            for pk, v in run.items():
                for aid, adv in advs.items():
                    if adv["package"] == pk and _in_any(v, adv["ranges"]):
                        exps.append({
                            "deployment_id": did,
                            "advisory_id": aid,
                            "package": pk,
                            "opened_day": rng.randint(0, 15),
                            "fix_by": rng.randint(10, 100),
                            "accepted_until": rng.randint(20, 50) if rng.random() < 0.35 else None,
                        })
        fleet = {"deployments": deps, "releases": rels, "requires": reqs, "advisories": advs, "exposures": exps}
        for sl in (0, 1, 2, 3, 6, 20):
            ups = planner.make_plan(day, sl, fleet)
            verify_plan_stage4(day, sl, fleet, ups)


if __name__ == "__main__":
    test_accepted_exposure_prioritization_and_rule4_exemption()
    test_only_accepted_exposure_valid_and_no_forced_rule4()
    test_nonplain_zero_slot_piggyback_on_accepted()
    test_partial_failed_bundle_recovery()
    test_late_exploit_posterior_prefers_high_likelihood()
    test_withdrawn_advisory_guard_and_zero_slots()
    test_randomized_stage4_rule3_rule4_fuzz()
    print("ALL STAGE 4 EDGE-CASE & RULE 3/4 TESTS PASSED!")
