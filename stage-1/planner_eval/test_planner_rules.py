"""Strict Rule 3, Rule 4, edge-case, immutability, and determinism tests for planner.py."""
from __future__ import annotations

import copy
import pathlib
import sys

REPO_STAGE1 = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_STAGE1))

import planner  # noqa: E402
import reference_policy as ref_pol  # noqa: E402


def validate_plan(day: int, slots: int, fleet: dict, upgrades: list[dict]) -> None:
    """Validate §1 rules 3 and 4, return schema, and immutability."""
    assert isinstance(upgrades, list)
    assert len(upgrades) <= slots
    wd = day % 7
    deps = fleet["deployments"]
    releases = fleet["releases"]
    advs = fleet["advisories"]
    seen = set()
    for u in upgrades:
        assert set(u.keys()) == {"deployment_id", "package", "version"}
        did, pkg, ver = u["deployment_id"], u["package"], u["version"]
        assert isinstance(did, str) and isinstance(pkg, str)
        assert isinstance(ver, tuple) and len(ver) == 3 and all(isinstance(x, int) for x in ver)
        assert did in deps, f"unknown dep {did}"
        dep = deps[did]
        assert wd in dep["windows"], f"dep {did} not windowed on day {day}"
        assert pkg in dep["packages"], f"dep {did} does not run {pkg}"
        cur = dep["packages"][pkg]
        assert ver in releases.get(pkg, []), f"{pkg} {ver} not released"
        assert ver > cur, f"{pkg} {ver} not newer than {cur}"
        assert (did, pkg) not in seen, f"duplicate ({did}, {pkg})"
        seen.add((did, pkg))

    if len(upgrades) < slots:
        for exp in fleet["exposures"]:
            did, pkg, aid = exp["deployment_id"], exp["package"], exp["advisory_id"]
            if (did, pkg) in seen:
                continue
            dep = deps[did]
            if wd not in dep["windows"]:
                continue
            cur = dep["packages"].get(pkg)
            if cur is None:
                continue
            adv = advs[aid]
            for v in releases.get(pkg, []):
                if v > cur and not ref_pol.in_any(v, adv["ranges"]):
                    raise AssertionError(
                        f"Rule 4 violated on day {day}: {len(upgrades)}/{slots} used, "
                        f"but ({did}, {pkg} -> {v}) closes {aid}"
                    )


def run_case(name: str, day: int, slots: int, fleet: dict) -> list[dict]:
    snap = copy.deepcopy(fleet)
    out1 = planner.make_plan(day, slots, fleet)
    assert fleet == snap, f"{name}: planner mutated fleet!"
    out2 = planner.make_plan(day, slots, fleet)
    assert out1 == out2, f"{name}: planner not deterministic!"
    validate_plan(day, slots, fleet, out1)
    return out1


def test_all() -> None:
    # 1. slots == 0
    f1 = {
        "deployments": {"d1": {"criticality": 5, "windows": [0], "packages": {"a": (1, 0, 0)}}},
        "releases": {"a": [(1, 0, 0), (1, 1, 0)]},
        "advisories": {"A1": {"package": "a", "ranges": [((1, 0, 0), (1, 1, 0))], "severity": 90, "likelihood": 500, "published_day": 0, "exploited_day": 0}},
        "exposures": [{"deployment_id": "d1", "advisory_id": "A1", "package": "a", "opened_day": 0, "fix_by": 7}],
    }
    assert run_case("slots_zero", 0, 0, f1) == []

    # 2. Not windowed today
    assert run_case("not_windowed", 1, 5, f1) == []

    # 3. Multi-range advisory: newest release inside range 2, middle release safe!
    f3 = {
        "deployments": {"d1": {"criticality": 3, "windows": [0], "packages": {"a": (1, 0, 0)}}},
        "releases": {"a": [(1, 0, 0), (1, 1, 0), (1, 2, 0), (1, 3, 0), (1, 4, 0)]},
        "advisories": {"A1": {"package": "a", "ranges": [((1, 0, 0), (1, 2, 0)), ((1, 3, 0), (1, 5, 0))],
                              "severity": 80, "likelihood": 100, "published_day": 0, "exploited_day": None}},
        "exposures": [{"deployment_id": "d1", "advisory_id": "A1", "package": "a", "opened_day": 0, "fix_by": 30}],
    }
    out3 = run_case("multi_range_gap", 0, 1, f3)
    assert out3 == [{"deployment_id": "d1", "package": "a", "version": (1, 2, 0)}], out3

    # 4. Closing A1 opens worse A2, but Rule 4 requires taking it if slots remain!
    f4 = {
        "deployments": {"d1": {"criticality": 3, "windows": [0], "packages": {"a": (1, 0, 0)}}},
        "releases": {"a": [(1, 0, 0), (1, 2, 0)]},
        "advisories": {
            "A1": {"package": "a", "ranges": [((1, 0, 0), (1, 2, 0))], "severity": 20, "likelihood": 0, "published_day": 0, "exploited_day": None},
            "A2": {"package": "a", "ranges": [((1, 2, 0), None)], "severity": 100, "likelihood": 1000, "published_day": 0, "exploited_day": 0},
        },
        "exposures": [{"deployment_id": "d1", "advisory_id": "A1", "package": "a", "opened_day": 0, "fix_by": 180}],
    }
    out4 = run_case("rule4_negative_net", 0, 1, f4)
    assert out4 == [{"deployment_id": "d1", "package": "a", "version": (1, 2, 0)}], out4

    # 5. Severity 0 advisory + None bounds
    f5 = {
        "deployments": {"d1": {"criticality": 1, "windows": [0], "packages": {"a": (1, 0, 0)}}},
        "releases": {"a": [(1, 0, 0), (2, 0, 0)]},
        "advisories": {
            "A0": {"package": "a", "ranges": [(None, (2, 0, 0))], "severity": 0, "likelihood": 0, "published_day": 0, "exploited_day": None},
        },
        "exposures": [{"deployment_id": "d1", "advisory_id": "A0", "package": "a", "opened_day": 0, "fix_by": 180}],
    }
    out5 = run_case("sev_zero_none_lo", 0, 2, f5)
    assert out5 == [{"deployment_id": "d1", "package": "a", "version": (2, 0, 0)}], out5

    # 6. Unfixable advisory (None, None)
    f6 = {
        "deployments": {"d1": {"criticality": 5, "windows": [0], "packages": {"a": (1, 0, 0)}}},
        "releases": {"a": [(1, 0, 0), (2, 0, 0)]},
        "advisories": {
            "AU": {"package": "a", "ranges": [(None, None)], "severity": 100, "likelihood": 1000, "published_day": 0, "exploited_day": 0},
        },
        "exposures": [{"deployment_id": "d1", "advisory_id": "AU", "package": "a", "opened_day": 0, "fix_by": 7}],
    }
    out6 = run_case("unfixable_all", 0, 5, f6)
    assert out6 == [], out6

    # 7. Empty fleet
    run_case("empty_fleet", 0, 10, {"deployments": {}, "releases": {}, "advisories": {}, "exposures": []})

    # 8. Multi-advisory closure: picks latest safe version closing BOTH A1 and A2
    f8 = {
        "deployments": {"d1": {"criticality": 3, "windows": [0], "packages": {"a": (1, 0, 0)}}},
        "releases": {"a": [(1, 0, 0), (1, 1, 0), (1, 2, 0), (1, 3, 0)]},
        "advisories": {
            "A1": {"package": "a", "ranges": [((1, 0, 0), (1, 1, 0))], "severity": 90, "likelihood": 100, "published_day": 0, "exploited_day": None},
            "A2": {"package": "a", "ranges": [((1, 0, 0), (1, 2, 0))], "severity": 80, "likelihood": 100, "published_day": 0, "exploited_day": None},
        },
        "exposures": [
            {"deployment_id": "d1", "advisory_id": "A1", "package": "a", "opened_day": 0, "fix_by": 7},
            {"deployment_id": "d1", "advisory_id": "A2", "package": "a", "opened_day": 0, "fix_by": 30},
        ],
    }
    out8 = run_case("multi_adv_latest", 0, 1, f8)
    assert out8 == [{"deployment_id": "d1", "package": "a", "version": (1, 3, 0)}], out8

    print("ALL EDGE-CASE & RULE 3/4 TESTS PASSED!")


if __name__ == "__main__":
    test_all()
