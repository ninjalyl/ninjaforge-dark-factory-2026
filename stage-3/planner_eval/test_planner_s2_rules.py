"""Strict Stage 2 Rule 3/4, slot-sharing, freezes, yanks, ecosystems, immutability, determinism tests."""
from __future__ import annotations

import copy
import pathlib
import sys

REPO_STAGE2 = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_STAGE2))

import planner  # noqa: E402
import reference_policy as ref_pol  # noqa: E402
import versions  # noqa: E402


def validate_plan_s2(day: int, slots: int, fleet: dict, upgrades: list[dict]) -> int:
    assert isinstance(upgrades, list)
    wd = day % 7
    deps = fleet["deployments"]
    releases = fleet["releases"]
    advs = fleet["advisories"]
    used = set()
    shared = set()
    nslots = 0
    for u in upgrades:
        assert set(u.keys()) == {"deployment_id", "package", "version"}
        did, pk, ver = u["deployment_id"], u["package"], u["version"]
        assert isinstance(did, str) and isinstance(pk, tuple) and len(pk) == 2
        assert pk[0] in versions.ECOSYSTEMS
        dep = deps[did]
        assert wd in dep["windows"], f"{did} not windowed"
        assert not ref_pol.frozen(dep, day), f"{did} frozen on day {day}"
        cur = dep["packages"][pk]
        assert ver in releases.get(pk, []), f"{pk} {ver} not live release"
        assert ver > cur, f"{pk} {ver} not > {cur}"
        assert (did, pk) not in used, f"dup ({did}, {pk})"
        used.add((did, pk))
        if pk[0] == "plain":
            nslots += 1
        elif (pk, ver) not in shared:
            shared.add((pk, ver))
            nslots += 1
    assert nslots <= slots, f"used {nslots} > {slots} slots"
    if nslots < slots:
        for exp in fleet["exposures"]:
            did, pk, aid = exp["deployment_id"], exp["package"], exp["advisory_id"]
            if (did, pk) in used:
                continue
            dep = deps[did]
            if wd not in dep["windows"] or ref_pol.frozen(dep, day):
                continue
            cur = dep["packages"].get(pk)
            if cur is None:
                continue
            adv = advs[aid]
            for v in releases.get(pk, []):
                if v > cur and not ref_pol.in_any(v, adv["ranges"]):
                    raise AssertionError(
                        f"Rule 4 violated: {nslots}/{slots} slots used while ({did}, {pk}->{v}) closes {aid}"
                    )
    return nslots


def run_case(name: str, day: int, slots: int, fleet: dict) -> tuple[list[dict], int]:
    snap = copy.deepcopy(fleet)
    out1 = planner.make_plan(day, slots, fleet)
    assert fleet == snap, f"{name}: mutated fleet!"
    out2 = planner.make_plan(day, slots, fleet)
    assert out1 == out2, f"{name}: non-deterministic!"
    nslots = validate_plan_s2(day, slots, fleet, out1)
    return out1, nslots


def test_all() -> None:
    p = versions.parse

    # 1. Frozen deployment skipped, unfrozen upgraded
    pk_w = ("wren", "libz")
    f1 = {
        "deployments": {
            "d1": {"criticality": 5, "windows": [0], "packages": {pk_w: p("wren", "1.0.0")}, "freezes": [(0, 2)]},
            "d2": {"criticality": 1, "windows": [0], "packages": {pk_w: p("wren", "1.0.0")}, "freezes": [(1, 5)]},
        },
        "releases": {pk_w: [p("wren", "1.0.0"), p("wren", "1.1.0")]},
        "advisories": {"A1": {"package": pk_w, "ranges": [(None, p("wren", "1.1.0"))], "severity": 80, "likelihood": 100, "published_day": 0, "exploited_day": None}},
        "exposures": [
            {"deployment_id": "d1", "advisory_id": "A1", "package": pk_w, "opened_day": 0, "fix_by": 30},
            {"deployment_id": "d2", "advisory_id": "A1", "package": pk_w, "opened_day": 0, "fix_by": 30},
        ],
    }
    out1, ns1 = run_case("frozen_skip", 0, 1, f1)
    assert out1 == [{"deployment_id": "d2", "package": pk_w, "version": p("wren", "1.1.0")}], out1
    assert ns1 == 1

    # 2. Scheduled future freeze prioritizes d1 over identical d2
    pk_p = ("plain", "libz")
    f2 = {
        "deployments": {
            "d1": {"criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6], "packages": {pk_p: p("plain", "1.0.0")}, "freezes": [(1, 7)]},
            "d2": {"criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6], "packages": {pk_p: p("plain", "1.0.0")}, "freezes": []},
        },
        "releases": {pk_p: [p("plain", "1.0.0"), p("plain", "1.1.0")]},
        "advisories": {"A1": {"package": pk_p, "ranges": [(None, p("plain", "1.1.0"))], "severity": 80, "likelihood": 100, "published_day": 0, "exploited_day": None}},
        "exposures": [
            {"deployment_id": "d1", "advisory_id": "A1", "package": pk_p, "opened_day": 0, "fix_by": 30},
            {"deployment_id": "d2", "advisory_id": "A1", "package": pk_p, "opened_day": 0, "fix_by": 30},
        ],
    }
    out2, ns2 = run_case("future_freeze_priority", 0, 1, f2)
    assert out2 == [{"deployment_id": "d1", "package": pk_p, "version": p("plain", "1.1.0")}], out2
    assert ns2 == 1

    # 3. Shared slot: 3 crane deps + 1 plain dep fit in 2 slots total!
    pk_c = ("crane", "libq")
    f3 = {
        "deployments": {
            "d1": {"criticality": 3, "windows": [0], "packages": {pk_c: p("crane", "1.0~rc1-1"), pk_p: p("plain", "1.0.0")}, "freezes": []},
            "d2": {"criticality": 3, "windows": [0], "packages": {pk_c: p("crane", "1.0~rc1-1")}, "freezes": []},
            "d3": {"criticality": 3, "windows": [0], "packages": {pk_c: p("crane", "1.0~rc1-1")}, "freezes": []},
        },
        "releases": {
            pk_c: [p("crane", "1.0~rc1-1"), p("crane", "1.0-1")],
            pk_p: [p("plain", "1.0.0"), p("plain", "1.1.0")],
        },
        "advisories": {
            "AC": {"package": pk_c, "ranges": [(None, p("crane", "1.0-1"))], "severity": 50, "likelihood": 10, "published_day": 0, "exploited_day": None},
            "AP": {"package": pk_p, "ranges": [(None, p("plain", "1.1.0"))], "severity": 50, "likelihood": 10, "published_day": 0, "exploited_day": None},
        },
        "exposures": [
            {"deployment_id": "d1", "advisory_id": "AC", "package": pk_c, "opened_day": 0, "fix_by": 90},
            {"deployment_id": "d1", "advisory_id": "AP", "package": pk_p, "opened_day": 0, "fix_by": 90},
            {"deployment_id": "d2", "advisory_id": "AC", "package": pk_c, "opened_day": 0, "fix_by": 90},
            {"deployment_id": "d3", "advisory_id": "AC", "package": pk_c, "opened_day": 0, "fix_by": 90},
        ],
    }
    out3, ns3 = run_case("shared_slot_packing", 0, 2, f3)
    assert len(out3) == 4 and ns3 == 2, (out3, ns3)

    # 4. Deployment running a yanked release (not in releases[pk]) upgrades to next unyanked release
    pk_h = ("heron", "libz")
    f4 = {
        "deployments": {
            "d1": {"criticality": 4, "windows": [0], "packages": {pk_h: p("heron", "2.0")}, "freezes": []},
        },
        "releases": {pk_h: [p("heron", "1.0"), p("heron", "1!0.1")]},  # 2.0 yanked!
        "advisories": {"AH": {"package": pk_h, "ranges": [(p("heron", "1.0"), p("heron", "1!0.1"))], "severity": 70, "likelihood": 50, "published_day": 0, "exploited_day": None}},
        "exposures": [{"deployment_id": "d1", "advisory_id": "AH", "package": pk_h, "opened_day": 0, "fix_by": 30}],
    }
    out4, ns4 = run_case("running_yanked_ver", 0, 1, f4)
    assert out4 == [{"deployment_id": "d1", "package": pk_h, "version": p("heron", "1!0.1")}], out4
    assert ns4 == 1

    # 5. Negative-net Rule 4 fallback on non-plain
    f5 = {
        "deployments": {
            "d1": {"criticality": 3, "windows": [0], "packages": {pk_w: p("wren", "1.0.0")}, "freezes": []},
        },
        "releases": {pk_w: [p("wren", "1.0.0"), p("wren", "1.1.0")]},
        "advisories": {
            "A1": {"package": pk_w, "ranges": [(p("wren", "1.0.0"), p("wren", "1.1.0"))], "severity": 10, "likelihood": 0, "published_day": 0, "exploited_day": None},
            "A2": {"package": pk_w, "ranges": [(p("wren", "1.1.0"), None)], "severity": 100, "likelihood": 1000, "published_day": 0, "exploited_day": 0},
        },
        "exposures": [{"deployment_id": "d1", "advisory_id": "A1", "package": pk_w, "opened_day": 0, "fix_by": 180}],
    }
    out5, ns5 = run_case("neg_net_rule4_wren", 0, 1, f5)
    assert out5 == [{"deployment_id": "d1", "package": pk_w, "version": p("wren", "1.1.0")}], out5
    assert ns5 == 1

    # 6. slots == 0
    out6, ns6 = run_case("slots_zero", 0, 0, f3)
    assert out6 == [] and ns6 == 0

    print("ALL STAGE 2 EDGE-CASE & RULE 3/4 TESTS PASSED!")


if __name__ == "__main__":
    test_all()
