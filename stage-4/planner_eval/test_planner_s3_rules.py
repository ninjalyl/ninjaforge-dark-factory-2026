"""Strict Stage 3 Rule 3/4, multi-upgrade bundle, slot sharing, freeze, yank, immutability, determinism tests."""
from __future__ import annotations

import copy
import pathlib
import sys

REPO_STAGE3 = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_STAGE3))

import depsolve  # noqa: E402
import planner  # noqa: E402
import versions  # noqa: E402


def p(ver: str, eco: str = "wren"):
    return versions.parse(eco, ver)


def validate_plan_s3(day: int, slots: int, fleet: dict, upgrades: list[dict]) -> int:
    assert isinstance(upgrades, list)
    wd = day % 7
    deps = fleet["deployments"]
    releases = fleet["releases"]
    advs = fleet["advisories"]
    requires = fleet.get("requires", {})

    used = set()
    by_dep: dict[str, dict] = {}
    paid = set()
    nslots = 0
    for u in upgrades:
        assert set(u.keys()) == {"deployment_id", "package", "version"}
        did, pk, ver = u["deployment_id"], u["package"], u["version"]
        assert isinstance(did, str) and isinstance(pk, tuple) and len(pk) == 2
        assert pk[0] in versions.ECOSYSTEMS
        dep = deps[did]
        assert wd in dep["windows"], f"{did} not windowed"
        assert not any(f <= day <= u_d for f, u_d in dep.get("freezes", ())), f"{did} frozen"
        cur = dep["packages"][pk]
        assert ver in releases.get(pk, []), f"{pk} {ver} not live release"
        assert ver > cur, f"{pk} {ver} not > {cur}"
        assert (did, pk) not in used, f"dup ({did}, {pk})"
        used.add((did, pk))
        by_dep.setdefault(did, {})[pk] = ver
        if pk[0] == "plain":
            nslots += 1
        elif (pk, ver) not in paid:
            paid.add((pk, ver))
            nslots += 1

    assert nslots <= slots, f"used {nslots} > {slots} slots"
    # Rule 3 third sentence: allowed per deployment
    for did, ups_dep in by_dep.items():
        assert depsolve.allowed(deps[did]["packages"], requires, ups_dep), f"Rule 3 broken on {did}: {ups_dep}"

    # Stage 3 Rule 4: if nslots < slots, no closing_set may exist for any open exposure
    if nslots < slots:
        for exp in fleet["exposures"]:
            did, pk, aid = exp["deployment_id"], exp["package"], exp["advisory_id"]
            if (did, pk) in used:
                continue
            dep = deps[did]
            if wd not in dep["windows"] or any(f <= day <= u_d for f, u_d in dep.get("freezes", ())):
                continue
            adv = advs[aid]
            s = depsolve.closing_set(
                dep["packages"], releases, requires, adv["ranges"], pk,
                by_dep.get(did, {}), paid, slots - nslots
            )
            assert s is None, f"Rule 4 violated on {did}/{aid}: {nslots}/{slots} used, closing_set={s}"
    return nslots


def run_case(name: str, day: int, slots: int, fleet: dict) -> tuple[list[dict], int]:
    snap = copy.deepcopy(fleet)
    out1 = planner.make_plan(day, slots, fleet)
    assert fleet == snap, f"{name}: mutated fleet!"
    out2 = planner.make_plan(day, slots, fleet)
    assert out1 == out2, f"{name}: non-deterministic!"
    nslots = validate_plan_s3(day, slots, fleet, out1)
    return out1, nslots


def test_all() -> None:
    libz, api, worker = ("wren", "libz"), ("wren", "api"), ("wren", "worker")
    v10, v11, v20, v30 = p("1.0.0"), p("1.1.0"), p("2.0.0"), p("3.0.0")
    releases = {libz: [v10, v11, v20], api: [v10, v20], worker: [v10, v20, v30]}
    requires = {
        libz: {},
        api: {v10: [(libz, None, v11)], v20: [(libz, v11, None)]},
        worker: {v10: [(libz, None, v11)], v20: [(libz, v11, v20)], v30: [(libz, v20, None)]},
    }

    # 1. Spec example: 3 slots -> upgrades libz+api+worker; 2 slots -> cannot close!
    f_spec = {
        "deployments": {"d1": {"criticality": 5, "windows": [0], "packages": {libz: v10, api: v10, worker: v10}, "freezes": []}},
        "releases": releases,
        "requires": requires,
        "advisories": {"A1": {"package": libz, "ranges": [(None, v11)], "severity": 95, "likelihood": 900, "published_day": 0, "exploited_day": None}},
        "exposures": [{"deployment_id": "d1", "advisory_id": "A1", "package": libz, "opened_day": 0, "fix_by": 7}],
    }
    out3, ns3 = run_case("spec_3slots", 0, 3, f_spec)
    assert ns3 == 3 and len(out3) == 3, (out3, ns3)
    out2, ns2 = run_case("spec_2slots", 0, 2, f_spec)
    assert ns2 == 0 and out2 == [], (out2, ns2)

    # 2. Shared wave: 10 deployments of {libz, api, worker} + 1 low-sev plain exposure, slots=3:
    #    Planner MUST prioritize the 10-dep shared bundle (3 slots, closes 10 sev-95!) over the 1 plain sev-20!
    plain_p = ("plain", "libp")
    vp10, vp11 = p("1.0.0", "plain"), p("1.1.0", "plain")
    deps_wave = {
        f"d{i:02}": {"criticality": 4, "windows": [0], "packages": {libz: v10, api: v10, worker: v10}, "freezes": []}
        for i in range(10)
    }
    deps_wave["d99"] = {"criticality": 1, "windows": [0], "packages": {plain_p: vp10}, "freezes": []}
    f_wave = {
        "deployments": deps_wave,
        "releases": {**releases, plain_p: [vp10, vp11]},
        "requires": {**requires, plain_p: {}},
        "advisories": {
            "A1": {"package": libz, "ranges": [(None, v11)], "severity": 95, "likelihood": 900, "published_day": 0, "exploited_day": None},
            "AP": {"package": plain_p, "ranges": [(None, vp11)], "severity": 20, "likelihood": 10, "published_day": 0, "exploited_day": None},
        },
        "exposures": [
            *[{"deployment_id": f"d{i:02}", "advisory_id": "A1", "package": libz, "opened_day": 0, "fix_by": 7} for i in range(10)],
            {"deployment_id": "d99", "advisory_id": "AP", "package": plain_p, "opened_day": 0, "fix_by": 180},
        ],
    }
    out_w, ns_w = run_case("shared_wave_beats_plain", 0, 3, f_wave)
    assert ns_w == 3 and len(out_w) == 30, (len(out_w), ns_w)
    assert all(u["deployment_id"] != "d99" for u in out_w), out_w

    # 3. Single-upgrade requirement constraint: libz 2.0.0 blocked by api < 2.0.0, MUST pick libz 1.1.0!
    f_constr = {
        "deployments": {"d1": {"criticality": 3, "windows": [0], "packages": {libz: v10, api: v10}, "freezes": []}},
        "releases": {libz: [v10, v11, v20], api: [v10]},
        "requires": {libz: {}, api: {v10: [(libz, v10, v20)]}},
        "advisories": {"A1": {"package": libz, "ranges": [(None, v11)], "severity": 80, "likelihood": 100, "published_day": 0, "exploited_day": None}},
        "exposures": [{"deployment_id": "d1", "advisory_id": "A1", "package": libz, "opened_day": 0, "fix_by": 30}],
    }
    out_c, ns_c = run_case("single_upgrade_req_bound", 0, 1, f_constr)
    assert out_c == [{"deployment_id": "d1", "package": libz, "version": v11}] and ns_c == 1, out_c

    print("ALL STAGE 3 EDGE-CASE & RULE 3/4 TESTS PASSED!")


if __name__ == "__main__":
    test_all()
