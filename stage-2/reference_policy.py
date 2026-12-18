"""The §14 starting policy, exactly as specified. Pure, deterministic, stdlib-only.

make_plan(day, slots, fleet) -> [{"deployment_id", "package", "version": (M, m, p)}, ...]
"""
from __future__ import annotations

from bisect import bisect_right


def in_range(v, rng):
    lo, hi = rng
    return (lo is None or v >= lo) and (hi is None or v < hi)


def in_any(v, ranges):
    for r in ranges:
        if in_range(v, r):
            return True
    return False


def weight(crit, adv, exp, day):
    w = crit * adv["severity"]
    ex = adv["exploited_day"]
    if ex is not None and ex <= day:
        w *= 10
    if day > exp["fix_by"]:
        w *= 5
    return w


def make_plan(day: int, slots: int, fleet: dict) -> list:
    deps = fleet["deployments"]
    releases = fleet["releases"]
    advs = fleet["advisories"]
    wd = day % 7
    cands = []
    for exp in fleet["exposures"]:
        dep = deps.get(exp["deployment_id"])
        if dep is None or wd not in dep["windows"]:
            continue
        pkg = exp["package"]
        cur = dep["packages"].get(pkg)
        if cur is None:
            continue
        adv = advs[exp["advisory_id"]]
        vers = releases.get(pkg, [])
        target = None
        for v in vers[bisect_right(vers, cur):]:
            if not in_any(v, adv["ranges"]):
                target = v
                break
        if target is None:
            continue
        cands.append((-weight(dep["criticality"], adv, exp, day),
                      exp["deployment_id"], exp["advisory_id"], pkg, target))
    cands.sort()
    out = []
    used = set()
    for _, dep_id, _adv, pkg, target in cands:
        if len(out) >= slots:
            break
        if (dep_id, pkg) in used:
            continue
        used.add((dep_id, pkg))
        out.append({"deployment_id": dep_id, "package": pkg, "version": target})
    return out
