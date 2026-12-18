"""The Stage 2 starting policy (§14 with ecosystems, slot sharing, freezes and yanks).

make_plan(day, slots, fleet) -> [{"deployment_id", "package": (eco, name), "version": key}]
`fleet["releases"]` already excludes yanked releases. Pure and deterministic.
"""
from __future__ import annotations

from bisect import bisect_right


def in_any(v, ranges):
    for lo, hi in ranges:
        if (lo is None or v >= lo) and (hi is None or v < hi):
            return True
    return False


def frozen(dep, day):
    for f, u in dep.get("freezes", ()):
        if f <= day <= u:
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
        did = exp["deployment_id"]
        dep = deps.get(did)
        if dep is None or wd not in dep["windows"] or frozen(dep, day):
            continue
        pk = exp["package"]
        cur = dep["packages"].get(pk)
        if cur is None:
            continue
        adv = advs[exp["advisory_id"]]
        vers = releases.get(pk, [])
        closing = [v for v in vers[bisect_right(vers, cur):] if not in_any(v, adv["ranges"])]
        if not closing:
            continue
        cands.append((-weight(dep["criticality"], adv, exp, day), did, exp["advisory_id"],
                      pk, closing))
    cands.sort(key=lambda c: (c[0], c[1], c[2]))
    out = []
    used = set()
    shared = set()
    nslots = 0
    for _, did, _aid, pk, closing in cands:
        if (did, pk) in used:
            continue
        for v in closing:
            need = 1 if pk[0] == "plain" or (pk, v) not in shared else 0
            if nslots + need <= slots:
                used.add((did, pk))
                if pk[0] != "plain":
                    shared.add((pk, v))
                nslots += need
                out.append({"deployment_id": did, "package": pk, "version": v})
                break
    return out
