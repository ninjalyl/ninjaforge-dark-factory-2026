"""The Stage 4 starting policy (Stage 3 with accepted exposures left off the list): §14 with ecosystems, shared slots, freezes, yanks and
requirements (rule 3, third sentence), with the "walk again" and fewest-upgrade-set steps.

make_plan(day, slots, fleet) -> [{"deployment_id", "package": (eco, name), "version": key}]
`fleet["releases"]` already excludes yanked releases. Pure and deterministic.
Requirement logic comes from depsolve.py (`allowed`, `closing_set`).
"""
from __future__ import annotations

from bisect import bisect_right

import depsolve

BIG = 10 ** 6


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
    requires = fleet.get("requires", {})
    wd = day % 7
    cands = []
    memo = {}
    for exp in fleet["exposures"]:
        if exp.get("accepted_until") is not None:
            continue  # accepted on the plan's day: left off the list
        did = exp["deployment_id"]
        dep = deps.get(did)
        if dep is None or wd not in dep["windows"] or frozen(dep, day):
            continue
        pk = exp["package"]
        cur = dep["packages"].get(pk)
        if cur is None:
            continue
        adv = advs[exp["advisory_id"]]
        ck = (pk, cur, exp["advisory_id"])
        closing = memo.get(ck)
        if closing is None:
            vers = releases.get(pk, [])
            closing = memo[ck] = [v for v in vers[bisect_right(vers, cur):]
                                  if not in_any(v, adv["ranges"])]
        if not closing:
            continue
        cands.append((-weight(dep["criticality"], adv, exp, day), did, exp["advisory_id"],
                      pk, closing, adv["ranges"]))
    cands.sort(key=lambda c: (c[0], c[1], c[2]))

    out = []
    planned = {}            # did -> {Package: key}
    paid = set()            # (Package, key) of non-plain upgrades in the plan
    state = {"nslots": 0}
    dep_ver = {}            # did -> number of upgrades added
    pk_ver = {}             # Package -> number of shared versions paid
    walk_fail = {}          # index -> (dep_ver, pk_ver, nslots) when it last failed
    set_fail = {}
    perm_fail = {}          # index -> dep_ver when no closing set exists at any slot count
    structural = set()

    def cost(pk, v):
        if pk[0] == "plain":
            return 1
        return 0 if (pk, v) in paid else 1

    def add(did, pk, v):
        c = cost(pk, v)
        planned.setdefault(did, {})[pk] = v
        if pk[0] != "plain" and (pk, v) not in paid:
            paid.add((pk, v))
            pk_ver[pk] = pk_ver.get(pk, 0) + 1
        state["nslots"] += c
        dep_ver[did] = dep_ver.get(did, 0) + 1
        out.append({"deployment_id": did, "package": pk, "version": v})

    def stamp(did, pk):
        # Anything that could turn a failure into a success: more upgrades on the deployment
        # or a newly paid shared version of the package. Fewer free slots only hurt.
        return (dep_ver.get(did, 0), pk_ver.get(pk, 0))

    def walk():
        added = False
        for i, (_, did, _aid, pk, closing, _r) in enumerate(cands):
            mine = planned.get(did, {})
            if pk in mine:
                continue
            st = stamp(did, pk)
            if walk_fail.get(i) == st:
                continue
            running = deps[did]["packages"]
            done = False
            for v in closing:
                if state["nslots"] + cost(pk, v) > slots:
                    continue
                trial = dict(mine)
                trial[pk] = v
                if depsolve.allowed(running, requires, trial):
                    add(did, pk, v)
                    added = True
                    done = True
                    break
            if not done:
                walk_fail[i] = stamp(did, pk)
        return added

    while True:
        if walk():
            continue
        found = False
        for i, (_, did, _aid, pk, _closing, ranges) in enumerate(cands):
            mine = planned.get(did, {})
            if pk in mine:
                continue
            dv = dep_ver.get(did, 0)
            if perm_fail.get(i) == dv:
                continue
            st = (dv, len(paid))
            if set_fail.get(i) == st:
                continue
            left = slots - state["nslots"]
            if left <= 0 and (pk[0] == "plain"
                              or not any((pk, v) in paid for v in cands[i][4])):
                # `pk` itself must move to a closing version; with no slot left that is only
                # possible onto an already paid shared version.
                set_fail[i] = st
                continue
            running = deps[did]["packages"]
            ck = (did, pk, tuple(ranges), dv)
            if ck in structural:
                perm_fail[i] = dv
                continue
            # Unsatisfiable whatever the slots (e.g. a missing required package): such a
            # failure only changes when this deployment's planned upgrades change.
            if depsolve.closing_set(running, releases, requires, ranges, pk, dict(mine),
                                    paid, BIG) is None:
                structural.add(ck)
                perm_fail[i] = dv
                continue
            s = depsolve.closing_set(running, releases, requires, ranges, pk,
                                     dict(mine), paid, slots - state["nslots"])
            if s:
                for p in sorted(s):
                    add(did, p, s[p])
                found = True
                break
            set_fail[i] = st
        if not found:
            break
    return out
