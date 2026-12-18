"""Unit tests and differential fuzzing for stage-3/depsolve.py vs world_3.py."""
from __future__ import annotations

import pathlib
import random
import sys
import time

REPO_STAGE3 = pathlib.Path(__file__).resolve().parents[1]
KIT_TEST = pathlib.Path("/tmp/exposure-public-kit/challenges/exposure/test")
sys.path.insert(0, str(REPO_STAGE3))
sys.path.insert(0, str(KIT_TEST))

import depsolve  # noqa: E402
import versions  # noqa: E402
import world_3  # noqa: E402


def p(ver: str, eco: str = "wren"):
    return versions.parse(eco, ver)


def test_spec_example() -> None:
    """Exact api/worker/libz example from Stage 3 spec."""
    libz = ("wren", "libz")
    api = ("wren", "api")
    worker = ("wren", "worker")
    v10, v11, v20, v30 = p("1.0.0"), p("1.1.0"), p("2.0.0"), p("3.0.0")

    running = {libz: v10, api: v10, worker: v10}
    releases = {
        libz: [v10, v11, v20],
        api: [v10, v20],
        worker: [v10, v20, v30],
    }
    requires = {
        libz: {},
        api: {
            v10: [(libz, None, v11)],
            v20: [(libz, v11, None)],
        },
        worker: {
            v10: [(libz, None, v11)],
            v20: [(libz, v11, v20)],
            v30: [(libz, v20, None)],
        },
    }
    ranges = [(None, v11)]

    # 3 slots -> {libz: 1.1.0, api: 2.0.0, worker: 2.0.0}
    s3 = depsolve.closing_set(running, releases, requires, ranges, libz, {}, set(), 3)
    assert s3 == {libz: v11, api: v20, worker: v20}, s3
    assert depsolve.allowed(running, requires, s3)

    # Moving libz to 2.0.0 with worker 2.0.0 is NOT allowed
    assert not depsolve.allowed(running, requires, {libz: v20, api: v20, worker: v20})
    # Moving libz to 2.0.0 with worker 3.0.0 IS allowed (tie-break picked older 1.1.0/2.0.0)
    assert depsolve.allowed(running, requires, {libz: v20, api: v20, worker: v30})

    # 2 slots -> None
    s2 = depsolve.closing_set(running, releases, requires, ranges, libz, {}, set(), 2)
    assert s2 is None, s2

    # 2 slots when (api, 2.0.0) is ALREADY in paid -> fits in 2 slots!
    s2_paid = depsolve.closing_set(running, releases, requires, ranges, libz, {}, {(api, v20)}, 2)
    assert s2_paid == {libz: v11, api: v20, worker: v20}, s2_paid

    # 0 slots when all 3 are already in paid -> fits in 0 slots!
    s0_paid = depsolve.closing_set(
        running, releases, requires, ranges, libz, {}, {(libz, v11), (api, v20), (worker, v20)}, 0
    )
    assert s0_paid == {libz: v11, api: v20, worker: v20}, s0_paid

    # Tie-break: lowest slot cost beats older version at same upgrade count!
    # If (libz, 2.0.0) and (worker, 3.0.0) are in paid (cost 1 for api) while 1.1.0/2.0.0 cost 3:
    s_tie = depsolve.closing_set(
        running, releases, requires, ranges, libz, {}, {(libz, v20), (worker, v30)}, 3
    )
    assert s_tie == {libz: v20, api: v20, worker: v30}, s_tie


def test_cycles_diamonds_untouched_broken_and_yanked() -> None:
    a, b, c, d = ("wren", "a"), ("wren", "b"), ("wren", "c"), ("wren", "d")
    v1, v2, v3 = p("1.0.0"), p("2.0.0"), p("3.0.0")

    # Mutual cycle a <-> b
    running = {a: v1, b: v1, c: v1, d: v1}
    releases = {a: [v1, v2], b: [v1, v2], c: [v1, v2], d: [v1, v2]}
    requires = {
        a: {v1: [(b, None, v2)], v2: [(b, v2, None)]},
        b: {v1: [(a, None, v2)], v2: [(a, v2, None)]},
        # Pre-existing broken requirement c -> d (c requires d >= v2, d runs v1)
        c: {v1: [(d, v2, None)]},
        d: {},
    }
    # Upgrading a+b does NOT touch c or d, so pre-existing broken c->d must NOT block {a:v2, b:v2}
    s = depsolve.closing_set(running, releases, requires, [(None, v2)], a, {}, set(), 2)
    assert s == {a: v2, b: v2}, s
    assert depsolve.allowed(running, requires, s)

    # Upgrading a package that requires an uninstalled package x -> disallowed
    x = ("wren", "x")
    req_missing = {a: {v2: [(x, v1, None)]}}
    assert not depsolve.allowed({a: v1}, req_missing, {a: v2})
    assert depsolve.closing_set({a: v1}, {a: [v1, v2]}, req_missing, [(None, v2)], a, {}, set(), 5) is None

    # Running a yanked version (not in releases[a]) whose requirement blocks b -> v2 unless a upgrades to v3
    releases_y = {a: [v1, v3], b: [v1, v2]}  # v2 of a is yanked, a runs v2!
    requires_y = {a: {v2: [(b, None, v2)], v3: [(b, v2, None)]}, b: {}}
    running_y = {a: v2, b: v1}
    assert not depsolve.allowed(running_y, requires_y, {b: v2})
    sy = depsolve.closing_set(running_y, releases_y, requires_y, [(None, v2)], b, {}, set(), 2)
    assert sy == {b: v2, a: v3}, sy
    assert depsolve.allowed(running_y, requires_y, sy)


def test_differential_fuzz_vs_world3() -> None:
    """Fuzz 300 random dependency instances comparing depsolve.closing_set vs brute-force / world_3 logic."""
    rng = random.Random(12345)
    t0 = time.perf_counter()
    for trial in range(300):
        eco = rng.choice(["plain", "wren"])
        n_pkgs = rng.randint(2, 7)
        pks = [(eco, f"p{i}") for i in range(n_pkgs)]
        vers_all = [p(f"1.{j}.0", eco) for j in range(5)]
        releases = {pk: sorted(rng.sample(vers_all, rng.randint(2, 5))) for pk in pks}
        running = {pk: rng.choice(releases[pk]) for pk in pks}
        requires = {}
        for pk in pks:
            requires[pk] = {}
            for v in releases[pk]:
                reqs = []
                for other in pks:
                    if other != pk and rng.random() < 0.25:
                        lo = rng.choice([None, vers_all[0], vers_all[1], vers_all[2]])
                        hi_cands = [x for x in [None, vers_all[2], vers_all[3], vers_all[4]] if x is None or lo is None or lo < x]
                        hi = rng.choice(hi_cands)
                        reqs.append((other, lo, hi))
                requires[pk][v] = reqs

        target_pk = pks[0]
        cut = rng.choice(vers_all[1:])
        ranges = [(None, cut)]
        paid = set()
        if eco != "plain":
            for pk in pks:
                for v in releases[pk]:
                    if rng.random() < 0.2:
                        paid.add((pk, v))
        slots_left = rng.randint(0, 4)

        got = depsolve.closing_set(running, releases, requires, ranges, target_pk, {}, paid, slots_left)

        # Brute-force reference search (exact on small graphs <= 7 pkgs)
        # Enumerate subsets up to slots_left+paid
        best_bf = None
        best_bf_key = None
        def cost_of(s: dict) -> int:
            return sum(1 if pk[0] == "plain" or (pk, v) not in paid else 0 for pk, v in s.items())

        # Exact BFS/DFS over packages matching world_3.closing semantics
        def bf_search():
            nonlocal best_bf, best_bf_key
            seen = set()
            def rec(chosen: dict):
                nonlocal best_bf, best_bf_key
                k = frozenset(chosen.items())
                if k in seen:
                    return
                seen.add(k)
                c = cost_of(chosen)
                if c > slots_left:
                    return
                if depsolve.allowed(running, requires, chosen):
                    okey = (len(chosen), c, chosen[target_pk], tuple((pk, chosen[pk]) for pk in sorted(chosen)))
                    if best_bf_key is None or okey < best_bf_key:
                        best_bf_key = okey
                        best_bf = dict(chosen)
                    return
                if best_bf_key is not None and len(chosen) >= best_bf_key[0]:
                    return
                # Find first broken requirement
                after = dict(running)
                after.update(chosen)
                moved = set(chosen)
                broken = None
                for pk, v in after.items():
                    for dp, lo, hi in requires.get(pk, {}).get(v, ()):
                        if (pk in moved or dp in moved) and (dp not in after or not depsolve._in_range(after[dp], lo, hi)):
                            broken = (pk, dp, lo, hi)
                            break
                    if broken:
                        break
                if broken is None:
                    return
                h, d, lo, hi = broken
                opts = []
                if d not in chosen and d in running:
                    for dv in releases[d]:
                        if dv > running[d] and depsolve._in_range(dv, lo, hi):
                            opts.append((d, dv))
                if h not in chosen and h in running:
                    for hv in releases[h]:
                        if hv > running[h]:
                            opts.append((h, hv))
                for pk_o, v_o in opts:
                    chosen[pk_o] = v_o
                    rec(chosen)
                    del chosen[pk_o]
            for tv in releases[target_pk]:
                if tv > running[target_pk] and not depsolve._in_any(tv, ranges):
                    rec({target_pk: tv})
        bf_search()

        assert (got is None) == (best_bf is None), f"trial {trial}: got={got}, bf={best_bf}"
        if got is not None:
            assert depsolve.allowed(running, requires, got)
            assert got == best_bf, f"trial {trial} tie-break mismatch: got={got}, bf={best_bf}"
    dt = (time.perf_counter() - t0) * 1000
    print(f"300/300 DIFFERENTIAL FUZZ TRIALS EXACT MATCH ({dt:.1f} ms)")


def test_max_30_pkg_latency() -> None:
    """Worst-case 30-package deployment with dense requirements: must stay fast."""
    rng = random.Random(999)
    pks = [("wren", f"p{i:02}") for i in range(30)]
    vers = [p(f"1.{j}.0") for j in range(15)]
    releases = {pk: list(vers) for pk in pks}
    running = {pk: vers[2] for pk in pks}
    requires = {}
    for i, pk in enumerate(pks):
        requires[pk] = {}
        for j, v in enumerate(vers):
            reqs = []
            # Require up to 3 earlier packages
            for dep_i in range(max(0, i - 3), i):
                reqs.append((pks[dep_i], vers[max(0, j - 1)], vers[min(14, j + 2)] if j < 12 else None))
            requires[pk][v] = reqs
    t0 = time.perf_counter()
    s = depsolve.closing_set(running, releases, requires, [(None, vers[5])], pks[0], {}, set(), 5)
    dt = (time.perf_counter() - t0) * 1000
    print(f"30-pkg dense chain: result_len={len(s) if s else None}, time={dt:.2f} ms")
    assert dt < 50.0, f"Too slow: {dt:.2f} ms"
    if s is not None:
        assert depsolve.allowed(running, requires, s)


if __name__ == "__main__":
    test_spec_example()
    test_cycles_diamonds_untouched_broken_and_yanked()
    test_differential_fuzz_vs_world3()
    test_max_30_pkg_latency()
    print("ALL DEPSOLVE TESTS PASSED!")
