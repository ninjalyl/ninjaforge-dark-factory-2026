"""Stage-3 dependency requirement checks and minimum closing-set solver.

Pure, deterministic, stdlib-only.
Types:
  Package = tuple[str, str]   # (ecosystem, name)
  key = opaque, hashable, totally-ordered version tuple from versions.parse
  Requires = {Package: {key: [(required_Package, lo_key|None, hi_key|None), ...]}}
"""
from __future__ import annotations

from bisect import bisect_right
import time


def _in_range(v, lo, hi) -> bool:
    return (lo is None or v >= lo) and (hi is None or v < hi)


def _in_any(v, ranges) -> bool:
    for lo, hi in ranges:
        if (lo is None or v >= lo) and (hi is None or v < hi):
            return True
    return False


def allowed(running: dict, requires: dict, upgrades: dict) -> bool:
    """Rule 3, third sentence, for ONE deployment.

    With `upgrades` applied together to `running`, every requirement of each upgraded
    package holds, and every requirement that any package the deployment then runs places
    on an upgraded package holds. Requirements not touching an upgraded package are not
    checked.
    """
    if not upgrades:
        return True
    after = dict(running)
    after.update(upgrades)
    moved = set(upgrades)
    for pk, v in after.items():
        reqs = requires.get(pk, {}).get(v)
        if not reqs:
            continue
        if pk in moved:
            for dep_pk, lo, hi in reqs:
                dv = after.get(dep_pk)
                if dv is None or not _in_range(dv, lo, hi):
                    return False
        else:
            for dep_pk, lo, hi in reqs:
                if dep_pk in moved:
                    dv = after[dep_pk]
                    if not _in_range(dv, lo, hi):
                        return False
    return True


def _slot_cost_one(pk: tuple[str, str], v, paid: set) -> int:
    if pk[0] == "plain":
        return 1
    return 0 if (pk, v) in paid else 1


def closing_set(
    running: dict,
    releases: dict,
    requires: dict,
    ranges: list,
    package: tuple[str, str],
    planned: dict,
    paid: set,
    slots_left: int,
    budget=None,
) -> dict | None:
    """Find the minimum-upgrade closing set S for `package` on one deployment.

    S is disjoint from `planned`, moves each upgraded package to a non-yanked released
    version strictly newer than `running[pk]`, satisfies `allowed(running, requires, planned|S)`,
    moves `package` outside every range in `ranges`, and has slot cost <= `slots_left`.

    Deterministic tie-break: fewest upgrades, then lowest slot cost, then oldest versions.
    Returns None when no such set exists.
    """
    if slots_left < 0 or package not in running or package in planned:
        return None

    eco = package[0]
    cur_pkg = running[package]
    pkg_rels = releases.get(package)
    if not pkg_rels:
        return None
    targets = [v for v in pkg_rels[bisect_right(pkg_rels, cur_pkg):] if not _in_any(v, ranges)]
    if not targets:
        return None

    # Base state after `planned` is already applied.
    base_after = dict(running)
    base_after.update(planned)
    planned_keys = set(planned)

    # Only packages in `running` of the SAME ecosystem can interact via requirements.
    eco_running = [pk for pk in running if pk[0] == eco]
    eco_set = set(eco_running)

    # Precompute strictly newer live releases for movable same-ecosystem packages.
    newer_all: dict[tuple[str, str], list] = {}
    for pk in eco_running:
        if pk in planned_keys:
            continue
        rels = releases.get(pk)
        if not rels:
            continue
        cur = running[pk]
        idx = bisect_right(rels, cur)
        if idx < len(rels):
            if pk == package:
                newer_all[pk] = targets
            else:
                newer_all[pk] = rels[idx:]

    if package not in newer_all:
        return None

    # Pre-filter candidate versions: a candidate (pk, v) can NEVER participate in a valid
    # solution if one of its requirements names a package not in running, or fails a fixed
    # planned package's version, or has no satisfiable version (current or newer live).
    cand_vers: dict[tuple[str, str], list] = {}
    for pk, vers in newer_all.items():
        pk_reqs = requires.get(pk, {})
        valid_vs = []
        for v in vers:
            reqs = pk_reqs.get(v)
            if not reqs:
                valid_vs.append(v)
                continue
            ok = True
            for dep_pk, lo, hi in reqs:
                if dep_pk not in eco_set:
                    ok = False
                    break
                if dep_pk in planned_keys:
                    if not _in_range(base_after[dep_pk], lo, hi):
                        ok = False
                        break
                else:
                    # Must hold at running[dep_pk] OR at some newer live release of dep_pk.
                    if not _in_range(running[dep_pk], lo, hi):
                        d_vers = newer_all.get(dep_pk)
                        if not d_vers or not any(_in_range(dv, lo, hi) for dv in d_vers):
                            ok = False
                            break
            if ok:
                valid_vs.append(v)
        if valid_vs:
            cand_vers[pk] = valid_vs

    if package not in cand_vers:
        return None

    # Prune to packages reachable via undirected requirement edges from `package` (plus any
    # planned packages whose requirements might touch a reachable package).
    # Build undirected adjacency among eco_running across current + candidate versions.
    adj: dict[tuple[str, str], set] = {pk: set() for pk in eco_running}
    for pk in eco_running:
        pk_reqs = requires.get(pk, {})
        vers_to_check = [base_after[pk]]
        if pk in cand_vers:
            vers_to_check.extend(cand_vers[pk])
        for v in vers_to_check:
            reqs = pk_reqs.get(v)
            if not reqs:
                continue
            for dep_pk, _, _ in reqs:
                if dep_pk in eco_set:
                    adj[pk].add(dep_pk)
                    adj[dep_pk].add(pk)

    reachable: set[tuple[str, str]] = {package}
    stack = [package]
    while stack:
        u = stack.pop()
        for w in adj[u]:
            if w not in reachable:
                reachable.add(w)
                stack.append(w)

    # Also include planned packages in eco_running so we always verify `planned ∪ S`.
    active_pkgs = sorted(reachable | (planned_keys & eco_set))

    # Precompute per-package incoming requirers in active_pkgs for fast broken-check?
    # Since |active_pkgs| <= 30, direct scan over active_pkgs is super fast (~30 dicts).

    # Quick single-upgrade fast path (|S| == 1): handles the vast majority of calls in O(|targets|).
    def _broken_list(after: dict, moved: set) -> list[tuple]:
        broken = []
        for pk in active_pkgs:
            v = after[pk]
            reqs = requires.get(pk, {}).get(v)
            if not reqs:
                continue
            if pk in moved:
                for dep_pk, lo, hi in reqs:
                    dv = after.get(dep_pk)
                    if dv is None or not _in_range(dv, lo, hi):
                        broken.append((pk, dep_pk, lo, hi))
            else:
                for dep_pk, lo, hi in reqs:
                    if dep_pk in moved:
                        dv = after[dep_pk]
                        if not _in_range(dv, lo, hi):
                            broken.append((pk, dep_pk, lo, hi))
        return broken

    best_s1 = None
    best_s1_key = None
    for v in cand_vers[package]:
        c = _slot_cost_one(package, v, paid)
        if c > slots_left:
            continue
        after1 = dict(base_after)
        after1[package] = v
        moved1 = planned_keys | {package}
        if not _broken_list(after1, moved1):
            k = (c, v)
            if best_s1_key is None or k < best_s1_key:
                best_s1_key = k
                best_s1 = {package: v}
                if c == 0:
                    break  # cand_vers[package] is ascending, so cost 0 + oldest v is optimal!
    if best_s1 is not None:
        return best_s1

    # Multi-upgrade exact search via Iterative Deepening on |S| = 2, 3, ..., max_size.
    movable_reachable = [pk for pk in reachable if pk in cand_vers]
    max_free = sum(
        1 for pk in movable_reachable
        if pk[0] != "plain" and any((pk, v) in paid for v in cand_vers[pk])
    )
    max_size = min(len(movable_reachable), slots_left + max_free)
    if max_size < 2:
        return None

    # Budget handling: None -> deterministic 25,000 nodes; int -> node cap; float -> seconds.
    if budget is None:
        max_nodes = 25000
        deadline = None
    elif isinstance(budget, float):
        max_nodes = 200000
        deadline = time.monotonic() + budget
    else:
        max_nodes = max(1, int(budget))
        deadline = None

    nodes = 0
    timed_out = False

    for size_limit in range(2, max_size + 1):
        best_sol: dict | None = None
        best_cost: int = slots_left + 1
        best_order_key = None
        # Memoize visited (frozenset(chosen.items())) at this size_limit
        seen: set[frozenset] = set()

        def _dfs(chosen: dict, after: dict, moved: set, cost_used: int) -> None:
            nonlocal nodes, timed_out, best_sol, best_cost, best_order_key
            if timed_out:
                return
            nodes += 1
            if nodes > max_nodes:
                timed_out = True
                return
            if deadline is not None and (nodes & 63) == 0 and time.monotonic() >= deadline:
                timed_out = True
                return

            # Prune by cost: if we already found a solution of this size with lower cost,
            # no need to explore states that already cost more.
            if cost_used > best_cost:
                return

            state_key = frozenset(chosen.items())
            if state_key in seen:
                return
            seen.add(state_key)

            broken = _broken_list(after, moved)
            if not broken:
                # Valid solution of size len(chosen) <= size_limit!
                # Since iterative deepening found no solution at size_limit - 1,
                # len(chosen) == size_limit.
                okey = (cost_used, chosen[package], tuple((pk, chosen[pk]) for pk in sorted(chosen)))
                if best_order_key is None or okey < best_order_key:
                    best_order_key = okey
                    best_cost = cost_used
                    best_sol = dict(chosen)
                return

            rem_upgrades = size_limit - len(chosen)
            if rem_upgrades <= 0:
                return

            # MRV (Minimum Remaining Values): evaluate repair options for every broken requirement.
            # If ANY broken requirement has 0 valid repairs, backtrack immediately!
            best_branch = None
            best_branch_len = 10**9

            for holder, dep_pk, lo, hi in broken:
                opts = []
                # Option A: upgrade dep_pk to a newer live release inside [lo, hi)
                if dep_pk not in moved and dep_pk in cand_vers:
                    for dv in cand_vers[dep_pk]:
                        if _in_range(dv, lo, hi):
                            dc = _slot_cost_one(dep_pk, dv, paid)
                            if cost_used + dc <= best_cost and cost_used + dc <= slots_left:
                                opts.append((dc, dep_pk, dv))
                # Option B: upgrade holder to a newer live release whose requirement on dep_pk
                # (if any) holds for after[dep_pk] (or can still be mended if dep_pk not moved).
                if holder not in moved and holder in cand_vers:
                    dep_fixed = dep_pk in moved
                    dep_cur_v = after.get(dep_pk)
                    h_reqs_map = requires.get(holder, {})
                    for hv in cand_vers[holder]:
                        hc = _slot_cost_one(holder, hv, paid)
                        if cost_used + hc > best_cost or cost_used + hc > slots_left:
                            continue
                        # Quick check: does hv still break on dep_pk when dep_pk is already fixed?
                        h_reqs = h_reqs_map.get(hv)
                        still_broken_fixed = False
                        if h_reqs:
                            for r_dep, r_lo, r_hi in h_reqs:
                                if r_dep in moved:
                                    if not _in_range(after[r_dep], r_lo, r_hi):
                                        still_broken_fixed = True
                                        break
                        if still_broken_fixed:
                            continue
                        # Also skip hv if dep_pk is NOT fixed and hv keeps an unsatisfied req on dep_pk
                        # that doesn't improve — wait: hv might loosen the range so dep_pk CAN be upgraded,
                        # so allow hv whenever it doesn't break any already-moved package!
                        # Skip if hv breaks the EXACT same (dep_pk, lo, hi) when dep_fixed is True (covered above).
                        if dep_fixed and dep_cur_v is not None and h_reqs:
                            # Already checked r_dep in moved above.
                            pass
                        opts.append((hc, holder, hv))

                n_opts = len(opts)
                if n_opts == 0:
                    return  # Dead end: this broken requirement is unrepairable!
                if n_opts < best_branch_len:
                    best_branch_len = n_opts
                    best_branch = opts
                    if n_opts == 1:
                        break  # Unit propagation!

            if not best_branch:
                return

            # Try lower slot cost and older versions first so best_cost tightens rapidly.
            best_branch.sort(key=lambda x: (x[0], x[1], x[2]))
            for dc, pk_pick, v_pick in best_branch:
                if cost_used + dc > best_cost or cost_used + dc > slots_left:
                    continue
                chosen[pk_pick] = v_pick
                old_v = after[pk_pick]
                after[pk_pick] = v_pick
                moved.add(pk_pick)
                _dfs(chosen, after, moved, cost_used + dc)
                moved.remove(pk_pick)
                after[pk_pick] = old_v
                del chosen[pk_pick]
                if timed_out:
                    return

        # Seed DFS with each target version of `package` (lowest cost first, then oldest version).
        root_opts = []
        for v in cand_vers[package]:
            c = _slot_cost_one(package, v, paid)
            if c <= slots_left:
                root_opts.append((c, v))
        root_opts.sort()

        for c0, v0 in root_opts:
            if timed_out or c0 > best_cost:
                break
            after0 = dict(base_after)
            after0[package] = v0
            moved0 = planned_keys | {package}
            _dfs({package: v0}, after0, moved0, c0)

        if best_sol is not None:
            return best_sol
        if timed_out:
            return None

    return None
