"""Stage-3 dependency requirement checks and minimum closing-set solver.

Pure, deterministic, stdlib-only.
Types:
  Package = tuple[str, str]   # (ecosystem, name)
  key = opaque, hashable, totally-ordered version tuple from versions.parse
  Requires = {Package: {key: [(required_Package, lo_key|None, hi_key|None), ...]}}
"""
from __future__ import annotations

from bisect import bisect_left, bisect_right
import time


def _in_range(v, lo, hi) -> bool:
    return (lo is None or v >= lo) and (hi is None or v < hi)


def _in_any(v, ranges) -> bool:
    for lo, hi in ranges:
        if (lo is None or v >= lo) and (hi is None or v < hi):
            return True
    return False


def _has_in_range(sorted_vers: list, lo, hi) -> bool:
    """O(log N) check whether any version in ascending `sorted_vers` lies in [lo, hi)."""
    if not sorted_vers:
        return False
    if lo is None:
        return hi is None or sorted_vers[0] < hi
    i = bisect_left(sorted_vers, lo)
    if i >= len(sorted_vers):
        return False
    return hi is None or sorted_vers[i] < hi


def allowed(running: dict, requires: dict, upgrades: dict) -> bool:
    """Rule 3, third sentence, for ONE deployment.

    With `upgrades` applied together to `running`, every requirement of each upgraded
    package holds, and every requirement that any package the deployment then runs places
    on an upgraded package holds. Requirements not touching an upgraded package are not
    checked.
    """
    if not upgrades:
        return True
    req_get = requires.get
    up_get = upgrades.get
    run_get = running.get
    # Check upgraded packages first (fast failure on outgoing reqs).
    for pk, v in upgrades.items():
        rmap = req_get(pk)
        if not rmap:
            continue
        reqs = rmap.get(v)
        if not reqs:
            continue
        for dep_pk, lo, hi in reqs:
            dv = up_get(dep_pk)
            if dv is None:
                dv = run_get(dep_pk)
                if dv is None:
                    return False
            if not ((lo is None or dv >= lo) and (hi is None or dv < hi)):
                return False
    # Check non-upgraded running packages whose requirements target an upgraded package.
    for pk, v in running.items():
        if pk in upgrades:
            continue
        rmap = req_get(pk)
        if not rmap:
            continue
        reqs = rmap.get(v)
        if not reqs:
            continue
        for dep_pk, lo, hi in reqs:
            dv = up_get(dep_pk)
            if dv is not None:
                if not ((lo is None or dv >= lo) and (hi is None or dv < hi)):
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

    pkg_rels = releases.get(package)
    if not pkg_rels:
        return None
    cur_pkg = running[package]
    t_idx = bisect_right(pkg_rels, cur_pkg)
    if t_idx >= len(pkg_rels):
        return None
    targets = [v for v in pkg_rels[t_idx:] if not _in_any(v, ranges)]
    if not targets:
        return None

    eco = package[0]
    is_plain_pkg = eco == "plain"
    req_get = requires.get

    # Any target release requiring a package not installed on this deployment can never hold.
    rmap_pkg = req_get(package)
    if rmap_pkg:
        targets = [
            v for v in targets
            if all(dep_pk in running for dep_pk, _, _ in rmap_pkg.get(v, ()))
        ]
        if not targets:
            return None

    # Base state after `planned` is applied.
    base_after = dict(running)
    if planned:
        base_after.update(planned)
    planned_keys = set(planned)
    eco_running = [pk for pk in running if pk[0] == eco]

    # --- Fast path for |S| == 1 (before building graph/cand_vers for other packages!) ---
    # Check if `planned` itself has any broken requirement on non-package items only if planned non-empty.
    # Collect incoming requirements placed on `package` by other packages in `base_after`.
    in_bounds_pkg = []
    other_planned_broken = False
    for pk in eco_running:
        if pk == package:
            continue
        rmap = req_get(pk)
        if not rmap:
            continue
        reqs = rmap.get(base_after[pk])
        if not reqs:
            continue
        in_p = pk in planned_keys
        for dep_pk, lo, hi in reqs:
            if dep_pk == package:
                in_bounds_pkg.append((lo, hi))
            elif in_p or dep_pk in planned_keys:
                dv = base_after.get(dep_pk)
                if dv is None or not ((lo is None or dv >= lo) and (hi is None or dv < hi)):
                    other_planned_broken = True

    if not other_planned_broken:
        pkg_rmap = req_get(package)
        best_s1 = None
        best_s1_cost = slots_left + 1
        for v in targets:
            c = 1 if is_plain_pkg or (package, v) not in paid else 0
            if c >= best_s1_cost:
                continue  # targets is ascending: later v with >= cost cannot beat best_s1!
            # Check incoming requirements on `package`
            ok = True
            for lo, hi in in_bounds_pkg:
                if not ((lo is None or v >= lo) and (hi is None or v < hi)):
                    ok = False
                    break
            if not ok:
                continue
            # Check outgoing requirements of (package, v)
            if pkg_rmap:
                reqs = pkg_rmap.get(v)
                if reqs:
                    for dep_pk, lo, hi in reqs:
                        dv = base_after.get(dep_pk)
                        if dv is None or not ((lo is None or dv >= lo) and (hi is None or dv < hi)):
                            ok = False
                            break
            if ok:
                best_s1 = {package: v}
                best_s1_cost = c
                if c == 0:
                    return best_s1
        if best_s1 is not None:
            return best_s1

    # --- Multi-upgrade exact search (|S| >= 2) ---
    eco_set = set(eco_running)

    # Precompute strictly newer live releases for movable same-ecosystem packages.
    newer_all: dict[tuple[str, str], list] = {package: targets}
    for pk in eco_running:
        if pk == package or pk in planned_keys:
            continue
        rels = releases.get(pk)
        if not rels:
            continue
        idx = bisect_right(rels, running[pk])
        if idx < len(rels):
            newer_all[pk] = rels[idx:]

    # Build undirected adjacency to prune to packages reachable from `package`.
    adj: dict[tuple[str, str], set] = {pk: set() for pk in eco_running}
    for pk in eco_running:
        rmap = req_get(pk)
        if not rmap:
            continue
        v_cur = base_after[pk]
        reqs = rmap.get(v_cur)
        if reqs:
            for dep_pk, _, _ in reqs:
                if dep_pk in eco_set:
                    adj[pk].add(dep_pk)
                    adj[dep_pk].add(pk)
        nv = newer_all.get(pk)
        if nv:
            for v in nv:
                reqs = rmap.get(v)
                if reqs:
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

    if len(reachable) < 2:
        return None

    # Pre-filter candidate versions ONLY for packages in `reachable` using O(log N) range checks.
    cand_vers: dict[tuple[str, str], list] = {}
    for pk in reachable:
        vers = newer_all.get(pk)
        if not vers:
            continue
        rmap = req_get(pk)
        if not rmap:
            cand_vers[pk] = vers
            continue
        valid_vs = []
        for v in vers:
            reqs = rmap.get(v)
            if not reqs:
                valid_vs.append(v)
                continue
            ok = True
            for dep_pk, lo, hi in reqs:
                if dep_pk not in eco_set:
                    ok = False
                    break
                if dep_pk in planned_keys:
                    dv = base_after[dep_pk]
                    if not ((lo is None or dv >= lo) and (hi is None or dv < hi)):
                        ok = False
                        break
                else:
                    rv = running[dep_pk]
                    if not ((lo is None or rv >= lo) and (hi is None or rv < hi)):
                        d_vers = newer_all.get(dep_pk)
                        if not d_vers or not _has_in_range(d_vers, lo, hi):
                            ok = False
                            break
            if ok:
                valid_vs.append(v)
        if valid_vs:
            cand_vers[pk] = valid_vs

    if package not in cand_vers:
        return None

    active_pkgs = sorted(reachable | (planned_keys & eco_set))

    movable_reachable = [pk for pk in reachable if pk in cand_vers]
    max_free = sum(
        1 for pk in movable_reachable
        if pk[0] != "plain" and any((pk, v) in paid for v in cand_vers[pk])
    )
    max_size = min(len(movable_reachable), slots_left + max_free)
    if max_size < 2:
        return None

    if budget is None:
        max_nodes = 25000
        deadline = None
    elif isinstance(budget, float):
        max_nodes = 200000
        deadline = time.monotonic() + budget
    else:
        max_nodes = max(1, int(budget))
        deadline = None

    def _broken_list(after: dict, moved: set) -> list[tuple]:
        broken = []
        for pk in active_pkgs:
            rmap = req_get(pk)
            if not rmap:
                continue
            reqs = rmap.get(after[pk])
            if not reqs:
                continue
            if pk in moved:
                for dep_pk, lo, hi in reqs:
                    dv = after.get(dep_pk)
                    if dv is None or not ((lo is None or dv >= lo) and (hi is None or dv < hi)):
                        broken.append((pk, dep_pk, lo, hi))
            else:
                for dep_pk, lo, hi in reqs:
                    if dep_pk in moved:
                        dv = after[dep_pk]
                        if not ((lo is None or dv >= lo) and (hi is None or dv < hi)):
                            broken.append((pk, dep_pk, lo, hi))
        return broken

    nodes = 0
    timed_out = False

    root_opts = []
    for v in cand_vers[package]:
        c = 1 if is_plain_pkg or (package, v) not in paid else 0
        if c <= slots_left:
            root_opts.append((c, v))
    if not root_opts:
        return None
    root_opts.sort()

    for size_limit in range(2, max_size + 1):
        best_sol: dict | None = None
        best_cost: int = slots_left + 1
        best_order_key = None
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
            if cost_used > best_cost:
                return

            state_key = frozenset(chosen.items())
            if state_key in seen:
                return
            seen.add(state_key)

            broken = _broken_list(after, moved)
            if not broken:
                okey = (cost_used, chosen[package], tuple((pk, chosen[pk]) for pk in sorted(chosen)))
                if best_order_key is None or okey < best_order_key:
                    best_order_key = okey
                    best_cost = cost_used
                    best_sol = dict(chosen)
                return

            if len(chosen) >= size_limit:
                return

            best_branch = None
            best_branch_len = 10**9

            for holder, dep_pk, lo, hi in broken:
                opts = []
                if dep_pk not in moved:
                    d_cands = cand_vers.get(dep_pk)
                    if d_cands:
                        is_pl_d = dep_pk[0] == "plain"
                        # Binary search start index for lo
                        si = 0 if lo is None else bisect_left(d_cands, lo)
                        for idx_d in range(si, len(d_cands)):
                            dv = d_cands[idx_d]
                            if hi is not None and dv >= hi:
                                break
                            dc = 1 if is_pl_d or (dep_pk, dv) not in paid else 0
                            if cost_used + dc <= best_cost and cost_used + dc <= slots_left:
                                opts.append((dc, dep_pk, dv))
                if holder not in moved:
                    h_cands = cand_vers.get(holder)
                    if h_cands:
                        is_pl_h = holder[0] == "plain"
                        h_rmap = req_get(holder)
                        for hv in h_cands:
                            hc = 1 if is_pl_h or (holder, hv) not in paid else 0
                            if cost_used + hc > best_cost or cost_used + hc > slots_left:
                                continue
                            if h_rmap:
                                h_reqs = h_rmap.get(hv)
                                if h_reqs:
                                    bad = False
                                    for r_dep, r_lo, r_hi in h_reqs:
                                        if r_dep in moved:
                                            rv = after[r_dep]
                                            if not ((r_lo is None or rv >= r_lo) and (r_hi is None or rv < r_hi)):
                                                bad = True
                                                break
                                    if bad:
                                        continue
                            opts.append((hc, holder, hv))

                n_opts = len(opts)
                if n_opts == 0:
                    return
                if n_opts < best_branch_len:
                    best_branch_len = n_opts
                    best_branch = opts
                    if n_opts == 1:
                        break

            if not best_branch:
                return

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

        after0 = dict(base_after)
        moved0 = set(planned_keys)
        moved0.add(package)
        orig_pkg_v = base_after[package]
        for c0, v0 in root_opts:
            if timed_out or c0 > best_cost:
                break
            after0[package] = v0
            _dfs({package: v0}, after0, moved0, c0)
        after0[package] = orig_pkg_v

        if best_sol is not None:
            return best_sol
        if timed_out:
            return None

    return None
