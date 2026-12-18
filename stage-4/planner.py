"""Stage-4 patch planner minimizing cumulative quarter risk loss (§11).

Pure, deterministic, stdlib-only. Satisfies Stage 4 §1 rules 3 and 4 with
dependency requirement solving (depsolve.py), cross-deployment shared-slot
multi-upgrade bundling, ecosystem version ordering, scheduled freeze lookahead,
yanked-release exclusion, accepted-risk deferral & Rule 4 exemption,
O(1) Bayesian risk with late-exploit posterior, and rolling-horizon dual pricing.
"""
from __future__ import annotations

from bisect import bisect_left, bisect_right
import heapq
import math

import depsolve

_R = math.exp(-0.1)
_ONE_MINUS_R = 1.0 - _R
_INV_1MR = 1.0 / _ONE_MINUS_R
_R_POW = tuple(_R ** k for k in range(128))
_BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))
_LATE_FLAG_SHARE = 0.35
_FAIL_PROB = 0.20

_HORIZON_STD = 14
_HORIZON_LARGE = 8
_TOTAL_H = 50


def _rpow(k: int) -> float:
    if k <= 0:
        return 1.0
    if k < 128:
        return _R_POW[k]
    return _R ** k


def _fix_by(opened_day: int, severity: int) -> int:
    for floor, days in _BANDS:
        if severity >= floor:
            return opened_day + days
    return opened_day + 180


def _is_frozen(freezes, d: int) -> bool:
    for f, u in freezes:
        if f <= d <= u:
            return True
    return False


def _in_range(v, lo, hi) -> bool:
    return (lo is None or v >= lo) and (hi is None or v < hi)


def _expected_loss_interval(
    crit: int,
    severity: int,
    exploited: bool,
    p_already: float,
    p_future: float,
    fix_by_offset: int,
    start_k: int,
    end_k: int,
) -> float:
    """Expected loss over relative days k in [start_k, end_k] inclusive in O(1)."""
    base = crit * severity
    if base == 0 or end_k < start_k:
        return 0.0
    on_end = end_k if end_k < fix_by_offset else fix_by_offset
    ov_start = start_k if start_k > fix_by_offset + 1 else fix_by_offset + 1
    if exploited:
        on_days = on_end - start_k + 1 if on_end >= start_k else 0
        ov_days = end_k - ov_start + 1 if end_k >= ov_start else 0
        return float(base * 10 * (on_days + 5 * ov_days))
    if p_already <= 0.0 and p_future <= 0.0:
        on_days = on_end - start_k + 1 if on_end >= start_k else 0
        ov_days = end_k - ov_start + 1 if end_k >= ov_start else 0
        return float(base * (on_days + 5 * ov_days))

    nine_pf = 9.0 * p_future
    one_plus_9p = 1.0 + 9.0 * (p_already + p_future)
    total = 0.0
    if on_end >= start_k:
        l1 = on_end - start_k + 1
        r1 = _R_POW[start_k] if start_k < 128 else _R ** start_k
        r2 = _R_POW[on_end + 1] if on_end + 1 < 128 else _R ** (on_end + 1)
        total += l1 * one_plus_9p - nine_pf * (r1 - r2) * _INV_1MR
    if end_k >= ov_start:
        l2 = end_k - ov_start + 1
        r1 = _R_POW[ov_start] if ov_start < 128 else _R ** ov_start
        r2 = _R_POW[end_k + 1] if end_k + 1 < 128 else _R ** (end_k + 1)
        total += 5.0 * (l2 * one_plus_9p - nine_pf * (r1 - r2) * _INV_1MR)
    return base * total


def _adv_post_p(adv: dict, day: int) -> tuple[bool, float, float]:
    """Return (exploited_told, p_already_unflagged, p_future) accounting for late flags."""
    ex = adv["exploited_day"]
    if ex is not None and ex <= day:
        return True, 1.0, 0.0
    p = adv["likelihood"] / 1000.0
    if p <= 0.0:
        return False, 0.0, 0.0
    age = day - adv["published_day"]
    if age < 0:
        age = 0
    surv = _rpow(age)
    p_fut_num = p * surv
    p_hid_num = 0.0
    if age >= 1:
        j_start = age - 6 if age > 7 else 1
        coeff = p * _ONE_MINUS_R * (_LATE_FLAG_SHARE / 7.0)
        for j in range(j_start, age + 1):
            p_hid_num += _rpow(j - 1) * (7 - (age - j))
        p_hid_num *= coeff
    denom = (1.0 - p) + p_fut_num + p_hid_num
    if denom <= 0.0:
        return False, 0.0, 0.0
    return False, p_hid_num / denom, p_fut_num / denom


def make_plan(day: int, slots: int, fleet: dict) -> list[dict]:
    """Return upgrades [{"deployment_id": str, "package": (eco, name), "version": key}, ...]."""
    if slots <= 0:
        return []

    deps = fleet["deployments"]
    releases = fleet["releases"]
    advs = fleet["advisories"]
    exposures = fleet["exposures"]
    requires = fleet.get("requires", {})
    wd = day % 7
    end_k = _TOTAL_H - 1

    # 1. Inspect all deployments: window masks, freezes, eligibility today, next_gap, next_gap2.
    eligible_today: dict[str, tuple[int, int, dict]] = {}  # did -> (crit, next_gap, pkgs)
    dep_next_gap2: dict[str, int] = {}
    dep_wmask: dict[str, int] = {}
    dep_freezes: dict[str, list | tuple] = {}
    pkg_install_count: dict[tuple[str, str], int] = {}
    pkg_eligible_deps: dict[tuple[str, str], list[str]] = {}

    for dep_id, dep in deps.items():
        pkgs = dep["packages"]
        for pk in pkgs:
            pkg_install_count[pk] = pkg_install_count.get(pk, 0) + 1
        wmask = 0
        for w in dep["windows"]:
            wmask |= (1 << w)
        dep_wmask[dep_id] = wmask
        freezes = dep.get("freezes", ())
        active_f = [(f, u) for f, u in freezes if u >= day] if freezes else ()
        dep_freezes[dep_id] = active_f

        if not ((wmask >> wd) & 1):
            continue
        if active_f and _is_frozen(active_f, day):
            continue
        next_gap = 28
        next_gap2 = 35
        found_first = False
        for t in range(1, 29):
            if ((wmask >> ((wd + t) % 7)) & 1) and (not active_f or not _is_frozen(active_f, day + t)):
                if not found_first:
                    next_gap = t
                    found_first = True
                else:
                    next_gap2 = t
                    break
        if found_first and next_gap2 == 35:
            next_gap2 = next_gap + 7
        eligible_today[dep_id] = (dep["criticality"], next_gap, pkgs)
        dep_next_gap2[dep_id] = next_gap2
        for pk in pkgs:
            pkg_eligible_deps.setdefault(pk, []).append(dep_id)

    if not eligible_today:
        return []

    # 2. Precompute per-deployment incoming requirement bounds AND undirected requirement graph
    #    (used for O(1) 1-upgrade checks and component-scoped closing_set memoization).
    dep_in_reqs: dict[str, dict[tuple[str, str], list[tuple]]] = {}
    pkg_static_adj: dict[tuple[str, str], set] = {}
    if requires:
        for pk, rmap in requires.items():
            for reqs in rmap.values():
                if not reqs:
                    continue
                s_pk = pkg_static_adj.setdefault(pk, set())
                for r_pk, _, _ in reqs:
                    s_pk.add(r_pk)
                    pkg_static_adj.setdefault(r_pk, set()).add(pk)

        for dep_id, (_, _, pkgs) in eligible_today.items():
            in_map: dict[tuple[str, str], list[tuple]] = {}
            for holder_pk, hv in pkgs.items():
                rmap = requires.get(holder_pk)
                if not rmap:
                    continue
                reqs = rmap.get(hv)
                if not reqs:
                    continue
                for r_pk, r_lo, r_hi in reqs:
                    if r_pk in pkgs:
                        in_map.setdefault(r_pk, []).append((r_lo, r_hi))
            if in_map:
                dep_in_reqs[dep_id] = in_map

    def _allowed_single(dep_id: str, pk: tuple[str, str], v) -> bool:
        if not requires:
            return True
        in_map = dep_in_reqs.get(dep_id)
        if in_map is not None:
            bounds = in_map.get(pk)
            if bounds:
                for lo, hi in bounds:
                    if not ((lo is None or v >= lo) and (hi is None or v < hi)):
                        return False
        rmap = requires.get(pk)
        if rmap:
            reqs = rmap.get(v)
            if reqs:
                running = eligible_today[dep_id][2]
                for d_pk, lo, hi in reqs:
                    dv = running.get(d_pk)
                    if dv is None or not ((lo is None or dv >= lo) and (hi is None or dv < hi)):
                        return False
        return True

    def _component_key(running: dict, pk: tuple[str, str]) -> tuple:
        """Minimal connected component of `pk` in `running` under static requirement edges."""
        if pk not in pkg_static_adj:
            return ((pk, running[pk]),)
        seen = {pk}
        stack = [pk]
        while stack:
            u = stack.pop()
            for w in pkg_static_adj.get(u, ()):
                if w not in seen and w in running:
                    seen.add(w)
                    stack.append(w)
        return tuple((p, running[p]) for p in sorted(seen))

    # 3. Precompute per-advisory posterior exploit params and per-package release masks.
    adv_params: dict[str, tuple[int, bool, float, float]] = {}
    advs_by_pkg: dict[tuple[str, str], list[tuple[str, dict]]] = {}
    for aid, adv in advs.items():
        exploited, p_already, p_future = _adv_post_p(adv, day)
        adv_params[aid] = (adv["severity"], exploited, p_already, p_future)
        advs_by_pkg.setdefault(adv["package"], []).append((aid, adv))

    max_rel = max((len(vs) for vs in releases.values()), default=0)
    harm = [0.0] * (max_rel + 2)
    acc = 0.0
    for i in range(1, max_rel + 2):
        acc += 1.0 / i
        harm[i] = acc

    def _fut_risk(idx: int, n: int) -> float:
        if n <= 2:
            return 0.30
        if idx >= n - 1:
            return 0.45
        if idx < 0:
            return 0.0
        a_max = min(idx, n - 3)
        p70 = ((n - 1 - idx) / (n - 2)) * (harm[n - 1] - harm[n - 2 - a_max])
        p30 = min(idx + 1, n - 2) / (n - 2)
        return 0.70 * p70 + 0.45 * p30

    pkg_adv_list: dict[tuple[str, str], list[tuple[str, int, bool, float, float]]] = {}
    pkg_adv_bit: dict[tuple[str, str], dict[str, int]] = {}
    pkg_ver_masks: dict[tuple[str, str], list[int]] = {}
    pkg_ver_idx: dict[tuple[str, str], dict] = {}
    pkg_safe_latest: dict[tuple[str, str], int] = {}

    for pk, vers in releases.items():
        n = len(vers)
        if n == 0:
            continue
        pkg_ver_idx[pk] = {v: i for i, v in enumerate(vers)}
        alist_raw = advs_by_pkg.get(pk, ())
        alist = []
        masks = [0] * n
        abit: dict[str, int] = {}
        for b, (aid, adv) in enumerate(alist_raw):
            abit[aid] = b
            sev, exploited, p_already, p_future = adv_params[aid]
            alist.append((aid, sev, exploited, p_already, p_future))
            bit = 1 << b
            for lo, hi in adv["ranges"]:
                lo_i = 0 if lo is None else bisect_left(vers, lo)
                hi_i = n if hi is None else bisect_left(vers, hi)
                for idx in range(lo_i, hi_i):
                    masks[idx] |= bit
        pkg_adv_list[pk] = alist
        pkg_adv_bit[pk] = abit
        pkg_ver_masks[pk] = masks
        safe_idx = -1
        for idx in range(n - 1, -1, -1):
            if masks[idx] == 0:
                safe_idx = idx
                break
        if safe_idx >= 0:
            pkg_safe_latest[pk] = safe_idx

    total_installs = max(1, sum(pkg_install_count.values()))
    adv_rate = len(advs) / max(1, day + 1)
    mean_sev = (sum(a["severity"] for a in advs.values()) / len(advs)) if advs else 60.0
    pkg_pop: dict[tuple[str, str], float] = {}
    for pk, vers in releases.items():
        inst = pkg_install_count.get(pk, 0)
        n_adv = len(pkg_adv_list.get(pk, ()))
        pkg_pop[pk] = (inst / total_installs) + 0.002 * n_adv + 0.001 * len(vers)

    # 4. Group ALL open exposures across the fleet by (dep_id, pk).
    all_open_by_pair: dict[tuple[str, tuple[str, str]], list[dict]] = {}
    today_open_pairs: list[tuple[str, tuple[str, str]]] = []
    other_plain_pairs: list[tuple[str, tuple[str, str]]] = []
    nonplain_open_deps_by_pkg: dict[tuple[str, str], set[str]] = {}

    for exp in exposures:
        if exp["advisory_id"] not in advs:
            continue
        dep_id = exp["deployment_id"]
        pk = exp["package"]
        pair = (dep_id, pk)
        if pair not in all_open_by_pair:
            all_open_by_pair[pair] = [exp]
            if dep_id in eligible_today:
                today_open_pairs.append(pair)
            elif pk[0] == "plain":
                other_plain_pairs.append(pair)
            if pk[0] != "plain" and exp.get("accepted_until") is None:
                nonplain_open_deps_by_pkg.setdefault(pk, set()).add(dep_id)
        else:
            all_open_by_pair[pair].append(exp)
            if pk[0] != "plain" and exp.get("accepted_until") is None:
                nonplain_open_deps_by_pkg.setdefault(pk, set()).add(dep_id)

    mask_days_cache: dict[tuple[int, int], list[int]] = {}

    def _allowed_days(dep_id: str, horizon: int) -> list[int]:
        wmask = dep_wmask[dep_id]
        freezes = dep_freezes[dep_id]
        if not freezes:
            key = (wmask, horizon)
            res = mask_days_cache.get(key)
            if res is None:
                res = [t for t in range(horizon) if (wmask >> ((wd + t) % 7)) & 1]
                mask_days_cache[key] = res
            return res
        return [
            t for t in range(horizon)
            if ((wmask >> ((wd + t) % 7)) & 1) and not _is_frozen(freezes, day + t)
        ]

    eli_cache: dict[tuple, float] = {}
    eli_get = eli_cache.get
    specs_st_cache: dict[tuple, float] = {}
    specs_st_get = specs_st_cache.get

    def _unit_eli(
        sev: int, exploited: bool, p_already: float, p_future: float, fb_off: int, t_start: int
    ) -> float:
        if t_start > end_k:
            return 0.0
        key = (sev, exploited, p_already, p_future, fb_off, t_start)
        val = eli_get(key)
        if val is None:
            val = _expected_loss_interval(1, sev, exploited, p_already, p_future, fb_off, t_start, end_k)
            eli_cache[key] = val
        return val

    pair_specs_cache: dict[tuple[str, tuple[str, str]], tuple] = {}

    def _get_pair_specs(dep_id: str, pk: tuple[str, str]):
        pair = (dep_id, pk)
        res = pair_specs_cache.get(pair)
        if res is not None:
            return res
        exps = all_open_by_pair.get(pair)
        if not exps:
            return None
        dep = deps.get(dep_id)
        if dep is None:
            return None
        cur = dep["packages"].get(pk)
        if cur is None:
            return None
        vers = releases.get(pk)
        if not vers or bisect_right(vers, cur) >= len(vers):
            return None
        abit = pkg_adv_bit.get(pk)
        if not abit:
            return None
        crit = dep["criticality"]
        open_mask = 0
        owed_mask = 0
        open_specs: dict[int, tuple[int, bool, float, float, int, int]] = {}
        open_s0: dict[int, float] = {}
        open_s0_total = 0.0
        min_acc_off = end_k + 1
        for exp in exps:
            aid = exp["advisory_id"]
            b = abit.get(aid)
            if b is None:
                continue
            bit = 1 << b
            open_mask |= bit
            acc_u = exp.get("accepted_until")
            if acc_u is None:
                owed_mask |= bit
                acc_off = 0
            else:
                acc_off = acc_u - day + 1
                if acc_off < 0:
                    acc_off = 0
            if acc_off < min_acc_off:
                min_acc_off = acc_off
            sev, exploited, p_already, p_future = adv_params[aid]
            fb_off = exp["fix_by"] - day
            open_specs[b] = (sev, exploited, p_already, p_future, fb_off, acc_off)
            if acc_off > end_k:
                uv = 0.0
            else:
                ekey = (sev, exploited, p_already, p_future, fb_off, acc_off)
                uv = eli_get(ekey)
                if uv is None:
                    uv = _expected_loss_interval(1, sev, exploited, p_already, p_future, fb_off, acc_off, end_k)
                    eli_cache[ekey] = uv
            v0 = crit * uv
            open_s0[b] = v0
            open_s0_total += v0
        if open_mask == 0:
            return None
        res = (open_mask, owed_mask, open_specs, open_s0, open_s0_total, tuple(open_specs.values()), min_acc_off)
        pair_specs_cache[pair] = res
        return res

    def _eval_pair_target(dep_id: str, pk: tuple[str, str], v_mask: int):
        info = _get_pair_specs(dep_id, pk)
        if info is None:
            if v_mask == 0:
                return False, 0.0, (), ()
            crit = deps[dep_id]["criticality"]
            alist = pkg_adv_list.get(pk, ())
            penalty = 0.0
            o_specs = []
            om = v_mask
            while om:
                lsb = om & -om
                b = lsb.bit_length() - 1
                _, sev, exploited, p_already, p_future = alist[b]
                fb_off = _fix_by(day, sev) - day
                penalty += crit * _unit_eli(sev, exploited, p_already, p_future, fb_off, 0)
                o_specs.append((sev, exploited, p_already, p_future, fb_off, 0))
                om ^= lsb
            return False, -penalty, (), o_specs

        if v_mask == 0:
            return (info[1] != 0), info[4], info[5], ()

        open_mask, owed_mask, open_specs, open_s0, _, _, _ = info
        closed_mask = open_mask & ~v_mask
        closes_owed = (owed_mask & ~v_mask) != 0
        gain = 0.0
        c_specs = []
        cm = closed_mask
        while cm:
            lsb = cm & -cm
            b = lsb.bit_length() - 1
            gain += open_s0[b]
            c_specs.append(open_specs[b])
            cm ^= lsb
        opened_mask = v_mask & ~open_mask
        penalty = 0.0
        o_specs = []
        if opened_mask:
            crit = deps[dep_id]["criticality"]
            alist = pkg_adv_list[pk]
            om = opened_mask
            while om:
                lsb = om & -om
                b = lsb.bit_length() - 1
                _, sev, exploited, p_already, p_future = alist[b]
                fb_off = _fix_by(day, sev) - day
                penalty += crit * _unit_eli(sev, exploited, p_already, p_future, fb_off, 0)
                o_specs.append((sev, exploited, p_already, p_future, fb_off, 0))
                om ^= lsb
        return closes_owed, gain - penalty, c_specs, o_specs

    def _compute_st(t: int, s0: float, crit: int, c_specs, o_specs) -> float:
        if t == 0:
            return s0
        if not o_specs and type(c_specs) is tuple:
            skey = (c_specs, t)
            uv = specs_st_get(skey)
            if uv is None:
                uv = 0.0
                for sev, exploited, p_already, p_future, fb_off, acc_off in c_specs:
                    ts = t if t >= acc_off else acc_off
                    if ts > end_k:
                        continue
                    ekey = (sev, exploited, p_already, p_future, fb_off, ts)
                    ev = eli_get(ekey)
                    if ev is None:
                        ev = _expected_loss_interval(1, sev, exploited, p_already, p_future, fb_off, ts, end_k)
                        eli_cache[ekey] = ev
                    uv += ev
                specs_st_cache[skey] = uv
            return crit * uv
        st = 0.0
        for sev, exploited, p_already, p_future, fb_off, acc_off in c_specs:
            ts = t if t >= acc_off else acc_off
            st += _unit_eli(sev, exploited, p_already, p_future, fb_off, ts)
        if o_specs:
            for sev, exploited, p_already, p_future, fb_off, acc_off in o_specs:
                ts = t if t >= acc_off else acc_off
                st -= _unit_eli(sev, exploited, p_already, p_future, fb_off, ts)
        return crit * st

    def _bump_solution(running: dict, sol: dict) -> dict:
        """Greedily bump each package in multi-upgrade `sol` to its newest safe compatible version."""
        bumped = dict(sol)
        for spk in sorted(bumped):
            vers = releases.get(spk)
            if not vers:
                continue
            masks = pkg_ver_masks[spk]
            cur_v = bumped[spk]
            cur_i = pkg_ver_idx[spk][cur_v]
            cur_m = masks[cur_i]
            # Try newest live version strictly > cur_v that introduces NO new advisory bits
            # (subset of cur_m, ideally 0) and keeps depsolve.allowed True!
            for hi_i in range(len(vers) - 1, cur_i, -1):
                if (masks[hi_i] & ~cur_m) != 0:
                    continue
                v_hi = vers[hi_i]
                bumped[spk] = v_hi
                if depsolve.allowed(running, requires, bumped):
                    break
                bumped[spk] = cur_v
        return bumped

    # 5. For every eligible open pair (dep_id, pk), find best 1-upgrade allowed version AND
    #    multi-upgrade closing set when 1-upgrade cannot close all open advisories.
    single_plain_items = []
    nonplain_cand_counts: dict[tuple[str, str], dict[int, int]] = {}
    multi_solutions: list[tuple[str, dict, float, int, list, list]] = []

    # Component-scoped memoization for closing_set + tracking proved-UNSAT single-adv pairs
    closing_memo: dict[tuple, dict | None] = {}
    proved_unsat_comp: set[tuple] = set()  # (comp_key, pk, ranges_tuple) proved UNSAT with >=comp size slots
    max_multi_solves = 100  # deterministic cap on uncached closing_set calls in Step 5
    multi_solves = 0
    multi_budget_slots = min(slots, 30)
    multi_candidates: list[tuple[float, str, tuple[str, str], float | None, list[dict], dict[int, float]]] = []

    for dep_id, pk in today_open_pairs:
        info = _get_pair_specs(dep_id, pk)
        if info is None:
            continue
        open_mask, owed_mask, open_specs, open_s0, open_s0_total, open_specs_tup, min_acc_off = info
        if owed_mask == 0:
            # Every exposure on this pair is accepted on `day`: skip Rule 4 & slot spending today
            # (non-plain pairs can still piggyback for 0 slots in Step 7b / Step 10).
            continue
        crit, _, running = eligible_today[dep_id]
        cur = running[pk]
        vers = releases[pk]
        masks = pkg_ver_masks[pk]
        next_idx = bisect_right(vers, cur)
        n = len(vers)

        has_any_closer_ver = False
        best_single_s0 = None
        best_single_idx = -1
        best_single_c = ()
        best_single_o = ()
        best_single_closed_all = False

        seen_masks_allowed: set[int] = set()

        for v_idx in range(n - 1, next_idx - 1, -1):
            v_mask = masks[v_idx]
            if (owed_mask & ~v_mask) == 0:
                continue
            has_any_closer_ver = True
            if v_mask in seen_masks_allowed:
                continue
            v = vers[v_idx]
            if not _allowed_single(dep_id, pk, v):
                continue
            seen_masks_allowed.add(v_mask)
            if v_mask == 0:
                closes, net, c_specs, o_specs = True, open_s0_total, open_specs_tup, ()
            else:
                closes, net, c_specs, o_specs = _eval_pair_target(dep_id, pk, v_mask)
            if not closes:
                continue
            if best_single_s0 is None or net > best_single_s0 or (net == best_single_s0 and v_idx > best_single_idx):
                best_single_s0 = net
                best_single_idx = v_idx
                best_single_c = c_specs
                best_single_o = o_specs
                best_single_closed_all = (owed_mask & v_mask) == 0
                if v_mask == 0:
                    break

        if best_single_idx >= 0:
            if pk[0] == "plain":
                single_plain_items.append((dep_id, pk, best_single_idx, best_single_s0, crit, best_single_c, best_single_o))
            else:
                cnts = nonplain_cand_counts.setdefault(pk, {})
                cnts[best_single_idx] = cnts.get(best_single_idx, 0) + 1

        if not has_any_closer_ver or not requires:
            continue

        need_multi = best_single_idx < 0 or (
            not best_single_closed_all and open_s0_total > (best_single_s0 or 0.0) + 2000.0
        )
        if need_multi:
            owed_exps = [e for e in all_open_by_pair[(dep_id, pk)] if e.get("accepted_until") is None]
            if owed_exps:
                pri = open_s0_total - (best_single_s0 or 0.0)
                multi_candidates.append((pri, dep_id, pk, best_single_s0, owed_exps, open_s0))

    if multi_candidates:
        multi_candidates.sort(key=lambda x: (-x[0], x[1], x[2]))
        for _, dep_id, pk, best_single_s0, exps, open_s0 in multi_candidates:
            crit, _, running = eligible_today[dep_id]
            comp_key = _component_key(running, pk)
            if len(comp_key) < 2:
                continue

            all_ranges = []
            for e in exps:
                all_ranges.extend(advs[e["advisory_id"]]["ranges"])
            ranges_key = tuple(all_ranges)
            mkey = (comp_key, pk, ranges_key)
            if mkey in closing_memo:
                sol = closing_memo[mkey]
            else:
                if multi_solves >= max_multi_solves:
                    continue
                multi_solves += 1
                raw_sol = depsolve.closing_set(
                    running, releases, requires, all_ranges, pk, {}, set(), multi_budget_slots, budget=250
                )
                sol = _bump_solution(running, raw_sol) if (raw_sol is not None and len(raw_sol) >= 2) else raw_sol
                closing_memo[mkey] = sol
                if raw_sol is None and multi_budget_slots >= len(comp_key) and len(exps) == 1:
                    proved_unsat_comp.add(mkey)

            if sol is None and len(exps) > 1:
                best_exp = max(exps, key=lambda e: open_s0.get(pkg_adv_bit[pk].get(e["advisory_id"], -1), 0.0))
                r1 = advs[best_exp["advisory_id"]]["ranges"]
                mkey1 = (comp_key, pk, tuple(r1))
                if mkey1 in closing_memo:
                    sol = closing_memo[mkey1]
                else:
                    if multi_solves < max_multi_solves:
                        multi_solves += 1
                        raw_sol = depsolve.closing_set(
                            running, releases, requires, r1, pk, {}, set(), multi_budget_slots, budget=250
                        )
                        sol = _bump_solution(running, raw_sol) if (raw_sol is not None and len(raw_sol) >= 2) else raw_sol
                        closing_memo[mkey1] = sol
                        if raw_sol is None and multi_budget_slots >= len(comp_key):
                            proved_unsat_comp.add(mkey1)

            if sol is not None and len(sol) >= 2:
                tot_s0 = 0.0
                all_c = []
                all_o = []
                any_closed = False
                for spk, sv in sol.items():
                    s_idx = pkg_ver_idx[spk][sv]
                    smask = pkg_ver_masks[spk][s_idx]
                    cl, snet, sc, so = _eval_pair_target(dep_id, spk, smask)
                    if cl:
                        any_closed = True
                    tot_s0 += snet
                    if sc:
                        all_c.extend(sc)
                    if so:
                        all_o.extend(so)
                if any_closed and (best_single_s0 is None or tot_s0 > best_single_s0 + 1e-6):
                    multi_solutions.append((dep_id, sol, tot_s0, crit, all_c, all_o))

    # Keep up to top 4 most-frequently-best allowed versions per non-plain package for shared bundling
    nonplain_cand_vers: dict[tuple[str, str], list[int]] = {}
    for pk, cnts in nonplain_cand_counts.items():
        if len(cnts) <= 4:
            nonplain_cand_vers[pk] = sorted(cnts, reverse=True)
        else:
            top4 = sorted(cnts.items(), key=lambda kv: (-kv[1], -kv[0]))[:4]
            nonplain_cand_vers[pk] = sorted((k for k, _ in top4), reverse=True)

    # 6. Rolling-horizon backward-sweep dual coordinate ascent for shadow prices mu[0..H-1].
    est_demand = len(single_plain_items) + len(nonplain_cand_vers) + len(multi_solutions)
    horizon = _HORIZON_STD
    mu: list[float] = [0.0] * horizon
    mu_nonzero = False
    today_pool_opts: dict[tuple[str, tuple[str, str]], list[tuple[int, float]]] = {}

    if est_demand > slots and single_plain_items:
        other_plain_items = []
        for dep_id, pk in other_plain_pairs:
            info = _get_pair_specs(dep_id, pk)
            if info is None:
                continue
            owed_mask = info[1]
            if owed_mask == 0:
                continue
            dep = deps[dep_id]
            cur = dep["packages"][pk]
            vers = releases[pk]
            masks = pkg_ver_masks[pk]
            next_idx = bisect_right(vers, cur)
            best_s0 = None
            best_c = ()
            best_o = ()
            seen_m = set()
            for v_idx in range(len(vers) - 1, next_idx - 1, -1):
                vm = masks[v_idx]
                if (owed_mask & ~vm) == 0 or vm in seen_m:
                    continue
                seen_m.add(vm)
                cl, net, cs, os_ = _eval_pair_target(dep_id, pk, vm)
                if cl and (best_s0 is None or net > best_s0):
                    best_s0 = net
                    best_c = cs
                    best_o = os_
                    if vm == 0:
                        break
            if best_s0 is not None:
                other_plain_items.append((dep_id, pk, -1, best_s0, dep["criticality"], best_c, best_o))

        max_today_pool = min(len(single_plain_items), max(slots * 3, 220) if slots <= 250 else slots + 150)
        today_pool = (
            heapq.nlargest(max_today_pool, single_plain_items, key=lambda x: x[3])
            if len(single_plain_items) > max_today_pool
            else single_plain_items
        )
        max_other_pool = min(len(other_plain_items), max(slots * 4, 350) if slots <= 250 else 300)
        other_pool = (
            heapq.nlargest(max_other_pool, other_plain_items, key=lambda x: x[3])
            if len(other_plain_items) > max_other_pool
            else other_plain_items
        )

        pool = today_pool + other_pool
        horizon = _HORIZON_STD if len(pool) <= 700 else _HORIZON_LARGE
        n_sweeps = 6 if len(pool) <= 700 else 3
        mu = [0.0] * horizon

        np_pkgs_on_day = [0] * horizon
        if nonplain_open_deps_by_pkg:
            full_mask = (1 << horizon) - 1
            for pk, dep_set in nonplain_open_deps_by_pkg.items():
                if pk not in releases or not releases[pk]:
                    continue
                day_mask = 0
                for dep_id in dep_set:
                    wmask = dep_wmask[dep_id]
                    freezes = dep_freezes[dep_id]
                    if not freezes:
                        for t in range(horizon):
                            if (wmask >> ((wd + t) % 7)) & 1:
                                day_mask |= (1 << t)
                    else:
                        for t in range(horizon):
                            if ((wmask >> ((wd + t) % 7)) & 1) and not _is_frozen(freezes, day + t):
                                day_mask |= (1 << t)
                    if day_mask == full_mask:
                        break
                for t in range(horizon):
                    if (day_mask >> t) & 1:
                        np_pkgs_on_day[t] += 1

        plain_cap = [max(1, slots - min(np_pkgs_on_day[t], max(0, slots // 2))) for t in range(horizon)]

        f_prob = _FAIL_PROB
        one_m_f = 1.0 - f_prob
        item_options: list[list[tuple[int, float]]] = []
        day_items: list[list[tuple[int, float]]] = [[] for _ in range(horizon)]
        n_today_pool = len(today_pool)
        for idx, it in enumerate(pool):
            dep_id, pk, _, s0, crit, c_specs, o_specs = it
            allowed = _allowed_days(dep_id, horizon)
            if f_prob > 0.0 and allowed:
                raw_vals = [_compute_st(t, s0, crit, c_specs, o_specs) for t in allowed]
                t_last = allowed[-1]
                tail_gap = (t_last - allowed[-2]) if len(allowed) >= 2 else 7
                t_after = t_last + tail_gap
                nxt = _compute_st(t_after, s0, crit, c_specs, o_specs) if t_after <= end_k else 0.0
                eff_vals = [0.0] * len(allowed)
                for j in range(len(allowed) - 1, -1, -1):
                    se = one_m_f * raw_vals[j] + f_prob * nxt
                    eff_vals[j] = se
                    nxt = se
                opts = list(zip(allowed, eff_vals))
                for t, st in opts:
                    day_items[t].append((idx, st))
            else:
                opts = []
                for t in allowed:
                    st = _compute_st(t, s0, crit, c_specs, o_specs)
                    opts.append((t, st))
                    day_items[t].append((idx, st))
            item_options.append(opts)
            if idx < n_today_pool:
                today_pool_opts[(dep_id, pk)] = opts

        for sweep in range(n_sweeps):
            damp = 1.0 if sweep == 0 or sweep == n_sweeps - 1 else 0.7
            for t in range(horizon - 1, -1, -1):
                di = day_items[t]
                cap = plain_cap[t]
                if len(di) <= cap:
                    mu[t] = 0.0 if damp == 1.0 else (1.0 - damp) * mu[t]
                    continue
                deltas = []
                for idx, st in di:
                    best_other = 0.0
                    for u, su in item_options[idx]:
                        if u != t:
                            val = su - mu[u]
                            if val > best_other:
                                best_other = val
                    d_val = st - best_other
                    if d_val > 0.0:
                        deltas.append(d_val)
                if len(deltas) <= cap:
                    target_mu = 0.0
                else:
                    if cap * 4 < len(deltas):
                        top = heapq.nlargest(cap + 1, deltas)
                        target_mu = 0.5 * (top[cap - 1] + top[cap])
                    else:
                        deltas.sort(reverse=True)
                        target_mu = 0.5 * (deltas[cap - 1] + deltas[cap])
                mu[t] = damp * target_mu + (1.0 - damp) * mu[t]
        mu_nonzero = any(m > 0.0 for m in mu[1:])

    def _proactive_value(dep_id: str, pk: tuple[str, str], cur_key, target_idx: int, n: int) -> float:
        crit, next_gap, _ = eligible_today[dep_id]
        vers = releases[pk]
        cur_idx = bisect_left(vers, cur_key)
        if cur_idx < n and vers[cur_idx] != cur_key:
            cur_idx -= 1
        delta_r = _fut_risk(cur_idx, n) - _fut_risk(target_idx, n)
        if delta_r <= 0.0:
            return 0.0
        gap_days = (next_gap * (next_gap - 1)) * 0.5 + 0.5
        return crit * mean_sev * max(0.2, adv_rate) * pkg_pop[pk] * delta_r * gap_days * 0.15

    # 7. Build unified bundle candidates.
    bundles: list[list] = []
    f_prob = _FAIL_PROB
    one_m_f = 1.0 - f_prob

    def _fail_delta0(dep_id: str, s0: float, crit: int, c_specs, o_specs, f_days, mu_div: float = 1.0) -> float:
        """Expected marginal gain of attempting today vs waiting for best future window under failure prob."""
        if f_prob <= 0.0:
            if mu_nonzero:
                best_other = 0.0
                for u in f_days:
                    val = _compute_st(u, s0, crit, c_specs, o_specs) - (mu[u] * mu_div)
                    if val > best_other:
                        best_other = val
                return s0 - best_other
            if f_days:
                return s0 - _compute_st(f_days[0], s0, crit, c_specs, o_specs)
            return s0

        if not f_days:
            ng = eligible_today[dep_id][1]
            s_ng = _compute_st(ng, s0, crit, c_specs, o_specs) if ng <= end_k else 0.0
            se0 = one_m_f * s0 + f_prob * s_ng
            return se0

        if not mu_nonzero:
            ng1 = f_days[0]
            ng2 = dep_next_gap2[dep_id]
            s1 = _compute_st(ng1, s0, crit, c_specs, o_specs)
            s2 = _compute_st(ng2, s0, crit, c_specs, o_specs) if ng2 <= end_k else 0.0
            se1 = one_m_f * s1 + f_prob * s2
            return one_m_f * (s0 - se1)

        raw = [_compute_st(u, s0, crit, c_specs, o_specs) for u in f_days]
        t_last = f_days[-1]
        tail_gap = (t_last - f_days[-2]) if len(f_days) >= 2 else 7
        t_after = t_last + tail_gap
        nxt = _compute_st(t_after, s0, crit, c_specs, o_specs) if t_after <= end_k else 0.0
        best_other = 0.0
        se_first = 0.0
        for j in range(len(f_days) - 1, -1, -1):
            se = one_m_f * raw[j] + f_prob * nxt
            nxt = se
            if j == 0:
                se_first = se
            val = se - (mu[f_days[j]] * mu_div)
            if val > best_other:
                best_other = val
        se0 = one_m_f * s0 + f_prob * se_first
        return se0 - best_other

    # 7a. Plain single-upgrade bundles (1 dep, 1 slot)
    for it in single_plain_items:
        dep_id, pk, v_idx, s0, crit, c_specs, o_specs = it
        if s0 < 0.0:
            continue
        opts = today_pool_opts.get((dep_id, pk))
        if opts is not None:
            se0 = opts[0][1] if (opts and opts[0][0] == 0) else s0
            best_other = 0.0
            for u, su in opts:
                if u != 0:
                    val = su - mu[u]
                    if val > best_other:
                        best_other = val
            delta0 = se0 - best_other
        elif not mu_nonzero:
            ng = eligible_today[dep_id][1]
            f_days = (ng,) if ng < horizon else ()
            delta0 = _fail_delta0(dep_id, s0, crit, c_specs, o_specs, f_days, 1.0)
        else:
            f_days = [u for u in _allowed_days(dep_id, horizon) if u != 0]
            delta0 = _fail_delta0(dep_id, s0, crit, c_specs, o_specs, f_days, 1.0)
        bundles.append([len(bundles), (), 1, [(dep_id, {pk: releases[pk][v_idx]}, max(0.0, delta0), True)]])

    # 7b. Non-plain single-upgrade shared bundles
    for pk, v_idx_list in nonplain_cand_vers.items():
        vers = releases[pk]
        masks = pkg_ver_masks[pk]
        n = len(vers)
        elig_deps = pkg_eligible_deps.get(pk, ())
        for v_idx in v_idx_list:
            target_key = vers[v_idx]
            v_mask = masks[v_idx]
            active_recs = []
            piggy_members = []
            day_counts = [0] * horizon if mu_nonzero else None

            for dep_id in elig_deps:
                cur = eligible_today[dep_id][2][pk]
                if not (cur < target_key):
                    continue
                if not _allowed_single(dep_id, pk, target_key):
                    continue
                if (dep_id, pk) in all_open_by_pair:
                    closes, s0, c_specs, o_specs = _eval_pair_target(dep_id, pk, v_mask)
                    if closes and s0 >= 0.0:
                        if mu_nonzero:
                            f_days = [u for u in _allowed_days(dep_id, horizon) if u != 0]
                            for u in f_days:
                                day_counts[u] += 1
                            active_recs.append((dep_id, s0, eligible_today[dep_id][0], c_specs, o_specs, f_days))
                        else:
                            ng = eligible_today[dep_id][1]
                            f_days = (ng,) if ng < horizon else ()
                            active_recs.append((dep_id, s0, eligible_today[dep_id][0], c_specs, o_specs, f_days))
                    elif not closes and v_mask == 0:
                        # Accepted-only pair: piggyback for 0 extra slots on this non-plain target!
                        pval = _proactive_value(dep_id, pk, cur, v_idx, n)
                        ng = eligible_today[dep_id][1]
                        acc_d0 = max(0.0, s0 - (_compute_st(ng, s0, eligible_today[dep_id][0], c_specs, ()) if ng < horizon else 0.0))
                        if pval + acc_d0 > 0.0:
                            piggy_members.append((dep_id, {pk: target_key}, pval + acc_d0, False))
                elif v_mask == 0:
                    pval = _proactive_value(dep_id, pk, cur, v_idx, n)
                    if pval > 0.0:
                        piggy_members.append((dep_id, {pk: target_key}, pval, False))

            if not active_recs:
                continue

            members = []
            if mu_nonzero:
                for dep_id, s0, crit, c_specs, o_specs, f_days in active_recs:
                    if f_prob > 0.0 and f_days:
                        raw = [_compute_st(u, s0, crit, c_specs, o_specs) for u in f_days]
                        t_last = f_days[-1]
                        tail_gap = (t_last - f_days[-2]) if len(f_days) >= 2 else 7
                        t_after = t_last + tail_gap
                        nxt = _compute_st(t_after, s0, crit, c_specs, o_specs) if t_after <= end_k else 0.0
                        best_other = 0.0
                        se_first = 0.0
                        for j in range(len(f_days) - 1, -1, -1):
                            se = one_m_f * raw[j] + f_prob * nxt
                            nxt = se
                            if j == 0:
                                se_first = se
                            u = f_days[j]
                            val = se - (mu[u] / day_counts[u])
                            if val > best_other:
                                best_other = val
                        delta0 = (one_m_f * s0 + f_prob * se_first) - best_other
                    else:
                        best_other = 0.0
                        for u in f_days:
                            val = _compute_st(u, s0, crit, c_specs, o_specs) - (mu[u] / day_counts[u])
                            if val > best_other:
                                best_other = val
                        delta0 = s0 - best_other
                    members.append((dep_id, {pk: target_key}, delta0 if delta0 > 0.0 else 0.0, True))
            else:
                for dep_id, s0, crit, c_specs, o_specs, f_days in active_recs:
                    delta0 = _fail_delta0(dep_id, s0, crit, c_specs, o_specs, f_days, 1.0)
                    members.append((dep_id, {pk: target_key}, delta0 if delta0 > 0.0 else 0.0, True))
            members.extend(piggy_members)
            bundles.append([len(bundles), ((pk, target_key),), 0, members])

    # 7c. Multi-upgrade bundles (grouped across deployments sharing the exact same non-plain sig!)
    shared_multi_groups: dict[tuple, list] = {}
    for dep_id, sol, s0, crit, c_specs, o_specs in multi_solutions:
        if s0 < 0.0:
            continue
        plain_cnt = sum(1 for spk in sol if spk[0] == "plain")
        np_sig = tuple(sorted((spk, sv) for spk, sv in sol.items() if spk[0] != "plain"))
        if plain_cnt == 0 and np_sig:
            shared_multi_groups.setdefault(np_sig, []).append((dep_id, sol, s0, crit, c_specs, o_specs))
        else:
            k_cost = plain_cnt + len(np_sig)
            if mu_nonzero:
                f_days = [u for u in _allowed_days(dep_id, horizon) if u != 0]
            else:
                ng = eligible_today[dep_id][1]
                f_days = (ng,) if ng < horizon else ()
            delta0 = max(0.0, _fail_delta0(dep_id, s0, crit, c_specs, o_specs, f_days, float(k_cost)))
            bundles.append([len(bundles), np_sig, plain_cnt, [(dep_id, sol, delta0, True)]])

    for np_sig, recs in shared_multi_groups.items():
        by_dep: dict[str, tuple] = {}
        for rec in recs:
            did = rec[0]
            if did not in by_dep or rec[2] > by_dep[did][2]:
                by_dep[did] = rec
        uniq_recs = list(by_dep.values())
        k_sig = len(np_sig)
        day_counts = [0] * horizon if mu_nonzero else None
        prepared = []
        for dep_id, sol, s0, crit, c_specs, o_specs in uniq_recs:
            if mu_nonzero:
                f_days = [u for u in _allowed_days(dep_id, horizon) if u != 0]
                for u in f_days:
                    day_counts[u] += 1
                prepared.append((dep_id, sol, s0, crit, c_specs, o_specs, f_days))
            else:
                ng = eligible_today[dep_id][1]
                f_days = (ng,) if ng < horizon else ()
                prepared.append((dep_id, sol, s0, crit, c_specs, o_specs, f_days))
        members = []
        for dep_id, sol, s0, crit, c_specs, o_specs, f_days in prepared:
            if mu_nonzero:
                if f_prob > 0.0 and f_days:
                    raw = [_compute_st(u, s0, crit, c_specs, o_specs) for u in f_days]
                    t_last = f_days[-1]
                    tail_gap = (t_last - f_days[-2]) if len(f_days) >= 2 else 7
                    t_after = t_last + tail_gap
                    nxt = _compute_st(t_after, s0, crit, c_specs, o_specs) if t_after <= end_k else 0.0
                    best_other = 0.0
                    se_first = 0.0
                    for j in range(len(f_days) - 1, -1, -1):
                        se = one_m_f * raw[j] + f_prob * nxt
                        nxt = se
                        if j == 0:
                            se_first = se
                        u = f_days[j]
                        val = se - (k_sig * mu[u] / day_counts[u])
                        if val > best_other:
                            best_other = val
                    delta0 = max(0.0, (one_m_f * s0 + f_prob * se_first) - best_other)
                else:
                    best_other = 0.0
                    for u in f_days:
                        val = _compute_st(u, s0, crit, c_specs, o_specs) - (k_sig * mu[u] / day_counts[u])
                        if val > best_other:
                            best_other = val
                    delta0 = max(0.0, s0 - best_other)
            else:
                delta0 = max(0.0, _fail_delta0(dep_id, s0, crit, c_specs, o_specs, f_days, 1.0))
            members.append((dep_id, sol, delta0, True))
        bundles.append([len(bundles), np_sig, 0, members])

    # 8. Greedy value-per-slot selection with exact O(deg) incremental Rule 3 verification.
    planned_by_dep: dict[str, dict] = {}
    dplan_in_reqs: dict[str, dict[tuple[str, str], list[tuple]]] = {}
    paid: set[tuple] = set()
    slots_used = 0
    out: list[dict] = []

    def _record_dplan(dep_id: str, spk: tuple[str, str], sv) -> None:
        if not requires:
            return
        rmap = requires.get(spk)
        if not rmap:
            return
        reqs = rmap.get(sv)
        if not reqs:
            return
        din = dplan_in_reqs.setdefault(dep_id, {})
        for r_pk, lo, hi in reqs:
            din.setdefault(r_pk, []).append((lo, hi))

    def _bundle_cost(np_sig: tuple, plain_cost: int) -> int:
        c = plain_cost
        for item in np_sig:
            if item not in paid:
                c += 1
        return c

    heap: list[tuple[float, float, int]] = []
    for b in bundles:
        bid, np_sig, pcost, members = b
        cost = pcost + len(np_sig)
        if cost > slots:
            continue
        tot = sum(m[2] for m in members)
        vps = tot / cost if cost > 0 else float("inf")
        heapq.heappush(heap, (-vps, -tot, bid))

    def _compatible_with_dplan(dep_id: str, dplan: dict, s_dict: dict) -> bool:
        """Exact O(deg) check whether dplan | s_dict is allowed when each is allowed alone and disjoint."""
        if not dplan or not requires:
            return True
        din = dplan_in_reqs.get(dep_id)
        for spk, sv in s_dict.items():
            # Cross-edges from s_dict -> dplan
            rmap = requires.get(spk)
            if rmap:
                reqs = rmap.get(sv)
                if reqs:
                    for r_pk, lo, hi in reqs:
                        dv = dplan.get(r_pk)
                        if dv is not None and not ((lo is None or dv >= lo) and (hi is None or dv < hi)):
                            return False
            # Cross-edges from dplan -> s_dict
            if din is not None:
                bounds = din.get(spk)
                if bounds:
                    for lo, hi in bounds:
                        if not ((lo is None or sv >= lo) and (hi is None or sv < hi)):
                            return False
        return True

    while slots_used < slots and heap:
        neg_vps, _, bid = heapq.heappop(heap)
        _, np_sig, pcost, members = bundles[bid]
        rem_slots = slots - slots_used
        cost = _bundle_cost(np_sig, pcost)
        if cost > rem_slots:
            continue

        valid_members = []
        has_active = False
        new_tot = 0.0
        for dep_id, s_dict, mval, is_act in members:
            dplan = planned_by_dep.get(dep_id)
            if dplan:
                if s_dict.keys() & dplan.keys():
                    continue
                if not _compatible_with_dplan(dep_id, dplan, s_dict):
                    continue
            valid_members.append((dep_id, s_dict, mval, is_act))
            new_tot += mval
            if is_act:
                has_active = True

        if not has_active:
            continue

        new_vps = new_tot / cost if cost > 0 else float("inf")
        if cost > 0 and heap and new_vps < -heap[0][0] - 1e-9:
            bundles[bid][3] = valid_members
            heapq.heappush(heap, (-new_vps, -new_tot, bid))
            continue

        valid_members.sort(key=lambda m: m[0])
        seen_commit: set[str] = set()
        for dep_id, s_dict, _, _ in valid_members:
            dplan = planned_by_dep.setdefault(dep_id, {})
            if dep_id in seen_commit:
                if s_dict.keys() & dplan.keys():
                    continue
                if dplan and not _compatible_with_dplan(dep_id, dplan, s_dict):
                    continue
            seen_commit.add(dep_id)
            m_cost = 0
            for spk, sv in s_dict.items():
                if spk[0] == "plain" or (spk, sv) not in paid:
                    m_cost += 1
            if slots_used + m_cost > slots:
                continue
            for spk, sv in sorted(s_dict.items()):
                dplan[spk] = sv
                _record_dplan(dep_id, spk, sv)
                if spk[0] != "plain":
                    paid.add((spk, sv))
                out.append({"deployment_id": dep_id, "package": spk, "version": sv})
            slots_used += m_cost

    # 9. Unconditional Stage 4 Rule 4 safety pass (ignoring accepted exposures; reusing proved_unsat_comp).
    if slots_used < slots:
        rem_exps = []
        seen_rem_sig: set[tuple] = set()
        for exp in exposures:
            if exp.get("accepted_until") is not None:
                continue
            aid = exp["advisory_id"]
            adv = advs.get(aid)
            if adv is None:
                continue
            did = exp["deployment_id"]
            if did not in eligible_today:
                continue
            pk = exp["package"]
            if pk in planned_by_dep.get(did, ()):
                continue
            vers = releases.get(pk)
            if not vers:
                continue
            cur = eligible_today[did][2].get(pk)
            if cur is None or bisect_right(vers, cur) >= len(vers):
                continue
            rsig = (did, pk, tuple(adv["ranges"]))
            if rsig in seen_rem_sig:
                continue
            seen_rem_sig.add(rsig)
            crit = eligible_today[did][0]
            w = crit * adv["severity"]
            ex = adv["exploited_day"]
            if ex is not None and ex <= day:
                w *= 10
            if day > exp["fix_by"]:
                w *= 5
            rem_exps.append((-w, did, aid, pk, adv["ranges"]))
        rem_exps.sort()

        step9_unsat: set[tuple] = set()
        while slots_used < slots:
            progressed = False
            rem_sl = slots - slots_used
            for _, did, aid, pk, ranges in rem_exps:
                if slots_used >= slots:
                    break
                dplan = planned_by_dep.get(did, {})
                if pk in dplan:
                    continue
                running = eligible_today[did][2]
                # Skip if already proved UNSAT with unconstrained planned and >= component size slots
                if not dplan and requires:
                    ck = (_component_key(running, pk), pk, tuple(ranges))
                    if ck in proved_unsat_comp:
                        continue
                else:
                    ck = None
                # Skip if already checked UNSAT in this Step 9 pass with no new paid items in pk's eco
                s9_key = (did, pk, aid, len(dplan), rem_sl)
                if s9_key in step9_unsat:
                    continue

                sol = depsolve.closing_set(
                    running, releases, requires, ranges, pk, dplan, paid, slots - slots_used, budget=1500
                )
                if sol is not None:
                    dplan = planned_by_dep.setdefault(did, {})
                    for spk, sv in sorted(sol.items()):
                        need = 1 if spk[0] == "plain" or (spk, sv) not in paid else 0
                        dplan[spk] = sv
                        _record_dplan(did, spk, sv)
                        if spk[0] != "plain":
                            paid.add((spk, sv))
                        slots_used += need
                        out.append({"deployment_id": did, "package": spk, "version": sv})
                    progressed = True
                    step9_unsat.clear()
                else:
                    step9_unsat.add(s9_key)
                    if ck is not None and rem_sl >= len(ck[0]):
                        proved_unsat_comp.add(ck)
            if not progressed:
                break

    # 10. Requirement-safe 0-slot proactive piggybacks on already-paid non-plain targets,
    #     then leftover-slot bundled proactive upgrades.
    pro_cands: list[tuple[float, int, tuple[str, str], int, list[str]]] = []
    for pk, safe_idx in pkg_safe_latest.items():
        vers = releases[pk]
        n = len(vers)
        if n <= 1:
            continue
        target_key = vers[safe_idx]
        elig_deps = pkg_eligible_deps.get(pk)
        if not elig_deps:
            continue
        if pk[0] != "plain":
            if (pk, target_key) in paid:
                for dep_id in sorted(elig_deps):
                    dplan = planned_by_dep.get(dep_id)
                    if dplan and pk in dplan:
                        continue
                    cur = eligible_today[dep_id][2][pk]
                    if not (cur < target_key):
                        continue
                    if _proactive_value(dep_id, pk, cur, safe_idx, n) <= 0.0:
                        continue
                    if not _allowed_single(dep_id, pk, target_key):
                        continue
                    if dplan and not _compatible_with_dplan(dep_id, dplan, {pk: target_key}):
                        continue
                    planned_by_dep.setdefault(dep_id, {})[pk] = target_key
                    _record_dplan(dep_id, pk, target_key)
                    out.append({"deployment_id": dep_id, "package": pk, "version": target_key})
                continue
            if slots_used >= slots:
                continue
            members_p: list[str] = []
            tot_val = 0.0
            for dep_id in elig_deps:
                dplan = planned_by_dep.get(dep_id)
                if dplan and pk in dplan:
                    continue
                cur = eligible_today[dep_id][2][pk]
                if not (cur < target_key):
                    continue
                pval = _proactive_value(dep_id, pk, cur, safe_idx, n)
                if pval <= 0.0:
                    continue
                if not _allowed_single(dep_id, pk, target_key):
                    continue
                if dplan and not _compatible_with_dplan(dep_id, dplan, {pk: target_key}):
                    continue
                members_p.append(dep_id)
                tot_val += pval
            if members_p:
                members_p.sort()
                pro_cands.append((tot_val, 1, pk, safe_idx, members_p))
        else:
            if slots_used >= slots:
                continue
            for dep_id in elig_deps:
                dplan = planned_by_dep.get(dep_id)
                if dplan and pk in dplan:
                    continue
                cur = eligible_today[dep_id][2][pk]
                if not (cur < target_key):
                    continue
                pval = _proactive_value(dep_id, pk, cur, safe_idx, n)
                if pval <= 0.0:
                    continue
                if not _allowed_single(dep_id, pk, target_key):
                    continue
                if dplan and not _compatible_with_dplan(dep_id, dplan, {pk: target_key}):
                    continue
                pro_cands.append((pval, 0, pk, safe_idx, [dep_id]))

    if slots_used < slots and pro_cands:
        pro_cands.sort(key=lambda x: (-x[0], x[1], x[2], x[4][0]))
        for _, kind, pk, safe_idx, dlist in pro_cands:
            if slots_used >= slots:
                break
            target_key = releases[pk][safe_idx]
            added = False
            for dep_id in dlist:
                dplan = planned_by_dep.get(dep_id)
                if dplan and pk in dplan:
                    continue
                if not _allowed_single(dep_id, pk, target_key):
                    continue
                if dplan and not _compatible_with_dplan(dep_id, dplan, {pk: target_key}):
                    continue
                planned_by_dep.setdefault(dep_id, {})[pk] = target_key
                _record_dplan(dep_id, pk, target_key)
                out.append({"deployment_id": dep_id, "package": pk, "version": target_key})
                added = True
            if added:
                if kind == 1:
                    if (pk, target_key) not in paid:
                        paid.add((pk, target_key))
                        slots_used += 1
                else:
                    slots_used += 1

    return out
