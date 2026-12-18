"""Stage-1 patch planner minimizing cumulative quarter risk loss (§11).

Pure, deterministic, stdlib-only. Satisfies §1 rules 3 and 4.
Uses O(1) exact Bayesian expected risk with rolling-horizon backward-sweep
dual shadow-price scheduling across maintenance windows, plus selective
proactive upgrades.
"""
from __future__ import annotations

from bisect import bisect_left, bisect_right
import heapq
import math

_R = math.exp(-0.1)
_INV_1MR = 1.0 / (1.0 - _R)
_R_POW = tuple(_R ** k for k in range(128))
_BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))

_HORIZON_STD = 14
_HORIZON_LARGE = 8
_TOTAL_H = 50  # 50 days cumulative lookahead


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


def _expected_loss_interval(
    crit: int,
    severity: int,
    exploited: bool,
    post_p: float,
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

    if post_p <= 0.0:
        on_days = on_end - start_k + 1 if on_end >= start_k else 0
        ov_days = end_k - ov_start + 1 if end_k >= ov_start else 0
        return float(base * (on_days + 5 * ov_days))

    nine_p = 9.0 * post_p
    one_plus_9p = 1.0 + nine_p
    total = 0.0
    if on_end >= start_k:
        l1 = on_end - start_k + 1
        r1 = _R_POW[start_k] if start_k < 128 else _R ** start_k
        r2 = _R_POW[on_end + 1] if on_end + 1 < 128 else _R ** (on_end + 1)
        total += l1 * one_plus_9p - nine_p * (r1 - r2) * _INV_1MR
    if end_k >= ov_start:
        l2 = end_k - ov_start + 1
        r1 = _R_POW[ov_start] if ov_start < 128 else _R ** ov_start
        r2 = _R_POW[end_k + 1] if end_k + 1 < 128 else _R ** (end_k + 1)
        total += 5.0 * (l2 * one_plus_9p - nine_p * (r1 - r2) * _INV_1MR)
    return base * total


def _adv_post_p(adv: dict, day: int) -> tuple[bool, float]:
    ex = adv["exploited_day"]
    if ex is not None and ex <= day:
        return True, 1.0
    p = adv["likelihood"] / 1000.0
    if p <= 0.0:
        return False, 0.0
    age = day - adv["published_day"]
    surv = _rpow(age)
    denom = (1.0 - p) + p * surv
    return False, (p * surv / denom) if denom > 0.0 else 0.0


def make_plan(day: int, slots: int, fleet: dict) -> list[dict]:
    """Return upgrades [{"deployment_id": str, "package": str, "version": Version}, ...]."""
    if slots <= 0:
        return []

    deps = fleet["deployments"]
    releases = fleet["releases"]
    advs = fleet["advisories"]
    exposures = fleet["exposures"]
    wd = day % 7

    # 1. Inspect deployments: identify windowed today + window bitmasks + package install counts.
    windowed_today: dict[str, tuple[int, int, dict]] = {}
    dep_win_mask: dict[str, int] = {}
    pkg_install_count: dict[str, int] = {}
    for dep_id, dep in deps.items():
        pkgs = dep["packages"]
        for p in pkgs:
            pkg_install_count[p] = pkg_install_count.get(p, 0) + 1
        wins = dep["windows"]
        wmask = 0
        for w in wins:
            wmask |= (1 << w)
        dep_win_mask[dep_id] = wmask
        if (wmask >> wd) & 1:
            next_gap = 7
            for w in wins:
                g = ((w - wd - 1) % 7) + 1
                if g < next_gap:
                    next_gap = g
            windowed_today[dep_id] = (dep["criticality"], next_gap, pkgs)

    if not windowed_today:
        return []

    # 2. Precompute per-advisory posterior exploit parameters and per-package version bitmasks.
    adv_params: dict[str, tuple[int, bool, float]] = {}
    advs_by_pkg: dict[str, list[tuple[str, dict]]] = {}
    for aid, adv in advs.items():
        exploited, post_p = _adv_post_p(adv, day)
        adv_params[aid] = (adv["severity"], exploited, post_p)
        advs_by_pkg.setdefault(adv["package"], []).append((aid, adv))

    pkg_adv_list: dict[str, list[tuple[str, int, bool, float]]] = {}
    pkg_adv_bit: dict[str, dict[str, int]] = {}
    pkg_ver_masks: dict[str, list[int]] = {}
    pkg_unique_targets: dict[str, list[tuple[int, int]]] = {}

    for pkg, vers in releases.items():
        n = len(vers)
        if n == 0:
            continue
        alist_raw = advs_by_pkg.get(pkg, ())
        alist = []
        masks = [0] * n
        abit: dict[str, int] = {}
        for b, (aid, adv) in enumerate(alist_raw):
            abit[aid] = b
            sev, exploited, post_p = adv_params[aid]
            alist.append((aid, sev, exploited, post_p))
            bit = 1 << b
            for lo, hi in adv["ranges"]:
                lo_i = 0 if lo is None else bisect_left(vers, lo)
                hi_i = n if hi is None else bisect_left(vers, hi)
                for idx in range(lo_i, hi_i):
                    masks[idx] |= bit
        pkg_adv_list[pkg] = alist
        pkg_adv_bit[pkg] = abit
        pkg_ver_masks[pkg] = masks
        latest_by_mask: dict[int, int] = {}
        for idx, m in enumerate(masks):
            latest_by_mask[m] = idx
        pkg_unique_targets[pkg] = sorted(((idx, m) for m, idx in latest_by_mask.items()), reverse=True)

    # 3. Group ALL open exposures across the entire fleet by (dep_id, pkg).
    open_by_pair: dict[tuple[str, str], list[dict]] = {}
    for exp in exposures:
        open_by_pair.setdefault((exp["deployment_id"], exp["package"]), []).append(exp)

    # 4. For each open (dep_id, pkg) with an allowed closer, choose its optimal target version.
    today_items: list[tuple] = []
    other_items: list[tuple] = []
    active_today_pairs: set[tuple[str, str]] = set()
    end_k = _TOTAL_H - 1

    for (dep_id, pkg), exps in open_by_pair.items():
        dep = deps.get(dep_id)
        if dep is None:
            continue
        cur = dep["packages"].get(pkg)
        if cur is None:
            continue
        vers = releases.get(pkg)
        if not vers:
            continue
        n = len(vers)
        next_idx = bisect_right(vers, cur)
        if next_idx >= n:
            continue

        abit = pkg_adv_bit.get(pkg)
        if not abit:
            continue
        alist = pkg_adv_list[pkg]
        crit = dep["criticality"]

        open_mask = 0
        open_specs: dict[int, tuple[int, bool, float, int]] = {}
        open_s0: dict[int, float] = {}
        for exp in exps:
            aid = exp["advisory_id"]
            b = abit.get(aid)
            if b is None:
                continue
            open_mask |= (1 << b)
            sev, exploited, post_p = adv_params[aid]
            fb_off = exp["fix_by"] - day
            open_specs[b] = (sev, exploited, post_p, fb_off)
            open_s0[b] = _expected_loss_interval(crit, sev, exploited, post_p, fb_off, 0, end_k)

        if open_mask == 0:
            continue

        best_s0 = None
        best_v_idx = -1
        best_closed_mask = 0
        best_opened_mask = 0

        for v_idx, v_mask in pkg_unique_targets[pkg]:
            if v_idx < next_idx:
                continue
            closed_mask = open_mask & ~v_mask
            if closed_mask == 0:
                continue
            gain = 0.0
            cm = closed_mask
            while cm:
                lsb = cm & -cm
                gain += open_s0[lsb.bit_length() - 1]
                cm ^= lsb

            opened_mask = v_mask & ~open_mask
            penalty = 0.0
            if opened_mask:
                om = opened_mask
                while om:
                    lsb = om & -om
                    b = lsb.bit_length() - 1
                    _, sev, exploited, post_p = alist[b]
                    fb_off = _fix_by(day, sev) - day
                    penalty += _expected_loss_interval(crit, sev, exploited, post_p, fb_off, 0, end_k)
                    om ^= lsb

            net = gain - penalty
            if best_s0 is None or net > best_s0 or (net == best_s0 and v_idx > best_v_idx):
                best_s0 = net
                best_v_idx = v_idx
                best_closed_mask = closed_mask
                best_opened_mask = opened_mask

        if best_v_idx < 0:
            continue

        closed_specs = []
        cm = best_closed_mask
        while cm:
            lsb = cm & -cm
            closed_specs.append(open_specs[lsb.bit_length() - 1])
            cm ^= lsb

        opened_specs = []
        om = best_opened_mask
        while om:
            lsb = om & -om
            b = lsb.bit_length() - 1
            _, sev, exploited, post_p = alist[b]
            opened_specs.append((sev, exploited, post_p, _fix_by(day, sev) - day))
            om ^= lsb

        is_today = dep_id in windowed_today
        item = (is_today, dep_id, pkg, vers[best_v_idx], best_s0, crit, closed_specs, opened_specs, dep_win_mask[dep_id])
        if is_today:
            today_items.append(item)
            active_today_pairs.add((dep_id, pkg))
        else:
            other_items.append(item)

    out: list[dict] = []
    if len(today_items) <= slots:
        today_items.sort(key=lambda x: (-x[4], x[1], x[2], x[3]))
        for it in today_items:
            out.append({"deployment_id": it[1], "package": it[2], "version": it[3]})
    else:
        # 5. Rolling-horizon backward-sweep dual coordinate ascent.
        # Bound pool size & horizon adaptively so even max-volume (slots=1000) stays < 60ms.
        max_today_pool = min(len(today_items), max(slots * 3, 250) if slots <= 250 else slots + 300)
        if len(today_items) > max_today_pool:
            today_pool = heapq.nlargest(max_today_pool, today_items, key=lambda x: x[4])
        else:
            today_pool = today_items
        max_other_pool = min(len(other_items), max(slots * 4, 400) if slots <= 250 else 500)
        if len(other_items) > max_other_pool:
            other_pool = heapq.nlargest(max_other_pool, other_items, key=lambda x: x[4])
        else:
            other_pool = other_items

        pool = today_pool + other_pool
        horizon = _HORIZON_STD if len(pool) <= 900 else _HORIZON_LARGE
        n_sweeps = 6 if len(pool) <= 900 else 4

        item_options: list[list[tuple[int, float]]] = []
        day_items: list[list[tuple[int, float]]] = [[] for _ in range(horizon)]
        mask_to_days: dict[int, list[int]] = {}

        def _compute_st(t: int, s0: float, crit: int, c_specs: list, o_specs: list) -> float:
            if t == 0:
                return s0
            st = 0.0
            for sev, exploited, post_p, fb_off in c_specs:
                st += _expected_loss_interval(crit, sev, exploited, post_p, fb_off, t, end_k)
            if o_specs:
                for sev, exploited, post_p, fb_off in o_specs:
                    st -= _expected_loss_interval(crit, sev, exploited, post_p, fb_off, t, end_k)
            return st

        for idx, it in enumerate(pool):
            _, _, _, _, s0, crit, c_specs, o_specs, wmask = it
            allowed_days = mask_to_days.get(wmask)
            if allowed_days is None:
                allowed_days = [t for t in range(horizon) if (wmask >> ((wd + t) % 7)) & 1]
                mask_to_days[wmask] = allowed_days
            opts: list[tuple[int, float]] = []
            for t in allowed_days:
                st = _compute_st(t, s0, crit, c_specs, o_specs)
                opts.append((t, st))
                day_items[t].append((idx, st))
            item_options.append(opts)

        # Backward sweep: propagates terminal shadow prices from t = H-1 to t = 0 on sweep 0.
        mu = [0.0] * horizon
        cap = slots
        for sweep in range(n_sweeps):
            damp = 1.0 if sweep == 0 or sweep == n_sweeps - 1 else 0.7
            for t in range(horizon - 1, -1, -1):
                di = day_items[t]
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

        # Score today_pool first, then prune non-pool items whose s0 <= slots-th best delta0.
        scored_today: list[tuple[float, float, str, str, tuple[int, int, int]]] = []
        pool_keys: set[tuple[str, str]] = set()
        for idx, it in enumerate(today_pool):
            pool_keys.add((it[1], it[2]))
            s0 = it[4]
            best_other = 0.0
            for u, su in item_options[idx]:
                if u != 0:
                    val = su - mu[u]
                    if val > best_other:
                        best_other = val
            scored_today.append((s0 - best_other, s0, it[1], it[2], it[3]))

        if len(today_items) > len(today_pool):
            scored_today.sort(key=lambda x: (-x[0], -x[1], x[2], x[3], x[4]))
            cutoff = scored_today[slots - 1][0]
            for it in today_items:
                if (it[1], it[2]) in pool_keys:
                    continue
                s0 = it[4]
                if s0 < cutoff:
                    continue
                _, _, _, _, _, crit, c_specs, o_specs, wmask = it
                allowed_days = mask_to_days.get(wmask)
                if allowed_days is None:
                    allowed_days = [t for t in range(horizon) if (wmask >> ((wd + t) % 7)) & 1]
                    mask_to_days[wmask] = allowed_days
                best_other = 0.0
                for u in allowed_days:
                    if u != 0:
                        val = _compute_st(u, s0, crit, c_specs, o_specs) - mu[u]
                        if val > best_other:
                            best_other = val
                delta0 = s0 - best_other
                if delta0 >= cutoff:
                    scored_today.append((delta0, s0, it[1], it[2], it[3]))

        scored_today.sort(key=lambda x: (-x[0], -x[1], x[2], x[3], x[4]))
        for _, _, dep_id, pkg, ver in scored_today[:slots]:
            out.append({"deployment_id": dep_id, "package": pkg, "version": ver})
        return out

    rem = slots - len(out)
    if rem <= 0:
        return out

    # 6. Selective proactive upgrades for leftover slots.
    max_rel = max((len(vs) for vs in releases.values()), default=0)
    harm = [0.0] * (max_rel + 2)
    acc = 0.0
    for i in range(1, max_rel + 2):
        acc += 1.0 / i
        harm[i] = acc

    def _fut_risk(idx: int, n: int) -> float:
        if n <= 2:
            return 0.3
        if idx >= n - 1:
            return 0.45
        if idx < 0:
            return 0.0
        a_max = min(idx, n - 3)
        p70 = ((n - 1 - idx) / (n - 2)) * (harm[n - 1] - harm[n - 2 - a_max])
        p30 = min(idx + 1, n - 2) / (n - 2)
        return 0.70 * p70 + 0.45 * p30

    total_installs = max(1, sum(pkg_install_count.values()))
    pkg_safe_latest: dict[str, int] = {}
    pkg_pop: dict[str, float] = {}
    for pkg, vers in releases.items():
        n = len(vers)
        if n <= 1:
            continue
        masks = pkg_ver_masks[pkg]
        safe_idx = -1
        for idx in range(n - 1, -1, -1):
            if masks[idx] == 0:
                safe_idx = idx
                break
        if safe_idx >= 0:
            pkg_safe_latest[pkg] = safe_idx
        inst = pkg_install_count.get(pkg, 0)
        n_adv = len(pkg_adv_list.get(pkg, ()))
        pkg_pop[pkg] = (inst / total_installs) + 0.002 * n_adv + 0.001 * n

    proactive_cands: list[tuple[float, str, str, tuple[int, int, int]]] = []
    for dep_id, (crit, next_gap, dep_pkgs) in windowed_today.items():
        gap_factor = (next_gap * (next_gap - 1)) * 0.5 + 0.5
        dep_weight = crit * gap_factor
        for pkg, cur in dep_pkgs.items():
            if (dep_id, pkg) in active_today_pairs:
                continue
            safe_idx = pkg_safe_latest.get(pkg)
            if safe_idx is None:
                continue
            vers = releases[pkg]
            target = vers[safe_idx]
            if target <= cur:
                continue
            n = len(vers)
            cur_idx = bisect_left(vers, cur)
            if cur_idx < n and vers[cur_idx] != cur:
                cur_idx -= 1
            delta_r = _fut_risk(cur_idx, n) - _fut_risk(safe_idx, n)
            if delta_r <= 0.0:
                continue
            score = dep_weight * pkg_pop[pkg] * delta_r
            proactive_cands.append((score, dep_id, pkg, target))

    proactive_cands.sort(key=lambda x: (-x[0], x[1], x[2], x[3]))
    for _, dep_id, pkg, ver in proactive_cands[:rem]:
        out.append({"deployment_id": dep_id, "package": pkg, "version": ver})

    return out
