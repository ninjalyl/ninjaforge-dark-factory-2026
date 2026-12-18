"""Stage-2 patch planner minimizing cumulative quarter risk loss (§11).

Pure, deterministic, stdlib-only. Satisfies Stage 2 §1 rules 3 and 4 with
ecosystem-aware version ordering, shared-slot bundling for non-plain packages,
scheduled freeze lookahead, yanked-release exclusion, O(1) Bayesian expected risk,
and rolling-horizon backward-sweep dual shadow-price scheduling.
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


def _is_frozen(freezes: list, d: int) -> bool:
    for f, u in freezes:
        if f <= d <= u:
            return True
    return False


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
    """Return upgrades [{"deployment_id": str, "package": (eco, name), "version": key}, ...]."""
    if slots <= 0:
        return []

    deps = fleet["deployments"]
    releases = fleet["releases"]
    advs = fleet["advisories"]
    exposures = fleet["exposures"]
    wd = day % 7
    end_k = _TOTAL_H - 1

    # 1. Inspect all deployments: window masks, freezes, eligibility today, next_gap.
    eligible_today: dict[str, tuple[int, int, dict]] = {}  # did -> (crit, next_gap, pkgs)
    dep_wmask: dict[str, int] = {}
    dep_freezes: dict[str, list] = {}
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
        for t in range(1, 29):
            if ((wmask >> ((wd + t) % 7)) & 1) and (not active_f or not _is_frozen(active_f, day + t)):
                next_gap = t
                break
        eligible_today[dep_id] = (dep["criticality"], next_gap, pkgs)
        for pk in pkgs:
            pkg_eligible_deps.setdefault(pk, []).append(dep_id)

    if not eligible_today:
        return []

    # 2. Precompute per-advisory posterior exploit params and per-package release masks.
    adv_params: dict[str, tuple[int, bool, float]] = {}
    advs_by_pkg: dict[tuple[str, str], list[tuple[str, dict]]] = {}
    for aid, adv in advs.items():
        exploited, post_p = _adv_post_p(adv, day)
        adv_params[aid] = (adv["severity"], exploited, post_p)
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

    pkg_adv_list: dict[tuple[str, str], list[tuple[str, int, bool, float]]] = {}
    pkg_adv_bit: dict[tuple[str, str], dict[str, int]] = {}
    pkg_ver_masks: dict[tuple[str, str], list[int]] = {}
    pkg_unique_targets: dict[tuple[str, str], list[tuple[int, int]]] = {}
    pkg_safe_latest: dict[tuple[str, str], int] = {}

    for pk, vers in releases.items():
        n = len(vers)
        if n == 0:
            continue
        alist_raw = advs_by_pkg.get(pk, ())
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
        pkg_adv_list[pk] = alist
        pkg_adv_bit[pk] = abit
        pkg_ver_masks[pk] = masks
        latest_by_mask: dict[int, int] = {}
        safe_idx = -1
        for idx, m in enumerate(masks):
            latest_by_mask[m] = idx
            if m == 0:
                safe_idx = idx
        pkg_unique_targets[pk] = sorted(((idx, m) for m, idx in latest_by_mask.items()), reverse=True)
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

    # 3. Group ALL open exposures across the entire fleet by (dep_id, pk).
    all_open_by_pair: dict[tuple[str, tuple[str, str]], list[dict]] = {}
    today_plain_pairs: list[tuple[str, tuple[str, str]]] = []
    other_plain_pairs: list[tuple[str, tuple[str, str]]] = []
    today_nonplain_pkgs: set[tuple[str, str]] = set()
    nonplain_open_deps_by_pkg: dict[tuple[str, str], set[str]] = {}

    for exp in exposures:
        dep_id = exp["deployment_id"]
        pk = exp["package"]
        pair = (dep_id, pk)
        if pair not in all_open_by_pair:
            all_open_by_pair[pair] = [exp]
            if pk[0] == "plain":
                if dep_id in eligible_today:
                    today_plain_pairs.append(pair)
                else:
                    other_plain_pairs.append(pair)
            else:
                nonplain_open_deps_by_pkg.setdefault(pk, set()).add(dep_id)
                if dep_id in eligible_today:
                    today_nonplain_pkgs.add(pk)
        else:
            all_open_by_pair[pair].append(exp)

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

    pair_specs_cache: dict[tuple[str, tuple[str, str]], tuple[int, dict[int, tuple], dict[int, float]]] = {}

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
            return None
        res = (open_mask, open_specs, open_s0)
        pair_specs_cache[pair] = res
        return res

    def _eval_pair_target(dep_id: str, pk: tuple[str, str], v_mask: int):
        info = _get_pair_specs(dep_id, pk)
        if info is None:
            return False, 0.0, (), ()
        open_mask, open_specs, open_s0 = info
        closed_mask = open_mask & ~v_mask
        if closed_mask == 0:
            return False, 0.0, (), ()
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
                _, sev, exploited, post_p = alist[b]
                fb_off = _fix_by(day, sev) - day
                penalty += _expected_loss_interval(crit, sev, exploited, post_p, fb_off, 0, end_k)
                o_specs.append((sev, exploited, post_p, fb_off))
                om ^= lsb
        return True, gain - penalty, c_specs, o_specs

    def _compute_st(t: int, s0: float, crit: int, c_specs, o_specs) -> float:
        if t == 0:
            return s0
        st = 0.0
        for sev, exploited, post_p, fb_off in c_specs:
            st += _expected_loss_interval(crit, sev, exploited, post_p, fb_off, t, end_k)
        if o_specs:
            for sev, exploited, post_p, fb_off in o_specs:
                st -= _expected_loss_interval(crit, sev, exploited, post_p, fb_off, t, end_k)
        return st

    # 4. Evaluate best target for every plain open pair today.
    def _best_plain_item(pair: tuple[str, tuple[str, str]]):
        dep_id, pk = pair
        info = _get_pair_specs(dep_id, pk)
        if info is None:
            return None
        cur = deps[dep_id]["packages"][pk]
        vers = releases[pk]
        next_idx = bisect_right(vers, cur)
        best_s0 = None
        best_v_idx = -1
        best_c = ()
        best_o = ()
        for v_idx, v_mask in pkg_unique_targets[pk]:
            if v_idx < next_idx:
                continue
            closes, net, c_specs, o_specs = _eval_pair_target(dep_id, pk, v_mask)
            if not closes:
                continue
            if best_s0 is None or net > best_s0 or (net == best_s0 and v_idx > best_v_idx):
                best_s0 = net
                best_v_idx = v_idx
                best_c = c_specs
                best_o = o_specs
        if best_v_idx < 0:
            return None
        return (dep_id, pk, best_v_idx, best_s0, deps[dep_id]["criticality"], best_c, best_o)

    today_plain_items = []
    for pair in today_plain_pairs:
        it = _best_plain_item(pair)
        if it is not None:
            today_plain_items.append(it)

    est_demand = len(today_plain_items) + len(today_nonplain_pkgs)

    # 5. Compute rolling-horizon shadow prices mu[0..H-1] via backward-sweep dual coordinate ascent
    #    when slot demand exceeds today's slots.
    horizon = _HORIZON_STD
    mu: list[float] = [0.0] * horizon
    mu_nonzero = False
    today_pool_opts: dict[tuple[str, tuple[str, str]], list[tuple[int, float]]] = {}

    if est_demand > slots and today_plain_items:
        other_plain_items = []
        for pair in other_plain_pairs:
            it = _best_plain_item(pair)
            if it is not None:
                other_plain_items.append(it)

        max_today_pool = min(len(today_plain_items), max(slots * 3, 220) if slots <= 250 else min(len(today_plain_items), slots + 150))
        today_pool = (
            heapq.nlargest(max_today_pool, today_plain_items, key=lambda x: x[3])
            if len(today_plain_items) > max_today_pool
            else today_plain_items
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

        item_options: list[list[tuple[int, float]]] = []
        day_items: list[list[tuple[int, float]]] = [[] for _ in range(horizon)]
        n_today_pool = len(today_pool)
        for idx, it in enumerate(pool):
            dep_id, pk, _, s0, crit, c_specs, o_specs = it
            allowed = _allowed_days(dep_id, horizon)
            opts: list[tuple[int, float]] = []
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

    # 6. Score plain active items on unified dual scale (reusing precomputed today_pool_opts!).
    plain_scored: list[tuple[float, float, str, tuple[str, str], int]] = []
    for it in today_plain_items:
        dep_id, pk, v_idx, s0, crit, c_specs, o_specs = it
        opts = today_pool_opts.get((dep_id, pk))
        best_other = 0.0
        if opts is not None:
            for u, su in opts:
                if u != 0:
                    val = su - mu[u]
                    if val > best_other:
                        best_other = val
        elif not mu_nonzero:
            ng = eligible_today[dep_id][1]
            if ng < horizon:
                val = _compute_st(ng, s0, crit, c_specs, o_specs)
                if val > best_other:
                    best_other = val
        else:
            for u in _allowed_days(dep_id, horizon):
                if u != 0:
                    val = _compute_st(u, s0, crit, c_specs, o_specs) - mu[u]
                    if val > best_other:
                        best_other = val
        plain_scored.append((s0 - best_other, s0, dep_id, pk, v_idx))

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

    # 7. Score non-plain active bundles (pk, v_idx) on the EXACT SAME unified dual scale.
    nonplain_bundles: dict[tuple[tuple[str, str], int], list[tuple[str, bool, float]]] = {}
    for pk in today_nonplain_pkgs:
        vers = releases.get(pk)
        if not vers:
            continue
        n = len(vers)
        elig_deps = pkg_eligible_deps.get(pk, ())
        if not elig_deps:
            continue
        for v_idx, v_mask in pkg_unique_targets[pk]:
            target_key = vers[v_idx]
            active_recs = []
            piggy_members: list[tuple[str, bool, float]] = []
            day_counts = [0] * horizon if mu_nonzero else None

            for dep_id in elig_deps:
                cur = eligible_today[dep_id][2][pk]
                if not (cur < target_key):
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
                elif v_mask == 0:
                    pval = _proactive_value(dep_id, pk, cur, v_idx, n)
                    if pval > 0.0:
                        piggy_members.append((dep_id, False, pval))

            if not active_recs:
                continue

            members: list[tuple[str, bool, float]] = []
            if mu_nonzero:
                for dep_id, s0, crit, c_specs, o_specs, f_days in active_recs:
                    best_other = 0.0
                    for u in f_days:
                        val = _compute_st(u, s0, crit, c_specs, o_specs) - (mu[u] / day_counts[u])
                        if val > best_other:
                            best_other = val
                    delta0 = s0 - best_other
                    members.append((dep_id, True, delta0 if delta0 > 0.0 else 0.0))
            else:
                for dep_id, s0, crit, c_specs, o_specs, f_days in active_recs:
                    best_other = _compute_st(f_days[0], s0, crit, c_specs, o_specs) if f_days else 0.0
                    delta0 = s0 - best_other
                    members.append((dep_id, True, delta0 if delta0 > 0.0 else 0.0))
            members.extend(piggy_members)
            nonplain_bundles[(pk, v_idx)] = members

    # 8. Submodular greedy 1-slot selection (up to `slots` slots).
    used_pairs: set[tuple[str, tuple[str, str]]] = set()
    used_shared: set[tuple[tuple[str, str], tuple]] = set()
    out: list[dict] = []
    slots_used = 0

    heap: list[tuple] = []
    for delta0, s0, dep_id, pk, v_idx in plain_scored:
        if s0 >= 0.0:
            heapq.heappush(heap, (-delta0, -s0, 0, dep_id, pk, v_idx))
    for (pk, v_idx), members in nonplain_bundles.items():
        tot = sum(m[2] for m in members)
        heapq.heappush(heap, (-tot, -tot, 1, pk, v_idx, None))

    while slots_used < slots and heap:
        neg_sc, _, kind, a, b, c = heapq.heappop(heap)
        if kind == 0:
            dep_id, pk, v_idx = a, b, c
            if (dep_id, pk) in used_pairs:
                continue
            used_pairs.add((dep_id, pk))
            out.append({"deployment_id": dep_id, "package": pk, "version": releases[pk][v_idx]})
            slots_used += 1
        else:
            pk, v_idx = a, b
            members = nonplain_bundles[(pk, v_idx)]
            rem_members = [m for m in members if (m[0], pk) not in used_pairs]
            if not any(m[1] for m in rem_members):
                continue
            new_tot = sum(m[2] for m in rem_members)
            if heap and new_tot < -heap[0][0] - 1e-9:
                nonplain_bundles[(pk, v_idx)] = rem_members
                heapq.heappush(heap, (-new_tot, -new_tot, 1, pk, v_idx, None))
                continue
            target_key = releases[pk][v_idx]
            rem_members.sort(key=lambda m: m[0])
            for dep_id, _, _ in rem_members:
                used_pairs.add((dep_id, pk))
                out.append({"deployment_id": dep_id, "package": pk, "version": target_key})
            if (pk, target_key) not in used_shared:
                used_shared.add((pk, target_key))
                slots_used += 1

    # 9. Rule 4 unconditional safety pass.
    if slots_used < slots:
        fallback_plain: list[tuple[float, str, tuple[str, str], int]] = []
        fallback_nonplain: dict[tuple[tuple[str, str], int], list[tuple[str, float]]] = {}
        for pair in sorted(all_open_by_pair):
            dep_id, pk = pair
            if dep_id not in eligible_today or pair in used_pairs:
                continue
            info = _get_pair_specs(dep_id, pk)
            if info is None:
                continue
            cur = eligible_today[dep_id][2][pk]
            vers = releases[pk]
            next_idx = bisect_right(vers, cur)
            best_net = None
            best_v_idx = -1
            if pk[0] != "plain":
                for v_idx, v_mask in pkg_unique_targets[pk]:
                    if v_idx < next_idx:
                        continue
                    if (pk, vers[v_idx]) in used_shared:
                        closes, net, _, _ = _eval_pair_target(dep_id, pk, v_mask)
                        if closes and (best_net is None or net > best_net):
                            best_net = net
                            best_v_idx = v_idx
                if best_v_idx >= 0:
                    used_pairs.add((dep_id, pk))
                    out.append({"deployment_id": dep_id, "package": pk, "version": vers[best_v_idx]})
                    continue
            for v_idx, v_mask in pkg_unique_targets[pk]:
                if v_idx < next_idx:
                    continue
                closes, net, _, _ = _eval_pair_target(dep_id, pk, v_mask)
                if closes and (best_net is None or net > best_net or (net == best_net and v_idx > best_v_idx)):
                    best_net = net
                    best_v_idx = v_idx
            if best_v_idx >= 0:
                if pk[0] == "plain":
                    fallback_plain.append((best_net, dep_id, pk, best_v_idx))
                else:
                    fallback_nonplain.setdefault((pk, best_v_idx), []).append((dep_id, best_net))

        fb_items: list[tuple[float, int, object]] = []
        for sc, dep_id, pk, v_idx in fallback_plain:
            fb_items.append((sc, 0, (dep_id, pk, v_idx)))
        for (pk, v_idx), dlist in fallback_nonplain.items():
            fb_items.append((sum(x[1] for x in dlist), 1, (pk, v_idx, dlist)))
        fb_items.sort(key=lambda x: (-x[0], x[1], str(x[2])))
        for _, kind, payload in fb_items:
            if slots_used >= slots:
                break
            if kind == 0:
                dep_id, pk, v_idx = payload
                if (dep_id, pk) in used_pairs:
                    continue
                used_pairs.add((dep_id, pk))
                out.append({"deployment_id": dep_id, "package": pk, "version": releases[pk][v_idx]})
                slots_used += 1
            else:
                pk, v_idx, dlist = payload
                target_key = releases[pk][v_idx]
                added = False
                for dep_id, _ in sorted(dlist):
                    if (dep_id, pk) not in used_pairs:
                        used_pairs.add((dep_id, pk))
                        out.append({"deployment_id": dep_id, "package": pk, "version": target_key})
                        added = True
                if added and (pk, target_key) not in used_shared:
                    used_shared.add((pk, target_key))
                    slots_used += 1

    if slots_used >= slots:
        return out

    # 10. Selective proactive upgrades for remaining slots (bundled for non-plain).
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
            if (pk, target_key) in used_shared:
                for dep_id in sorted(elig_deps):
                    if (dep_id, pk) in used_pairs:
                        continue
                    cur = eligible_today[dep_id][2][pk]
                    if cur < target_key and _proactive_value(dep_id, pk, cur, safe_idx, n) > 0.0:
                        used_pairs.add((dep_id, pk))
                        out.append({"deployment_id": dep_id, "package": pk, "version": target_key})
                continue
            members_p: list[str] = []
            tot_val = 0.0
            for dep_id in elig_deps:
                if (dep_id, pk) in used_pairs:
                    continue
                cur = eligible_today[dep_id][2][pk]
                if not (cur < target_key):
                    continue
                pval = _proactive_value(dep_id, pk, cur, safe_idx, n)
                if pval > 0.0:
                    members_p.append(dep_id)
                    tot_val += pval
            if members_p:
                members_p.sort()
                pro_cands.append((tot_val, 1, pk, safe_idx, members_p))
        else:
            for dep_id in elig_deps:
                if (dep_id, pk) in used_pairs:
                    continue
                cur = eligible_today[dep_id][2][pk]
                if not (cur < target_key):
                    continue
                pval = _proactive_value(dep_id, pk, cur, safe_idx, n)
                if pval > 0.0:
                    pro_cands.append((pval, 0, pk, safe_idx, [dep_id]))

    pro_cands.sort(key=lambda x: (-x[0], x[1], x[2], x[4][0]))
    for _, kind, pk, safe_idx, dlist in pro_cands:
        if slots_used >= slots:
            break
        target_key = releases[pk][safe_idx]
        added = False
        for dep_id in dlist:
            if (dep_id, pk) not in used_pairs:
                used_pairs.add((dep_id, pk))
                out.append({"deployment_id": dep_id, "package": pk, "version": target_key})
                added = True
        if added:
            if kind == 1:
                if (pk, target_key) not in used_shared:
                    used_shared.add((pk, target_key))
                    slots_used += 1
            else:
                slots_used += 1

    return out
