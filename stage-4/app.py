"""Exposure — Stage 2 HTTP service. Stdlib only.

Persistence: a snapshot file plus an append-only journal. Every state change (including
idempotency records of refusals) is appended and fsync'd before the response is sent.
On start, the snapshot is loaded, the journal replayed, and the result compacted.
All requests are serialized under one lock.

Packages are identified internally by the string "<ecosystem>:<name>"; versions are kept
as the text the request wrote, with order keys from versions.py.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sys
import threading
import time
from bisect import bisect_left, bisect_right
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qsl, unquote

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import depsolve  # noqa: E402
import reference_policy  # noqa: E402
import versions  # noqa: E402

try:  # the module seat's planner, when present
    import planner as _planner  # noqa: E402
except Exception:  # pylint: disable=broad-except
    _planner = None

DATA_DIR = os.environ.get("DATA_DIR", os.path.join(HERE, "data"))
SNAP = os.path.join(DATA_DIR, "snapshot.json")
JOURNAL = os.path.join(DATA_DIR, "journal.log")
DASHBOARD = os.path.join(HERE, "dashboard.html")
EXPORT_SALT_V1 = b"exposure-stage-1-export-v1"
EXPORT_SALT_V2 = b"exposure-stage-2-export-v2"
EXPORT_SALT_V3 = b"exposure-stage-3-export-v3"
EXPORT_SALT_V4 = b"exposure-stage-4-export-v4"
PLANNER_BUDGET = 0.3

PKG_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
ECOS = versions.ECOSYSTEMS

PLACEHOLDER = (b"<!doctype html><html><head><meta charset='utf-8'><title>Exposure</title></head>"
               b"<body><h1>Exposure dashboard</h1><p>Dashboard not installed.</p></body></html>")


class ApiError(Exception):
    def __init__(self, status, code):
        super().__init__(code)
        self.status = status
        self.code = code


def bad():
    return ApiError(422, "validation_failed")


# ---------------------------------------------------------------- helpers

def is_int(x):
    return type(x) is int  # noqa: E721  (bool excluded)


def pkey(eco, name):
    return eco + ":" + name


def split_pk(pk):
    eco, _, name = pk.partition(":")
    return eco, name


def vkey(pk, text):
    """Order key of `text` in pk's ecosystem; ApiError 422 when invalid."""
    try:
        return versions.parse(split_pk(pk)[0], text)
    except (ValueError, TypeError):
        raise bad() from None


def check_fields(obj, required, optional=()):
    if not isinstance(obj, dict):
        raise bad()
    for k in obj:
        if k not in required and k not in optional:
            raise bad()
    for k in required:
        if k not in obj:
            raise bad()


def check_day(x):
    if not is_int(x) or x < 0:
        raise bad()
    return x


def check_id(x):
    if not isinstance(x, str) or not ID_RE.fullmatch(x):
        raise bad()
    return x


def check_pkg(x):
    if not isinstance(x, str) or not PKG_RE.fullmatch(x):
        raise bad()
    return x


def check_eco(obj):
    eco = obj.get("ecosystem", "plain")
    if eco not in ECOS or not isinstance(eco, str):
        raise bad()
    return eco


def check_windows(w):
    if not isinstance(w, list) or not w:
        raise bad()
    seen = set()
    for d in w:
        if not is_int(d) or d < 0 or d > 6 or d in seen:
            raise bad()
        seen.add(d)
    return list(w)


def check_crit(c):
    if not is_int(c) or c < 1 or c > 5:
        raise bad()
    return c


def fix_by_for(opened, severity):
    if severity >= 90:
        return opened + 7
    if severity >= 70:
        return opened + 30
    if severity >= 40:
        return opened + 90
    return opened + 180


def in_ranges(v, ranges):
    for lo, hi in ranges:
        if (lo is None or v >= lo) and (hi is None or v < hi):
            return True
    return False


def validate_reset(body):
    check_fields(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    tokens = set()

    def tok(t):
        if not isinstance(t, str) or not t or t in tokens:
            raise bad()
        tokens.add(t)
        return t

    for k in ("feed_token", "scanner_token", "ops_token"):
        tok(body[k])
    if not isinstance(body["teams"], list) or not isinstance(body["deployments"], list):
        raise bad()
    teams = {}
    for t in body["teams"]:
        check_fields(t, ("team_id", "token"))
        tid = check_id(t["team_id"])
        if tid in teams:
            raise bad()
        teams[tid] = tok(t["token"])
    deps = {}
    for d in body["deployments"]:
        check_fields(d, ("deployment_id", "team_id", "criticality", "windows"))
        did = check_id(d["deployment_id"])
        if did in deps or d["team_id"] not in teams:
            raise bad()
        deps[did] = {"team_id": d["team_id"], "criticality": check_crit(d["criticality"]),
                     "windows": check_windows(d["windows"])}
    return teams, deps


# ---------------------------------------------------------------- state

class State:
    """In-memory model, derived from ordered events. `snap()`/`load()` round-trip it as JSON.

    Every accepted (2xx) request gets a sequence number; moments are ordered by (day, seq).
      scans[did]  = [[day, seq, {pk: (key, text)}], ...]            sorted by (day, seq)
      revs[aid]   = [[day, seq, ranges_keys, ranges_text, severity]] publication + amendments
      gone[aid]   = (day, seq) of the withdrawal
      rises       = [[day, seq], ...] each time the highest accepted day rose
    Exposure intervals per deployment are recomputed from these on demand and cached:
    (did, None) for everything known now; (did, cutoff) for "known" reads (never invalidated:
    later requests all have seq >= cutoff).
    Days before `legacy_day` (a stage-3 or older import) are read from the imported history.
    """

    def __init__(self):
        self.load(empty_snapshot())

    # -- serialization
    def load(self, s):
        self.max_day = s["max_day"]
        self.floor = s.get("floor", 0)
        self.seq = s.get("seq", 0)
        self.rises = [list(r) for r in s.get("rises", [])]
        self.legacy_day = s.get("legacy_day")          # None: no imported history
        self.scan_floor = s.get("scan_floor", 0)
        self.known_floor = s.get("known_floor", 0)
        self.teams = dict(s["teams"])
        self.callers = dict(s["callers"])
        self.used_tokens = set(s["used_tokens"])
        self.token_to_caller = {t: c for c, t in self.callers.items()}
        self.releases = {}
        self.rel_text = {}
        self.rel_order = {}
        self.reqs = {}
        self.reqs_view = {}
        self.yanked = {}
        reqs = s.get("requires", {})
        for pk, texts in s["releases"].items():
            rq = reqs.get(pk, {})
            for t in texts:
                self._add_release(pk, t, rq.get(t, []))
        for pk, texts in s["yanked"].items():
            for t in texts:
                self.yanked.setdefault(pk, set()).add(versions.parse(split_pk(pk)[0], t))
        self.deps = {}
        self.dep_hist = {}
        self.hist_days = {}
        self.scans = {}
        self.base = {}
        self.ran = {}                                      # pk -> set(did) ever run
        for did, d in s["deployments"].items():
            self.deps[did] = {"team_id": d["team_id"], "criticality": d["criticality"],
                              "windows": list(d["windows"]), "packages": {},
                              "last_scan_day": None,
                              "freezes": [list(f) for f in d.get("freezes", [])]}
            self.dep_hist[did] = []
            self.hist_days[did] = []
            for day, crit, win, pk_text, lsd in d["history"]:
                self.dep_hist[did].append([day, crit, list(win),
                                           None if pk_text is None else self._pkgs(pk_text),
                                           lsd])
                self.hist_days[did].append(day)
            self.scans[did] = [[day, seq, self._pkgs(p)] for day, seq, p in d.get("scans", [])]
            b = d.get("base")
            if b is not None:
                self.base[did] = {"pkgs": self._pkgs(b["pkgs"]), "open": dict(b["open"]),
                                  "lsd": b.get("lsd")}
                for pk in b["pkgs"]:
                    self.ran.setdefault(pk, set()).add(did)
            for _, _, p in self.scans[did]:
                for pk in p:
                    self.ran.setdefault(pk, set()).add(did)
            self._refresh_current(did)
        self.advs = {}
        self.pkg_advs = {}
        self.revs = {}
        self.gone = {}
        for aid, a in s["advisories"].items():
            pk = a["package"]
            eco = split_pk(pk)[0]
            self.advs[aid] = {"package": pk, "likelihood": a["likelihood"],
                              "published_day": a["published_day"],
                              "exploited_day": a["exploited_day"],
                              "flag_day": a.get("flag_day", a["exploited_day"]),
                              "amended_day": a.get("amended_day"),
                              "withdrawn_day": a.get("withdrawn_day")}
            self.pkg_advs.setdefault(pk, []).append(aid)
            self.revs[aid] = [[day, seq, self._ranges(eco, rt), rt, sev]
                              for day, seq, rt, sev in a["revs"]]
            if a.get("gone") is not None:
                self.gone[aid] = tuple(a["gone"])
        self.accepts = {}
        for did, aid, frm, until in s.get("acceptances", []):
            self.accepts.setdefault((did, aid), []).append([frm, until])
        self.legacy_intervals = {did: [list(x) for x in lst]
                                 for did, lst in s.get("legacy_intervals", {}).items()}
        self.plans = {int(k): v for k, v in s["plans"].items()}
        self.idem = {c: dict(m) for c, m in s["idem"].items()}
        self.sorted_deps = sorted(self.deps)
        self.iv_cache = {}
        self.iv_live = {}
        self.via_cache = {}
        self.fleet_static = None

    def _pkgs(self, pk_text):
        return {pk: (versions.parse(split_pk(pk)[0], t), t) for pk, t in pk_text.items()}

    @staticmethod
    def _ranges(eco, ranges_text):
        return [(None if lo is None else versions.parse(eco, lo),
                 None if hi is None else versions.parse(eco, hi)) for lo, hi in ranges_text]

    def _add_release(self, pk, text, requires_view):
        eco = split_pk(pk)[0]
        k = versions.parse(eco, text)
        ks = self.releases.setdefault(pk, [])
        ks.insert(bisect_left(ks, k), k)
        self.rel_text.setdefault(pk, {})[k] = text
        self.rel_order.setdefault(pk, []).append(text)
        self.reqs_view.setdefault(pk, {})[k] = requires_view
        rq = []
        for r in requires_view:
            rg = r["range"]
            rq.append((pkey(eco, r["package"]),
                       None if rg["introduced"] is None else versions.parse(eco, rg["introduced"]),
                       None if rg["fixed"] is None else versions.parse(eco, rg["fixed"])))
        self.reqs.setdefault(pk, {})[k] = rq
        self.fleet_static = None

    def snap(self):
        return {
            "format_version": 4,
            "max_day": self.max_day, "floor": self.floor, "seq": self.seq,
            "rises": self.rises, "legacy_day": self.legacy_day,
            "scan_floor": self.scan_floor, "known_floor": self.known_floor,
            "teams": self.teams, "callers": self.callers,
            "used_tokens": sorted(self.used_tokens),
            "deployments": {did: {
                "team_id": d["team_id"], "criticality": d["criticality"],
                "windows": d["windows"], "freezes": d["freezes"],
                "history": [[h[0], h[1], h[2],
                             None if h[3] is None else {pk: v[1] for pk, v in h[3].items()},
                             h[4]] for h in self.dep_hist[did]],
                "scans": [[day, seq, {pk: v[1] for pk, v in p.items()}]
                          for day, seq, p in self.scans[did]],
                "base": None if did not in self.base else {
                    "pkgs": {pk: v[1] for pk, v in self.base[did]["pkgs"].items()},
                    "open": self.base[did]["open"], "lsd": self.base[did]["lsd"]}}
                for did, d in self.deps.items()},
            "releases": {pk: list(ts) for pk, ts in self.rel_order.items()},
            "requires": {pk: {self.rel_text[pk][k]: v for k, v in m.items() if v}
                         for pk, m in self.reqs_view.items()},
            "yanked": {pk: [self.rel_text[pk][k] for k in sorted(ks)]
                       for pk, ks in self.yanked.items()},
            "advisories": {aid: {"package": a["package"], "likelihood": a["likelihood"],
                                 "published_day": a["published_day"],
                                 "exploited_day": a["exploited_day"],
                                 "flag_day": a["flag_day"],
                                 "amended_day": a["amended_day"],
                                 "withdrawn_day": a["withdrawn_day"],
                                 "revs": [[r[0], r[1], r[3], r[4]] for r in self.revs[aid]],
                                 "gone": None if aid not in self.gone else list(self.gone[aid])}
                           for aid, a in self.advs.items()},
            "acceptances": [[did, aid, f, u] for (did, aid), lst in self.accepts.items()
                            for f, u in lst],
            "legacy_intervals": self.legacy_intervals,
            "plans": {str(k): v for k, v in self.plans.items()},
            "idem": self.idem,
        }

    # -- journal application (deterministic)
    def apply(self, e):
        if e.get("day") is not None:
            self.seq += 1
            if e["day"] > self.max_day:
                self.rises.append([e["day"], self.seq])
        op = e.get("op")
        if op:
            getattr(self, "op_" + op)(**e["args"])
        if e.get("day") is not None and e["day"] > self.max_day:
            self.max_day = e["day"]
        if e.get("idem"):
            caller, key, rec = e["idem"]
            self.idem.setdefault(caller, {})[key] = rec

    def _push_hist(self, did, day):
        d = self.deps[did]
        entry = [day, d["criticality"], list(d["windows"]), None, None]
        hist, days = self.dep_hist[did], self.hist_days[did]
        if days and days[-1] == day:
            hist[-1] = entry
        else:
            hist.append(entry)
            days.append(day)

    def _invalidate_pkg(self, pk, aid, day):
        # A feed request is the latest moment of every deployment: extend live views.
        for did in self.ran.get(pk, ()):
            live = self.iv_live.get(did)
            if live is not None:
                self._step(live, day, self.seq, 1, aid, None)

    def _refresh_current(self, did):
        d = self.deps[did]
        sc = self.scans[did]
        if sc:
            d["packages"] = sc[-1][2]
            d["last_scan_day"] = sc[-1][0]
        elif did in self.base:
            d["packages"] = self.base[did]["pkgs"]
            d["last_scan_day"] = self.base[did]["lsd"]
        else:
            d["packages"] = {}
            d["last_scan_day"] = None
        self.via_cache.pop(did, None)

    def op_release(self, package, version, day, requires=()):
        self._add_release(package, version, list(requires))

    def op_advisory(self, advisory_id, package, ranges, severity, likelihood, day):
        eco = split_pk(package)[0]
        self.advs[advisory_id] = {"package": package, "likelihood": likelihood,
                                  "published_day": day, "exploited_day": None,
                                  "flag_day": None, "amended_day": None, "withdrawn_day": None}
        self.pkg_advs.setdefault(package, []).append(advisory_id)
        self.revs[advisory_id] = [[day, self.seq, self._ranges(eco, ranges), ranges, severity]]
        self._invalidate_pkg(package, advisory_id, day)

    def op_amend(self, advisory_id, day, ranges=None, severity=None):
        a = self.advs[advisory_id]
        last = self.revs[advisory_id][-1]
        eco = split_pk(a["package"])[0]
        rt = last[3] if ranges is None else ranges
        rk = last[2] if ranges is None else self._ranges(eco, ranges)
        sev = last[4] if severity is None else severity
        self.revs[advisory_id].append([day, self.seq, rk, rt, sev])
        a["amended_day"] = day
        self._invalidate_pkg(a["package"], advisory_id, day)

    def op_withdraw(self, advisory_id, day):
        a = self.advs[advisory_id]
        self.gone[advisory_id] = (day, self.seq)
        a["withdrawn_day"] = day
        self._invalidate_pkg(a["package"], advisory_id, day)

    def op_exploited(self, advisory_id, day, since=None):
        a = self.advs[advisory_id]
        a["exploited_day"] = day if since is None else since
        a["flag_day"] = day

    def op_yank(self, package, version, day):
        self.yanked.setdefault(package, set()).add(versions.parse(split_pk(package)[0], version))

    def op_freeze(self, deployment_id, frm, until, day):
        self.deps[deployment_id]["freezes"].append([frm, until])

    def op_accept(self, deployment_id, advisory_id, frm, until):
        self.accepts.setdefault((deployment_id, advisory_id), []).append([frm, until])

    def op_scan(self, deployment_id, packages, day):
        new = {pk: (versions.parse(split_pk(pk)[0], t), t) for pk, t in packages}
        sc = self.scans[deployment_id]
        entry = [day, self.seq, new]
        i = len(sc)
        while i > 0 and (sc[i - 1][0], sc[i - 1][1]) > (day, self.seq):
            i -= 1
        sc.insert(i, entry)
        for pk in new:
            self.ran.setdefault(pk, set()).add(deployment_id)
        live = self.iv_live.get(deployment_id)
        if live is not None:
            if i == len(sc) - 1 and (self.max_day is None or day >= self.max_day):
                self._step(live, day, self.seq, 0, new, None)
            else:  # a late scan rewrites this deployment's history
                del self.iv_live[deployment_id]
        self._refresh_current(deployment_id)

    def op_change(self, deployment_id, day, criticality=None, windows=None):
        dep = self.deps[deployment_id]
        if criticality is not None:
            dep["criticality"] = criticality
        if windows is not None:
            dep["windows"] = list(windows)
        self._push_hist(deployment_id, day)

    def op_token(self, caller, token, day):
        old = self.callers.get(caller)
        if old is not None:
            self.token_to_caller.pop(old, None)
        self.callers[caller] = token
        self.token_to_caller[token] = caller
        self.used_tokens.add(token)

    def op_plan(self, day, slots, upgrades):
        self.plans[day] = {"day": day, "slots": slots, "upgrades": upgrades}

    # -- knowledge
    def cutoff(self, known):
        """Sequence numbers below this were accepted by the end of day `known` (None: all)."""
        if known is None or known >= self.max_day:
            return None
        days = [r[0] for r in self.rises]
        i = bisect_right(days, known)
        return self.rises[i][1] if i < len(self.rises) else None

    def covering(self, aid, day, seq, cut):
        g = self.gone.get(aid)
        if g is not None and (g[0], g[1]) <= (day, seq) and (cut is None or g[1] < cut):
            return None
        found = None
        for r in self.revs[aid]:
            if (r[0], r[1]) <= (day, seq) and (cut is None or r[1] < cut):
                found = r
            else:
                break
        return found

    def severity_on(self, aid, day):
        sev = None
        for r in self.revs[aid]:
            if r[0] <= day:
                sev = r[4]
            else:
                break
        return sev if sev is not None else self.revs[aid][0][4]

    def intervals(self, did, cut=None):
        """[[aid, opened_day, closed_day|None], ...] for moments after the import boundary."""
        if cut is None:
            live = self.iv_live.get(did)
            if live is None:
                live = self._build(did, None)
                self.iv_live[did] = live
            return live[0]
        ck = (did, cut)
        got = self.iv_cache.get(ck)
        if got is not None:
            return got
        out = self._build(did, cut)[0]
        self.iv_cache[ck] = out
        if len(self.iv_cache) > 4000:
            for k in list(self.iv_cache)[:1000]:
                self.iv_cache.pop(k, None)
        return out

    def _build(self, did, cut):
        moments = []
        for day, seq, p in self.scans[did]:
            if cut is None or seq < cut:
                moments.append((day, seq, 0, p))
        pks = set()
        for _, _, _, p in moments:
            pks.update(p)
        b = self.base.get(did)
        if b is not None:
            pks.update(b["pkgs"])
        for pk in pks:
            for aid in self.pkg_advs.get(pk, ()):
                for r in self.revs[aid]:
                    if cut is None or r[1] < cut:
                        moments.append((r[0], r[1], 1, aid))
                g = self.gone.get(aid)
                if g is not None and (cut is None or g[1] < cut):
                    moments.append((g[0], g[1], 1, aid))
        moments.sort(key=lambda m: (m[0], m[1]))
        live = [[], {}, None]
        if b is not None:
            live[2] = b["pkgs"]
            for aid, opened in b["open"].items():
                rec = [aid, opened, None]
                live[0].append(rec)
                live[1][aid] = rec
        for day, seq, kind, x in moments:
            self._step(live, day, seq, kind, x, cut)
        return live

    def _step(self, live, day, seq, kind, x, cut):
        """Apply one moment (a scan, or an advisory revision) to [out, held, running]."""
        out, held, running = live
        if kind == 0:
            prev = running or {}
            running = live[2] = x
            check = set()
            for pk in set(prev) | set(running):
                if prev.get(pk) != running.get(pk):
                    check.update(self.pkg_advs.get(pk, ()))
        else:
            if running is None:
                return
            check = (x,)
        for aid in check:
            pk = self.advs[aid]["package"]
            v = running.get(pk)
            rev = None if v is None else self.covering(aid, day, seq, cut)
            holds = rev is not None and in_ranges(v[0], rev[2])
            rec = held.get(aid)
            if holds:
                if rec is None:
                    rec = [aid, day, None]
                    out.append(rec)
                    held[aid] = rec
            elif rec is not None:
                rec[2] = day
                del held[aid]

    def cut_for(self, did, day, cut):
        """Requests accepted after the cutoff only change what a deployment ran on or
        before `day` (<= known) when they are late scans of it; otherwise the full
        history gives the same view, so share its cached intervals."""
        if cut is None:
            return None
        for sday, seq, _p in self.scans[did]:
            if seq >= cut and sday <= day:
                return cut
        return None

    def open_now(self, did):
        """{aid: opened_day} of exposures that hold now."""
        return {r[0]: r[1] for r in self.intervals(did) if r[2] is None}

    def open_at(self, did, day, cut=None):
        if self.legacy_day is not None and day < self.legacy_day:
            out = {}
            for aid, opened, fix_by, closed in self.legacy_intervals.get(did, ()):
                if opened <= day and (closed is None or closed > day):
                    out[aid] = opened
            return out
        cut = self.cut_for(did, day, cut)
        out = {}
        for aid, opened, closed in self.intervals(did, cut):
            if opened <= day and (closed is None or closed > day):
                out[aid] = opened
        return out

    def pkgs_at(self, did, day, cut=None):
        """(packages, last_scan_day) at the end of `day`."""
        if self.legacy_day is not None and day < self.legacy_day:
            h = self.hist_at(did, day)
            return (h[3] or {}), h[4]
        found = None
        for sday, seq, p in self.scans[did]:
            if sday > day:
                break
            if cut is None or seq < cut:
                found = (p, sday)
        if found is not None:
            return found
        b = self.base.get(did)
        if b is not None:
            return b["pkgs"], b["lsd"]
        return {}, None

    def hist_at(self, did, day):
        i = bisect_right(self.hist_days[did], day) - 1
        return self.dep_hist[did][max(i, 0)]

    def until_on(self, did, aid, day):
        best = None
        for f, u in self.accepts.get((did, aid), ()):
            if f <= day <= u and (best is None or u > best):
                best = u
        return best

    # -- requirements / via
    def needs(self, pk, k):
        return self.reqs.get(pk, {}).get(k, ())

    def via_of(self, packages):
        edges = {pk: [r[0] for r in self.needs(pk, v[0]) if r[0] in packages]
                 for pk, v in packages.items()}
        required = {d for found in edges.values() for d in found}
        via = {pk: set() for pk in packages}
        for top in packages:
            if top in required:
                continue
            name = split_pk(top)[1]
            seen, stack = set(), [top]
            while stack:
                cur = stack.pop()
                if cur not in seen:
                    seen.add(cur)
                    via[cur].add(name)
                    stack.extend(edges[cur])
        return {pk: sorted(names) for pk, names in via.items()}

    def via_now(self, did):
        got = self.via_cache.get(did)
        if got is None:
            got = self.via_cache[did] = self.via_of(self.deps[did]["packages"])
        return got

    # -- views
    def dep_view(self, did, packages=None, lsd=None):
        d = self.deps[did]
        pks = d["packages"] if packages is None else packages
        return self._dep_view(did, d["team_id"], d["criticality"], d["windows"], pks,
                              d["last_scan_day"] if packages is None else lsd)

    @staticmethod
    def _dep_view(did, team, crit, windows, pks, lsd):
        items = []
        for pk in pks:
            eco, name = split_pk(pk)
            items.append((eco, name, pks[pk][1]))
        items.sort(key=lambda x: (x[0], x[1]))
        return {"deployment_id": did, "team_id": team, "criticality": crit,
                "windows": list(windows),
                "packages": [{"ecosystem": e, "package": n, "version": t} for e, n, t in items],
                "last_scan_day": lsd}

    def dep_view_at(self, did, day):
        h = self.hist_at(did, day)
        pkgs, lsd = self.pkgs_at(did, day)
        return self._dep_view(did, self.deps[did]["team_id"], h[1], h[2], pkgs, lsd)

    def release_view(self, pk, k):
        eco, name = split_pk(pk)
        return {"ecosystem": eco, "package": name, "version": self.rel_text[pk][k],
                "requires": self.reqs_view[pk][k]}

    def adv_view(self, aid):
        a = self.advs[aid]
        last = self.revs[aid][-1]
        eco, name = split_pk(a["package"])
        return {"advisory_id": aid, "ecosystem": eco, "package": name,
                "ranges": [{"introduced": lo, "fixed": hi} for lo, hi in last[3]],
                "severity": last[4], "likelihood": a["likelihood"],
                "published_day": a["published_day"], "exploited_day": a["exploited_day"],
                "amended_day": a["amended_day"], "withdrawn_day": a["withdrawn_day"]}

    def exposure_row(self, did, aid, opened, day, pkgs, via, known=None):
        """One exposure record as read on `day` (as known at the end of `known`)."""
        a = self.advs[aid]
        pk = a["package"]
        eco, name = split_pk(pk)
        due = fix_by_for(opened, self.severity_on(aid, day))
        ex = a["exploited_day"]
        exploited = ex is not None and ex <= day and (known is None or a["flag_day"] <= known)
        until = self.until_on(did, aid, day)
        return {"deployment_id": did, "advisory_id": aid, "ecosystem": eco, "package": name,
                "version": pkgs[pk][1] if pk in pkgs else None,
                "via": via.get(pk, []),
                "opened_day": opened, "fix_by": due,
                "exploited": exploited,
                "overdue": day > due and until is None,
                "accepted_until": until}

    def weight_of(self, did, aid, opened, day, crit, known=None):
        if self.until_on(did, aid, day) is not None:
            return 0
        a = self.advs[aid]
        sev = self.severity_on(aid, day)
        w = crit * sev
        ex = a["exploited_day"]
        if ex is not None and ex <= day and (known is None or a["flag_day"] <= known):
            w *= 10
        if day > fix_by_for(opened, sev):
            w *= 5
        return w

    def frozen(self, did, day):
        for f, u in self.deps[did]["freezes"]:
            if f <= day <= u:
                return True
        return False

    def live_releases(self, pk):
        ks = self.releases.get(pk, [])
        y = self.yanked.get(pk)
        if not y:
            return ks
        return [k for k in ks if k not in y]

    def requires_fleet(self):
        if self.fleet_static is None:
            self.fleet_static = {
                split_pk(pk): {k: [(split_pk(r[0]), r[1], r[2]) for r in lst]
                               for k, lst in m.items()}
                for pk, m in self.reqs.items()}
        return self.fleet_static

    def fleet(self, day):
        tup = {}

        def t(pk):
            r = tup.get(pk)
            if r is None:
                r = tup[pk] = split_pk(pk)
            return r

        advs = {}
        for aid, a in self.advs.items():
            if aid in self.gone:
                continue
            last = self.revs[aid][-1]
            advs[aid] = {"package": t(a["package"]), "ranges": list(last[2]),
                         "severity": last[4], "likelihood": a["likelihood"],
                         "published_day": a["published_day"],
                         "exploited_day": a["exploited_day"]}
        exps = []
        for did in self.sorted_deps:
            m = self.open_now(did)
            for aid in sorted(m):
                if aid not in advs:
                    continue
                exps.append({"deployment_id": did, "advisory_id": aid,
                             "package": advs[aid]["package"], "opened_day": m[aid],
                             "fix_by": fix_by_for(m[aid], advs[aid]["severity"]),
                             "accepted_until": self.until_on(did, aid, day)})
        return {
            "deployments": {did: {"criticality": d["criticality"], "windows": list(d["windows"]),
                                  "packages": {t(pk): v[0] for pk, v in d["packages"].items()},
                                  "freezes": [tuple(f) for f in d["freezes"]]}
                            for did, d in self.deps.items()},
            "releases": {t(pk): list(self.live_releases(pk)) for pk in self.releases},
            "requires": self.requires_fleet(),
            "advisories": advs,
            "exposures": exps,
        }


def empty_snapshot():
    return {"format_version": 4, "max_day": 0, "floor": 0, "seq": 0, "rises": [],
            "legacy_day": None, "scan_floor": 0, "known_floor": 0,
            "teams": {}, "callers": {}, "used_tokens": [], "deployments": {},
            "releases": {}, "requires": {}, "yanked": {}, "advisories": {},
            "acceptances": [], "legacy_intervals": {}, "plans": {}, "idem": {}}


def snapshot_from_reset(body):
    teams, deps = validate_reset(body)
    callers = {"feed": body["feed_token"], "scanner": body["scanner_token"],
               "ops": body["ops_token"]}
    for tid, t in teams.items():
        callers["team:" + tid] = t
    s = empty_snapshot()
    s["teams"] = {tid: {} for tid in teams}
    s["callers"] = callers
    s["used_tokens"] = sorted(callers.values())
    s["deployments"] = {did: {"team_id": d["team_id"], "criticality": d["criticality"],
                              "windows": d["windows"], "freezes": [],
                              "history": [[-1, d["criticality"], d["windows"], None, None]],
                              "scans": [], "base": None}
                        for did, d in deps.items()}
    return s


def v1_to_v2(s1):
    """A stage-1 export state, with every package in `plain` (stage-2 snapshot shape)."""
    def vs(v):
        return "%d.%d.%d" % tuple(v)

    s = {"format_version": 2, "max_day": s1["max_day"], "teams": s1["teams"],
         "callers": s1["callers"], "used_tokens": s1["used_tokens"], "yanked": {}}
    s["deployments"] = {did: {"team_id": d["team_id"], "criticality": d["criticality"],
                              "windows": d["windows"],
                              "packages": {pkey("plain", p): vs(v)
                                           for p, v in d["packages"].items()},
                              "last_scan_day": d["last_scan_day"], "freezes": []}
                        for did, d in s1["deployments"].items()}
    s["releases"] = {pkey("plain", p): [vs(v) for v in versions_list]
                     for p, versions_list in s1["releases"].items()}
    s["advisories"] = {aid: {"package": pkey("plain", a["package"]),
                             "ranges": [[None if lo is None else vs(lo),
                                         None if hi is None else vs(hi)]
                                        for lo, hi in a["ranges"]],
                             "severity": a["severity"], "likelihood": a["likelihood"],
                             "published_day": a["published_day"],
                             "exploited_day": a["exploited_day"]}
                       for aid, a in s1["advisories"].items()}
    s["exposures"] = s1["exposures"]
    s["plans"] = s1["plans"]
    s["idem"] = s1["idem"]
    return s


def v2_to_v3(s2):
    """A stage-2 snapshot: releases require nothing; no history before its highest day."""
    s = dict(s2)
    s["format_version"] = 3
    s["floor"] = s2["max_day"]
    s["requires"] = {}
    s["deployments"] = {did: {**d, "history": [[s2["max_day"], d["criticality"], d["windows"],
                                                 d["packages"], d["last_scan_day"]]]}
                        for did, d in s2["deployments"].items()}
    s["intervals"] = {did: [] for did in s2["deployments"]}
    for did, aid, opened, fix_by in s2["exposures"]:
        s["intervals"][did].append([aid, opened, fix_by, None])
    return s


def v3_to_v4(s3):
    """A stage-3 snapshot: its history is kept for days before its highest day; from that day
    on, the imported state is the baseline for moments; no amendments or acceptances."""
    L = s3["max_day"]
    s = empty_snapshot()
    for k in ("max_day", "floor", "teams", "callers", "used_tokens", "releases", "requires",
              "yanked", "plans", "idem"):
        s[k] = s3.get(k, s[k])
    s["floor"] = s3.get("floor", 0)
    s["legacy_day"] = L
    s["scan_floor"] = L
    s["known_floor"] = L
    opened = {}
    for did, lst in s3["intervals"].items():
        for aid, op, fb, closed in lst:
            if closed is None:
                opened.setdefault(did, {})[aid] = op
    s["legacy_intervals"] = s3["intervals"]
    s["deployments"] = {did: {"team_id": d["team_id"], "criticality": d["criticality"],
                              "windows": d["windows"], "freezes": d.get("freezes", []),
                              "history": d["history"], "scans": [],
                              "base": {"pkgs": d["packages"], "open": opened.get(did, {}),
                                       "lsd": d["last_scan_day"]}}
                        for did, d in s3["deployments"].items()}
    s["advisories"] = {aid: {"package": a["package"], "likelihood": a["likelihood"],
                             "published_day": a["published_day"],
                             "exploited_day": a["exploited_day"],
                             "flag_day": a["exploited_day"], "amended_day": None,
                             "withdrawn_day": None,
                             "revs": [[a["published_day"], 0, a["ranges"], a["severity"]]],
                             "gone": None}
                       for aid, a in s3["advisories"].items()}
    return s


# ---------------------------------------------------------------- storage

class Store:
    def __init__(self):
        os.makedirs(DATA_DIR, exist_ok=True)
        self.state = State()
        snap = empty_snapshot()
        if os.path.exists(SNAP):
            with open(SNAP, "rb") as f:
                snap = json.loads(f.read())
        self.state.load(snap)
        if os.path.exists(JOURNAL):
            with open(JOURNAL, "rb") as f:
                data = f.read()
            for line in data.split(b"\n"):
                if not line.strip():
                    continue
                try:
                    e = json.loads(line)
                except ValueError:
                    break  # torn tail: never acknowledged
                self.state.apply(e)
        self.write_snapshot(self.state.snap())  # compact
        self.jf = open(JOURNAL, "ab")
        for did in self.state.deps:  # warm the per-deployment interval cache
            self.state.open_now(did)

    @staticmethod
    def _fsync_dir():
        try:
            fd = os.open(DATA_DIR, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError:
            pass

    def write_snapshot(self, snap):
        tmp = SNAP + ".tmp"
        with open(tmp, "wb") as f:
            f.write(json.dumps(snap, separators=(",", ":")).encode())
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, SNAP)
        jt = JOURNAL + ".tmp"
        with open(jt, "wb") as f:
            f.flush()
            os.fsync(f.fileno())
        os.replace(jt, JOURNAL)
        self._fsync_dir()

    def replace_all(self, snap):
        new = State()
        new.load(snap)
        if getattr(self, "jf", None):
            self.jf.close()
        self.write_snapshot(snap)
        self.jf = open(JOURNAL, "ab")
        for did in new.deps:
            new.open_now(did)
        self.state = new

    def commit(self, entry):
        self.jf.write(json.dumps(entry, separators=(",", ":")).encode() + b"\n")
        self.jf.flush()
        os.fsync(self.jf.fileno())
        self.state.apply(entry)


STORE = None
LOCK = threading.Lock()


# ---------------------------------------------------------------- planning

VALIDATE_BUDGET = 0.3


def valid_plan(st, fleet, day, slots, ups, deadline):
    """Rules 3 (incl. requirements) and 4 (closing sets) with slot counting; returns the
    response upgrades, or None when invalid or not verifiable before `deadline`."""
    if not isinstance(ups, list):
        return None
    wd = day % 7
    used = set()
    shared = set()
    per_dep = {}
    nslots = 0
    out = []
    for u in ups:
        if not isinstance(u, dict):
            return None
        did, pkg, ver = u.get("deployment_id"), u.get("package"), u.get("version")
        if not (isinstance(pkg, tuple) and len(pkg) == 2 and all(isinstance(x, str) for x in pkg)):
            return None
        if pkg[0] not in ECOS:
            return None
        pk = pkey(pkg[0], pkg[1])
        if isinstance(ver, str):
            try:
                ver = versions.parse(pkg[0], ver)
            except ValueError:
                return None
        try:
            hash(ver)
        except TypeError:
            return None
        dep = st.deps.get(did) if isinstance(did, str) else None
        if dep is None or wd not in dep["windows"] or st.frozen(did, day):
            return None
        cur = dep["packages"].get(pk)
        texts = st.rel_text.get(pk, {})
        if cur is None or ver not in texts or ver in st.yanked.get(pk, ()):
            return None
        try:
            if not ver > cur[0]:
                return None
        except TypeError:
            return None
        if (did, pk) in used:
            return None
        used.add((did, pk))
        per_dep.setdefault(did, {})[pkg] = ver
        if pkg[0] == "plain":
            nslots += 1
        elif (pkg, ver) not in shared:
            shared.add((pkg, ver))
            nslots += 1
        out.append({"deployment_id": did, "ecosystem": pkg[0], "package": pkg[1],
                    "version": texts[ver]})
    if nslots > slots:
        return None
    requires = fleet["requires"]
    fdeps = fleet["deployments"]
    for did, upg in per_dep.items():
        if not depsolve.allowed(fdeps[did]["packages"], requires, upg):
            return None
    if nslots < slots:
        releases = fleet["releases"]
        seen = set()
        for did in st.sorted_deps:
            dep = st.deps[did]
            if wd not in dep["windows"] or st.frozen(did, day):
                continue
            running = fdeps[did]["packages"]
            mine = per_dep.get(did, {})
            for aid in st.open_now(did):
                a = fleet["advisories"].get(aid)
                if a is None or st.until_on(did, aid, day) is not None:
                    continue
                pkg = a["package"]
                if pkg in mine:
                    continue
                sig = (did, pkg, tuple(a["ranges"]))
                if sig in seen:
                    continue
                seen.add(sig)
                vs = releases.get(pkg, [])
                cur = running[pkg]
                if not any(not in_ranges(v, a["ranges"]) for v in vs[bisect_right(vs, cur):]):
                    continue
                if time.monotonic() > deadline:
                    return None
                if depsolve.closing_set(running, releases, requires, a["ranges"], pkg,
                                        dict(mine), shared, slots - nslots):
                    return None
    return out


def compute_plan(st, day, slots):
    """Planner result when it passes rules 3/4; otherwise the starting policy. The fleet is
    built once and shared (both policies treat it as read-only). A valid planner result is
    used even when the planner ran long: falling back would only add the reference's cost."""
    fleet = st.fleet(day)
    if _planner is not None:
        try:
            ups = _planner.make_plan(day, slots, fleet)
            got = valid_plan(st, fleet, day, slots, ups, time.monotonic() + VALIDATE_BUDGET)
            if got is not None:
                return got
        except Exception:  # pylint: disable=broad-except
            pass
    ups = reference_policy.make_plan(day, slots, fleet)
    out = []
    for u in ups:
        eco, name = u["package"]
        out.append({"deployment_id": u["deployment_id"], "ecosystem": eco, "package": name,
                    "version": st.rel_text[pkey(eco, name)][u["version"]]})
    return out


# ---------------------------------------------------------------- export / import

def sign(salt, state_obj):
    raw = json.dumps(state_obj, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(salt, raw, hashlib.sha256).hexdigest()


def import_doc(doc):
    if not isinstance(doc, dict) or set(doc) != {"format", "state", "sig"}:
        raise bad()
    fmt, sig, state = doc["format"], doc["sig"], doc["state"]
    if not isinstance(sig, str):
        raise bad()
    try:
        if fmt == "exposure-export-v4":
            if not hmac.compare_digest(sign(EXPORT_SALT_V4, state), sig):
                raise bad()
            snap = state
        elif fmt == "exposure-export-v3":
            if not hmac.compare_digest(sign(EXPORT_SALT_V3, state), sig):
                raise bad()
            snap = v3_to_v4(state)
        elif fmt == "exposure-export-v2":
            if not hmac.compare_digest(sign(EXPORT_SALT_V2, state), sig):
                raise bad()
            snap = v3_to_v4(v2_to_v3(state))
        elif fmt == "exposure-export-v1":
            if not hmac.compare_digest(sign(EXPORT_SALT_V1, state), sig):
                raise bad()
            snap = v3_to_v4(v2_to_v3(v1_to_v2(state)))
        else:
            raise bad()
    except ApiError:
        raise
    except Exception:  # pylint: disable=broad-except
        raise bad() from None
    try:
        State().load(snap)
    except Exception:  # pylint: disable=broad-except
        raise bad() from None
    return snap


# ---------------------------------------------------------------- HTTP

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def send_body(self, status, body, ctype):
        self.send_response(status)
        if body:
            self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def send_json(self, status, payload):
        body = b"" if payload is None else json.dumps(payload).encode()
        self.send_body(status, body, "application/json")

    def read_raw(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        return self.rfile.read(length) if length > 0 else b""

    def do_GET(self):  # noqa: N802
        self.handle_req("GET")

    def do_POST(self):  # noqa: N802
        self.handle_req("POST")

    def do_PUT(self):  # noqa: N802
        self.handle_req("PUT")

    def do_DELETE(self):  # noqa: N802
        self.handle_req("DELETE")

    def do_PATCH(self):  # noqa: N802
        self.handle_req("PATCH")

    def handle_req(self, method):
        raw = self.read_raw()
        if method == "GET" and urlsplit(self.path).path == "/dashboard":
            try:
                with open(DASHBOARD, "rb") as f:
                    page = f.read()
            except OSError:
                page = PLACEHOLDER
            return self.send_body(200, page, "text/html; charset=utf-8")
        try:
            with LOCK:
                status, payload = self.dispatch(method, raw)
        except ApiError as e:
            status, payload = e.status, {"error": {"code": e.code, "message": e.code}}
        except Exception as e:  # pylint: disable=broad-except
            status, payload = 500, {"error": {"code": "internal", "message": str(e)[:200]}}
        self.send_json(status, payload)

    # -- routing
    def dispatch(self, method, raw):
        parts = urlsplit(self.path)
        path = parts.path
        segs = [unquote(s) for s in path.split("/")[1:]]
        if path == "/health" and method == "GET":
            return 200, {"status": "ok"}
        if segs and segs[0] == "_test":
            return self.test_route(method, segs, raw)

        route = None
        pid = None
        if method == "POST" and segs == ["releases"]:
            route = "release"
        elif method == "POST" and segs == ["advisories"]:
            route = "advisory"
        elif method == "POST" and len(segs) == 3 and segs[0] == "advisories" and segs[2] == "exploited":
            route, pid = "exploited", segs[1]
        elif method == "POST" and len(segs) == 3 and segs[0] == "advisories" and segs[2] == "amendments":
            route, pid = "amend", segs[1]
        elif method == "POST" and len(segs) == 3 and segs[0] == "advisories" and segs[2] == "withdrawal":
            route, pid = "withdraw", segs[1]
        elif method == "POST" and segs == ["acceptances"]:
            route = "accept"
        elif method == "GET" and len(segs) == 2 and segs[0] == "advisories":
            route, pid = "get_advisory", segs[1]
        elif method == "POST" and len(segs) == 3 and segs[0] == "deployments" and segs[2] == "scans":
            route, pid = "scan", segs[1]
        elif method == "POST" and len(segs) == 3 and segs[0] == "deployments" and segs[2] == "changes":
            route, pid = "change", segs[1]
        elif method == "GET" and len(segs) == 2 and segs[0] == "deployments":
            route, pid = "get_deployment", segs[1]
        elif method == "POST" and segs == ["tokens"]:
            route = "token"
        elif method == "POST" and segs == ["plans"]:
            route = "plan"
        elif method == "POST" and segs == ["yanks"]:
            route = "yank"
        elif method == "POST" and segs == ["freezes"]:
            route = "freeze"
        elif method == "GET" and segs == ["exposures"]:
            route = "exposures"
        elif method == "GET" and segs == ["summary"]:
            route = "summary"
        if route is None:
            raise ApiError(404, "not_found")

        st = STORE.state
        # 1. token
        auth = self.headers.get("Authorization") or ""
        caller = None
        if auth.startswith("Bearer "):
            caller = st.token_to_caller.get(auth[7:])
        if caller is None:
            raise ApiError(401, "unauthenticated")
        role = "team" if caller.startswith("team:") else caller
        # 2. permission
        allowed = {
            "release": ("feed",), "advisory": ("feed",), "exploited": ("feed",),
            "yank": ("feed",), "amend": ("feed",), "withdraw": ("feed",),
            "accept": ("ops", "team"),
            "scan": ("scanner",), "change": ("ops",), "token": ("ops",), "plan": ("ops",),
            "get_advisory": ("ops",), "summary": ("ops",),
            "get_deployment": ("ops", "team"), "exposures": ("ops", "team"),
            "freeze": ("ops", "team"),
        }[route]
        if role not in allowed:
            raise ApiError(403, "forbidden")
        # 3. path ids
        if route in ("exploited", "get_advisory", "amend", "withdraw") and pid not in st.advs:
            raise ApiError(404, "not_found")
        if route in ("scan", "change", "get_deployment"):
            dep = st.deps.get(pid)
            if dep is None or (role == "team" and dep["team_id"] != caller[5:]):
                raise ApiError(404, "not_found")

        if route == "get_advisory":
            return 200, {"advisory": st.adv_view(pid)}
        if route == "get_deployment":
            q = dict(parse_qsl(parts.query, keep_blank_values=True))
            as_of = self.as_of(st, q)
            if as_of is None:
                return 200, {"deployment": st.dep_view(pid)}
            return 200, {"deployment": st.dep_view_at(pid, as_of)}
        if route == "summary":
            q = dict(parse_qsl(parts.query, keep_blank_values=True))
            as_of = self.as_of(st, q)
            return 200, self.summary(st, as_of, self.known(st, q, as_of))
        if route == "exposures":
            return 200, self.exposures(st, caller, role, parts.query)

        # mutations: 4. body (+ idempotency key header)
        key = self.headers.get("Idempotency-Key")
        if key is None or not (1 <= len(key) <= 200):
            raise bad()
        try:
            body = json.loads(raw) if raw else None
        except (ValueError, UnicodeDecodeError):
            raise bad() from None
        if not isinstance(body, dict):
            raise bad()
        args = getattr(self, "v_" + route)(body, pid)
        canon = json.dumps(body, sort_keys=True, separators=(",", ":"))
        # 5. repeated key
        rec = st.idem.get(caller, {}).get(key)
        if rec is not None:
            if rec[0] != path or rec[1] != canon:
                raise ApiError(409, "idempotency_key_reuse")
            return rec[2], rec[3]
        # 6. stale_time, 7. state
        day = args["day"]
        try:
            if route == "scan":
                if day < max(st.max_day - 14, st.scan_floor):
                    raise ApiError(409, "stale_time")
            elif day < st.max_day:
                raise ApiError(409, "stale_time")
            status, payload, op_args = getattr(self, "m_" + route)(st, args, pid, caller)
        except ApiError as e:
            status, payload, op_args = (e.status, {"error": {"code": e.code, "message": e.code}},
                                        None)
        entry = {"idem": [caller, key, [path, canon, status, payload]]}
        if op_args is not None:
            entry["op"] = route
            entry["args"] = op_args
        if status in (200, 201):
            entry["day"] = day
        STORE.commit(entry)
        return status, payload

    # -- body validation (returns normalized args)
    def v_release(self, b, _pid):
        check_fields(b, ("package", "version", "day"), ("ecosystem", "requires"))
        eco = check_eco(b)
        name = check_pkg(b["package"])
        pk = pkey(eco, name)
        out = {"pk": pk, "key": vkey(pk, b["version"]), "version": b["version"],
               "day": check_day(b["day"])}
        reqs = b.get("requires", [])
        if not isinstance(reqs, list) or len(reqs) > 10:
            raise bad()
        seen = set()
        view = []
        for r in reqs:
            check_fields(r, ("package", "range"))
            rn = check_pkg(r["package"])
            if rn == name or rn in seen:
                raise bad()
            seen.add(rn)
            rg = r["range"]
            check_fields(rg, ("introduced", "fixed"))
            rpk = pkey(eco, rn)
            lo = None if rg["introduced"] is None else vkey(rpk, rg["introduced"])
            hi = None if rg["fixed"] is None else vkey(rpk, rg["fixed"])
            if lo is not None and hi is not None and not lo < hi:
                raise bad()
            view.append({"package": rn, "range": {"introduced": rg["introduced"],
                                                   "fixed": rg["fixed"]}})
        out["requires"] = view
        return out

    def v_yank(self, b, _pid):
        check_fields(b, ("package", "version", "day"), ("ecosystem",))
        eco = check_eco(b)
        pk = pkey(eco, check_pkg(b["package"]))
        return {"pk": pk, "key": vkey(pk, b["version"]), "version": b["version"],
                "day": check_day(b["day"])}

    def v_advisory(self, b, _pid):
        check_fields(b, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"),
                     ("ecosystem",))
        check_id(b["advisory_id"])
        eco = check_eco(b)
        pk = pkey(eco, check_pkg(b["package"]))
        rs = b["ranges"]
        if not isinstance(rs, list) or not 1 <= len(rs) <= 10:
            raise bad()
        ranges = []
        for r in rs:
            check_fields(r, ("introduced", "fixed"))
            lo = None if r["introduced"] is None else vkey(pk, r["introduced"])
            hi = None if r["fixed"] is None else vkey(pk, r["fixed"])
            if lo is not None and hi is not None and not lo < hi:
                raise bad()
            ranges.append([r["introduced"], r["fixed"]])
        sev, lik = b["severity"], b["likelihood"]
        if not is_int(sev) or not 0 <= sev <= 100 or not is_int(lik) or not 0 <= lik <= 1000:
            raise bad()
        return {"advisory_id": b["advisory_id"], "pk": pk, "ranges": ranges,
                "severity": sev, "likelihood": lik, "day": check_day(b["day"])}

    def v_exploited(self, b, _pid):
        check_fields(b, ("day",), ("since",))
        day = check_day(b["day"])
        out = {"day": day, "since": None}
        if "since" in b:
            sn = b["since"]
            if not is_int(sn) or sn < 0 or sn > day:
                raise bad()
            out["since"] = sn
        return out

    def v_amend(self, b, pid):
        check_fields(b, ("day",), ("ranges", "severity"))
        if "ranges" not in b and "severity" not in b:
            raise bad()
        out = {"day": check_day(b["day"]), "ranges": None, "severity": None}
        if "ranges" in b:
            pk = STORE.state.advs[pid]["package"]
            rs = b["ranges"]
            if not isinstance(rs, list) or not 1 <= len(rs) <= 10:
                raise bad()
            ranges = []
            for r in rs:
                check_fields(r, ("introduced", "fixed"))
                lo = None if r["introduced"] is None else vkey(pk, r["introduced"])
                hi = None if r["fixed"] is None else vkey(pk, r["fixed"])
                if lo is not None and hi is not None and not lo < hi:
                    raise bad()
                ranges.append([r["introduced"], r["fixed"]])
            out["ranges"] = ranges
        if "severity" in b:
            sev = b["severity"]
            if not is_int(sev) or not 0 <= sev <= 100:
                raise bad()
            out["severity"] = sev
        return out

    def v_withdraw(self, b, _pid):
        check_fields(b, ("day",))
        return {"day": check_day(b["day"])}

    def v_accept(self, b, _pid):
        check_fields(b, ("deployment_id", "advisory_id", "until", "day"))
        did = check_id(b["deployment_id"])
        aid = check_id(b["advisory_id"])
        day = check_day(b["day"])
        until = b["until"]
        if not is_int(until) or until < day:
            raise bad()
        return {"deployment_id": did, "advisory_id": aid, "until": until, "day": day}

    def v_scan(self, b, _pid):
        check_fields(b, ("day", "packages"))
        day = check_day(b["day"])
        ps = b["packages"]
        if not isinstance(ps, list):
            raise bad()
        seen = {}
        for p in ps:
            check_fields(p, ("package", "version"), ("ecosystem",))
            eco = check_eco(p)
            pk = pkey(eco, check_pkg(p["package"]))
            k = vkey(pk, p["version"])
            if pk in seen:
                raise bad()
            seen[pk] = (k, p["version"])
        return {"day": day, "packages": seen}

    def v_change(self, b, _pid):
        check_fields(b, ("day",), ("criticality", "windows"))
        if "criticality" not in b and "windows" not in b:
            raise bad()
        out = {"day": check_day(b["day"])}
        if "criticality" in b:
            out["criticality"] = check_crit(b["criticality"])
        if "windows" in b:
            out["windows"] = check_windows(b["windows"])
        return out

    def v_freeze(self, b, _pid):
        check_fields(b, ("deployment_id", "from", "until", "day"))
        did = check_id(b["deployment_id"])
        day = check_day(b["day"])
        frm, until = b["from"], b["until"]
        if not is_int(frm) or frm < day or not is_int(until) or until < frm:
            raise bad()
        return {"deployment_id": did, "from": frm, "until": until, "day": day}

    def v_token(self, b, _pid):
        has_role, has_team = "role" in b, "team_id" in b
        if has_role == has_team:
            raise bad()
        if has_role:
            check_fields(b, ("role", "token", "day"))
            if b["role"] not in ("feed", "scanner"):
                raise bad()
            target = b["role"]
        else:
            check_fields(b, ("team_id", "token", "day"))
            target = "team:" + check_id(b["team_id"])
        if not isinstance(b["token"], str) or not b["token"]:
            raise bad()
        return {"target": target, "token": b["token"], "day": check_day(b["day"]),
                "team_id": b.get("team_id"), "role": b.get("role")}

    def v_plan(self, b, _pid):
        check_fields(b, ("day", "slots"))
        s = b["slots"]
        if not is_int(s) or not 0 <= s <= 1000:
            raise bad()
        return {"day": check_day(b["day"]), "slots": s}

    # -- state checks + effect (no mutation here). Returns status, payload, op_args
    def m_release(self, st, a, _pid, _caller):
        pk = a["pk"]
        if a["key"] in st.rel_text.get(pk, ()):
            raise ApiError(409, "already_released")
        eco, name = split_pk(pk)
        return 201, {"release": {"ecosystem": eco, "package": name, "version": a["version"],
                                 "day": a["day"], "requires": a["requires"]}}, \
            {"package": pk, "version": a["version"], "day": a["day"],
             "requires": a["requires"]}

    def m_yank(self, st, a, _pid, _caller):
        pk = a["pk"]
        text = st.rel_text.get(pk, {}).get(a["key"])
        if text is None:
            raise ApiError(409, "unknown_release")
        if a["key"] in st.yanked.get(pk, ()):
            raise ApiError(409, "already_yanked")
        eco, name = split_pk(pk)
        return 200, {"yank": {"ecosystem": eco, "package": name, "version": text,
                              "day": a["day"]}}, \
            {"package": pk, "version": text, "day": a["day"]}

    def m_advisory(self, st, a, _pid, _caller):
        if a["advisory_id"] in st.advs:
            raise ApiError(409, "already_exists")
        eco, name = split_pk(a["pk"])
        view = {"advisory_id": a["advisory_id"], "ecosystem": eco, "package": name,
                "ranges": [{"introduced": lo, "fixed": hi} for lo, hi in a["ranges"]],
                "severity": a["severity"], "likelihood": a["likelihood"],
                "published_day": a["day"], "exploited_day": None,
                "amended_day": None, "withdrawn_day": None}
        return 201, {"advisory": view}, {
            "advisory_id": a["advisory_id"], "package": a["pk"], "ranges": a["ranges"],
            "severity": a["severity"], "likelihood": a["likelihood"], "day": a["day"]}

    def m_exploited(self, st, a, pid, _caller):
        adv = st.advs[pid]
        if adv["withdrawn_day"] is not None:
            raise ApiError(409, "withdrawn")
        if adv["exploited_day"] is not None:
            raise ApiError(409, "already_exploited")
        if a["since"] is not None and a["since"] < adv["published_day"]:
            raise ApiError(409, "before_publication")
        ex = a["day"] if a["since"] is None else a["since"]
        view = {**st.adv_view(pid), "exploited_day": ex}
        return 200, {"advisory": view}, {"advisory_id": pid, "day": a["day"],
                                         "since": a["since"]}

    def m_amend(self, st, a, pid, _caller):
        if st.advs[pid]["withdrawn_day"] is not None:
            raise ApiError(409, "withdrawn")
        view = st.adv_view(pid)
        if a["ranges"] is not None:
            view["ranges"] = [{"introduced": lo, "fixed": hi} for lo, hi in a["ranges"]]
        if a["severity"] is not None:
            view["severity"] = a["severity"]
        view["amended_day"] = a["day"]
        return 200, {"advisory": view}, {"advisory_id": pid, "day": a["day"],
                                         "ranges": a["ranges"], "severity": a["severity"]}

    def m_withdraw(self, st, a, pid, _caller):
        if st.advs[pid]["withdrawn_day"] is not None:
            raise ApiError(409, "withdrawn")
        view = {**st.adv_view(pid), "withdrawn_day": a["day"]}
        return 200, {"advisory": view}, {"advisory_id": pid, "day": a["day"]}

    def m_accept(self, st, a, _pid, caller):
        did, aid = a["deployment_id"], a["advisory_id"]
        dep = st.deps.get(did)
        if dep is None or (caller.startswith("team:") and dep["team_id"] != caller[5:]):
            raise ApiError(404, "not_found")
        if aid not in st.advs or aid not in st.open_now(did):
            raise ApiError(409, "not_exposed")
        return 201, {"acceptance": {"deployment_id": did, "advisory_id": aid, "from": a["day"],
                                    "until": a["until"]}}, \
            {"deployment_id": did, "advisory_id": aid, "frm": a["day"], "until": a["until"]}

    def m_scan(self, st, a, pid, _caller):
        for pk, (k, _t) in a["packages"].items():
            if k not in st.rel_text.get(pk, ()):
                raise ApiError(409, "unknown_release")
        sc = st.scans[pid]
        if sc and sc[-1][0] > a["day"]:
            view = st.dep_view(pid)      # a late scan: what runs now is unchanged
        else:
            view = st.dep_view(pid, a["packages"], a["day"])
        return 200, {"deployment": view}, {
            "deployment_id": pid, "day": a["day"],
            "packages": [[pk, t] for pk, (_k, t) in a["packages"].items()]}

    def m_change(self, st, a, pid, _caller):
        view = st.dep_view(pid)
        if "criticality" in a:
            view["criticality"] = a["criticality"]
        if "windows" in a:
            view["windows"] = list(a["windows"])
        return 200, {"deployment": view}, {"deployment_id": pid, **a}

    def m_freeze(self, st, a, _pid, caller):
        dep = st.deps.get(a["deployment_id"])
        if dep is None or (caller.startswith("team:") and dep["team_id"] != caller[5:]):
            raise ApiError(404, "not_found")
        return 201, {"freeze": {"deployment_id": a["deployment_id"], "from": a["from"],
                                "until": a["until"], "day": a["day"]}}, \
            {"deployment_id": a["deployment_id"], "frm": a["from"], "until": a["until"],
             "day": a["day"]}

    def m_token(self, st, a, _pid, _caller):
        if a["team_id"] is not None and a["team_id"] not in st.teams:
            raise ApiError(404, "not_found")
        if a["token"] in st.used_tokens:
            raise ApiError(409, "token_taken")
        if a["team_id"] is not None:
            view = {"team_id": a["team_id"], "day": a["day"]}
        else:
            view = {"role": a["role"], "day": a["day"]}
        return 200, {"token": view}, {"caller": a["target"], "token": a["token"],
                                      "day": a["day"]}

    def m_plan(self, st, a, _pid, _caller):
        if a["day"] in st.plans:
            raise ApiError(409, "already_planned")
        ups = compute_plan(st, a["day"], a["slots"])
        plan = {"day": a["day"], "slots": a["slots"], "upgrades": ups}
        return 201, {"plan": plan}, {"day": a["day"], "slots": a["slots"], "upgrades": ups}

    # -- reads
    @staticmethod
    def as_of(st, q):
        """The `as_of` day, None when absent; 422 when not a readable day."""
        if "as_of" not in q:
            return None
        t = q["as_of"]
        if not re.fullmatch(r"[0-9]{1,12}", t):
            raise bad()
        d = int(t)
        if d > st.max_day or d < st.floor:
            raise bad()
        return d

    @staticmethod
    def known(st, q, as_of):
        """The `known` day (needs `as_of`), None when absent; 422 otherwise."""
        if "known" not in q:
            return None
        if as_of is None:
            raise bad()
        t = q["known"]
        if not re.fullmatch(r"[0-9]{1,12}", t):
            raise bad()
        k = int(t)
        if k < as_of or k > st.max_day or k < st.known_floor:
            raise bad()
        return k

    @staticmethod
    def view_of(st, did, as_of, known):
        """(open {aid: opened}, packages, via, day read, criticality, known) for a deployment."""
        if as_of is None:
            d = st.max_day
            return (st.open_now(did), st.deps[did]["packages"], None, d,
                    st.deps[did]["criticality"], None)
        cut = st.cutoff(known)
        return (st.open_at(did, as_of, cut), None, cut, as_of, st.hist_at(did, as_of)[1],
                known)

    def summary(self, st, as_of=None, known=None):
        n = overdue = exploited = risk = 0
        d = st.max_day if as_of is None else as_of
        for did in st.deps:
            m, _p, _c, d, crit, kn = self.view_of(st, did, as_of, known)
            for aid, opened in m.items():
                if aid in st.gone and as_of is None:
                    continue
                row = st.exposure_row(did, aid, opened, d, {}, {}, kn)
                n += 1
                if row["exploited"]:
                    exploited += 1
                if row["overdue"]:
                    overdue += 1
                risk += st.weight_of(did, aid, opened, d, crit, kn)
        return {"day": d, "open_exposures": n, "overdue": overdue, "exploited_open": exploited,
                "risk": risk}

    def exposures(self, st, caller, role, query):
        q = dict(parse_qsl(query, keep_blank_values=True))
        only = q.get("deployment_id")
        if only is not None:
            dep = st.deps.get(only)
            if dep is None or (role == "team" and dep["team_id"] != caller[5:]):
                raise ApiError(404, "not_found")
        limit = 100
        if "limit" in q:
            s = q["limit"]
            if not re.fullmatch(r"[0-9]{1,4}", s) or not 1 <= int(s) <= 500:
                raise bad()
            limit = int(s)
        after = None
        if "after" in q:
            bits = q["after"].split("/")
            if len(bits) != 2 or not ID_RE.fullmatch(bits[0]) or not ID_RE.fullmatch(bits[1]):
                raise bad()
            after = (bits[0], bits[1])
        as_of = self.as_of(st, q)
        known = self.known(st, q, as_of)
        eco = None
        if "ecosystem" in q:
            eco = q["ecosystem"]
            if eco not in ECOS:
                raise bad()
        if only is not None:
            dids = [only]
        else:
            dids = st.sorted_deps
            if after is not None:
                dids = dids[bisect_left(dids, after[0]):]
        team = caller[5:] if role == "team" else None
        prefix = None if eco is None else eco + ":"
        out = []
        more = False
        for did in dids:
            if team is not None and st.deps[did]["team_id"] != team:
                continue
            m, pkgs, cut, d, _crit, kn = self.view_of(st, did, as_of, known)
            if not m:
                continue
            via = None
            for aid in sorted(m):
                if after is not None and (did, aid) <= after:
                    continue
                if prefix is not None and not st.advs[aid]["package"].startswith(prefix):
                    continue
                if len(out) >= limit:
                    more = True
                    break
                if via is None:
                    if as_of is None:
                        via = st.via_now(did)
                    else:
                        pkgs = st.pkgs_at(did, as_of, cut)[0]
                        via = st.via_of(pkgs)
                out.append(st.exposure_row(did, aid, m[aid], d, pkgs, via, kn))
            if more:
                break
        return {"exposures": out, "has_more": more}

    # -- test endpoints
    def test_route(self, method, segs, raw):
        if method == "POST" and segs == ["_test", "reset"]:
            try:
                body = json.loads(raw)
            except (ValueError, UnicodeDecodeError):
                raise bad() from None
            STORE.replace_all(snapshot_from_reset(body))
            return 204, None
        if method == "GET" and segs == ["_test", "export"]:
            s = STORE.state.snap()
            return 200, {"format": "exposure-export-v4", "state": s,
                         "sig": sign(EXPORT_SALT_V4, s)}
        if method == "POST" and segs == ["_test", "import"]:
            try:
                doc = json.loads(raw)
            except (ValueError, UnicodeDecodeError):
                raise bad() from None
            STORE.replace_all(import_doc(doc))
            return 204, None
        raise ApiError(404, "not_found")


class Server(ThreadingHTTPServer):
    request_queue_size = 256
    daemon_threads = True
    allow_reuse_address = True


def main():
    global STORE  # pylint: disable=global-statement
    STORE = Store()
    port = int(os.environ.get("PORT", "8080"))
    print(f"exposure listening on 0.0.0.0:{port}", flush=True)
    Server(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
