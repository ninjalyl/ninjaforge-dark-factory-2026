"""Exposure — Stage 1 HTTP service. Stdlib only.

Persistence: a snapshot file plus an append-only journal. Every state change (including
idempotency records of refusals) is appended and fsync'd before the response is sent.
On start, the snapshot is loaded, the journal replayed, and the result compacted.
All requests are serialized under one lock.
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

import reference_policy  # noqa: E402

try:  # the module seat's planner, when present
    import planner as _planner  # noqa: E402
except Exception:  # pylint: disable=broad-except
    _planner = None

DATA_DIR = os.environ.get("DATA_DIR", os.path.join(HERE, "data"))
SNAP = os.path.join(DATA_DIR, "snapshot.json")
JOURNAL = os.path.join(DATA_DIR, "journal.log")
EXPORT_SALT = b"exposure-stage-1-export-v1"
PLANNER_BUDGET = 0.4

VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
PKG_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


class ApiError(Exception):
    def __init__(self, status, code):
        super().__init__(code)
        self.status = status
        self.code = code


def bad():
    return ApiError(422, "validation_failed")


# ---------------------------------------------------------------- validation helpers

def is_int(x):
    return type(x) is int  # noqa: E721  (bool excluded)


def parse_version(s):
    if not isinstance(s, str):
        raise bad()
    m = VERSION_RE.fullmatch(s)
    if not m:
        raise bad()
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def vstr(v):
    return "%d.%d.%d" % v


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
    """In-memory model. `snap()`/`load()` round-trip it as plain JSON."""

    def __init__(self):
        self.load(empty_snapshot())

    # -- serialization
    def load(self, s):
        self.max_day = s["max_day"]
        self.teams = dict(s["teams"])                      # team_id -> {}
        self.callers = dict(s["callers"])                  # caller -> current token
        self.used_tokens = set(s["used_tokens"])
        self.token_to_caller = {t: c for c, t in self.callers.items()}
        self.deps = {}
        self.pkg_deps = {}                                 # package -> set(dep_id)
        for did, d in s["deployments"].items():
            pk = {p: tuple(v) for p, v in d["packages"].items()}
            self.deps[did] = {"team_id": d["team_id"], "criticality": d["criticality"],
                              "windows": list(d["windows"]), "packages": pk,
                              "last_scan_day": d["last_scan_day"]}
            for p in pk:
                self.pkg_deps.setdefault(p, set()).add(did)
        self.releases = {p: sorted(tuple(v) for v in vs) for p, vs in s["releases"].items()}
        self.release_set = {p: set(vs) for p, vs in self.releases.items()}
        self.advs = {}
        self.pkg_advs = {}
        for aid, a in s["advisories"].items():
            self.advs[aid] = {
                "package": a["package"],
                "ranges": [(None if lo is None else tuple(lo), None if hi is None else tuple(hi))
                           for lo, hi in a["ranges"]],
                "severity": a["severity"], "likelihood": a["likelihood"],
                "published_day": a["published_day"], "exploited_day": a["exploited_day"]}
            self.pkg_advs.setdefault(a["package"], []).append(aid)
        self.exposures = {did: {} for did in self.deps}    # dep -> adv -> [opened, fix_by]
        for did, aid, opened, fix_by in s["exposures"]:
            self.exposures[did][aid] = [opened, fix_by]
        self.plans = {int(k): v for k, v in s["plans"].items()}
        self.idem = {c: dict(m) for c, m in s["idem"].items()}
        self.sorted_deps = sorted(self.deps)

    def snap(self):
        return {
            "max_day": self.max_day,
            "teams": self.teams,
            "callers": self.callers,
            "used_tokens": sorted(self.used_tokens),
            "deployments": {did: {"team_id": d["team_id"], "criticality": d["criticality"],
                                  "windows": d["windows"],
                                  "packages": {p: list(v) for p, v in d["packages"].items()},
                                  "last_scan_day": d["last_scan_day"]}
                            for did, d in self.deps.items()},
            "releases": {p: [list(v) for v in vs] for p, vs in self.releases.items()},
            "advisories": {aid: {"package": a["package"],
                                 "ranges": [[None if lo is None else list(lo),
                                             None if hi is None else list(hi)]
                                            for lo, hi in a["ranges"]],
                                 "severity": a["severity"], "likelihood": a["likelihood"],
                                 "published_day": a["published_day"],
                                 "exploited_day": a["exploited_day"]}
                           for aid, a in self.advs.items()},
            "exposures": [[did, aid, e[0], e[1]]
                          for did, m in self.exposures.items() for aid, e in m.items()],
            "plans": {str(k): v for k, v in self.plans.items()},
            "idem": self.idem,
        }

    # -- journal application (deterministic)
    def apply(self, e):
        op = e.get("op")
        if op:
            getattr(self, "op_" + op)(**e["args"])
        if e.get("day") is not None and e["day"] > self.max_day:
            self.max_day = e["day"]
        if e.get("idem"):
            caller, key, rec = e["idem"]
            self.idem.setdefault(caller, {})[key] = rec

    def op_release(self, package, version, day):
        v = tuple(version)
        vs = self.releases.setdefault(package, [])
        vs.insert(bisect_left(vs, v), v)
        self.release_set.setdefault(package, set()).add(v)

    def op_advisory(self, advisory_id, package, ranges, severity, likelihood, day):
        rs = [(None if lo is None else tuple(lo), None if hi is None else tuple(hi))
              for lo, hi in ranges]
        self.advs[advisory_id] = {"package": package, "ranges": rs, "severity": severity,
                                  "likelihood": likelihood, "published_day": day,
                                  "exploited_day": None}
        self.pkg_advs.setdefault(package, []).append(advisory_id)
        fb = fix_by_for(day, severity)
        for did in self.pkg_deps.get(package, ()):
            v = self.deps[did]["packages"][package]
            if in_ranges(v, rs):
                self.exposures[did][advisory_id] = [day, fb]

    def op_exploited(self, advisory_id, day):
        self.advs[advisory_id]["exploited_day"] = day

    def op_scan(self, deployment_id, packages, day):
        dep = self.deps[deployment_id]
        new = {p: tuple(v) for p, v in packages}
        old = dep["packages"]
        exps = self.exposures[deployment_id]
        for p in old:
            if p not in new:
                self.pkg_deps[p].discard(deployment_id)
        for p in new:
            if p not in old:
                self.pkg_deps.setdefault(p, set()).add(deployment_id)
        touched = set(old) | set(new)
        for p in touched:
            v = new.get(p)
            for aid in self.pkg_advs.get(p, ()):
                a = self.advs[aid]
                holds = v is not None and in_ranges(v, a["ranges"])
                if holds:
                    if aid not in exps:
                        exps[aid] = [day, fix_by_for(day, a["severity"])]
                elif aid in exps:
                    del exps[aid]
        dep["packages"] = new
        dep["last_scan_day"] = day

    def op_change(self, deployment_id, day, criticality=None, windows=None):
        dep = self.deps[deployment_id]
        if criticality is not None:
            dep["criticality"] = criticality
        if windows is not None:
            dep["windows"] = list(windows)

    def op_token(self, caller, token, day):
        old = self.callers.get(caller)
        if old is not None:
            self.token_to_caller.pop(old, None)
        self.callers[caller] = token
        self.token_to_caller[token] = caller
        self.used_tokens.add(token)

    def op_plan(self, day, slots, upgrades):
        self.plans[day] = {"day": day, "slots": slots, "upgrades": upgrades}

    # -- views
    def dep_view(self, did):
        d = self.deps[did]
        return {"deployment_id": did, "team_id": d["team_id"], "criticality": d["criticality"],
                "windows": list(d["windows"]),
                "packages": [{"package": p, "version": vstr(d["packages"][p])}
                             for p in sorted(d["packages"])],
                "last_scan_day": d["last_scan_day"]}

    def adv_view(self, aid):
        a = self.advs[aid]
        return {"advisory_id": aid, "package": a["package"],
                "ranges": [{"introduced": None if lo is None else vstr(lo),
                            "fixed": None if hi is None else vstr(hi)} for lo, hi in a["ranges"]],
                "severity": a["severity"], "likelihood": a["likelihood"],
                "published_day": a["published_day"], "exploited_day": a["exploited_day"]}

    def exp_view(self, did, aid):
        e = self.exposures[did][aid]
        a = self.advs[aid]
        return {"deployment_id": did, "advisory_id": aid, "package": a["package"],
                "version": vstr(self.deps[did]["packages"][a["package"]]),
                "opened_day": e[0], "fix_by": e[1],
                "exploited": a["exploited_day"] is not None,
                "overdue": self.max_day > e[1]}

    def weight(self, did, aid, day):
        e = self.exposures[did][aid]
        a = self.advs[aid]
        w = self.deps[did]["criticality"] * a["severity"]
        if a["exploited_day"] is not None and a["exploited_day"] <= day:
            w *= 10
        if day > e[1]:
            w *= 5
        return w

    def fleet(self):
        return {
            "deployments": {did: {"criticality": d["criticality"], "windows": list(d["windows"]),
                                  "packages": dict(d["packages"])}
                            for did, d in self.deps.items()},
            "releases": {p: list(vs) for p, vs in self.releases.items()},
            "advisories": {aid: {"package": a["package"], "ranges": list(a["ranges"]),
                                 "severity": a["severity"], "likelihood": a["likelihood"],
                                 "published_day": a["published_day"],
                                 "exploited_day": a["exploited_day"]}
                           for aid, a in self.advs.items()},
            "exposures": [{"deployment_id": did, "advisory_id": aid,
                           "package": self.advs[aid]["package"],
                           "opened_day": self.exposures[did][aid][0],
                           "fix_by": self.exposures[did][aid][1]}
                          for did in self.sorted_deps for aid in sorted(self.exposures[did])],
        }


def empty_snapshot():
    return {"max_day": 0, "teams": {}, "callers": {}, "used_tokens": [], "deployments": {},
            "releases": {}, "advisories": {}, "exposures": [], "plans": {}, "idem": {}}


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
    s["deployments"] = {did: {**d, "packages": {}, "last_scan_day": None}
                        for did, d in deps.items()}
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
        replayed = 0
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
                replayed += 1
        self.write_snapshot(self.state.snap())  # compact
        self.jf = open(JOURNAL, "ab")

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
        """Reset/import: durable snapshot, empty journal, then swap in memory."""
        new = State()
        new.load(snap)
        if getattr(self, "jf", None):
            self.jf.close()
        self.write_snapshot(snap)
        self.jf = open(JOURNAL, "ab")
        self.state = new

    def commit(self, entry):
        self.jf.write(json.dumps(entry, separators=(",", ":")).encode() + b"\n")
        self.jf.flush()
        os.fsync(self.jf.fileno())
        self.state.apply(entry)


STORE = None
LOCK = threading.Lock()


# ---------------------------------------------------------------- planning

def valid_plan(st, day, slots, ups):
    """§1 rules 3 and 4 against the current state; returns normalized list or None."""
    if not isinstance(ups, list) or len(ups) > slots:
        return None
    wd = day % 7
    used = set()
    out = []
    for u in ups:
        if not isinstance(u, dict):
            return None
        did, pkg, ver = u.get("deployment_id"), u.get("package"), u.get("version")
        if isinstance(ver, list):
            ver = tuple(ver)
        if isinstance(ver, str):
            try:
                ver = parse_version(ver)
            except ApiError:
                return None
        if not isinstance(ver, tuple) or len(ver) != 3:
            return None
        dep = st.deps.get(did) if isinstance(did, str) else None
        if dep is None or wd not in dep["windows"]:
            return None
        cur = dep["packages"].get(pkg) if isinstance(pkg, str) else None
        if cur is None or ver not in st.release_set.get(pkg, ()) or not ver > cur:
            return None
        if (did, pkg) in used:
            return None
        used.add((did, pkg))
        out.append({"deployment_id": did, "package": pkg, "version": vstr(ver)})
    if len(out) < slots:
        for did in st.sorted_deps:
            dep = st.deps[did]
            if wd not in dep["windows"]:
                continue
            for aid in st.exposures[did]:
                a = st.advs[aid]
                pkg = a["package"]
                if (did, pkg) in used:
                    continue
                cur = dep["packages"][pkg]
                vs = st.releases.get(pkg, [])
                for v in vs[bisect_right(vs, cur):]:
                    if not in_ranges(v, a["ranges"]):
                        return None
    return out


def compute_plan(st, day, slots):
    fleet = st.fleet()
    if _planner is not None:
        try:
            t0 = time.monotonic()
            ups = _planner.make_plan(day, slots, fleet)
            if time.monotonic() - t0 <= PLANNER_BUDGET:
                got = valid_plan(st, day, slots, ups)
                if got is not None:
                    return got
        except Exception:  # pylint: disable=broad-except
            pass
        fleet = st.fleet()
    ups = reference_policy.make_plan(day, slots, fleet)
    return [{"deployment_id": u["deployment_id"], "package": u["package"],
             "version": vstr(tuple(u["version"]))} for u in ups]


# ---------------------------------------------------------------- export / import

def sign(state_obj):
    raw = json.dumps(state_obj, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(EXPORT_SALT, raw, hashlib.sha256).hexdigest()


def import_doc(doc):
    if not isinstance(doc, dict) or set(doc) != {"format", "state", "sig"}:
        raise bad()
    if doc["format"] != "exposure-export-v1" or not isinstance(doc["sig"], str):
        raise bad()
    if not hmac.compare_digest(sign(doc["state"]), doc["sig"]):
        raise bad()
    try:
        State().load(doc["state"])
    except Exception:  # pylint: disable=broad-except
        raise bad() from None
    return doc["state"]


# ---------------------------------------------------------------- HTTP

MUTATING = {"release", "advisory", "exploited", "scan", "change", "token", "plan"}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def send_json(self, status, payload):
        body = b"" if payload is None else json.dumps(payload).encode()
        self.send_response(status)
        if body:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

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
            "scan": ("scanner",), "change": ("ops",), "token": ("ops",), "plan": ("ops",),
            "get_advisory": ("ops",), "summary": ("ops",),
            "get_deployment": ("ops", "team"), "exposures": ("ops", "team"),
        }[route]
        if role not in allowed:
            raise ApiError(403, "forbidden")
        # 3. path ids
        if route in ("exploited", "get_advisory") and pid not in st.advs:
            raise ApiError(404, "not_found")
        if route in ("scan", "change", "get_deployment"):
            dep = st.deps.get(pid)
            if dep is None or (role == "team" and dep["team_id"] != caller[5:]):
                raise ApiError(404, "not_found")

        if route == "get_advisory":
            return 200, {"advisory": st.adv_view(pid)}
        if route == "get_deployment":
            return 200, {"deployment": st.dep_view(pid)}
        if route == "summary":
            return 200, self.summary(st)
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
            if day < st.max_day:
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
        check_fields(b, ("package", "version", "day"))
        return {"package": check_pkg(b["package"]), "version": parse_version(b["version"]),
                "day": check_day(b["day"])}

    def v_advisory(self, b, _pid):
        check_fields(b, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"))
        check_id(b["advisory_id"])
        check_pkg(b["package"])
        rs = b["ranges"]
        if not isinstance(rs, list) or not 1 <= len(rs) <= 10:
            raise bad()
        ranges = []
        for r in rs:
            check_fields(r, ("introduced", "fixed"))
            lo = None if r["introduced"] is None else parse_version(r["introduced"])
            hi = None if r["fixed"] is None else parse_version(r["fixed"])
            if lo is not None and hi is not None and not lo < hi:
                raise bad()
            ranges.append((lo, hi))
        sev, lik = b["severity"], b["likelihood"]
        if not is_int(sev) or not 0 <= sev <= 100 or not is_int(lik) or not 0 <= lik <= 1000:
            raise bad()
        return {"advisory_id": b["advisory_id"], "package": b["package"], "ranges": ranges,
                "severity": sev, "likelihood": lik, "day": check_day(b["day"])}

    def v_exploited(self, b, _pid):
        check_fields(b, ("day",))
        return {"day": check_day(b["day"])}

    def v_scan(self, b, _pid):
        check_fields(b, ("day", "packages"))
        day = check_day(b["day"])
        ps = b["packages"]
        if not isinstance(ps, list):
            raise bad()
        seen = {}
        for p in ps:
            check_fields(p, ("package", "version"))
            name = check_pkg(p["package"])
            v = parse_version(p["version"])
            if name in seen:
                raise bad()
            seen[name] = v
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

    def v_token(self, b, _pid):
        if not isinstance(b, dict):
            raise bad()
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
        if a["version"] in st.release_set.get(a["package"], ()):
            raise ApiError(409, "already_released")
        return 201, {"release": {"package": a["package"], "version": vstr(a["version"]),
                                 "day": a["day"]}}, \
            {"package": a["package"], "version": list(a["version"]), "day": a["day"]}

    def m_advisory(self, st, a, _pid, _caller):
        if a["advisory_id"] in st.advs:
            raise ApiError(409, "already_exists")
        ranges = [[None if lo is None else list(lo), None if hi is None else list(hi)]
                  for lo, hi in a["ranges"]]
        view = {"advisory_id": a["advisory_id"], "package": a["package"],
                "ranges": [{"introduced": None if lo is None else vstr(lo),
                            "fixed": None if hi is None else vstr(hi)} for lo, hi in a["ranges"]],
                "severity": a["severity"], "likelihood": a["likelihood"],
                "published_day": a["day"], "exploited_day": None}
        return 201, {"advisory": view}, {**a, "ranges": ranges}

    def m_exploited(self, st, a, pid, _caller):
        if st.advs[pid]["exploited_day"] is not None:
            raise ApiError(409, "already_exploited")
        view = {**st.adv_view(pid), "exploited_day": a["day"]}
        return 200, {"advisory": view}, {"advisory_id": pid, "day": a["day"]}

    def m_scan(self, st, a, pid, _caller):
        for p, v in a["packages"].items():
            if v not in st.release_set.get(p, ()):
                raise ApiError(409, "unknown_release")
        view = st.dep_view(pid)
        view["packages"] = [{"package": p, "version": vstr(a["packages"][p])}
                            for p in sorted(a["packages"])]
        view["last_scan_day"] = a["day"]
        return 200, {"deployment": view}, {"deployment_id": pid, "day": a["day"],
                           "packages": [[p, list(v)] for p, v in a["packages"].items()]}

    def m_change(self, st, a, pid, _caller):
        view = st.dep_view(pid)
        if "criticality" in a:
            view["criticality"] = a["criticality"]
        if "windows" in a:
            view["windows"] = list(a["windows"])
        return 200, {"deployment": view}, {"deployment_id": pid, **a}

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
    def summary(self, st):
        d = st.max_day
        n = overdue = exploited = risk = 0
        for did, m in st.exposures.items():
            if not m:
                continue
            crit = st.deps[did]["criticality"]
            for aid, e in m.items():
                a = st.advs[aid]
                n += 1
                w = crit * a["severity"]
                if a["exploited_day"] is not None:
                    exploited += 1
                    if a["exploited_day"] <= d:
                        w *= 10
                if d > e[1]:
                    overdue += 1
                    w *= 5
                risk += w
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
        if only is not None:
            dids = [only]
        else:
            dids = st.sorted_deps
            if after is not None:
                dids = dids[bisect_left(dids, after[0]):]
        team = caller[5:] if role == "team" else None
        out = []
        more = False
        for did in dids:
            if team is not None and st.deps[did]["team_id"] != team:
                continue
            m = st.exposures[did]
            if not m:
                continue
            for aid in sorted(m):
                if after is not None and (did, aid) <= after:
                    continue
                if len(out) >= limit:
                    more = True
                    break
                out.append(st.exp_view(did, aid))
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
            return 200, {"format": "exposure-export-v1", "state": s, "sig": sign(s)}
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
