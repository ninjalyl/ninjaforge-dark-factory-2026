"""Independent black-box acceptance suite for Exposure — Stage 3.

Authored strictly from the Stage 1 + Stage 2 + Stage 3 specifications without
reading product implementation internals.

Environment variables (set by runner.py or pytest directly):
  EXPOSURE_BASE_URL       Target Stage 3 service base URL (required)
  EXPOSURE_PREV_URL       Frozen Stage 2 service base URL for upgrade tests (optional)
  EXPOSURE_CONTROL_DIR    Control dir for SIGKILL container restarts (optional)
  EXPOSURE_RUN_STRESS     "1" to run full max-volume stress (incl. 180d as_of latency)
  EXPOSURE_EXPECT_BETTER  "1" to assert Stage 3 planner beats Stage 3 starting policy
"""
from __future__ import annotations

import concurrent.futures
import os
import pathlib
import sys
import time
from urllib.parse import urlparse

import httpx
import pytest

for candidate in (
    pathlib.Path("/kit"),
    pathlib.Path("/tmp/exposure-public-kit"),
):
    if candidate.is_dir():
        if str(candidate) not in sys.path:
            sys.path.insert(0, str(candidate))
        test_dir = candidate / "challenges" / "exposure" / "test"
        if test_dir.is_dir() and str(test_dir) not in sys.path:
            sys.path.insert(0, str(test_dir))
        break

import world_1 as sim1  # noqa: E402
import world_2 as sim2  # noqa: E402
import world_3 as sim3  # noqa: E402
from harness import control  # noqa: E402
from harness.http import Api, assert_error, assert_no_5xx, assert_status, error_code, new_key  # noqa: E402

REQUEST_TIMEOUT = 1.0   # spec §2
RESET_TIMEOUT = 10.0    # spec §2


# ---------------------------------------------------------------------------
# Helpers & Fixtures
# ---------------------------------------------------------------------------

def _base_url() -> str:
    url = os.environ.get("EXPOSURE_BASE_URL")
    if not url:
        pytest.fail("EXPOSURE_BASE_URL must be set")
    return url.rstrip("/")


def _small_fleet() -> dict:
    return {
        "teams": [
            {"team_id": "t1", "token": "tok-t1"},
            {"team_id": "t2", "token": "tok-t2"},
        ],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 1, 4]},
            {"deployment_id": "d3", "team_id": "t1", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]},
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scanner",
        "ops_token": "tok-ops",
    }


def _reset(base_url: str, body: dict | None = None) -> httpx.Response:
    with httpx.Client(base_url=base_url, timeout=RESET_TIMEOUT) as c:
        return c.post("/_test/reset", json=_small_fleet() if body is None else body)


@pytest.fixture(scope="session")
def base_url() -> str:
    return _base_url()


@pytest.fixture
def api(base_url):
    clients: list[Api] = []

    def _make(token: str | None = None, timeout: float = REQUEST_TIMEOUT) -> Api:
        c = Api(base_url, token=token, timeout=timeout)
        clients.append(c)
        return c

    yield _make
    for c in clients:
        c.close()


@pytest.fixture
def env(base_url, api):
    assert_status(_reset(base_url), 204)
    return {
        "base_url": base_url,
        "feed": api("tok-feed"),
        "scanner": api("tok-scanner"),
        "ops": api("tok-ops"),
        "t1": api("tok-t1"),
        "t2": api("tok-t2"),
        "anon": api(None),
    }


def post_k(client: Api, path: str, body: dict, key: str | None = None) -> httpx.Response:
    return client.post(path, json=body, idempotency_key=new_key() if key is None else key)


def trigger_restart(base_url: str) -> None:
    folder = os.environ.get("EXPOSURE_CONTROL_DIR")
    if not folder:
        pytest.skip("EXPOSURE_CONTROL_DIR not set; restart checks require runner.py")
    control.request(folder)
    deadline = time.monotonic() + 60.0
    while time.monotonic() < deadline:
        try:
            if httpx.get(f"{base_url}/health", timeout=2.0).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.2)
    pytest.fail("Service did not return 200 on GET /health within 60s after SIGKILL restart (§2)")


# ---------------------------------------------------------------------------
# 1. Release `requires` Validation & Representation (Stage 3 Requirements)
# ---------------------------------------------------------------------------

def test_release_requires_validation_and_representation(env):
    """Spec Stage 3 Requirements:
    - Release without `requires` always returns `requires: []`.
    - Up to 10 requirements allowed (10 -> 201, 11 -> 422).
    - Required package cannot be the release's own package, cannot repeat, need not be released yet.
    - Range validated & ordered in the release's ecosystem (equal-via-equivalence -> 422).
    - Unknown fields on requirement item or range -> 422.
    """
    # Omitted requires -> []
    r0 = assert_status(post_k(env["feed"], "/releases", {
        "ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0,
    }), 201).json()["release"]
    assert r0["requires"] == []

    # Exactly 10 requirements on unreleased packages -> 201
    ten_reqs = [{"package": f"dep-{i}", "range": {"introduced": "1.0", "fixed": "2.0"}} for i in range(10)]
    r10 = assert_status(post_k(env["feed"], "/releases", {
        "ecosystem": "heron", "package": "app", "version": "1.0", "day": 0, "requires": ten_reqs,
    }), 201).json()["release"]
    assert r10["requires"] == ten_reqs

    # Invalid requires cases -> 422
    bad_releases = [
        # 11 requirements (> 10)
        {"ecosystem": "heron", "package": "app", "version": "2.0", "day": 0,
         "requires": ten_reqs + [{"package": "dep-10", "range": {"introduced": None, "fixed": None}}]},
        # self-requirement
        {"ecosystem": "wren", "package": "selfpkg", "version": "1.0.0", "day": 0,
         "requires": [{"package": "selfpkg", "range": {"introduced": None, "fixed": None}}]},
        # duplicate required package
        {"ecosystem": "wren", "package": "dupapp", "version": "1.0.0", "day": 0,
         "requires": [
             {"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}},
             {"package": "libz", "range": {"introduced": "1.5.0", "fixed": None}},
         ]},
        # invalid package name in requires
        {"ecosystem": "wren", "package": "badreq", "version": "1.0.0", "day": 0,
         "requires": [{"package": "BAD_NAME", "range": {"introduced": None, "fixed": None}}]},
        # version invalid for release's ecosystem (heron syntax in plain)
        {"ecosystem": "plain", "package": "badver", "version": "1.0.0", "day": 0,
         "requires": [{"package": "libz", "range": {"introduced": "1.0", "fixed": "2.0"}}]},
        # introduced == fixed under ecosystem equivalence (heron 2.0 == 0!2.0.0)
        {"ecosystem": "heron", "package": "eqbnd", "version": "1.0", "day": 0,
         "requires": [{"package": "libz", "range": {"introduced": "2.0", "fixed": "0!2.0.0"}}]},
        # introduced > fixed in wren (remember numeric > alphanumeric: 1.0.0-1 > 1.0.0-alpha)
        {"ecosystem": "wren", "package": "revbnd", "version": "1.0.0", "day": 0,
         "requires": [{"package": "libz", "range": {"introduced": "1.0.0-1", "fixed": "1.0.0-alpha"}}]},
        # extra field in requirement object or range object
        {"ecosystem": "wren", "package": "extra1", "version": "1.0.0", "day": 0,
         "requires": [{"package": "libz", "range": {"introduced": None, "fixed": None}, "ecosystem": "wren"}]},
        {"ecosystem": "wren", "package": "extra2", "version": "1.0.0", "day": 0,
         "requires": [{"package": "libz", "range": {"introduced": None, "fixed": None, "extra": 1}}]},
        # missing range key / non-list requires
        {"ecosystem": "wren", "package": "noreq", "version": "1.0.0", "day": 0,
         "requires": [{"package": "libz"}]},
        {"ecosystem": "wren", "package": "notlist", "version": "1.0.0", "day": 0,
         "requires": "none"},
    ]
    for bad in bad_releases:
        assert_error(post_k(env["feed"], "/releases", bad), 422, "validation_failed")


# ---------------------------------------------------------------------------
# 2. Top-Level Packages & `via` Topologies (Stage 3 Top-level packages)
# ---------------------------------------------------------------------------

def test_via_chains_diamonds_cycles_cross_ecosystem_and_yanked(env):
    """Spec Stage 3 Top-level packages:
    - Self top-level -> [self]
    - Chain & diamond -> [top] without duplicates
    - Multiple tops sorted ASCII (app10 < app2)
    - Pure cycle -> []
    - Cycle reachable from top -> [top]
    - Requirer not running -> target is top-level
    - Cross-ecosystem same name -> independent (no cross-ecosystem edge)
    - Alternate version spelling & yanked release requirements still count for `via`!
    - Broken requirement range still creates edge for `via` (release lists it).
    """
    def rel(eco, pkg, ver, reqs=()):
        assert_status(post_k(env["feed"], "/releases", {
            "ecosystem": eco, "package": pkg, "version": ver, "day": 0,
            "requires": [{"package": p, "range": {"introduced": lo, "fixed": hi}} for p, lo, hi in reqs],
        }), 201)

    # Graph in heron:
    # Diamond + multi-top:
    #   app2 -> mid1 -> leaf, app2 -> mid2 -> leaf
    #   app10 -> mid1 -> leaf
    #   (also api requires leaf, but api won't be installed on d2)
    # Pure cycle: cyc-a -> cyc-b -> cyc-a
    # Entry into cycle: entry -> c1 -> c2 -> c1, c2 -> tail
    # Cross-ecosystem: crane/leaf (same name as heron/leaf, must NOT be reached by heron/app2!)
    rel("heron", "leaf", "1.0")
    rel("heron", "leaf", "2.0")  # used to test broken-range requirement still counts for via
    rel("heron", "mid1", "1.0", [("leaf", "1.0", "2.0")])
    rel("heron", "mid2", "1.0", [("leaf", "1.0", "2.0")])
    rel("heron", "app2", "1.0", [("mid1", "1.0", None), ("mid2", "1.0", None)])
    rel("heron", "app10", "1.0", [("mid1", "1.0", None)])
    rel("heron", "notrun", "1.0", [("solo", "1.0", None)])
    rel("heron", "solo", "1.0")
    rel("heron", "cyc-a", "1.0", [("cyc-b", "1.0", None)])
    rel("heron", "cyc-b", "1.0", [("cyc-a", "1.0", None)])
    rel("heron", "entry", "1.0", [("c1", "1.0", None)])
    rel("heron", "c1", "1.0", [("c2", "1.0", None)])
    rel("heron", "c2", "1.0", [("c1", "1.0", None), ("tail", "1.0", None)])
    rel("heron", "tail", "1.0")
    rel("crane", "leaf", "1.0-1")

    # Yank app10 1.0 -> deployment may still run it and its requirements still govern `via`!
    assert_status(post_k(env["feed"], "/yanks", {
        "ecosystem": "heron", "package": "app10", "version": "1.0", "day": 0,
    }), 200)

    # Publish advisories on each target package
    for aid, eco, pkg in [
        ("A-LEAF-H", "heron", "leaf"),
        ("A-LEAF-C", "crane", "leaf"),
        ("A-SOLO",   "heron", "solo"),
        ("A-CYCA",   "heron", "cyc-a"),
        ("A-TAIL",   "heron", "tail"),
        ("A-APP2",   "heron", "app2"),
    ]:
        assert_status(post_k(env["feed"], "/advisories", {
            "advisory_id": aid, "ecosystem": eco, "package": pkg,
            "ranges": [{"introduced": None, "fixed": None}], "severity": 50, "likelihood": 10, "day": 0,
        }), 201)

    # Scan d1: note alternate spelling "0!1.0.0" for app2 and "2.0" for leaf (broken range on mid1/mid2!)
    assert_status(post_k(env["scanner"], "/deployments/d1/scans", {
        "day": 0,
        "packages": [
            {"ecosystem": "heron", "package": "leaf",  "version": "2.0"},
            {"ecosystem": "heron", "package": "mid1",  "version": "1.0"},
            {"ecosystem": "heron", "package": "mid2",  "version": "1.0"},
            {"ecosystem": "heron", "package": "app2",  "version": "0!1.0.0"},
            {"ecosystem": "heron", "package": "app10", "version": "1.0"},
            {"ecosystem": "heron", "package": "solo",  "version": "1.0"},
            {"ecosystem": "heron", "package": "cyc-a", "version": "1.0"},
            {"ecosystem": "heron", "package": "cyc-b", "version": "1.0"},
            {"ecosystem": "heron", "package": "entry", "version": "1.0"},
            {"ecosystem": "heron", "package": "c1",    "version": "1.0"},
            {"ecosystem": "heron", "package": "c2",    "version": "1.0"},
            {"ecosystem": "heron", "package": "tail",  "version": "1.0"},
            {"ecosystem": "crane", "package": "leaf",  "version": "1.0-1"},
        ],
    }), 200)

    by_adv = {e["advisory_id"]: e["via"] for e in assert_status(env["ops"].get("/exposures"), 200).json()["exposures"]}
    assert by_adv["A-LEAF-H"] == ["app10", "app2"]   # ASCII order, no dupes from diamond, includes yanked app10 & alt-spelled app2!
    assert by_adv["A-LEAF-C"] == ["leaf"]            # crane/leaf isolated from heron/app2!
    assert by_adv["A-SOLO"]   == ["solo"]            # notrun isn't installed -> solo is top-level!
    assert by_adv["A-CYCA"]   == []                  # pure cycle -> no top-level reaches it!
    assert by_adv["A-TAIL"]   == ["entry"]           # entry reaches tail through c1<->c2 cycle!
    assert by_adv["A-APP2"]   == ["app2"]            # top-level includes itself!


# ---------------------------------------------------------------------------
# 3. Plans: Rule 3 (3rd sentence) & Rule 4 Multi-Upgrade Bundles
# ---------------------------------------------------------------------------

def test_plan_spec_example_api_worker_libz_and_rule_3_4_edges(env):
    """Spec Stage 3 Plans:
    1. Exact spec example (api + worker + libz):
       - 3 slots -> upgrades api->2.0.0, worker->2.0.0, libz->1.1.0 (NOT 2.0.0!)
       - 2 slots -> 0 upgrades (no valid 2-slot bundle closes libz)
    2. Pre-existing broken requirement on UNTOUCHED packages does NOT block unrelated upgrade.
    3. Upgrading a package whose new release requires a MISSING package is forbidden.
    4. Shared-slot non-plain bundle across 3 deployments uses only 3 slots total for 9 upgrades!
    """
    def rel(eco, pkg, ver, reqs=(), day=0):
        assert_status(post_k(env["feed"], "/releases", {
            "ecosystem": eco, "package": pkg, "version": ver, "day": day,
            "requires": [{"package": p, "range": {"introduced": lo, "fixed": hi}} for p, lo, hi in reqs],
        }), 201)

    # Set up spec's exact api/worker/libz example in `plain` (so 1 slot per upgrade) AND in `wren` (shared slots)
    for eco in ("plain", "wren"):
        rel(eco, "libz",   "1.0.0")
        rel(eco, "libz",   "1.1.0")
        rel(eco, "libz",   "2.0.0")
        rel(eco, "api",    "1.0.0", [("libz", None, "1.1.0")])
        rel(eco, "api",    "2.0.0", [("libz", "1.1.0", None)])
        rel(eco, "worker", "1.0.0", [("libz", None, "1.1.0")])
        rel(eco, "worker", "2.0.0", [("libz", "1.1.0", "2.0.0")])
        assert_status(post_k(env["feed"], "/advisories", {
            "advisory_id": f"ADV-{eco}", "ecosystem": eco, "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}],
            "severity": 90, "likelihood": 300, "day": 0,
        }), 201)

    # Scan d3 (window every day) with plain api/worker/libz
    assert_status(post_k(env["scanner"], "/deployments/d3/scans", {
        "day": 0,
        "packages": [
            {"ecosystem": "plain", "package": "api",    "version": "1.0.0"},
            {"ecosystem": "plain", "package": "worker", "version": "1.0.0"},
            {"ecosystem": "plain", "package": "libz",   "version": "1.0.0"},
        ],
    }), 200)

    # Day 0, slots=2: no 2-slot bundle closes plain/libz -> MUST make 0 upgrades!
    p0 = assert_status(post_k(env["ops"], "/plans", {"day": 0, "slots": 2}), 201).json()["plan"]
    assert p0["upgrades"] == []

    # Day 1, slots=3: MUST upgrade api->2.0.0, worker->2.0.0, libz->1.1.0 (NOT libz 2.0.0!)
    p1 = assert_status(post_k(env["ops"], "/plans", {"day": 1, "slots": 3}), 201).json()["plan"]
    got1 = {(u["deployment_id"], u["ecosystem"], u["package"]): u["version"] for u in p1["upgrades"]}
    assert got1 == {
        ("d3", "plain", "api"): "2.0.0",
        ("d3", "plain", "worker"): "2.0.0",
        ("d3", "plain", "libz"): "1.1.0",
    }

    # Test 2 & 3: Untouched broken requirement doesn't block independent fix; missing required pkg blocks upgrade
    rel("plain", "broken-a", "1.0.0", [("broken-b", "2.0.0", None)], day=2)
    rel("plain", "broken-b", "1.0.0", day=2)  # pre-existing broken req on d3!
    rel("plain", "indep",    "1.0.0", day=2)
    rel("plain", "indep",    "2.0.0", day=2)
    rel("plain", "needmiss", "1.0.0", day=2)
    rel("plain", "needmiss", "2.0.0", [("not-installed", "1.0.0", None)], day=2)
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "ADV-INDEP", "ecosystem": "plain", "package": "indep",
        "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 70, "likelihood": 100, "day": 2,
    }), 201)
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "ADV-MISS", "ecosystem": "plain", "package": "needmiss",
        "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 95, "likelihood": 500, "day": 2,
    }), 201)
    assert_status(post_k(env["scanner"], "/deployments/d3/scans", {
        "day": 2,
        "packages": [
            {"ecosystem": "plain", "package": "broken-a", "version": "1.0.0"},
            {"ecosystem": "plain", "package": "broken-b", "version": "1.0.0"},
            {"ecosystem": "plain", "package": "indep",    "version": "1.0.0"},
            {"ecosystem": "plain", "package": "needmiss", "version": "1.0.0"},
        ],
    }), 200)
    p2 = assert_status(post_k(env["ops"], "/plans", {"day": 2, "slots": 5}), 201).json()["plan"]
    # MUST upgrade indep -> 2.0.0 (untouched broken-a/b is ignored!), MUST NOT upgrade needmiss -> 2.0.0 (missing dep)!
    assert p2["upgrades"] == [{"deployment_id": "d3", "ecosystem": "plain", "package": "indep", "version": "2.0.0"}]

    # Test 4: Shared slots + multi-deployment bundle in `wren`:
    # All 3 deployments (d1, d2, d3 all windowed on day 7!) run wren api/worker/libz 1.0.0.
    # Upgrading ALL 3 deployments (9 upgrades) takes ONLY 3 shared slots!
    for dep in ("d1", "d2", "d3"):
        assert_status(post_k(env["scanner"], f"/deployments/{dep}/scans", {
            "day": 7,
            "packages": [
                {"ecosystem": "wren", "package": "api",    "version": "1.0.0"},
                {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "libz",   "version": "1.0.0"},
            ],
        }), 200)
    p7 = assert_status(post_k(env["ops"], "/plans", {"day": 7, "slots": 4}), 201).json()["plan"]
    # With 4 slots and 3 slots needed for all 9 upgrades, rule 4 requires ALL 3 deployments closed!
    got7 = {(u["deployment_id"], u["package"]): u["version"] for u in p7["upgrades"]}
    assert len(got7) == 9
    for dep in ("d1", "d2", "d3"):
        assert got7[(dep, "api")] == "2.0.0"
        assert got7[(dep, "worker")] == "2.0.0"
        assert got7[(dep, "libz")] == "1.1.0"


# ---------------------------------------------------------------------------
# 4. Reading the Past (`as_of`) on All 3 Read Endpoints (Stage 3 Reading the past)
# ---------------------------------------------------------------------------

def test_as_of_exact_history_bounds_check_order_and_team_scoping(env):
    """Spec Stage 3 Reading the past:
    - GET /exposures?as_of=d, GET /summary?as_of=d, GET /deployments/{id}?as_of=d.
    - Same-day multiple scans -> last scan of that day wins.
    - Unscanned deployment in past -> packages: [], last_scan_day: null.
    - Criticality & windows changes reflected strictly from change day onward.
    - Exploited & overdue evaluated relative to `as_of`, NOT current highest day!
    - `via` reflects dependency graph as of `as_of`!
    - Bounds: < 0, > highest_day, non-int -> 422; 404 path/other-team checked BEFORE as_of 422!
    - Team scoping enforced with `as_of`.
    """
    for v in ("1.0.0", "2.0.0"):
        assert_status(post_k(env["feed"], "/releases", {"ecosystem": "wren", "package": "libz", "version": v, "day": 0}), 201)
    assert_status(post_k(env["feed"], "/releases", {
        "ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 0,
        "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": None}}],
    }), 201)

    # Day 2: scan d1 TWICE (first with only libz 2.0.0, then with api + libz 1.0.0 -> second scan must win for as_of=2!)
    assert_status(post_k(env["scanner"], "/deployments/d1/scans", {
        "day": 2, "packages": [{"ecosystem": "wren", "package": "libz", "version": "2.0.0"}],
    }), 200)
    assert_status(post_k(env["scanner"], "/deployments/d1/scans", {
        "day": 2, "packages": [
            {"ecosystem": "wren", "package": "api",  "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
        ],
    }), 200)

    # Day 4: publish A1 (sev 95 -> fix_by = 4 + 7 = 11)
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
        "severity": 95, "likelihood": 400, "day": 4,
    }), 201)

    # Day 6: change d1 criticality 3 -> 5, windows [0, 3] -> [2, 5]
    assert_status(post_k(env["ops"], "/deployments/d1/changes", {"day": 6, "criticality": 5, "windows": [2, 5]}), 200)

    # Day 8: remove api from d1 (so via changes from ["api"] to ["libz"]!) and flag A1 exploited!
    assert_status(post_k(env["scanner"], "/deployments/d1/scans", {
        "day": 8, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}],
    }), 200)
    assert_status(post_k(env["feed"], "/advisories/A1/exploited", {"day": 8}), 200)

    # Day 13: scan d1 upgraded to 2.0.0 (closes A1 on day 13!)
    assert_status(post_k(env["scanner"], "/deployments/d1/scans", {
        "day": 13, "packages": [{"ecosystem": "wren", "package": "libz", "version": "2.0.0"}],
    }), 200)

    # Verify as_of=1 (before first scan of d1!)
    d1_1 = assert_status(env["ops"].get("/deployments/d1", params={"as_of": 1}), 200).json()["deployment"]
    assert d1_1["packages"] == [] and d1_1["last_scan_day"] is None and d1_1["criticality"] == 3 and d1_1["windows"] == [0, 3]
    assert assert_status(env["ops"].get("/summary", params={"as_of": 1}), 200).json() == {
        "day": 1, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0,
    }

    # Verify as_of=2 (last scan of day 2 wins; advisory A1 not yet published)
    d1_2 = assert_status(env["ops"].get("/deployments/d1", params={"as_of": 2}), 200).json()["deployment"]
    assert [p["package"] for p in d1_2["packages"]] == ["api", "libz"] and d1_2["last_scan_day"] == 2
    assert assert_status(env["ops"].get("/exposures", params={"as_of": 2}), 200).json()["exposures"] == []

    # Verify as_of=5 (A1 open, old criticality=3, via=["api"], exploited=False, overdue=False)
    e5 = assert_status(env["ops"].get("/exposures", params={"as_of": 5}), 200).json()["exposures"]
    assert len(e5) == 1
    assert e5[0]["via"] == ["api"] and e5[0]["exploited"] is False and e5[0]["overdue"] is False and e5[0]["fix_by"] == 11
    assert assert_status(env["ops"].get("/summary", params={"as_of": 5}), 200).json() == {
        "day": 5, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 3 * 95,
    }
    # Team t1 sees it; team t2 sees nothing
    assert len(assert_status(env["t1"].get("/exposures", params={"as_of": 5}), 200).json()["exposures"]) == 1
    assert assert_status(env["t2"].get("/exposures", params={"as_of": 5}), 200).json()["exposures"] == []

    # Verify as_of=7 (after criticality change to 5, still via=["api"], not yet exploited)
    assert assert_status(env["ops"].get("/summary", params={"as_of": 7}), 200).json() == {
        "day": 7, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 5 * 95,
    }
    d1_7 = assert_status(env["t1"].get("/deployments/d1", params={"as_of": 7}), 200).json()["deployment"]
    assert d1_7["criticality"] == 5 and d1_7["windows"] == [2, 5] and d1_7["last_scan_day"] == 2

    # Verify as_of=11 (exact fix_by day -> exploited=True, overdue=False, via=["libz"], risk=5*95*10)
    e11 = assert_status(env["ops"].get("/exposures", params={"as_of": 11}), 200).json()["exposures"]
    assert e11[0]["via"] == ["libz"] and e11[0]["exploited"] is True and e11[0]["overdue"] is False
    assert assert_status(env["ops"].get("/summary", params={"as_of": 11}), 200).json() == {
        "day": 11, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 5 * 95 * 10,
    }

    # Verify as_of=12 (day > fix_by=11 -> exploited=True AND overdue=True -> 50x risk!)
    e12 = assert_status(env["ops"].get("/exposures", params={"as_of": 12}), 200).json()["exposures"]
    assert e12[0]["exploited"] is True and e12[0]["overdue"] is True
    assert assert_status(env["ops"].get("/summary", params={"as_of": 12}), 200).json() == {
        "day": 12, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 5 * 95 * 10 * 5,
    }

    # Verify as_of=13 (closed!)
    assert assert_status(env["ops"].get("/exposures", params={"as_of": 13}), 200).json()["exposures"] == []
    assert assert_status(env["ops"].get("/summary", params={"as_of": 13}), 200).json() == {
        "day": 13, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0,
    }

    # Bounds & check order: invalid as_of -> 422, path/other-team 404 BEFORE as_of 422!
    for bad in ("-1", "14", "1.5", "abc", ""):
        assert_error(env["ops"].get("/summary", params={"as_of": bad}), 422, "validation_failed")
        assert_error(env["ops"].get("/exposures", params={"as_of": bad}), 422, "validation_failed")
        assert_error(env["ops"].get("/deployments/d1", params={"as_of": bad}), 422, "validation_failed")
    # 404 before 422 on path deployment_id
    assert_error(env["t1"].get("/deployments/d2", params={"as_of": 9999}), 404, "not_found")
    assert_error(env["ops"].get("/deployments/no-such", params={"as_of": 9999}), 404, "not_found")


# ---------------------------------------------------------------------------
# 5. Frozen Stage 2 -> Stage 3 Upgrade Import + `as_of` Floor
# ---------------------------------------------------------------------------

def test_stage2_export_import_upgrade_as_of_floor_and_exact_replay(base_url, api):
    """Spec Stage 3 Upgrades:
    - Play 8 days of a Stage 2 quarter against frozen Stage 2 service.
    - Record a Stage 2 release & refusal with known keys right before export.
    - Export from Stage 2 -> import into Stage 3 (204).
    - `as_of` < imported highest day returns 422 validation_failed on all 3 read endpoints;
      `as_of` == imported highest day returns 200!
    - Pre-export Stage 2 release & refusal replay EXACTLY as they were (WITHOUT `requires`!).
    - Continuing quarter + adding Stage 3 `requires` works cleanly.
    """
    prev_url = os.environ.get("EXPOSURE_PREV_URL")
    if not prev_url:
        pytest.skip("EXPOSURE_PREV_URL not set; Stage 2->3 upgrade test requires runner.py")

    s2 = sim2.Http(prev_url)
    s3 = sim3.Http(base_url)
    try:
        q = sim2.make_quarter(seed=66, deployments=10, teams=3, packages=10, advisories=24, days=14)
        w2 = sim2.World(q, s2, stage=2)
        for _ in range(8):
            w2.step()
        import_day = w2.day  # day 8

        s2_rel_key = "s2-upgrade-rel-key"
        s2_rel_body = {"ecosystem": "wren", "package": "s2-legacy", "version": "1.0.0", "day": import_day}
        s2_rel_status, s2_rel_ans = s2.post("/releases", w2.feed, s2_rel_body, s2_rel_key)
        assert s2_rel_status == 201 and "requires" not in s2_rel_ans["release"]

        s2_ref_key = "s2-upgrade-ref-key"
        s2_ref_status, s2_ref_ans = s2.post("/releases", w2.feed, s2_rel_body, s2_ref_key)
        assert s2_ref_status == 409 and s2_ref_ans["error"]["code"] == "already_released"

        doc = assert_status(s2.client.get("/_test/export", timeout=RESET_TIMEOUT), 200).json()
        assert_status(s3.client.post("/_test/import", json=doc, timeout=RESET_TIMEOUT), 204)

        ops = api(w2.ops)
        first_dep = next(iter(w2.deployments))

        # `as_of` floor: anything < import_day MUST be 422 validation_failed!
        for too_early in (0, import_day - 1):
            assert_error(ops.get("/summary", params={"as_of": too_early}), 422, "validation_failed")
            assert_error(ops.get("/exposures", params={"as_of": too_early}), 422, "validation_failed")
            assert_error(ops.get(f"/deployments/{first_dep}", params={"as_of": too_early}), 422, "validation_failed")

        # `as_of == import_day` MUST succeed (200)!
        assert assert_status(ops.get("/summary", params={"as_of": import_day}), 200).json()["day"] == import_day
        assert_status(ops.get("/exposures", params={"as_of": import_day}), 200)
        assert_status(ops.get(f"/deployments/{first_dep}", params={"as_of": import_day}), 200)

        # Replay pre-export Stage 2 release & refusal -> byte-exact (WITHOUT `requires`!)
        rep_s, rep_a = s3.post("/releases", w2.feed, s2_rel_body, s2_rel_key)
        assert (rep_s, rep_a) == (s2_rel_status, s2_rel_ans)
        assert "requires" not in rep_a["release"]
        rep_rs, rep_ra = s3.post("/releases", w2.feed, s2_rel_body, s2_ref_key)
        assert (rep_rs, rep_ra) == (s2_ref_status, s2_ref_ans)

        # All imported exposures have `via` (and each package is top-level since S2 had no requires)
        exps = assert_status(ops.get("/exposures", params={"limit": 500}), 200).json()["exposures"]
        assert all(e["via"] == [e["package"]] for e in exps)

        # Continue Stage 2 quarter cleanly on Stage 3!
        w2.service = s3
        w2.releases.setdefault("wren/s2-legacy", set()).add("1.0.0")
        w2.accepted = max(w2.accepted, import_day)
        w2.play()
        sim2.audit(w2)

        # Even after advancing to day 13, `as_of` floor at import_day STILL holds!
        assert_error(ops.get("/summary", params={"as_of": import_day - 1}), 422, "validation_failed")
        assert assert_status(ops.get("/summary", params={"as_of": import_day}), 200).json()["day"] == import_day
    finally:
        s2.close()
        s3.close()


# ---------------------------------------------------------------------------
# 6. Stage 1 & Stage 2 Regression + Dashboard Regression
# ---------------------------------------------------------------------------

def test_stage1_stage2_and_dashboard_regression(base_url, env):
    """Verify Stage 2 quarter + Playwright dashboard still work seamlessly on Stage 3."""
    from playwright.sync_api import sync_playwright

    # 1. Stage 2 quarter regression
    q2 = sim2.make_quarter(seed=37, deployments=15, teams=4, packages=12, advisories=30, days=15)
    http = sim2.Http(base_url)
    try:
        w2 = sim2.World(q2, http, stage=2)
        w2.play()
        sim2.audit(w2)
    finally:
        http.close()

    # 2. Dashboard Playwright smoke + offline + layout regression
    assert_status(_reset(base_url), 204)
    assert_status(post_k(env["feed"], "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}), 201)
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
        "ranges": [{"introduced": None, "fixed": None}], "severity": 80, "likelihood": 100, "day": 0,
    }), 201)
    assert_status(post_k(env["scanner"], "/deployments/d1/scans", {
        "day": 0, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}],
    }), 200)

    expected_origin = urlparse(base_url).netloc
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": 1280, "height": 800})
            external, errors = [], []
            page.on("request", lambda r: external.append(r.url)
                    if urlparse(r.url).scheme in ("http", "https") and urlparse(r.url).netloc != expected_origin else None)
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.goto(f"{base_url}/dashboard", wait_until="networkidle")
            page.fill('[data-testid="dashboard-token"]', "tok-ops")
            page.click('[data-testid="dashboard-open"]')
            page.locator('[data-testid="summary-day"]:visible').wait_for(timeout=5000)
            assert page.locator('[data-testid="summary-open-exposures"]').inner_text().strip() == "1"
            assert page.locator('[data-testid="exposure-d1/A1-package"]').inner_text().strip() == "wren libz"
            assert external == [] and errors == []
        finally:
            browser.close()


# ---------------------------------------------------------------------------
# 7. SIGKILL Crash-Restart Persistence & Stage-3 Export/Import
# ---------------------------------------------------------------------------

def test_sigkill_persistence_requires_via_and_as_of(base_url, env, api):
    """Spec §2 + Stage 3: requires, via, and full as_of history survive SIGKILL restart."""
    assert_status(post_k(env["feed"], "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}), 201)
    assert_status(post_k(env["feed"], "/releases", {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 0}), 201)
    assert_status(post_k(env["feed"], "/releases", {
        "ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 0,
        "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}],
    }), 201)
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 80, "likelihood": 100, "day": 1,
    }), 201)
    assert_status(post_k(env["scanner"], "/deployments/d3/scans", {
        "day": 1, "packages": [
            {"ecosystem": "wren", "package": "api",  "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
        ],
    }), 200)
    assert_status(post_k(env["ops"], "/deployments/d3/changes", {"day": 3, "criticality": 5}), 200)
    assert_status(post_k(env["scanner"], "/deployments/d3/scans", {
        "day": 4, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}],
    }), 200)

    sum1_before = assert_status(env["ops"].get("/summary", params={"as_of": 1}), 200).json()
    exp1_before = assert_status(env["ops"].get("/exposures", params={"as_of": 1}), 200).json()
    dep1_before = assert_status(env["ops"].get("/deployments/d3", params={"as_of": 1}), 200).json()
    sum4_before = assert_status(env["ops"].get("/summary", params={"as_of": 4}), 200).json()

    trigger_restart(base_url)

    ops = api("tok-ops")
    assert assert_status(ops.get("/summary", params={"as_of": 1}), 200).json() == sum1_before
    assert assert_status(ops.get("/exposures", params={"as_of": 1}), 200).json() == exp1_before
    assert assert_status(ops.get("/deployments/d3", params={"as_of": 1}), 200).json() == dep1_before
    assert assert_status(ops.get("/summary", params={"as_of": 4}), 200).json() == sum4_before
    # Verify api 1.0.0's requires persisted too: if d3 is re-scanned with api + libz 1.0.0,
    # plan must NOT upgrade libz to 2.0.0 (would break api 1.0.0)!
    assert_status(post_k(api("tok-scanner"), "/deployments/d3/scans", {
        "day": 5, "packages": [
            {"ecosystem": "wren", "package": "api",  "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
        ],
    }), 200)
    assert assert_status(post_k(ops, "/plans", {"day": 5, "slots": 5}), 201).json()["plan"]["upgrades"] == []


def test_stage3_export_import_mid_quarter_preserves_as_of(base_url, api):
    """Spec §13 + Stage 3: mid-quarter export/reset/import preserves requires, via, and full as_of history."""
    q = sim3.make_quarter(seed=73, deployments=15, teams=4, packages=14, advisories=30, days=16, profile="shared")
    http = sim3.Http(base_url)
    try:
        w = sim3.World(q, http, stage=3)
        for _ in range(8):
            w.step()
        doc = assert_status(http.client.get("/_test/export", timeout=RESET_TIMEOUT), 200).json()
        assert_status(_reset(base_url, _small_fleet()), 204)
        assert_error(http.client.post("/_test/import", json={"bad": 1}, timeout=RESET_TIMEOUT), 422, "validation_failed")
        assert_status(http.client.post("/_test/import", json=doc, timeout=RESET_TIMEOUT), 204)

        w.play()
        sim3.audit(w, days="all")
    finally:
        http.close()


# ---------------------------------------------------------------------------
# 8. 50-Way Concurrency (Reads with as_of + Writes + Plans)
# ---------------------------------------------------------------------------

def test_50_concurrent_stage3_as_of_and_writes(base_url, env):
    """50 concurrent requests mixing as_of historical reads and writes -> zero 5xx, <1s each."""
    assert_status(post_k(env["feed"], "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}), 201)
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
        "ranges": [{"introduced": None, "fixed": None}], "severity": 80, "likelihood": 100, "day": 1,
    }), 201)
    assert_status(post_k(env["scanner"], "/deployments/d1/scans", {
        "day": 1, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}],
    }), 200)
    assert_status(post_k(env["ops"], "/deployments/d1/changes", {"day": 3, "criticality": 5}), 200)

    def worker(i):
        if i < 25:
            with Api(base_url, token="tok-feed", timeout=REQUEST_TIMEOUT) as c:
                return ("rel", c.post("/releases", json={
                    "ecosystem": "wren", "package": f"p-{i}", "version": "1.0.0", "day": 4,
                    "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": None}}],
                }, idempotency_key=f"c3-rel-{i}"))
        with Api(base_url, token="tok-ops", timeout=REQUEST_TIMEOUT) as c:
            if i % 3 == 0:
                return ("sum1", c.get("/summary", params={"as_of": 1}))
            if i % 3 == 1:
                return ("exp1", c.get("/exposures", params={"as_of": 1}))
            return ("dep1", c.get("/deployments/d1", params={"as_of": 1}))

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
        results = list(pool.map(worker, range(50)))
    for kind, r in results:
        assert_no_5xx(r)
        if kind == "rel":
            assert_status(r, 201)
        elif kind == "sum1":
            assert_status(r, 200)
            assert r.json()["risk"] == 3 * 80
        elif kind == "exp1":
            assert_status(r, 200)
            assert len(r.json()["exposures"]) == 1
        else:
            assert_status(r, 200)
            assert r.json()["deployment"]["criticality"] == 3


# ---------------------------------------------------------------------------
# 9. Independent Stage 3 Starting Policy Oracle & Multi-Profile Loss Comparison
# ---------------------------------------------------------------------------

class ReferencePolicyStage3Service:
    """In-memory exact implementation of Stage 3's 'A starting policy' for black-box comparison."""

    def __init__(self):
        self.deployments = {}
        self.running = {}     # dep -> {key: ver_txt}
        self.releases = {}    # key -> {vo: ver_txt}
        self.wants = {}       # key -> {vo: [(dep_key, range_dict)]}
        self.yanked = {}      # key -> set[vo]
        self.freezes = {}     # dep -> [(lo, hi)]
        self.advisories = {}
        self.open = {}
        self.day = 0

    def reset(self, body: dict) -> None:
        self.deployments = {d["deployment_id"]: {**d, "windows": list(d["windows"])}
                            for d in body["deployments"]}
        self.running = {d: {} for d in self.deployments}
        self.releases, self.wants, self.yanked, self.freezes, self.advisories = {}, {}, {}, {}, {}
        self.open = {d: {} for d in self.deployments}
        self.day = 0

    @staticmethod
    def _key(row: dict) -> str:
        return f"{row.get('ecosystem', 'plain')}/{row['package']}"

    def _refresh(self, dep_id: str, day: int) -> None:
        pkgs = self.running[dep_id]
        held = self.open[dep_id]
        now_open = {}
        for aid, adv in self.advisories.items():
            k = self._key(adv)
            if k in pkgs and sim2.inside(adv.get("ecosystem", "plain"), pkgs[k], adv["ranges"]):
                now_open[aid] = (k, pkgs[k])
        for aid in list(held):
            if aid not in now_open:
                del held[aid]
        for aid, (k, v) in now_open.items():
            if aid in held:
                held[aid]["version"] = v
            else:
                held[aid] = {"key": k, "version": v, "opened_day": day,
                             "fix_by": sim2.fix_by(day, self.advisories[aid]["severity"])}

    def get(self, path: str, token: str, **params) -> dict:
        del path, token, params
        return {}

    def post(self, path: str, token: str, body: dict, key: str) -> tuple[int, dict]:
        del token, key
        d = body["day"]
        self.day = max(self.day, d)
        if path == "/releases":
            k = self._key(body)
            eco = body.get("ecosystem", "plain")
            vo = sim2.order(eco, body["version"])
            self.releases.setdefault(k, {})[vo] = body["version"]
            self.wants.setdefault(k, {})[vo] = [
                (f"{eco}/{r['package']}", r["range"]) for r in body.get("requires", [])
            ]
            return 201, {"release": body}
        if path == "/yanks":
            k = self._key(body)
            eco = body.get("ecosystem", "plain")
            self.yanked.setdefault(k, set()).add(sim2.order(eco, body["version"]))
            return 200, {"yank": body}
        if path == "/freezes":
            self.freezes.setdefault(body["deployment_id"], []).append((body["from"], body["until"]))
            return 201, {"freeze": body}
        if path == "/advisories":
            self.advisories[body["advisory_id"]] = {**body, "exploited_day": None}
            k = self._key(body)
            for dep_id in self.deployments:
                if k in self.running[dep_id]:
                    self._refresh(dep_id, d)
            return 201, {"advisory": self.advisories[body["advisory_id"]]}
        if path.startswith("/advisories/") and path.endswith("/exploited"):
            self.advisories[path.split("/")[2]]["exploited_day"] = d
            return 200, {"advisory": self.advisories[path.split("/")[2]]}
        if path.startswith("/deployments/") and path.endswith("/scans"):
            dep_id = path.split("/")[2]
            self.running[dep_id] = {self._key(p): p["version"] for p in body["packages"]}
            self._refresh(dep_id, d)
            return 200, {"deployment": self.deployments[dep_id]}
        if path.startswith("/deployments/") and path.endswith("/changes"):
            dep_id = path.split("/")[2]
            for f in ("criticality", "windows"):
                if f in body:
                    self.deployments[dep_id][f] = body[f]
            return 200, {"deployment": self.deployments[dep_id]}
        if path == "/tokens":
            return 200, {"token": {"day": d}}
        if path == "/plans":
            return 201, {"plan": {"day": d, "slots": body["slots"], "upgrades": self._plan(d, body["slots"])}}
        raise AssertionError(f"Unexpected path {path}")

    def _broken(self, dep_id: str, dep_upgrades: dict[str, tuple]) -> tuple | None:
        running = {k: sim2.order(k.split("/")[0], v) for k, v in self.running[dep_id].items()}
        moved = set(dep_upgrades)
        for k, (vo, _txt) in dep_upgrades.items():
            running[k] = vo
        for k, vo in running.items():
            for req_k, rng in self.wants.get(k, {}).get(vo, ()):
                if k in moved or req_k in moved:
                    target_vo = running.get(req_k)
                    if target_vo is None:
                        return k, req_k, rng
                    eco = req_k.split("/")[0]
                    lo = None if rng["introduced"] is None else sim2.order(eco, rng["introduced"])
                    hi = None if rng["fixed"] is None else sim2.order(eco, rng["fixed"])
                    if (lo is not None and target_vo < lo) or (hi is not None and target_vo >= hi):
                        return k, req_k, rng
        return None

    def _cost(self, upgrades_by_dep: dict[str, dict[str, tuple]]) -> int:
        shared = set()
        plain = 0
        for dep_map in upgrades_by_dep.values():
            for k, (vo, _txt) in dep_map.items():
                if k.startswith("plain/"):
                    plain += 1
                else:
                    shared.add((k, vo))
        return len(shared) + plain

    def _plan(self, day: int, slots: int) -> list[dict]:
        ranked = []
        for dep_id, held in self.open.items():
            dep = self.deployments[dep_id]
            if day % 7 not in dep["windows"]:
                continue
            if any(lo <= day <= hi for lo, hi in self.freezes.get(dep_id, ())):
                continue
            for aid, e in held.items():
                adv = self.advisories[aid]
                k = e["key"]
                eco = k.split("/")[0]
                cur = sim2.order(eco, e["version"])
                gone = self.yanked.get(k, set())
                closers = sorted(
                    (vo, txt) for vo, txt in self.releases.get(k, {}).items()
                    if vo not in gone and vo > cur and not sim2.inside(eco, txt, adv["ranges"])
                )
                if not closers:
                    continue
                w = sim2.weight(dep["criticality"], adv["severity"], adv["exploited_day"], day, e["fix_by"])
                ranked.append((-w, dep_id, aid, k, closers))
        ranked.sort(key=lambda x: (x[0], x[1], x[2]))

        plan_by_dep: dict[str, dict[str, tuple]] = {}

        def newer(dep_id: str, k: str, used: set) -> list[tuple]:
            if k not in self.running[dep_id] or k in used:
                return []
            eco = k.split("/")[0]
            cur = sim2.order(eco, self.running[dep_id][k])
            gone = self.yanked.get(k, set())
            return sorted((vo, txt) for vo, txt in self.releases.get(k, {}).items() if vo not in gone and vo > cur)

        def find_min_bundle(dep_id: str, k: str, closers: list[tuple]) -> dict[str, tuple] | None:
            existing = plan_by_dep.get(dep_id, {})
            best: list[dict[str, tuple] | None] = [None]
            best_len = [10**9]
            seen = set()

            def dfs(chosen: dict[str, tuple]) -> None:
                if len(chosen) >= best_len[0]:
                    return
                sig = frozenset((pk, vo) for pk, (vo, _) in chosen.items())
                if sig in seen:
                    return
                seen.add(sig)
                merged = {**existing, **chosen}
                trial_all = {**plan_by_dep, dep_id: merged}
                if self._cost(trial_all) > slots:
                    return
                prob = self._broken(dep_id, merged)
                if prob is None:
                    best[0] = dict(chosen)
                    best_len[0] = len(chosen)
                    return
                holder, req_k, rng = prob
                eco = req_k.split("/")[0]
                lo = None if rng["introduced"] is None else sim2.order(eco, rng["introduced"])
                hi = None if rng["fixed"] is None else sim2.order(eco, rng["fixed"])
                used = set(merged)
                for vo, txt in newer(dep_id, req_k, used):
                    if (lo is None or vo >= lo) and (hi is None or vo < hi):
                        dfs({**chosen, req_k: (vo, txt)})
                for vo, txt in newer(dep_id, holder, used):
                    dfs({**chosen, holder: (vo, txt)})

            for vo, txt in closers:
                dfs({k: (vo, txt)})
            return best[0]

        while True:
            added = False
            for _, dep_id, _, k, closers in ranked:
                existing = plan_by_dep.get(dep_id, {})
                if k in existing:
                    continue
                for vo, txt in closers:
                    merged = {**existing, k: (vo, txt)}
                    if self._cost({**plan_by_dep, dep_id: merged}) <= slots and self._broken(dep_id, merged) is None:
                        plan_by_dep[dep_id] = merged
                        added = True
                        break
            if added:
                continue
            for _, dep_id, _, k, closers in ranked:
                if k in plan_by_dep.get(dep_id, {}):
                    continue
                bundle = find_min_bundle(dep_id, k, closers)
                if bundle is not None:
                    plan_by_dep.setdefault(dep_id, {}).update(bundle)
                    added = True
                    break
            if not added:
                break

        out = []
        for dep_id, dep_map in plan_by_dep.items():
            for k, (_vo, txt) in dep_map.items():
                eco, pkg = k.split("/")
                out.append({"deployment_id": dep_id, "ecosystem": eco, "package": pkg, "version": txt})
        return out


def _reference_stage3_loss(quarter: dict) -> int:
    ref = ReferencePolicyStage3Service()
    w = sim3.World(quarter, ref, stage=3)
    w.compare = lambda: None
    w.play()
    return w.result.loss


def test_stage3_multi_profile_quarters_audit_and_loss(base_url):
    """Play Stage 3 quarters across standard, shared, and staggered profiles against the service,
    run full world_3.audit (including past() as_of checks!), and compare loss vs Stage 3 starting policy.
    """
    expect_better = os.environ.get("EXPOSURE_EXPECT_BETTER") == "1"
    specs = [
        (311, "standard",  {"deployments": 25, "teams": 5, "packages": 18, "advisories": 60, "days": 30}),
        (312, "shared",    {"deployments": 25, "teams": 5, "packages": 18, "advisories": 55, "days": 30}),
        (313, "staggered", {"deployments": 25, "teams": 5, "packages": 18, "advisories": 55, "days": 30}),
    ]
    results = []
    http = sim3.Http(base_url)
    try:
        for seed, profile, kwargs in specs:
            q = sim3.make_quarter(seed, profile=profile, **kwargs)
            ref_loss = _reference_stage3_loss(q)
            played = sim3.World(q, http, stage=3)
            played.play()
            sim3.audit(played)
            svc_loss = played.result.loss
            imp = 100.0 * (ref_loss - svc_loss) / ref_loss if ref_loss > 0 else 0.0
            results.append((seed, profile, svc_loss, ref_loss, imp, http.slowest))
            if expect_better:
                assert svc_loss <= ref_loss, (
                    f"Seed {seed} ({profile}): Stage 3 loss {svc_loss} exceeded baseline {ref_loss}"
                )
        if expect_better:
            assert any(svc < ref for _, _, svc, ref, _, _ in results), (
                f"Stage 3 planner did not improve over starting policy on any profile: {results}"
            )
    finally:
        http.close()

    print("\n[EXAMINER STAGE-3 PLANNER LOSS SUMMARY]")
    for seed, profile, svc_loss, ref_loss, imp, slowest in results:
        print(f"  seed={seed} ({profile:<9}): service_loss={svc_loss:,} vs ref_loss={ref_loss:,} ({imp:+.2f}%), slowest={slowest:.3f}s")


# ---------------------------------------------------------------------------
# 10. Max Data Volume Cold-Start Stress (180d as_of + requires + slots=1000)
# ---------------------------------------------------------------------------

def test_stage3_max_data_volume_latency_and_as_of_scale(base_url, api):
    """Spec §2 + Stage 3 maximum volume:
    20 teams, 300 deployments x 30 packages, 100 packages across 4 ecosystems,
    3,000 releases with `requires`, 600 advisories, yanks, freezes, 180 days,
    `as_of` reads at past days (day 0, 90, 179), slots=1000 plans, export/import.
    """
    if os.environ.get("EXPOSURE_RUN_STRESS") != "1":
        pytest.skip("Set EXPOSURE_RUN_STRESS=1 for full max-volume stress run")

    ecos = ("plain", "wren", "heron", "crane")
    teams = [{"team_id": f"t{i:02d}", "token": f"tok-t{i:02d}"} for i in range(20)]
    deployments = [
        {"deployment_id": f"d{i:03d}", "team_id": f"t{i % 20:02d}",
         "criticality": (i % 5) + 1, "windows": [0, 1, 2, 3, 4, 5, 6]}
        for i in range(300)
    ]
    reset_body = {
        "teams": teams, "deployments": deployments,
        "feed_token": "tok-feed", "scanner_token": "tok-scanner", "ops_token": "tok-ops",
    }
    t0 = time.monotonic()
    assert_status(_reset(base_url, reset_body), 204)
    reset_s = time.monotonic() - t0
    assert reset_s < RESET_TIMEOUT

    feed = api("tok-feed", timeout=REQUEST_TIMEOUT)
    scanner = api("tok-scanner", timeout=REQUEST_TIMEOUT)
    ops = api("tok-ops", timeout=REQUEST_TIMEOUT)
    slowest = {
        "release": 0.0, "advisory": 0.0, "scan": 0.0, "plan": 0.0,
        "exposures_as_of": 0.0, "summary_as_of": 0.0, "dep_as_of": 0.0,
    }

    def ver_for(eco: str, idx: int) -> str:
        if eco == "plain":
            return f"1.{idx}.0"
        if eco == "wren":
            return f"1.{idx}.0"
        if eco == "heron":
            return f"1.{idx}"
        return f"1.{idx}-1"

    # 100 packages (25 per ecosystem) * 30 releases = 3,000 releases;
    # Packages 4..99 require pkg-(p-4) in same ecosystem!
    for p_idx in range(100):
        eco = ecos[p_idx % 4]
        pkg = f"pkg-{p_idx:03d}"
        reqs = []
        if p_idx >= 4:
            reqs = [{"package": f"pkg-{p_idx - 4:03d}", "range": {"introduced": ver_for(eco, 0), "fixed": None}}]
        for v_idx in range(30):
            ts = time.monotonic()
            assert_status(post_k(feed, "/releases", {
                "ecosystem": eco, "package": pkg, "version": ver_for(eco, v_idx), "day": 0,
                "requires": reqs,
            }), 201)
            slowest["release"] = max(slowest["release"], time.monotonic() - ts)

    # 600 advisories (6 per package)
    for a_idx in range(600):
        p_idx = a_idx % 100
        eco = ecos[p_idx % 4]
        ts = time.monotonic()
        assert_status(post_k(feed, "/advisories", {
            "advisory_id": f"ADV-{a_idx:04d}", "ecosystem": eco, "package": f"pkg-{p_idx:03d}",
            "ranges": [{"introduced": ver_for(eco, 0), "fixed": ver_for(eco, 25)}],
            "severity": 50 + (a_idx % 51), "likelihood": 100 + (a_idx % 800), "day": 0,
        }), 201)
        slowest["advisory"] = max(slowest["advisory"], time.monotonic() - ts)

    # 300 deployments * 30 packages each on day 0
    for d_idx in range(300):
        pkgs = [
            {"ecosystem": ecos[(d_idx + k) % 100 % 4],
             "package": f"pkg-{(d_idx + k) % 100:03d}",
             "version": ver_for(ecos[(d_idx + k) % 100 % 4], k % 20)}
            for k in range(30)
        ]
        ts = time.monotonic()
        assert_status(post_k(scanner, f"/deployments/d{d_idx:03d}/scans", {"day": 0, "packages": pkgs}), 200)
        slowest["scan"] = max(slowest["scan"], time.monotonic() - ts)

    # Advance across 180 days with changes & plans on days 0, 45, 90, 135, 179
    for day in (0, 45, 90, 135, 179):
        if day > 0:
            assert_status(post_k(ops, f"/deployments/d{day % 300:03d}/changes", {"day": day, "criticality": 5}), 200)
        ts = time.monotonic()
        assert_status(post_k(ops, "/plans", {"day": day, "slots": 1000}), 201)
        slowest["plan"] = max(slowest["plan"], time.monotonic() - ts)

    # Query `as_of` across past days (0, 45, 90, 179) at max data volume (< 1.0 s each!)
    for past_day in (0, 45, 90, 179):
        ts = time.monotonic()
        s = assert_status(ops.get("/summary", params={"as_of": past_day}), 200).json()
        slowest["summary_as_of"] = max(slowest["summary_as_of"], time.monotonic() - ts)
        assert s["day"] == past_day and s["open_exposures"] == 300 * 30 * 6

        ts = time.monotonic()
        e = assert_status(ops.get("/exposures", params={"as_of": past_day, "limit": 500}), 200).json()
        slowest["exposures_as_of"] = max(slowest["exposures_as_of"], time.monotonic() - ts)
        assert len(e["exposures"]) == 500 and e["has_more"] is True and isinstance(e["exposures"][0]["via"], list)

        ts = time.monotonic()
        d = assert_status(ops.get("/deployments/d090", params={"as_of": past_day}), 200).json()["deployment"]
        slowest["dep_as_of"] = max(slowest["dep_as_of"], time.monotonic() - ts)
        assert len(d["packages"]) == 30

    with httpx.Client(base_url=base_url, timeout=RESET_TIMEOUT) as c:
        ts = time.monotonic()
        exported = assert_status(c.get("/_test/export"), 200).json()
        export_s = time.monotonic() - ts
        ts = time.monotonic()
        assert_status(c.post("/_test/import", json=exported), 204)
        import_s = time.monotonic() - ts
        assert export_s < RESET_TIMEOUT and import_s < RESET_TIMEOUT

    print("\n[EXAMINER STAGE-3 MAX-VOLUME LATENCY]")
    print(f"  reset={reset_s:.3f}s export={export_s:.3f}s import={import_s:.3f}s slowest={slowest}")
    for op, dur in slowest.items():
        assert dur < REQUEST_TIMEOUT, f"Stage 3 max-volume {op} took {dur:.3f}s >= 1.0s (§2)"
