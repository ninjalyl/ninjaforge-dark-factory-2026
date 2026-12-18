"""Independent black-box acceptance suite for Exposure — Stage 1.

Authored strictly from the Stage 1 specification (§1–§14) without reading
product implementation internals.

Environment variables (when invoked via runner.py or pytest directly):
  EXPOSURE_BASE_URL       Target service base URL (required)
  EXPOSURE_CONTROL_DIR    Control dir for SIGKILL container restarts (optional)
  EXPOSURE_RUN_STRESS     "1" to run full max-volume stress & multi-seed eval
  EXPOSURE_EXPECT_BETTER  "1" to assert planner beats §14 reference policy
"""
from __future__ import annotations

import concurrent.futures
import json
import os
import pathlib
import sys
import time
import uuid

import httpx
import pytest

# Allow importing world_1 and harness.http from the public kit (either mounted at
# /kit inside df-harness-runner or directly at /tmp/exposure-public-kit on host).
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

import world_1 as sim  # noqa: E402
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
            {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [1, 4]},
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
    """Reset to the small 2-team, 3-deployment fleet and return role clients."""
    resp = _reset(base_url)
    assert_status(resp, 204)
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
# 1. Health & Reset validation (§4)
# ---------------------------------------------------------------------------

def test_health_no_auth_needed(base_url):
    resp = httpx.get(f"{base_url}/health", timeout=REQUEST_TIMEOUT)
    assert_status(resp, 200)


def test_reset_validation_and_atomicity(base_url, env):
    """Spec §4: invalid reset returns 422 validation_failed and changes nothing."""
    # Establish some state first
    assert_status(post_k(env["feed"], "/releases", {"package": "libz", "version": "1.0.0", "day": 5}), 201)
    assert_status(env["ops"].get("/summary"), 200)

    invalid_bodies = [
        # duplicate team_id
        {**_small_fleet(), "teams": [
            {"team_id": "t1", "token": "a"}, {"team_id": "t1", "token": "b"}
        ]},
        # duplicate deployment_id
        {**_small_fleet(), "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [0]},
            {"deployment_id": "d1", "team_id": "t1", "criticality": 2, "windows": [1]},
        ]},
        # duplicate token across roles
        {**_small_fleet(), "feed_token": "tok-ops"},
        # duplicate token between team and scanner
        {**_small_fleet(), "teams": [
            {"team_id": "t1", "token": "tok-scanner"}, {"team_id": "t2", "token": "tok-t2"}
        ]},
        # empty token
        {**_small_fleet(), "ops_token": ""},
        # deployment references unknown team
        {**_small_fleet(), "deployments": [
            {"deployment_id": "d1", "team_id": "no-such-team", "criticality": 3, "windows": [0]}
        ]},
        # criticality out of range / bool
        {**_small_fleet(), "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 0, "windows": [0]}
        ]},
        {**_small_fleet(), "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 6, "windows": [0]}
        ]},
        {**_small_fleet(), "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": True, "windows": [0]}
        ]},
        # windows empty / duplicate / out of range / bool
        {**_small_fleet(), "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": []}
        ]},
        {**_small_fleet(), "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [2, 2]}
        ]},
        {**_small_fleet(), "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [-1]}
        ]},
        {**_small_fleet(), "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [7]}
        ]},
        {**_small_fleet(), "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [False]}
        ]},
        # invalid id format (contains '/')
        {**_small_fleet(), "deployments": [
            {"deployment_id": "d1/bad", "team_id": "t1", "criticality": 3, "windows": [0]}
        ]},
        # unknown extra field at root or nested
        {**_small_fleet(), "extra": 1},
        {**_small_fleet(), "teams": [
            {"team_id": "t1", "token": "tok-t1", "extra": 1},
            {"team_id": "t2", "token": "tok-t2"},
        ]},
        {**_small_fleet(), "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0], "extra": 1}
        ]},
    ]

    with httpx.Client(base_url=base_url, timeout=RESET_TIMEOUT) as c:
        for bad in invalid_bodies:
            r = c.post("/_test/reset", json=bad)
            assert_error(r, 422, "validation_failed")
        # Malformed JSON raw bytes
        r = c.post("/_test/reset", content=b"{not-json", headers={"Content-Type": "application/json"})
        assert_error(r, 422, "validation_failed")

    # Verify prior state was untouched (day is still 5 and libz 1.0.0 still exists)
    summary = assert_status(env["ops"].get("/summary"), 200).json()
    assert summary["day"] == 5
    assert_error(
        post_k(env["feed"], "/releases", {"package": "libz", "version": "1.0.0", "day": 5}),
        409, "already_released",
    )


# ---------------------------------------------------------------------------
# 2. Authentication, Authorization & Exact Check Order (§4, §5)
# ---------------------------------------------------------------------------

def test_auth_and_role_matrix(env, api):
    """Spec §5: verify 401 unauthenticated and 403 forbidden across every endpoint."""
    # Seed minimal entities so path ids exist
    assert_status(post_k(env["feed"], "/releases", {"package": "libz", "version": "1.0.0", "day": 0}), 201)
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
        "severity": 50, "likelihood": 100, "day": 0,
    }), 201)

    # Unauthenticated variants
    bad_auth_clients = [
        ("missing", api(None)),
        ("unknown", api("definitely-not-a-token")),
    ]
    for _, c in bad_auth_clients:
        assert_error(c.get("/summary"), 401, "unauthenticated")
        assert_error(c.get("/exposures"), 401, "unauthenticated")
        assert_error(c.get("/deployments/d1"), 401, "unauthenticated")
        assert_error(c.get("/advisories/A1"), 401, "unauthenticated")
        assert_error(post_k(c, "/releases", {"package": "libz", "version": "2.0.0", "day": 0}), 401, "unauthenticated")

    # Non-Bearer / empty-token header schemes (ensure they reach the server, not h11-blocked)
    r = env["anon"].get("/summary", headers={"Authorization": "Basic dXNlcjpwYXNz"})
    assert_error(r, 401, "unauthenticated")
    r = env["anon"].get("/summary", headers={"Authorization": "Bearer"})
    assert_error(r, 401, "unauthenticated")
    r = env["anon"].get("/summary", headers={"Authorization": "Token tok-ops"})
    assert_error(r, 401, "unauthenticated")

    # Role matrix: endpoints forbidden to non-allowed callers
    forbidden_calls = [
        # POST /releases: feed only
        ("scanner", "POST", "/releases", {"package": "libz", "version": "2.0.0", "day": 0}),
        ("t1", "POST", "/releases", {"package": "libz", "version": "2.0.0", "day": 0}),
        ("ops", "POST", "/releases", {"package": "libz", "version": "2.0.0", "day": 0}),
        # POST /advisories: feed only
        ("scanner", "POST", "/advisories", {"advisory_id": "A2", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 10, "likelihood": 10, "day": 0}),
        ("t1", "POST", "/advisories", {"advisory_id": "A2", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 10, "likelihood": 10, "day": 0}),
        ("ops", "POST", "/advisories", {"advisory_id": "A2", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 10, "likelihood": 10, "day": 0}),
        # POST /advisories/{id}/exploited: feed only
        ("scanner", "POST", "/advisories/A1/exploited", {"day": 0}),
        ("t1", "POST", "/advisories/A1/exploited", {"day": 0}),
        ("ops", "POST", "/advisories/A1/exploited", {"day": 0}),
        # GET /advisories/{id}: ops only
        ("feed", "GET", "/advisories/A1", None),
        ("scanner", "GET", "/advisories/A1", None),
        ("t1", "GET", "/advisories/A1", None),
        # POST /deployments/{id}/scans: scanner only
        ("feed", "POST", "/deployments/d1/scans", {"day": 0, "packages": []}),
        ("t1", "POST", "/deployments/d1/scans", {"day": 0, "packages": []}),
        ("ops", "POST", "/deployments/d1/scans", {"day": 0, "packages": []}),
        # POST /deployments/{id}/changes: ops only
        ("feed", "POST", "/deployments/d1/changes", {"day": 0, "criticality": 4}),
        ("scanner", "POST", "/deployments/d1/changes", {"day": 0, "criticality": 4}),
        ("t1", "POST", "/deployments/d1/changes", {"day": 0, "criticality": 4}),
        # GET /deployments/{id}: team (own) & ops only
        ("feed", "GET", "/deployments/d1", None),
        ("scanner", "GET", "/deployments/d1", None),
        # GET /exposures: team & ops only
        ("feed", "GET", "/exposures", None),
        ("scanner", "GET", "/exposures", None),
        # POST /plans: ops only
        ("feed", "POST", "/plans", {"day": 0, "slots": 1}),
        ("scanner", "POST", "/plans", {"day": 0, "slots": 1}),
        ("t1", "POST", "/plans", {"day": 0, "slots": 1}),
        # POST /tokens: ops only
        ("feed", "POST", "/tokens", {"role": "feed", "token": "new-tok", "day": 0}),
        ("scanner", "POST", "/tokens", {"role": "scanner", "token": "new-tok", "day": 0}),
        ("t1", "POST", "/tokens", {"team_id": "t1", "token": "new-tok", "day": 0}),
        # GET /summary: ops only
        ("feed", "GET", "/summary", None),
        ("scanner", "GET", "/summary", None),
        ("t1", "GET", "/summary", None),
    ]
    for role, method, path, body in forbidden_calls:
        c = env[role]
        if method == "GET":
            resp = c.get(path)
        else:
            resp = post_k(c, path, body)
        assert_error(resp, 403, "forbidden")

    # Another team's deployment is 404 not_found, NOT 403 (§5)
    assert_error(env["t1"].get("/deployments/d2"), 404, "not_found")
    assert_error(env["t2"].get("/deployments/d1"), 404, "not_found")
    assert_error(env["t1"].get("/exposures", params={"deployment_id": "d2"}), 404, "not_found")
    assert_error(env["ops"].get("/deployments/nonexistent"), 404, "not_found")
    assert_error(env["ops"].get("/advisories/nonexistent"), 404, "not_found")


def test_exact_check_order(env, api):
    """Spec §4 check order:
    1. token (401)
    2. caller authz (403)
    3. path ids (404)
    4. body / header validation (422)
    5. repeated key (§12 replay or 409 idempotency_key_reuse)
    6. stale_time (409 stale_time)
    7. state checks (409 already_*, unknown_release, token_taken, 404 body team_id)
    """
    # Advance accepted day to 10 and record a key
    k_day5 = "feed-k-day5"
    assert_status(post_k(env["feed"], "/releases", {"package": "libz", "version": "1.0.0", "day": 5}, key=k_day5), 201)
    assert_status(post_k(env["feed"], "/releases", {"package": "libz", "version": "1.1.0", "day": 10}), 201)

    # 1 before 2,3,4,6: invalid token + wrong role + unknown path id + malformed body
    r = api("bogus").post("/deployments/NO_SUCH/scans", content=b"{bad", idempotency_key="")
    assert_error(r, 401, "unauthenticated")

    # 2 before 3,4,6: wrong role + unknown path id + malformed body + missing key
    r = env["t1"].post("/deployments/NO_SUCH/scans", content=b"{bad")
    assert_error(r, 403, "forbidden")
    r = env["feed"].post("/deployments/NO_SUCH/changes", content=b"{bad")
    assert_error(r, 403, "forbidden")
    r = env["scanner"].get("/deployments/NO_SUCH")
    assert_error(r, 403, "forbidden")

    # 3 before 4,6: valid role + unknown path id + invalid body & missing idempotency key
    r = env["scanner"].post("/deployments/NO_SUCH/scans", content=b"{bad")
    assert_error(r, 404, "not_found")
    r = env["feed"].post("/advisories/NO_SUCH/exploited", json={"day": -1}, idempotency_key="")
    assert_error(r, 404, "not_found")
    r = env["ops"].post("/deployments/NO_SUCH/changes", json={"day": 1}, idempotency_key="k-c1")
    assert_error(r, 404, "not_found")
    # team accessing another team's deployment in GET /deployments/{id} -> 404
    assert_error(env["t1"].get("/deployments/d2"), 404, "not_found")

    # 4 before 5,6: invalid body (bad version / unknown field) with reused key & stale day -> 422
    r = post_k(env["feed"], "/releases", {"package": "libz", "version": "01.0.0", "day": 1}, key=k_day5)
    assert_error(r, 422, "validation_failed")
    r = post_k(env["feed"], "/releases", {"package": "libz", "version": "1.0.0", "day": 5, "extra": 1}, key=k_day5)
    assert_error(r, 422, "validation_failed")
    # missing Idempotency-Key with stale day -> 422
    r = env["feed"].post("/releases", json={"package": "libz", "version": "1.2.0", "day": 1})
    assert_error(r, 422, "validation_failed")

    # 5 before 6: repeated key from day 5 (now stale vs day 10) -> replays 201!
    r = post_k(env["feed"], "/releases", {"package": "libz", "version": "1.0.0", "day": 5}, key=k_day5)
    assert_status(r, 201)
    assert r.json() == {"release": {"package": "libz", "version": "1.0.0", "day": 5}}

    # 5 before 6: reused key with DIFFERENT body and stale day -> 409 idempotency_key_reuse (not stale_time!)
    r = post_k(env["feed"], "/releases", {"package": "libz", "version": "1.9.0", "day": 1}, key=k_day5)
    assert_error(r, 409, "idempotency_key_reuse")

    # 6 before 7: stale day + already_released -> 409 stale_time
    r = post_k(env["feed"], "/releases", {"package": "libz", "version": "1.0.0", "day": 9})
    assert_error(r, 409, "stale_time")

    # 6 before 7: stale day + unknown_release -> 409 stale_time
    r = post_k(env["scanner"], "/deployments/d1/scans",
               {"day": 9, "packages": [{"package": "nope", "version": "1.0.0"}]})
    assert_error(r, 409, "stale_time")

    # 6 before 7: stale day + unknown team_id in POST /tokens body -> 409 stale_time
    r = post_k(env["ops"], "/tokens", {"team_id": "no-team", "token": "brand-new", "day": 9})
    assert_error(r, 409, "stale_time")

    # 6 before 7: stale day + already_planned -> 409 stale_time
    assert_status(post_k(env["ops"], "/plans", {"day": 10, "slots": 1}), 201)
    assert_status(post_k(env["feed"], "/releases", {"package": "libz", "version": "1.2.0", "day": 11}), 201)
    r = post_k(env["ops"], "/plans", {"day": 10, "slots": 1})
    assert_error(r, 409, "stale_time")


# ---------------------------------------------------------------------------
# 3. Days, Versions, Ranges, Names & Strict Validation (§3, §4, §6, §7, §8)
# ---------------------------------------------------------------------------

def test_highest_accepted_day_only_rises_on_200_or_201(env):
    """Spec §3: highest accepted day rises ONLY with a 200 or 201 response."""
    assert_status(post_k(env["feed"], "/releases", {"package": "libz", "version": "1.0.0", "day": 2}), 201)

    # All these carry day=50 but fail -> highest accepted day MUST remain 2!
    assert_error(post_k(env["feed"], "/releases", {"package": "libz", "version": "1.0.0", "day": 50}), 409, "already_released")
    assert_error(post_k(env["scanner"], "/deployments/d1/scans",
                        {"day": 50, "packages": [{"package": "libz", "version": "9.9.9"}]}), 409, "unknown_release")
    assert_error(post_k(env["ops"], "/tokens", {"team_id": "no-such", "token": "t-new", "day": 50}), 404, "not_found")
    assert_error(post_k(env["ops"], "/tokens", {"role": "feed", "token": "tok-ops", "day": 50}), 409, "token_taken")
    assert_error(post_k(env["feed"], "/releases", {"package": "INVALID", "version": "1.0.0", "day": 50}), 422, "validation_failed")
    assert_error(post_k(env["ops"], "/releases", {"package": "libz", "version": "2.0.0", "day": 50}), 403, "forbidden")

    summary = assert_status(env["ops"].get("/summary"), 200).json()
    assert summary["day"] == 2
    # A valid request on day 3 must still succeed
    assert_status(post_k(env["feed"], "/releases", {"package": "libz", "version": "1.1.0", "day": 3}), 201)
    assert assert_status(env["ops"].get("/summary"), 200).json()["day"] == 3


def test_version_range_name_and_type_boundaries(env):
    """Spec §3, §4, §6, §7, §8: strict validation of versions, ranges, names, types, unknown fields."""
    # Valid boundary versions & package names
    max_pkg = "a" + "b-" * 31 + "c"  # 64 chars
    assert len(max_pkg) == 64
    for pkg, ver in [
        ("0", "0.0.0"),
        ("a", "999999999.999999999.999999999"),
        (max_pkg, "1.10.0"),
        (max_pkg, "1.9.0"),
    ]:
        assert_status(post_k(env["feed"], "/releases", {"package": pkg, "version": ver, "day": 0}), 201)

    # Invalid versions -> 422
    bad_versions = [
        "01.0.0", "1.00.0", "1.0.01", "1000000000.0.0", "1.0", "1.0.0.0",
        "v1.0.0", "1.0.0-rc1", "1.0.0 ", " 1.0.0", "-1.0.0", "+1.0.0", "", 100, None,
    ]
    for bv in bad_versions:
        assert_error(post_k(env["feed"], "/releases", {"package": "libz", "version": bv, "day": 0}), 422, "validation_failed")

    # Invalid package names -> 422
    bad_pkgs = ["", "-abc", "Abc", "a_b", "a.b", "a" * 65, "a b", 123]
    for bp in bad_pkgs:
        assert_error(post_k(env["feed"], "/releases", {"package": bp, "version": "1.0.0", "day": 0}), 422, "validation_failed")

    # Invalid day types (negative, float, bool, string)
    for bad_day in [-1, 1.5, True, False, "0", None]:
        assert_error(post_k(env["feed"], "/releases", {"package": "libz", "version": "1.0.0", "day": bad_day}), 422, "validation_failed")

    # Malformed JSON / wrong root type
    for raw in (b"{broken", b"[]", b"123", b"null", b""):
        r = env["feed"].post("/releases", content=raw, idempotency_key=new_key())
        assert_error(r, 422, "validation_failed")

    # Advisory validation: ranges count (0 and 11 -> 422; 10 -> 201), introduced >= fixed -> 422,
    # missing range key -> 422, extra field in range -> 422, severity/likelihood bounds & bool
    ten_ranges = [{"introduced": f"{i}.0.0", "fixed": f"{i}.1.0"} for i in range(10)]
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A-10R", "package": "unreleased-pkg",
        "ranges": ten_ranges, "severity": 0, "likelihood": 0, "day": 0,
    }), 201)
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A-MAX", "package": "unreleased-pkg",
        "ranges": [{"introduced": None, "fixed": None}], "severity": 100, "likelihood": 1000, "day": 0,
    }), 201)
    # Numeric version comparison in range: 1.9.0 < 1.10.0 is valid, 1.10.0 < 1.9.0 is invalid!
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A-NUM", "package": "unreleased-pkg",
        "ranges": [{"introduced": "1.9.0", "fixed": "1.10.0"}], "severity": 50, "likelihood": 50, "day": 0,
    }), 201)

    bad_advisories = [
        {"advisory_id": "B1", "package": "libz", "ranges": [], "severity": 50, "likelihood": 50, "day": 0},
        {"advisory_id": "B2", "package": "libz", "ranges": ten_ranges + [{"introduced": "10.0.0", "fixed": "10.1.0"}], "severity": 50, "likelihood": 50, "day": 0},
        {"advisory_id": "B3", "package": "libz", "ranges": [{"introduced": "1.2.0", "fixed": "1.2.0"}], "severity": 50, "likelihood": 50, "day": 0},
        {"advisory_id": "B4", "package": "libz", "ranges": [{"introduced": "1.10.0", "fixed": "1.9.0"}], "severity": 50, "likelihood": 50, "day": 0},
        {"advisory_id": "B5", "package": "libz", "ranges": [{"introduced": "1.0.0"}], "severity": 50, "likelihood": 50, "day": 0},
        {"advisory_id": "B6", "package": "libz", "ranges": [{"introduced": None, "fixed": None, "extra": 1}], "severity": 50, "likelihood": 50, "day": 0},
        {"advisory_id": "B7", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": -1, "likelihood": 50, "day": 0},
        {"advisory_id": "B8", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 101, "likelihood": 50, "day": 0},
        {"advisory_id": "B9", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": True, "likelihood": 50, "day": 0},
        {"advisory_id": "B10", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 50, "likelihood": -1, "day": 0},
        {"advisory_id": "B11", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 50, "likelihood": 1001, "day": 0},
        {"advisory_id": "B12", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 50, "likelihood": False, "day": 0},
        {"advisory_id": "bad/id", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 50, "likelihood": 50, "day": 0},
        {"advisory_id": "x" * 65, "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 50, "likelihood": 50, "day": 0},
    ]
    for ba in bad_advisories:
        assert_error(post_k(env["feed"], "/advisories", ba), 422, "validation_failed")

    # Duplicate advisory_id -> 409 already_exists
    assert_error(post_k(env["feed"], "/advisories", {
        "advisory_id": "A-MAX", "package": "libz",
        "ranges": [{"introduced": None, "fixed": None}], "severity": 10, "likelihood": 10, "day": 0,
    }), 409, "already_exists")

    # Scan validation: duplicate package, unknown field in package item, unreleased version
    assert_error(post_k(env["scanner"], "/deployments/d1/scans", {
        "day": 0, "packages": [
            {"package": "a", "version": "999999999.999999999.999999999"},
            {"package": "a", "version": "999999999.999999999.999999999"},
        ]
    }), 422, "validation_failed")
    assert_error(post_k(env["scanner"], "/deployments/d1/scans", {
        "day": 0, "packages": [
            {"package": "a", "version": "999999999.999999999.999999999", "extra": 1},
        ]
    }), 422, "validation_failed")
    assert_error(post_k(env["scanner"], "/deployments/d1/scans", {
        "day": 0, "packages": [{"package": "a", "version": "1.0.0"}]
    }), 409, "unknown_release")

    # Changes validation: neither criticality nor windows -> 422; unknown field -> 422
    assert_error(post_k(env["ops"], "/deployments/d1/changes", {"day": 0}), 422, "validation_failed")
    assert_error(post_k(env["ops"], "/deployments/d1/changes", {"day": 0, "criticality": 3, "extra": 1}), 422, "validation_failed")

    # Plan slots validation: -1, 1001, bool -> 422
    for bad_slots in (-1, 1001, True, "1"):
        assert_error(post_k(env["ops"], "/plans", {"day": 0, "slots": bad_slots}), 422, "validation_failed")


# ---------------------------------------------------------------------------
# 4. Token Rotation & Caller-Scoped Idempotency (§5, §12)
# ---------------------------------------------------------------------------

def test_token_rotation_history_and_idempotency_scope(env, api):
    """Spec §5 & §12:
    - Token rotation invalidates old token immediately, activates new token.
    - Response does not echo the token value.
    - Previously held tokens remain forever taken (409 token_taken).
    - Validation: exactly one of role (feed/scanner) or team_id.
    - Idempotency keys survive token rotation and are scoped per caller (not global).
    """
    # Invalid /tokens bodies
    for bad in [
        {"day": 0, "token": "t-x"},
        {"role": "feed", "team_id": "t1", "token": "t-x", "day": 0},
        {"role": "ops", "token": "t-x", "day": 0},
        {"role": "team", "token": "t-x", "day": 0},
        {"role": "feed", "token": "", "day": 0},
        {"role": "feed", "token": "t-x", "day": 0, "extra": 1},
    ]:
        assert_error(post_k(env["ops"], "/tokens", bad), 422, "validation_failed")

    # Unknown team_id -> 404
    assert_error(post_k(env["ops"], "/tokens", {"team_id": "no-team", "token": "t-new", "day": 0}), 404, "not_found")

    # Currently held tokens (ops, scanner, feed, t1) -> 409 token_taken
    for taken in ("tok-ops", "tok-scanner", "tok-feed", "tok-t1"):
        assert_error(post_k(env["ops"], "/tokens", {"role": "feed", "token": taken, "day": 0}), 409, "token_taken")

    # Feed performs a keyed write before rotation
    shared_key = "same-key-across-callers"
    assert_status(post_k(env["feed"], "/releases", {"package": "libz", "version": "1.0.0", "day": 1}, key=shared_key), 201)

    # Different callers can use the EXACT SAME Idempotency-Key without colliding (§12)
    assert_status(post_k(env["scanner"], "/deployments/d1/scans",
                         {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]}, key=shared_key), 200)
    assert_status(post_k(env["ops"], "/plans", {"day": 1, "slots": 0}, key=shared_key), 201)

    # Rotate feed token
    rot = assert_status(post_k(env["ops"], "/tokens", {"role": "feed", "token": "tok-feed-v2", "day": 2}), 200).json()
    assert rot == {"token": {"role": "feed", "day": 2}}
    assert "tok-feed-v2" not in json.dumps(rot)

    # Old feed token is now 401
    assert_error(post_k(env["feed"], "/releases", {"package": "libz", "version": "2.0.0", "day": 2}), 401, "unauthenticated")

    # Old feed token CANNOT be given to anyone (still 409 token_taken!)
    assert_error(post_k(env["ops"], "/tokens", {"team_id": "t1", "token": "tok-feed", "day": 2}), 409, "token_taken")
    assert_error(post_k(env["ops"], "/tokens", {"role": "feed", "token": "tok-feed", "day": 2}), 409, "token_taken")

    # New feed token retains feed's old idempotency keys (replay works even though day 1 < 2!)
    feed2 = api("tok-feed-v2")
    rep = post_k(feed2, "/releases", {"package": "libz", "version": "1.0.0", "day": 1}, key=shared_key)
    assert_status(rep, 201)
    assert rep.json() == {"release": {"package": "libz", "version": "1.0.0", "day": 1}}

    # And reusing feed's old key with a different body or path returns 409 idempotency_key_reuse!
    assert_error(post_k(feed2, "/releases", {"package": "libz", "version": "2.0.0", "day": 2}, key=shared_key),
                 409, "idempotency_key_reuse")
    assert_error(post_k(feed2, "/advisories", {
        "advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}],
        "severity": 50, "likelihood": 50, "day": 2,
    }, key=shared_key), 409, "idempotency_key_reuse")

    # Rotate team token too and verify response & behavior
    trot = assert_status(post_k(env["ops"], "/tokens", {"team_id": "t1", "token": "tok-t1-v2", "day": 2}), 200).json()
    assert trot == {"token": {"team_id": "t1", "day": 2}}
    assert_error(env["t1"].get("/deployments/d1"), 401, "unauthenticated")
    assert_status(api("tok-t1-v2").get("/deployments/d1"), 200)


def test_idempotency_refusal_replay_key_limits_and_json_equivalence(env):
    """Spec §12:
    - Idempotency-Key length 1..200 (0 and 201 -> 422).
    - Refusals (409 already_released, 409 stale_time, 409 unknown_release, 404 on POST /tokens)
      are replayed with exact status & body on retry, even after state changes!
    - Same JSON body with different key order / whitespace is the same body.
    - Replay of an earlier scan does NOT overwrite newer state.
    """
    # Key length boundaries
    assert_error(env["feed"].post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0}, idempotency_key=""), 422, "validation_failed")
    assert_error(env["feed"].post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0}, idempotency_key="k" * 201), 422, "validation_failed")
    k200 = "k" * 200
    assert_status(env["feed"].post("/releases", json={"package": "libz", "version": "1.0.0", "day": 5}, idempotency_key=k200), 201)

    # JSON key-order / whitespace equivalence on replay
    r_eq = env["feed"].post(
        "/releases",
        content=b'{ "day": 5, "version": "1.0.0", "package": "libz" }',
        idempotency_key=k200,
    )
    assert_status(r_eq, 201)
    assert r_eq.json() == {"release": {"package": "libz", "version": "1.0.0", "day": 5}}

    # Refusal replay #1: 409 unknown_release on day 5, then we release 2.0.0, then retry same key -> MUST STILL replay 409 unknown_release!
    k_unk = "scan-unknown-refusal"
    scan_body = {"day": 5, "packages": [{"package": "libz", "version": "2.0.0"}]}
    r1 = post_k(env["scanner"], "/deployments/d1/scans", scan_body, key=k_unk)
    assert_error(r1, 409, "unknown_release")
    assert_status(post_k(env["feed"], "/releases", {"package": "libz", "version": "2.0.0", "day": 6}), 201)
    r2 = post_k(env["scanner"], "/deployments/d1/scans", scan_body, key=k_unk)
    assert r2.status_code == r1.status_code and r2.json() == r1.json()
    # d1 must still have last_scan_day == None
    assert assert_status(env["ops"].get("/deployments/d1"), 200).json()["deployment"]["last_scan_day"] is None

    # Refusal replay #2: 409 stale_time
    k_stale = "feed-stale-refusal"
    stale_body = {"package": "libz", "version": "3.0.0", "day": 1}
    rs1 = post_k(env["feed"], "/releases", stale_body, key=k_stale)
    assert_error(rs1, 409, "stale_time")
    rs2 = post_k(env["feed"], "/releases", stale_body, key=k_stale)
    assert rs2.status_code == rs1.status_code and rs2.json() == rs1.json()

    # Refusal replay #3: 404 not_found on POST /tokens (body team_id check is after repeated-key check),
    # and verify the refusal STILL replays even after highest accepted day advances past day 6!
    k_tok404 = "ops-tok-404"
    tok_body = {"team_id": "missing-team", "token": "fresh-tok", "day": 6}
    rt1 = post_k(env["ops"], "/tokens", tok_body, key=k_tok404)
    assert_error(rt1, 404, "not_found")
    assert_status(post_k(env["feed"], "/releases", {"package": "libz", "version": "2.1.0", "day": 8}), 201)
    rt2 = post_k(env["ops"], "/tokens", tok_body, key=k_tok404)
    assert rt2.status_code == rt1.status_code and rt2.json() == rt1.json()

    # Replay of earlier scan does NOT revert later scan
    k_scan1 = "scan-d1-v1"
    s1_body = {"day": 8, "packages": [{"package": "libz", "version": "1.0.0"}]}
    s1 = assert_status(post_k(env["scanner"], "/deployments/d1/scans", s1_body, key=k_scan1), 200).json()
    assert_status(post_k(env["scanner"], "/deployments/d1/scans",
                         {"day": 9, "packages": [{"package": "libz", "version": "2.0.0"}]}), 200)
    # Replaying s1 returns s1's original response, while d1 remains on 2.0.0 (day 9)
    s1_again = assert_status(post_k(env["scanner"], "/deployments/d1/scans", s1_body, key=k_scan1), 200).json()
    assert s1_again == s1
    dep = assert_status(env["ops"].get("/deployments/d1"), 200).json()["deployment"]
    assert dep["packages"] == [{"package": "libz", "version": "2.0.0"}]
    assert dep["last_scan_day"] == 9


# ---------------------------------------------------------------------------
# 5. Exposures Lifecycle, Severity Bands, Reopening, Changes & Risk (§1, §7-§11)
# ---------------------------------------------------------------------------

def test_exposures_lifecycle_bands_reopen_and_risk_exact(env):
    """Spec §1 (rules 1,2,5), §7, §8, §9, §11:
    - Multi-range advisory: moving between ranges keeps opened_day & fix_by, updates version.
    - Closing and reopening creates a new exposure with new opened_day & fix_by.
    - All 4 severity bands (0, 39 -> +180; 40, 69 -> +90; 70, 89 -> +30; 90, 100 -> +7).
    - Exact overdue boundary (day == fix_by is NOT overdue; day == fix_by + 1 IS overdue).
    - Exploited (10x) * Overdue (5x) * Criticality * Severity exact arithmetic.
    - Deployment criticality change updates weight without changing fix_by.
    - Packages returned in ascending package order even if scanned unsorted.
    """
    # Before first scan: last_scan_day is null and packages is [] (§8)
    d1_init = assert_status(env["ops"].get("/deployments/d1"), 200).json()["deployment"]
    assert d1_init == {
        "deployment_id": "d1", "team_id": "t1", "criticality": 3,
        "windows": [0, 3], "packages": [], "last_scan_day": None,
    }

    # Release versions of liba, libb, libc
    for pkg, vers in [
        ("liba", ["0.9.0", "1.0.0", "1.1.0", "1.2.0", "2.0.0", "2.1.0"]),
        ("libb", ["1.0.0"]),
        ("libc", ["1.0.0"]),
    ]:
        for v in vers:
            assert_status(post_k(env["feed"], "/releases", {"package": pkg, "version": v, "day": 0}), 201)

    # Scan d1 with packages in REVERSE order to verify sorting (§8)
    scan_resp = assert_status(post_k(env["scanner"], "/deployments/d1/scans", {
        "day": 1,
        "packages": [
            {"package": "libc", "version": "1.0.0"},
            {"package": "liba", "version": "1.0.0"},
            {"package": "libb", "version": "1.0.0"},
        ],
    }), 200).json()["deployment"]
    assert [p["package"] for p in scan_resp["packages"]] == ["liba", "libb", "libc"]
    assert scan_resp["last_scan_day"] == 1

    # Publish advisories hitting exact severity band boundaries on day 2 (while d1 already runs them!)
    advs = [
        ("A-S0",   "libb", [{"introduced": None, "fixed": None}], 0,   0),     # +180 -> fix_by 182
        ("A-S39",  "libb", [{"introduced": None, "fixed": None}], 39,  10),    # +180 -> fix_by 182
        ("A-S40",  "libb", [{"introduced": None, "fixed": None}], 40,  10),    # +90  -> fix_by 92
        ("A-S69",  "libb", [{"introduced": None, "fixed": None}], 69,  10),    # +90  -> fix_by 92
        ("A-S70",  "libc", [{"introduced": None, "fixed": None}], 70,  10),    # +30  -> fix_by 32
        ("A-S89",  "libc", [{"introduced": None, "fixed": None}], 89,  10),    # +30  -> fix_by 32
        ("A-S90",  "liba", [{"introduced": "1.0.0", "fixed": "1.2.0"},
                            {"introduced": "2.0.0", "fixed": "2.1.0"}], 90, 500),  # +7 -> fix_by 9
        ("A-S100", "libc", [{"introduced": None, "fixed": None}], 100, 10),    # +7 -> fix_by 9
    ]
    for aid, pkg, ranges, sev, lik in advs:
        assert_status(post_k(env["feed"], "/advisories", {
            "advisory_id": aid, "package": pkg, "ranges": ranges,
            "severity": sev, "likelihood": lik, "day": 2,
        }), 201)

    exps = {e["advisory_id"]: e for e in assert_status(env["ops"].get("/exposures"), 200).json()["exposures"]}
    assert len(exps) == 8
    assert exps["A-S0"]["fix_by"] == 182
    assert exps["A-S39"]["fix_by"] == 182
    assert exps["A-S40"]["fix_by"] == 92
    assert exps["A-S69"]["fix_by"] == 92
    assert exps["A-S70"]["fix_by"] == 32
    assert exps["A-S89"]["fix_by"] == 32
    assert exps["A-S90"]["fix_by"] == 9
    assert exps["A-S100"]["fix_by"] == 9
    assert all(e["opened_day"] == 2 and e["overdue"] is False and e["exploited"] is False for e in exps.values())

    # Move d1 liba from 1.0.0 -> 2.0.0 (from range 1 directly into range 2) on day 5:
    # exposure A-S90 MUST stay open with opened_day=2, fix_by=9, version="2.0.0"!
    assert_status(post_k(env["scanner"], "/deployments/d1/scans", {
        "day": 5, "packages": [{"package": "liba", "version": "2.0.0"}],
    }), 200)
    exps5 = assert_status(env["ops"].get("/exposures"), 200).json()["exposures"]
    assert len(exps5) == 1
    assert exps5[0] == {
        "deployment_id": "d1", "advisory_id": "A-S90", "package": "liba", "version": "2.0.0",
        "opened_day": 2, "fix_by": 9, "exploited": False, "overdue": False,
    }

    # Change d1 criticality 3 -> 4 on day 9 (exact fix_by day):
    # fix_by MUST NOT change, overdue MUST still be False on day == fix_by!
    assert_status(post_k(env["ops"], "/deployments/d1/changes", {"day": 9, "criticality": 4}), 200)
    exp9 = assert_status(env["ops"].get("/exposures"), 200).json()["exposures"][0]
    assert exp9["fix_by"] == 9 and exp9["overdue"] is False
    sum9 = assert_status(env["ops"].get("/summary"), 200).json()
    assert sum9 == {"day": 9, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 4 * 90}

    # Flag A-S90 exploited on day 10 (now day > fix_by -> BOTH exploited 10x AND overdue 5x!)
    assert_status(post_k(env["feed"], "/advisories/A-S90/exploited", {"day": 10}), 200)
    # Double flag -> 409 already_exploited
    assert_error(post_k(env["feed"], "/advisories/A-S90/exploited", {"day": 10}), 409, "already_exploited")
    exp10 = assert_status(env["ops"].get("/exposures"), 200).json()["exposures"][0]
    assert exp10["exploited"] is True and exp10["overdue"] is True and exp10["fix_by"] == 9
    sum10 = assert_status(env["ops"].get("/summary"), 200).json()
    assert sum10 == {"day": 10, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 4 * 90 * 10 * 5}

    # Close exposure by upgrading to 1.2.0 (exact `fixed` boundary -> NOT inside range!) on day 11
    assert_status(post_k(env["scanner"], "/deployments/d1/scans", {
        "day": 11, "packages": [{"package": "liba", "version": "1.2.0"}],
    }), 200)
    assert assert_status(env["ops"].get("/exposures"), 200).json()["exposures"] == []
    assert assert_status(env["ops"].get("/summary"), 200).json() == {
        "day": 11, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0,
    }

    # Reopen exposure on day 12 by downgrading to 1.1.0 -> NEW exposure with opened_day=12, fix_by=19!
    assert_status(post_k(env["scanner"], "/deployments/d1/scans", {
        "day": 12, "packages": [{"package": "liba", "version": "1.1.0"}],
    }), 200)
    exp12 = assert_status(env["ops"].get("/exposures"), 200).json()["exposures"][0]
    assert exp12 == {
        "deployment_id": "d1", "advisory_id": "A-S90", "package": "liba", "version": "1.1.0",
        "opened_day": 12, "fix_by": 19, "exploited": True, "overdue": False,
    }
    assert assert_status(env["ops"].get("/summary"), 200).json()["risk"] == 4 * 90 * 10

    # Verify GET /advisories/{id} exact schema (§7)
    got_adv = assert_status(env["ops"].get("/advisories/A-S90"), 200).json()["advisory"]
    assert got_adv == {
        "advisory_id": "A-S90", "package": "liba",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}, {"introduced": "2.0.0", "fixed": "2.1.0"}],
        "severity": 90, "likelihood": 500, "published_day": 2, "exploited_day": 10,
    }

    # Half-open range boundaries: introduced=None, fixed="1.0.0" matches 0.9.0, NOT 1.0.0 (§3)
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A-HALF-LO", "package": "liba",
        "ranges": [{"introduced": None, "fixed": "1.0.0"}], "severity": 50, "likelihood": 10, "day": 12,
    }), 201)
    assert_status(post_k(env["scanner"], "/deployments/d2/scans", {
        "day": 12, "packages": [{"package": "liba", "version": "0.9.0"}],
    }), 200)
    d2_exps = assert_status(env["ops"].get("/exposures", params={"deployment_id": "d2"}), 200).json()["exposures"]
    assert [e["advisory_id"] for e in d2_exps] == ["A-HALF-LO"]

    # Empty scan clears all packages and closes all exposures (§8)
    empty_dep = assert_status(post_k(env["scanner"], "/deployments/d2/scans", {
        "day": 13, "packages": [],
    }), 200).json()["deployment"]
    assert empty_dep["packages"] == [] and empty_dep["last_scan_day"] == 13
    assert assert_status(env["ops"].get("/exposures", params={"deployment_id": "d2"}), 200).json()["exposures"] == []


# ---------------------------------------------------------------------------
# 6. Pagination & Filtering on GET /exposures (§9)
# ---------------------------------------------------------------------------

def test_exposures_pagination_order_and_filtering(base_url, api):
    """Spec §9:
    - Exact ASCII order (deployment_id, advisory_id): "d10" < "d2".
    - Default limit 100, range 1..500, has_more exact boundaries.
    - Team scoping (team sees only its own deployments).
    - Invalid limit / invalid after -> 422; unknown/other-team deployment_id -> 404.
    """
    fleet_body = {
        "teams": [
            {"team_id": "t1", "token": "tok-t1"},
            {"team_id": "t2", "token": "tok-t2"},
        ],
        "deployments": [
            {"deployment_id": "d2",  "team_id": "t1", "criticality": 2, "windows": [0]},
            {"deployment_id": "d10", "team_id": "t1", "criticality": 2, "windows": [0]},
            {"deployment_id": "d1",  "team_id": "t2", "criticality": 2, "windows": [0]},
        ],
        "feed_token": "tok-feed", "scanner_token": "tok-scanner", "ops_token": "tok-ops",
    }
    assert_status(_reset(base_url, fleet_body), 204)
    feed, scanner, ops, t1, t2 = (api(t) for t in ("tok-feed", "tok-scanner", "tok-ops", "tok-t1", "tok-t2"))

    assert_status(post_k(feed, "/releases", {"package": "libz", "version": "1.0.0", "day": 0}), 201)
    # Create 45 advisories -> 3 * 45 = 135 total exposures (> default limit 100)
    for i in range(45):
        assert_status(post_k(feed, "/advisories", {
            "advisory_id": f"A{i:02d}", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": None}],
            "severity": 50, "likelihood": 10, "day": 0,
        }), 201)
    for dep in ("d2", "d10", "d1"):
        assert_status(post_k(scanner, f"/deployments/{dep}/scans",
                             {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}), 200)

    # Default limit=100
    p1 = assert_status(ops.get("/exposures"), 200).json()
    assert len(p1["exposures"]) == 100 and p1["has_more"] is True
    last = p1["exposures"][-1]
    p2 = assert_status(ops.get("/exposures", params={"after": f"{last['deployment_id']}/{last['advisory_id']}"}), 200).json()
    assert len(p2["exposures"]) == 35 and p2["has_more"] is False

    all_pairs = [(e["deployment_id"], e["advisory_id"]) for e in p1["exposures"] + p2["exposures"]]
    expected_pairs = sorted((d, f"A{i:02d}") for d in ("d1", "d10", "d2") for i in range(45))
    assert all_pairs == expected_pairs
    # Specifically verify ASCII ordering: d10 comes BEFORE d2!
    assert all_pairs[45][0] == "d10" and all_pairs[90][0] == "d2"

    # Exact has_more boundary: 45 items with limit=45 -> has_more=False; limit=44 -> has_more=True
    b45 = assert_status(ops.get("/exposures", params={"deployment_id": "d1", "limit": 45}), 200).json()
    assert len(b45["exposures"]) == 45 and b45["has_more"] is False
    b44 = assert_status(ops.get("/exposures", params={"deployment_id": "d1", "limit": 44}), 200).json()
    assert len(b44["exposures"]) == 44 and b44["has_more"] is True
    # Combined deployment_id + after + limit
    b44_next = assert_status(ops.get("/exposures", params={
        "deployment_id": "d1", "limit": 10, "after": "d1/A43",
    }), 200).json()
    assert [e["advisory_id"] for e in b44_next["exposures"]] == ["A44"] and b44_next["has_more"] is False

    # Non-existent cursor still paginates cleanly after that lexicographic position
    mid = assert_status(ops.get("/exposures", params={"after": "d10/A44"}), 200).json()
    assert len(mid["exposures"]) == 45 and all(e["deployment_id"] == "d2" for e in mid["exposures"])
    mid_ghost = assert_status(ops.get("/exposures", params={"after": "d10/ZZZ"}), 200).json()
    assert len(mid_ghost["exposures"]) == 45 and all(e["deployment_id"] == "d2" for e in mid_ghost["exposures"])

    # Team scoping
    t1_all = assert_status(t1.get("/exposures", params={"limit": 500}), 200).json()
    assert len(t1_all["exposures"]) == 90 and t1_all["has_more"] is False
    assert {e["deployment_id"] for e in t1_all["exposures"]} == {"d10", "d2"}
    t2_all = assert_status(t2.get("/exposures", params={"limit": 500}), 200).json()
    assert len(t2_all["exposures"]) == 45 and {e["deployment_id"] for e in t2_all["exposures"]} == {"d1"}

    # Invalid query params -> 422
    for params in [
        {"limit": "0"}, {"limit": "501"}, {"limit": "-5"}, {"limit": "abc"},
        {"after": "no-slash"}, {"after": "a/b/c"}, {"after": "/A01"}, {"after": "d1/"},
        {"after": "d1/bad space"}, {"after": "d1/" + "x" * 65},
    ]:
        assert_error(ops.get("/exposures", params=params), 422, "validation_failed")

    # Unknown / other-team deployment_id -> 404
    assert_error(ops.get("/exposures", params={"deployment_id": "no-such"}), 404, "not_found")
    assert_error(t1.get("/exposures", params={"deployment_id": "d1"}), 404, "not_found")


# ---------------------------------------------------------------------------
# 7. Plans Rules 3 & 4 Edge Cases (§1, §8, §10)
# ---------------------------------------------------------------------------

def test_plan_rules_3_and_4_edge_cases(env):
    """Spec §1 (rules 1,3,4), §8, §10:
    - slots=0 yields [] and still marks the day planned (409 already_planned).
    - Only deployments whose windows include day mod 7 are upgraded.
    - Unfixable exposure (no newer release outside range) must NOT force bogus upgrade.
    - Window change on `day` immediately applies to that day's plan.
    - Plan does NOT mutate what deployments run.
    """
    for pkg, vers in [
        ("libz", ["1.0.0", "1.1.0", "2.0.0"]),
        ("unfix", ["1.0.0", "1.1.0"]),
    ]:
        for v in vers:
            assert_status(post_k(env["feed"], "/releases", {"package": pkg, "version": v, "day": 0}), 201)

    # libz exposed on [1.0.0, 2.0.0) (fixable by 2.0.0)
    # unfix exposed on [1.0.0, null) (NO release closes it even though 1.1.0 is newer!)
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A-FIX", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 80, "likelihood": 100, "day": 0,
    }), 201)
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A-UNFIX", "package": "unfix",
        "ranges": [{"introduced": "1.0.0", "fixed": None}], "severity": 95, "likelihood": 500, "day": 0,
    }), 201)

    # d1 (windows [0, 3]) runs unfix 1.0.0 only
    # d2 (windows [1, 4]) runs libz 1.0.0
    # d3 (windows [0..6]) runs libz 1.0.0 and unfix 1.0.0
    assert_status(post_k(env["scanner"], "/deployments/d1/scans",
                         {"day": 0, "packages": [{"package": "unfix", "version": "1.0.0"}]}), 200)
    assert_status(post_k(env["scanner"], "/deployments/d2/scans",
                         {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}), 200)
    assert_status(post_k(env["scanner"], "/deployments/d3/scans",
                         {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"},
                                                 {"package": "unfix", "version": "1.0.0"}]}), 200)

    # Day 0 with slots=0 -> empty plan, second plan on day 0 -> 409 already_planned
    p0 = assert_status(post_k(env["ops"], "/plans", {"day": 0, "slots": 0}), 201).json()["plan"]
    assert p0 == {"day": 0, "slots": 0, "upgrades": []}
    assert_error(post_k(env["ops"], "/plans", {"day": 0, "slots": 5}), 409, "already_planned")

    # Day 7 (7 mod 7 == 0): d2 is NOT in window (windows [1, 4]), d1 has only unfixable,
    # d3 has fixable libz -> plan with slots=10 MUST upgrade d3/libz to 2.0.0, MUST NOT touch d2!
    p7 = assert_status(post_k(env["ops"], "/plans", {"day": 7, "slots": 10}), 201).json()["plan"]
    assert p7["day"] == 7 and p7["slots"] == 10
    upgrades7 = {(u["deployment_id"], u["package"]): u["version"] for u in p7["upgrades"]}
    assert len(upgrades7) == len(p7["upgrades"])  # <= 1 per (dep, pkg)
    assert ("d3", "libz") in upgrades7 and upgrades7[("d3", "libz")] == "2.0.0"
    assert all(u["deployment_id"] != "d2" for u in p7["upgrades"])

    # Verify plan did NOT change what d3 runs (§1 rule 1)
    d3 = assert_status(env["ops"].get("/deployments/d3"), 200).json()["deployment"]
    assert {"package": "libz", "version": "1.0.0"} in d3["packages"]

    # Day 8 (8 mod 7 == 1): change d2's windows to [2] BEFORE planning on day 8 -> d2 is now excluded!
    assert_status(post_k(env["ops"], "/deployments/d2/changes", {"day": 8, "windows": [2]}), 200)
    p8 = assert_status(post_k(env["ops"], "/plans", {"day": 8, "slots": 10}), 201).json()["plan"]
    assert all(u["deployment_id"] != "d2" for u in p8["upgrades"])


# ---------------------------------------------------------------------------
# 8. Crash-Restart Persistence (SIGKILL) (§2, §12)
# ---------------------------------------------------------------------------

def test_sigkill_crash_restart_persistence(base_url, env, api):
    """Spec §2 & §12: every response sent stays true after SIGKILL + restart,
    including token rotation history, changes, plans, highest day, and idempotency
    records (both success and refusal replays).
    """
    k_rel = "persist-rel"
    k_refusal = "persist-refusal"
    k_plan = "persist-plan"

    assert_status(post_k(env["feed"], "/releases", {"package": "libz", "version": "1.0.0", "day": 1}, key=k_rel), 201)
    assert_status(post_k(env["feed"], "/releases", {"package": "libz", "version": "1.2.0", "day": 1}), 201)
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 95, "likelihood": 300, "day": 2,
    }), 201)
    assert_status(post_k(env["scanner"], "/deployments/d1/scans",
                         {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]}), 200)
    assert_status(post_k(env["feed"], "/advisories/A1/exploited", {"day": 4}), 200)
    assert_status(post_k(env["ops"], "/deployments/d1/changes", {"day": 5, "criticality": 5, "windows": [0, 5]}), 200)
    assert_status(post_k(env["ops"], "/tokens", {"role": "feed", "token": "tok-feed-persist", "day": 6}), 200)
    plan_before = assert_status(post_k(env["ops"], "/plans", {"day": 7, "slots": 1}, key=k_plan), 201).json()
    refusal_before = post_k(api("tok-feed-persist"), "/releases",
                            {"package": "libz", "version": "1.0.0", "day": 7}, key=k_refusal)
    assert_error(refusal_before, 409, "already_released")

    summary_before = assert_status(env["ops"].get("/summary"), 200).json()
    exps_before = assert_status(env["ops"].get("/exposures"), 200).json()
    dep_before = assert_status(env["ops"].get("/deployments/d1"), 200).json()
    adv_before = assert_status(env["ops"].get("/advisories/A1"), 200).json()

    # Kill -9 and restart container!
    trigger_restart(base_url)

    ops = api("tok-ops")
    feed2 = api("tok-feed-persist")

    # All read state matches identically
    assert assert_status(ops.get("/summary"), 200).json() == summary_before
    assert assert_status(ops.get("/exposures"), 200).json() == exps_before
    assert assert_status(ops.get("/deployments/d1"), 200).json() == dep_before
    assert assert_status(ops.get("/advisories/A1"), 200).json() == adv_before

    # Rotated token persists: old is 401 and still 409 token_taken
    assert_error(post_k(api("tok-feed"), "/releases", {"package": "libz", "version": "2.0.0", "day": 7}), 401, "unauthenticated")
    assert_error(post_k(ops, "/tokens", {"role": "scanner", "token": "tok-feed", "day": 7}), 409, "token_taken")

    # Highest accepted day (7) persists -> day 6 is 409 stale_time
    assert_error(post_k(feed2, "/releases", {"package": "libz", "version": "2.0.0", "day": 6}), 409, "stale_time")

    # Already planned day 7 persists -> 409 already_planned
    assert_error(post_k(ops, "/plans", {"day": 7, "slots": 1}), 409, "already_planned")

    # Idempotency records persist (including cross-rotation key, repeat-before-stale, reuse conflict, refusal replay)
    r_rel = post_k(feed2, "/releases", {"package": "libz", "version": "1.0.0", "day": 1}, key=k_rel)
    assert_status(r_rel, 201)
    assert r_rel.json() == {"release": {"package": "libz", "version": "1.0.0", "day": 1}}
    assert_error(post_k(feed2, "/releases", {"package": "libz", "version": "9.9.9", "day": 7}, key=k_rel),
                 409, "idempotency_key_reuse")

    r_plan = post_k(ops, "/plans", {"day": 7, "slots": 1}, key=k_plan)
    assert_status(r_plan, 201)
    assert r_plan.json() == plan_before

    r_ref = post_k(feed2, "/releases", {"package": "libz", "version": "1.0.0", "day": 7}, key=k_refusal)
    assert r_ref.status_code == 409 and r_ref.json() == refusal_before.json()


# ---------------------------------------------------------------------------
# 9. State Transfer: Export & Import (§13)
# ---------------------------------------------------------------------------

def test_export_import_full_fidelity_and_invalid_rejected(base_url, api):
    """Spec §13:
    - Mid-quarter export, wipe via reset, import -> exact state + idempotency + token history restored.
    - Continuing the quarter after import passes world_1.audit identically.
    - Invalid import document returns 422 validation_failed and changes nothing.
    """
    quarter = sim.make_quarter(seed=42, deployments=15, teams=4, packages=10, advisories=30, days=20)
    http = sim.Http(base_url)
    try:
        world = sim.World(quarter, http, stage=1)
        for _ in range(10):
            world.step()
        # Capture last request to verify idempotency key survival across export/import!
        last_path, last_tok, last_body, last_key = world.last
        last_status, last_ans = world.last_answer

        # Export state
        doc = assert_status(http.client.get("/_test/export", timeout=RESET_TIMEOUT), 200).json()

        # Wipe service completely with a different fleet
        assert_status(_reset(base_url, _small_fleet()), 204)
        assert assert_status(api("tok-ops").get("/summary"), 200).json()["day"] == 0

        # Invalid import attempts must return 422 and NOT disturb the current small fleet
        for bad in ({}, {"not_valid": True}, [], "string", 42):
            r = http.client.post("/_test/import", json=bad, timeout=RESET_TIMEOUT)
            assert_error(r, 422, "validation_failed")
        r_raw = http.client.post("/_test/import", content=b"{bad",
                                 headers={"Content-Type": "application/json"}, timeout=RESET_TIMEOUT)
        assert_error(r_raw, 422, "validation_failed")
        # Small fleet still intact after failed imports
        assert_status(api("tok-ops").get("/deployments/d1"), 200)

        # Valid import restores the mid-quarter state
        assert_status(http.client.post("/_test/import", json=doc, timeout=RESET_TIMEOUT), 204)

        # Verify idempotency key from before export still replays!
        again = http.post(last_path, last_tok, last_body, last_key)
        assert again == (last_status, last_ans)

        # Verify old rotated tokens (if any) are still rejected and token_taken
        for old_tok in world.renamed:
            assert_error(api(old_tok).get("/summary"), 401, "unauthenticated")

        # Play remaining 10 days and audit everything!
        world.play()
        sim.audit(world)
    finally:
        http.close()


# ---------------------------------------------------------------------------
# 10. 50-Way Concurrency & Contention (§1, §2, §12)
# ---------------------------------------------------------------------------

def test_50_concurrent_in_flight_idempotency_and_contention(base_url, env):
    """Spec §2: up to 50 concurrent requests in flight, serialized safely, no 500s, <1s each."""
    assert_status(post_k(env["feed"], "/releases", {"package": "libz", "version": "1.0.0", "day": 0}), 201)
    assert_status(post_k(env["feed"], "/releases", {"package": "libz", "version": "1.1.0", "day": 0}), 201)

    # Part A: 50 concurrent identical requests with SAME Idempotency-Key -> all get exact same 201
    same_key = "conc-same-key-plan"
    def send_same_plan(_i):
        with Api(base_url, token="tok-ops", timeout=REQUEST_TIMEOUT) as c:
            return c.post("/plans", json={"day": 1, "slots": 1}, idempotency_key=same_key)

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
        resps = list(pool.map(send_same_plan, range(50)))
    for r in resps:
        assert_status(r, 201)
        assert r.json() == resps[0].json()

    # Part B: 50 concurrent DIFFERENT keys racing to release the SAME (pkg, ver) ->
    # exactly ONE 201 and 49 x 409 already_released, zero 500s!
    def race_release(i):
        with Api(base_url, token="tok-feed", timeout=REQUEST_TIMEOUT) as c:
            return c.post("/releases", json={"package": "libz", "version": "2.0.0", "day": 2},
                          idempotency_key=f"race-rel-{i}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
        resps_b = list(pool.map(race_release, range(50)))
    for r in resps_b:
        assert_no_5xx(r)
    statuses = [r.status_code for r in resps_b]
    assert statuses.count(201) == 1, f"Expected exactly one 201, got {statuses.count(201)}"
    assert statuses.count(409) == 49, f"Expected 49 x 409, got {statuses.count(409)}"
    for r in resps_b:
        if r.status_code == 409:
            assert error_code(r) == "already_released"

    # Part C: 50 concurrent distinct releases + reads mixed -> all succeed cleanly
    def mixed_worker(i):
        if i < 30:
            with Api(base_url, token="tok-feed", timeout=REQUEST_TIMEOUT) as c:
                return ("rel", c.post("/releases", json={"package": "libz", "version": f"3.0.{i}", "day": 3},
                                      idempotency_key=f"mix-rel-{i}"))
        with Api(base_url, token="tok-ops", timeout=REQUEST_TIMEOUT) as c:
            return ("get", c.get("/summary"))

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
        resps_c = list(pool.map(mixed_worker, range(50)))
    for kind, r in resps_c:
        assert_status(r, 201 if kind == "rel" else 200)


# ---------------------------------------------------------------------------
# 11. Independent §14 Starting Policy Oracle & Multi-Quarter Verification
# ---------------------------------------------------------------------------

class ReferencePolicyService:
    """In-memory implementation of the exact §14 starting policy for black-box loss comparison."""

    def __init__(self):
        self.deployments = {}
        self.running = {}
        self.releases = {}
        self.advisories = {}
        self.open = {}
        self.day = 0

    def reset(self, body: dict) -> None:
        self.deployments = {d["deployment_id"]: {**d, "windows": list(d["windows"])}
                            for d in body["deployments"]}
        self.running = {d: {} for d in self.deployments}
        self.releases = {}
        self.advisories = {}
        self.open = {d: {} for d in self.deployments}
        self.day = 0

    def _refresh(self, dep_id: str, day: int) -> None:
        pkgs = self.running[dep_id]
        held = self.open[dep_id]
        now_open = {}
        for aid, adv in self.advisories.items():
            p = adv["package"]
            if p in pkgs and sim.inside(pkgs[p], adv["ranges"]):
                now_open[aid] = (p, pkgs[p])
        for aid in list(held):
            if aid not in now_open:
                del held[aid]
        for aid, (p, v) in now_open.items():
            if aid in held:
                held[aid]["version"] = v
            else:
                held[aid] = {"package": p, "version": v, "opened_day": day,
                             "fix_by": sim.fix_by(day, self.advisories[aid]["severity"])}

    def get(self, path: str, token: str, **params) -> dict:
        del path, token, params
        return {}

    def post(self, path: str, token: str, body: dict, key: str) -> tuple[int, dict]:
        del token, key
        d = body["day"]
        self.day = max(self.day, d)
        if path == "/releases":
            self.releases.setdefault(body["package"], set()).add(body["version"])
            return 201, {"release": body}
        if path == "/advisories":
            self.advisories[body["advisory_id"]] = {**body, "exploited_day": None}
            for dep_id in self.deployments:
                if body["package"] in self.running[dep_id]:
                    self._refresh(dep_id, d)
            return 201, {"advisory": self.advisories[body["advisory_id"]]}
        if path.startswith("/advisories/") and path.endswith("/exploited"):
            aid = path.split("/")[2]
            self.advisories[aid]["exploited_day"] = d
            return 200, {"advisory": self.advisories[aid]}
        if path.startswith("/deployments/") and path.endswith("/scans"):
            dep_id = path.split("/")[2]
            self.running[dep_id] = {p["package"]: p["version"] for p in body["packages"]}
            self._refresh(dep_id, d)
            return 200, {"deployment": self.deployments[dep_id]}
        if path.startswith("/deployments/") and path.endswith("/changes"):
            dep_id = path.split("/")[2]
            for k in ("criticality", "windows"):
                if k in body:
                    self.deployments[dep_id][k] = body[k]
            return 200, {"deployment": self.deployments[dep_id]}
        if path == "/tokens":
            return 200, {"token": {"day": d}}
        if path == "/plans":
            return 201, {"plan": {"day": d, "slots": body["slots"], "upgrades": self._plan(d, body["slots"])}}
        raise AssertionError(f"Unexpected path {path}")

    def _plan(self, day: int, slots: int) -> list[dict]:
        candidates = []
        for dep_id, held in self.open.items():
            dep = self.deployments[dep_id]
            if day % 7 not in dep["windows"]:
                continue
            for aid, e in held.items():
                adv = self.advisories[aid]
                cur = sim.version(e["version"])
                closers = [
                    v for v in self.releases.get(e["package"], ())
                    if sim.version(v) > cur and not sim.inside(v, adv["ranges"])
                ]
                if not closers:
                    continue
                w = sim.weight(dep["criticality"], adv["severity"], adv["exploited_day"], day, e["fix_by"])
                target = min(closers, key=sim.version)
                candidates.append((-w, dep_id, aid, e["package"], target))
        candidates.sort()
        upgrades, used = [], set()
        for _, dep_id, _, pkg, target in candidates:
            if len(upgrades) >= slots:
                break
            if (dep_id, pkg) in used:
                continue
            used.add((dep_id, pkg))
            upgrades.append({"deployment_id": dep_id, "package": pkg, "version": target})
        return upgrades


def _reference_loss(quarter: dict) -> int:
    ref = ReferencePolicyService()
    # Play quarter against ReferencePolicyService without calling compare() (since ref doesn't serve GET /exposures)
    w = sim.World(quarter, ref, stage=1)
    w.compare = lambda: None
    w.play()
    return w.result.loss


def test_quarters_and_planner_loss_comparison(base_url):
    """Play multiple seeded quarters against the service, audit every rule & exposure,
    and compare quarter loss against the §14 starting policy.
    """
    expect_better = os.environ.get("EXPOSURE_EXPECT_BETTER") == "1"
    run_stress = os.environ.get("EXPOSURE_RUN_STRESS") == "1"

    specs = [
        (101, {"deployments": 30, "teams": 5, "packages": 20, "advisories": 80, "days": 45}),
        (202, {"deployments": 60, "teams": 8, "packages": 30, "advisories": 150, "days": 60}),
    ]
    if os.environ.get("EXPOSURE_RUN_LARGEST_QUARTER") == "1":
        specs.append((303, {"deployments": 200, "teams": 8, "packages": 60, "advisories": 400, "days": 90}))

    results = []
    http = sim.Http(base_url)
    try:
        for seed, kwargs in specs:
            q = sim.make_quarter(seed, **kwargs)
            ref_loss = _reference_loss(q)
            played = sim.World(q, http, stage=1)
            played.play()
            sim.audit(played)
            svc_loss = played.result.loss
            improvement_pct = 100.0 * (ref_loss - svc_loss) / ref_loss if ref_loss > 0 else 0.0
            results.append((seed, svc_loss, ref_loss, improvement_pct, http.slowest))
            if expect_better:
                assert svc_loss <= ref_loss, (
                    f"Seed {seed}: service loss {svc_loss} exceeded §14 baseline {ref_loss}"
                )
        if expect_better:
            assert any(svc < ref for _, svc, ref, _, _ in results), (
                f"Planner did not improve over §14 on any quarter: {results}"
            )
    finally:
        http.close()

    print("\n[EXAMINER PLANNER LOSS SUMMARY]")
    for seed, svc_loss, ref_loss, imp, slowest in results:
        print(f"  seed={seed}: service_loss={svc_loss:,} vs ref_loss={ref_loss:,} ({imp:+.2f}%), slowest={slowest:.3f}s")


# ---------------------------------------------------------------------------
# 12. Full Max Data Volume Cold-Start Stress (§2)
# ---------------------------------------------------------------------------

def test_max_data_volume_latency_and_scale(base_url, api):
    """Spec §2 maximum volume:
    20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories,
    30 packages per deployment, 180 days.
    Every normal request < 1.0 s; reset/export/import < 10.0 s.
    """
    if os.environ.get("EXPOSURE_RUN_STRESS") != "1":
        pytest.skip("Set EXPOSURE_RUN_STRESS=1 for full max-volume stress run")

    # 1. Explicit max-envelope load test: 20 teams, 300 deployments, 100 pkgs, 3,000 releases,
    #    600 advisories, 30 pkgs/deployment, 180 days + heavy plan & summary & paginated exposures + export/import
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
    assert reset_s < RESET_TIMEOUT, f"reset took {reset_s:.3f}s >= 10s"

    feed = api("tok-feed", timeout=REQUEST_TIMEOUT)
    scanner = api("tok-scanner", timeout=REQUEST_TIMEOUT)
    ops = api("tok-ops", timeout=REQUEST_TIMEOUT)

    slowest = {"release": 0.0, "advisory": 0.0, "scan": 0.0, "plan": 0.0, "exposures": 0.0, "summary": 0.0}

    # 100 packages * 30 releases = 3,000 releases
    for p_idx in range(100):
        pkg = f"pkg-{p_idx:03d}"
        for v_idx in range(30):
            ts = time.monotonic()
            assert_status(post_k(feed, "/releases", {"package": pkg, "version": f"1.{v_idx}.0", "day": 0}), 201)
            slowest["release"] = max(slowest["release"], time.monotonic() - ts)

    # 600 advisories (6 per package)
    for a_idx in range(600):
        pkg = f"pkg-{a_idx % 100:03d}"
        ts = time.monotonic()
        assert_status(post_k(feed, "/advisories", {
            "advisory_id": f"ADV-{a_idx:04d}", "package": pkg,
            "ranges": [{"introduced": "1.0.0", "fixed": "1.25.0"}],
            "severity": 50 + (a_idx % 51), "likelihood": 100 + (a_idx % 800), "day": 0,
        }), 201)
        slowest["advisory"] = max(slowest["advisory"], time.monotonic() - ts)

    # 300 deployments * 30 packages each
    for d_idx in range(300):
        pkgs = [{"package": f"pkg-{(d_idx + k) % 100:03d}", "version": f"1.{k % 20}.0"} for k in range(30)]
        ts = time.monotonic()
        assert_status(post_k(scanner, f"/deployments/d{d_idx:03d}/scans", {"day": 0, "packages": pkgs}), 200)
        slowest["scan"] = max(slowest["scan"], time.monotonic() - ts)

    # Plan with max slots=1000 on day 0, day 90, day 179 (spanning 180 days)
    for day in (0, 90, 179):
        ts = time.monotonic()
        p = assert_status(post_k(ops, "/plans", {"day": day, "slots": 1000}), 201).json()["plan"]
        slowest["plan"] = max(slowest["plan"], time.monotonic() - ts)
        assert len(p["upgrades"]) == 1000  # 300*30 = 9000 exposed packages, all fixable -> full 1000 slots used

        ts = time.monotonic()
        s = assert_status(ops.get("/summary"), 200).json()
        slowest["summary"] = max(slowest["summary"], time.monotonic() - ts)
        assert s["day"] == day and s["open_exposures"] == 300 * 30 * 6

    # Paginate exposures (500 per page)
    ts = time.monotonic()
    page = assert_status(ops.get("/exposures", params={"limit": 500}), 200).json()
    slowest["exposures"] = max(slowest["exposures"], time.monotonic() - ts)
    assert len(page["exposures"]) == 500 and page["has_more"] is True

    # Export + import at max data volume (< 10 s)
    with httpx.Client(base_url=base_url, timeout=RESET_TIMEOUT) as c:
        ts = time.monotonic()
        exported = assert_status(c.get("/_test/export"), 200).json()
        export_s = time.monotonic() - ts
        ts = time.monotonic()
        assert_status(c.post("/_test/import", json=exported), 204)
        import_s = time.monotonic() - ts
        assert export_s < RESET_TIMEOUT and import_s < RESET_TIMEOUT

    print("\n[EXAMINER MAX-VOLUME LATENCY]")
    print(f"  reset={reset_s:.3f}s export={export_s:.3f}s import={import_s:.3f}s slowest={slowest}")
    for op, dur in slowest.items():
        assert dur < REQUEST_TIMEOUT, f"Max-volume {op} took {dur:.3f}s >= 1.0s (§2)"

    # 2. Optionally also play world_1.largest() full 180-day quarter over HTTP when requested
    if os.environ.get("EXPOSURE_RUN_LARGEST_QUARTER") == "1":
        http = sim.Http(base_url)
        try:
            largest_q = sim.make_quarter(seed=777, **sim.largest())
            ref_loss = _reference_loss(largest_q)
            played = sim.World(largest_q, http, stage=1)
            played.play()
            sim.audit(played)
            print(f"  world_1.largest(777): service_loss={played.result.loss:,} vs ref_loss={ref_loss:,}, "
                  f"calls={http.calls}, slowest={http.slowest:.3f}s")
            if os.environ.get("EXPOSURE_EXPECT_BETTER") == "1":
                assert played.result.loss <= ref_loss, (
                    f"world_1.largest(777): service loss {played.result.loss} > ref {ref_loss}"
                )
        finally:
            http.close()
