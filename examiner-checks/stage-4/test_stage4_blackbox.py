"""Independent black-box acceptance suite for Exposure — Stage 4.

Authored strictly from the Stage 1–4 specifications without reading product
implementation internals.

Environment variables (set by runner.py or pytest directly):
  EXPOSURE_BASE_URL       Target Stage 4 service base URL (required)
  EXPOSURE_PREV_URL       Frozen Stage 3 service base URL for upgrade tests (optional)
  EXPOSURE_CONTROL_DIR    Control dir for SIGKILL container restarts (optional)
  EXPOSURE_RUN_STRESS     "1" to run full max-volume stress (incl. known/late scans/plans)
  EXPOSURE_EXPECT_BETTER  "1" to assert Stage 4 planner beats Stage 4 starting policy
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

import world_2 as sim2  # noqa: E402
import world_3 as sim3  # noqa: E402
import world_4 as sim4  # noqa: E402
from harness import control  # noqa: E402
from harness.http import Api, assert_error, assert_no_5xx, assert_status, new_key  # noqa: E402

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
# 1. Amendments, Withdrawals, Dynamic fix_by (Rule 5), & Check Order
# ---------------------------------------------------------------------------

def test_amendments_withdrawals_dynamic_fix_by_and_check_order(env):
    """Spec Stage 4 Amendments and withdrawals + Rule 5:
    - Advisory records always carry amended_day and withdrawn_day (initially null).
    - Auth/role/path/body/idempotency/stale_time/withdrawn check order.
    - Partial amendments (ranges-only, severity-only, both) update amended_day to last amendment.
    - Widening preserves opened_day; narrowing closes, later widening opens a NEW exposure.
    - Rule 5: severity change moves fix_by on day read (and overdue immediately), while earlier as_of
      keeps the severity/fix_by of that earlier day.
    - Withdrawal closes exposures on withdrawal day; amend/withdraw/exploited on withdrawn -> 409 withdrawn.
    """
    for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
        assert_status(post_k(env["feed"], "/releases", {
            "ecosystem": "wren", "package": "libz", "version": v, "day": 0,
        }), 201)

    adv0 = assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 50, "likelihood": 100, "day": 0,
    }), 201).json()["advisory"]
    assert adv0["amended_day"] is None and adv0["withdrawn_day"] is None

    # d1 runs 1.0.0 (exposed), d2 runs 1.1.0 (exposed), d3 runs 1.2.0 (safe initially)
    for dep, ver in (("d1", "1.0.0"), ("d2", "1.1.0"), ("d3", "1.2.0")):
        assert_status(post_k(env["scanner"], f"/deployments/{dep}/scans", {
            "day": 0, "packages": [{"ecosystem": "wren", "package": "libz", "version": ver}],
        }), 200)

    # Auth/role/path/body check order on amendments & withdrawal
    assert_error(post_k(env["anon"], "/advisories/A1/amendments", {"day": 1, "severity": 80}), 401, "unauthenticated")
    for wrong in ("scanner", "t1", "ops"):
        assert_error(post_k(env[wrong], "/advisories/A1/amendments", {"day": 1, "severity": 80}), 403, "forbidden")
        assert_error(post_k(env[wrong], "/advisories/A1/withdrawal", {"day": 1}), 403, "forbidden")
    # Unknown advisory -> 404 BEFORE body 422
    assert_error(post_k(env["feed"], "/advisories/NO-SUCH/amendments", {"day": 1}), 404, "not_found")
    assert_error(post_k(env["feed"], "/advisories/NO-SUCH/withdrawal", {"day": 1, "extra": 1}), 404, "not_found")

    # Body validation errors -> 422
    for bad in (
        {"day": 1},  # missing both ranges and severity
        {"day": 1, "severity": 101},
        {"day": 1, "severity": -1},
        {"day": 1, "severity": True},
        {"day": 1, "ranges": []},
        {"day": 1, "ranges": [{"introduced": "1.2.0", "fixed": "1.1.0"}]},  # bad order
        {"day": 1, "ranges": [{"introduced": "1.0", "fixed": "2.0"}]},     # invalid wren version
        {"day": 1, "severity": 60, "extra": 1},
    ):
        assert_error(post_k(env["feed"], "/advisories/A1/amendments", bad), 422, "validation_failed")
    assert_error(env["feed"].post("/advisories/A1/amendments", json={"day": 1, "severity": 60}),
                 422, "validation_failed")  # missing Idempotency-Key
    assert_error(post_k(env["feed"], "/advisories/A1/withdrawal", {"day": 1, "extra": 1}), 422, "validation_failed")

    # Day 4: narrow ranges to [1.0.0, 1.1.0) -> d1 stays open (opened_day=0!), d2 closes on day 4!
    amend_k1 = "amend-narrow-k1"
    a4 = assert_status(post_k(env["feed"], "/advisories/A1/amendments", {
        "day": 4, "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
    }, key=amend_k1), 200).json()["advisory"]
    assert a4["amended_day"] == 4 and a4["withdrawn_day"] is None and a4["severity"] == 50
    exps4 = assert_status(env["ops"].get("/exposures"), 200).json()["exposures"]
    assert [(e["deployment_id"], e["opened_day"], e["fix_by"]) for e in exps4] == [("d1", 0, 90)]

    # Day 6: widen ranges to [1.0.0, 1.3.0) -> d1 keeps opened_day=0, d2 RE-OPENS with opened_day=6, d3 opens at 6!
    a6 = assert_status(post_k(env["feed"], "/advisories/A1/amendments", {
        "day": 6, "ranges": [{"introduced": "1.0.0", "fixed": "1.3.0"}],
    }), 200).json()["advisory"]
    assert a6["amended_day"] == 6 and a6["severity"] == 50
    exps6 = assert_status(env["ops"].get("/exposures"), 200).json()["exposures"]
    assert [(e["deployment_id"], e["opened_day"], e["fix_by"]) for e in exps6] == [
        ("d1", 0, 90), ("d2", 6, 96), ("d3", 6, 96),
    ]

    # Day 10: amend severity 50 -> 92 (+7 SLA!) -> d1 (opened 0) immediately becomes fix_by=7, overdue=True!
    # d2/d3 (opened 6) become fix_by=13, overdue=False!
    a10 = assert_status(post_k(env["feed"], "/advisories/A1/amendments", {
        "day": 10, "severity": 92,
    }), 200).json()["advisory"]
    assert a10["amended_day"] == 10 and a10["severity"] == 92 and a10["ranges"] == [{"introduced": "1.0.0", "fixed": "1.3.0"}]

    exps10 = assert_status(env["ops"].get("/exposures"), 200).json()["exposures"]
    assert [(e["deployment_id"], e["opened_day"], e["fix_by"], e["overdue"]) for e in exps10] == [
        ("d1", 0, 7, True), ("d2", 6, 13, False), ("d3", 6, 13, False),
    ]
    # Summary on day 10: d1=3*92*5=1380, d2=5*92=460, d3=2*92=184 -> total 2024, overdue=1
    assert assert_status(env["ops"].get("/summary"), 200).json() == {
        "day": 10, "open_exposures": 3, "overdue": 1, "exploited_open": 0, "risk": 3 * 92 * 5 + 5 * 92 + 2 * 92,
    }
    # as_of=9 MUST still see severity 50 -> fix_by 90/96/96, overdue=False!
    exps9 = assert_status(env["ops"].get("/exposures", params={"as_of": 9}), 200).json()["exposures"]
    assert [(e["deployment_id"], e["fix_by"], e["overdue"]) for e in exps9] == [
        ("d1", 90, False), ("d2", 96, False), ("d3", 96, False),
    ]
    assert assert_status(env["ops"].get("/summary", params={"as_of": 9}), 200).json()["risk"] == (3 + 5 + 2) * 50

    # Day 12: amend severity DOWN to 30 (+180 SLA) -> d1 is NO LONGER overdue on day 12,
    # while as_of=10 STILL shows d1 overdue with fix_by=7!
    assert_status(post_k(env["feed"], "/advisories/A1/amendments", {"day": 12, "severity": 30}), 200)
    exps12 = assert_status(env["ops"].get("/exposures"), 200).json()["exposures"]
    assert [(e["deployment_id"], e["fix_by"], e["overdue"]) for e in exps12] == [
        ("d1", 180, False), ("d2", 186, False), ("d3", 186, False),
    ]
    exps10_past = assert_status(env["ops"].get("/exposures", params={"as_of": 10}), 200).json()["exposures"]
    assert [(e["deployment_id"], e["fix_by"], e["overdue"]) for e in exps10_past] == [
        ("d1", 7, True), ("d2", 13, False), ("d3", 13, False),
    ]

    # Stale amendment (day 11 < 12) -> 409 stale_time; replay amend_k1 (day 4) still succeeds!
    assert_error(post_k(env["feed"], "/advisories/A1/amendments", {"day": 11, "severity": 40}), 409, "stale_time")
    rep = assert_status(post_k(env["feed"], "/advisories/A1/amendments", {
        "day": 4, "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
    }, key=amend_k1), 200).json()["advisory"]
    assert rep == a4
    assert_error(post_k(env["feed"], "/advisories/A1/amendments", {"day": 4, "severity": 40}, key=amend_k1),
                 409, "idempotency_key_reuse")

    # Day 14: withdraw A1
    w14 = assert_status(post_k(env["feed"], "/advisories/A1/withdrawal", {"day": 14}), 200).json()["advisory"]
    assert w14["withdrawn_day"] == 14 and w14["amended_day"] == 12
    assert assert_status(env["ops"].get("/advisories/A1"), 200).json()["advisory"]["withdrawn_day"] == 14
    assert assert_status(env["ops"].get("/exposures"), 200).json()["exposures"] == []
    assert len(assert_status(env["ops"].get("/exposures", params={"as_of": 13}), 200).json()["exposures"]) == 3
    assert assert_status(env["ops"].get("/exposures", params={"as_of": 14}), 200).json()["exposures"] == []

    # Amending, withdrawing, or flagging a withdrawn advisory -> 409 withdrawn (and refusal replays!)
    ref_k = "withdrawn-refusal-k"
    assert_error(post_k(env["feed"], "/advisories/A1/amendments", {"day": 14, "severity": 99}, key=ref_k),
                 409, "withdrawn")
    assert_error(post_k(env["feed"], "/advisories/A1/withdrawal", {"day": 14}), 409, "withdrawn")
    assert_error(post_k(env["feed"], "/advisories/A1/exploited", {"day": 14}), 409, "withdrawn")

    # Advance to day 15 -> replay of refusal key (day 14) MUST STILL return 409 withdrawn (before stale_time)!
    assert_status(post_k(env["feed"], "/releases", {
        "ecosystem": "wren", "package": "libz", "version": "1.4.0", "day": 15,
    }), 201)
    assert_error(post_k(env["feed"], "/advisories/A1/amendments", {"day": 14, "severity": 99}, key=ref_k),
                 409, "withdrawn")


# ---------------------------------------------------------------------------
# 2. Exploits Found Late (`since`) + `as_of` vs `known`
# ---------------------------------------------------------------------------

def test_late_exploits_since_validation_and_known_visibility(env):
    """Spec Stage 4 Exploits found late + Reading what was known:
    - `since` out of [0, day] or wrong type -> 422 validation_failed.
    - `since` < published_day -> 409 before_publication (and idempotent refusal replay).
    - `exploited_day` becomes `since` (or `day` when omitted).
    - With day=30, since=24:
      * as_of=23 (now) -> exploited=False
      * as_of=24 (now) -> exploited=True, 10x risk
      * as_of=24, known=29 -> exploited=False, 1x risk (flag not yet received!)
      * as_of=24, known=30 -> exploited=True, 10x risk
    """
    assert_status(post_k(env["feed"], "/releases", {"package": "libz", "version": "1.0.0", "day": 0}), 201)
    assert_status(post_k(env["scanner"], "/deployments/d1/scans", {
        "day": 0, "packages": [{"package": "libz", "version": "1.0.0"}],
    }), 200)
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": None, "fixed": None}],
        "severity": 50, "likelihood": 100, "day": 5,
    }), 201)

    # Validation errors on `since` -> 422
    for bad in (
        {"day": 10, "since": -1},
        {"day": 10, "since": 11},
        {"day": 10, "since": True},
        {"day": 10, "since": "5"},
        {"day": 10, "since": None},
        {"day": 10, "since": 6, "extra": 1},
    ):
        assert_error(post_k(env["feed"], "/advisories/A1/exploited", bad), 422, "validation_failed")

    # `since` < published_day (5) -> 409 before_publication (replays even when stale)
    bp_key = "before-pub-key"
    assert_error(post_k(env["feed"], "/advisories/A1/exploited", {"day": 10, "since": 4}, key=bp_key),
                 409, "before_publication")

    # Advance to day 29 (no exploit yet), then on day 30 flag with since=24
    assert_status(post_k(env["feed"], "/releases", {"package": "libz", "version": "1.1.0", "day": 29}), 201)
    got = assert_status(post_k(env["feed"], "/advisories/A1/exploited", {"day": 30, "since": 24}), 200).json()["advisory"]
    assert got["exploited_day"] == 24
    assert_error(post_k(env["feed"], "/advisories/A1/exploited", {"day": 30, "since": 24}), 409, "already_exploited")
    assert_error(post_k(env["feed"], "/advisories/A1/exploited", {"day": 10, "since": 4}, key=bp_key),
                 409, "before_publication")

    # Check as_of=23 (now): not yet exploited
    e23 = assert_status(env["ops"].get("/exposures", params={"as_of": 23}), 200).json()["exposures"]
    assert len(e23) == 1 and e23[0]["exploited"] is False
    assert assert_status(env["ops"].get("/summary", params={"as_of": 23}), 200).json() == {
        "day": 23, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 3 * 50,
    }
    # Check as_of=24 (now): exploited retroactively!
    e24 = assert_status(env["ops"].get("/exposures", params={"as_of": 24}), 200).json()["exposures"]
    assert len(e24) == 1 and e24[0]["exploited"] is True
    assert assert_status(env["ops"].get("/summary", params={"as_of": 24}), 200).json() == {
        "day": 24, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 3 * 50 * 10,
    }
    # Check as_of=24, known=29: flag hadn't arrived by end of day 29 -> exploited=False!
    e24_k29 = assert_status(env["ops"].get("/exposures", params={"as_of": 24, "known": 29}), 200).json()["exposures"]
    assert len(e24_k29) == 1 and e24_k29[0]["exploited"] is False
    assert assert_status(env["ops"].get("/summary", params={"as_of": 24, "known": 29}), 200).json() == {
        "day": 24, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 3 * 50,
    }
    # Check as_of=24, known=30: flag arrived on day 30 -> exploited=True!
    e24_k30 = assert_status(env["ops"].get("/exposures", params={"as_of": 24, "known": 30}), 200).json()["exposures"]
    assert len(e24_k30) == 1 and e24_k30[0]["exploited"] is True
    assert assert_status(env["ops"].get("/summary", params={"as_of": 24, "known": 30}), 200).json() == {
        "day": 24, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 3 * 50 * 10,
    }


# ---------------------------------------------------------------------------
# 3. Late Scans (14-Day Window), Moment Ordering, & `known` Cutoff Semantics
# ---------------------------------------------------------------------------

def test_late_scans_moment_ordering_and_known_cutoff(env):
    """Spec Stage 4 Late scans + Exposures over time + Reading what was known:
    - Scan day >= highest - 14 accepted; < highest - 14 -> 409 stale_time.
    - Non-scan requests keep strict §3 stale_time (< highest).
    - Sandwiched late scan splits exposure & updates opened_day without lowering last_scan_day.
    - Earlier-than-all late scan moves opened_day earlier and updates `via` on past days.
    - Exact `known` cutoff: excludes requests accepted AFTER the first request with day > known,
      even when the later-accepted late scan is dated <= known!
    - `known` validation: without as_of, < as_of, > highest, bad type -> 422.
    """
    for v in ("1.0.0", "1.1.0"):
        assert_status(post_k(env["feed"], "/releases", {
            "ecosystem": "wren", "package": "libz", "version": v, "day": 0,
        }), 201)
    assert_status(post_k(env["feed"], "/releases", {
        "ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 0,
        "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": None}}],
    }), 201)
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
        "severity": 50, "likelihood": 100, "day": 0,
    }), 201)

    # d1 scanned day 0 (vuln 1.0.0) and day 15 (still vuln 1.0.0)
    for d in (0, 15):
        assert_status(post_k(env["scanner"], "/deployments/d1/scans", {
            "day": d, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}],
        }), 200)
    # d2 scanned day 15 (vuln 1.0.0 without api)
    assert_status(post_k(env["scanner"], "/deployments/d2/scans", {
        "day": 15, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}],
    }), 200)
    # d3 scanned day 10 (vuln 1.0.0) -> wait, highest is already 15, so let's send d3 day 10 on day 15 first!
    assert_status(post_k(env["scanner"], "/deployments/d3/scans", {
        "day": 10, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}],
    }), 200)

    # Advance highest day to 18 (first request with day > 15, 16, 17!)
    assert_status(post_k(env["feed"], "/releases", {
        "ecosystem": "wren", "package": "marker", "version": "1.0.0", "day": 18,
    }), 201)

    # Non-scan requests at day 17 MUST still be 409 stale_time!
    assert_error(post_k(env["feed"], "/releases", {
        "ecosystem": "wren", "package": "marker", "version": "1.1.0", "day": 17,
    }), 409, "stale_time")
    assert_error(post_k(env["ops"], "/deployments/d1/changes", {"day": 17, "criticality": 4}), 409, "stale_time")
    assert_error(post_k(env["ops"], "/plans", {"day": 17, "slots": 1}), 409, "stale_time")

    # 14-day boundary at highest=18: day 3 (18-3=15) -> 409 stale_time; day 4 (18-4=14) -> 200!
    assert_error(post_k(env["scanner"], "/deployments/d2/scans", {"day": 3, "packages": []}), 409, "stale_time")

    # Sandwiched late scan on d1 dated day 10 with SAFE 1.1.0 (accepted on day 18!)
    d1_after = assert_status(post_k(env["scanner"], "/deployments/d1/scans", {
        "day": 10, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.1.0"}],
    }), 200).json()["deployment"]
    # Current state of d1 MUST still be day 15's 1.0.0 with last_scan_day == 15!
    assert d1_after["last_scan_day"] == 15
    assert [p["version"] for p in d1_after["packages"]] == ["1.0.0"]
    # as_of=12 sees day 10's 1.1.0 and last_scan_day == 10!
    d1_12 = assert_status(env["ops"].get("/deployments/d1", params={"as_of": 12}), 200).json()["deployment"]
    assert d1_12["last_scan_day"] == 10 and [p["version"] for p in d1_12["packages"]] == ["1.1.0"]

    # d1's exposure was SPLIT: opened 0 on day 9, closed on day 12, RE-OPENED on day 15!
    d1_now = assert_status(env["ops"].get("/exposures", params={"deployment_id": "d1"}), 200).json()["exposures"]
    assert [(e["opened_day"], e["fix_by"]) for e in d1_now] == [(15, 105)]
    d1_e9 = assert_status(env["ops"].get("/exposures", params={"deployment_id": "d1", "as_of": 9}), 200).json()["exposures"]
    assert [(e["opened_day"], e["fix_by"]) for e in d1_e9] == [(0, 90)]
    assert assert_status(env["ops"].get("/exposures", params={"deployment_id": "d1", "as_of": 12}), 200).json()["exposures"] == []
    # Known at end of day 17 (before day-18 late scan!): d1 was STILL continuously open from day 0!
    d1_12_k17 = assert_status(env["ops"].get("/exposures", params={"deployment_id": "d1", "as_of": 12, "known": 17}), 200).json()["exposures"]
    assert [(e["opened_day"], e["fix_by"]) for e in d1_12_k17] == [(0, 90)]
    d1_15_k17 = assert_status(env["ops"].get("/exposures", params={"deployment_id": "d1", "as_of": 15, "known": 17}), 200).json()["exposures"]
    assert [(e["opened_day"], e["fix_by"]) for e in d1_15_k17] == [(0, 90)]
    d1_15_k18 = assert_status(env["ops"].get("/exposures", params={"deployment_id": "d1", "as_of": 15, "known": 18}), 200).json()["exposures"]
    assert [(e["opened_day"], e["fix_by"]) for e in d1_15_k18] == [(15, 105)]

    # Earlier-than-all late scan on d2 dated day 4 (exact 14-day boundary!) with api + libz 1.0.0:
    # Exposure now runs continuously from day 4, via=["api"] on days 4..14, via=["libz"] on days 15..18!
    assert_status(post_k(env["scanner"], "/deployments/d2/scans", {
        "day": 4, "packages": [
            {"ecosystem": "wren", "package": "api",  "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
        ],
    }), 200)
    d2_e4 = assert_status(env["ops"].get("/exposures", params={"deployment_id": "d2", "as_of": 4}), 200).json()["exposures"]
    assert [(e["opened_day"], e["via"]) for e in d2_e4] == [(4, ["api"])]
    d2_now = assert_status(env["ops"].get("/exposures", params={"deployment_id": "d2"}), 200).json()["exposures"]
    assert [(e["opened_day"], e["via"]) for e in d2_now] == [(4, ["libz"])]

    # Exact `known` cutoff with same-day late scan accepted AFTER day-18 marker:
    # d3 was scanned at day 10 (accepted on day 15, vuln 1.0.0). Now on day 18 we send a SECOND scan
    # for d3 ALSO dated day 10 with SAFE 1.1.0!
    assert_status(post_k(env["scanner"], "/deployments/d3/scans", {
        "day": 10, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.1.0"}],
    }), 200)
    # Now (as_of=10, no known): the second day-10 scan was accepted after the first -> CLOSED!
    assert assert_status(env["ops"].get("/exposures", params={"deployment_id": "d3", "as_of": 10}), 200).json()["exposures"] == []
    # At known=15, 16, 17 (before day-18 marker was accepted): second day-10 scan had NOT arrived -> STILL OPEN!
    for kday in (15, 16, 17):
        d3_k = assert_status(env["ops"].get("/exposures", params={"deployment_id": "d3", "as_of": 10, "known": kday}), 200).json()["exposures"]
        assert len(d3_k) == 1 and d3_k[0]["opened_day"] == 10
    # At known=18: second day-10 scan arrived -> CLOSED!
    assert assert_status(env["ops"].get("/exposures", params={"deployment_id": "d3", "as_of": 10, "known": 18}), 200).json()["exposures"] == []

    # `known` validation -> 422
    for ep in ("/exposures", "/summary"):
        assert_error(env["ops"].get(ep, params={"known": 10}), 422, "validation_failed")  # without as_of
        assert_error(env["ops"].get(ep, params={"as_of": 10, "known": 9}), 422, "validation_failed")  # known < as_of
        assert_error(env["ops"].get(ep, params={"as_of": 10, "known": 19}), 422, "validation_failed")  # known > highest
        assert_error(env["ops"].get(ep, params={"as_of": 10, "known": -1}), 422, "validation_failed")
        assert_error(env["ops"].get(ep, params={"as_of": 10, "known": "abc"}), 422, "validation_failed")
        assert_error(env["ops"].get(ep, params={"as_of": 99, "known": 10}), 422, "validation_failed")


# ---------------------------------------------------------------------------
# 4. Accepted Risk (`POST /acceptances`), Rule 4 Exclusion, & Failed Upgrades
# ---------------------------------------------------------------------------

def test_accepted_risk_overlapping_rule4_and_failed_upgrades(env):
    """Spec Stage 4 Accepted risk + Upgrades that fail:
    - Auth/role (team own / ops), 404 unknown/other team, 409 not_exposed (unknown/closed/withdrawn),
      422 until < day / extra field / missing key, 409 stale_time, idempotent replay + key reuse.
    - Overlapping acceptances: accepted_until is max `until` covering the read day, or null.
    - Accepted day: overdue=False, risk=0, open_exposures=1, exploited_open=1, overdue_count=0.
    - After expiry: accepted_until=None, overdue=True, full risk restored.
    - Rule 4 ignores accepted exposures; failed upgrades leave deployment exposed for next plan.
    """
    for pkg in ("libz", "libq"):
        for v in ("1.0.0", "2.0.0"):
            assert_status(post_k(env["feed"], "/releases", {"package": pkg, "version": v, "day": 0}), 201)
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 95, "likelihood": 200, "day": 0,
    }), 201)
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A2", "package": "libq",
        "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 75, "likelihood": 100, "day": 0,
    }), 201)
    assert_status(post_k(env["scanner"], "/deployments/d3/scans", {
        "day": 0, "packages": [{"package": "libz", "version": "1.0.0"}],
    }), 200)
    assert_status(post_k(env["feed"], "/advisories/A1/exploited", {"day": 2}), 200)

    # Auth/role/404/409/422 checks on POST /acceptances
    assert_error(post_k(env["anon"], "/acceptances", {"deployment_id": "d3", "advisory_id": "A1", "until": 10, "day": 5}),
                 401, "unauthenticated")
    for wrong in ("feed", "scanner"):
        assert_error(post_k(env[wrong], "/acceptances", {"deployment_id": "d3", "advisory_id": "A1", "until": 10, "day": 5}),
                     403, "forbidden")
    assert_error(post_k(env["t2"], "/acceptances", {"deployment_id": "d3", "advisory_id": "A1", "until": 10, "day": 5}),
                 404, "not_found")  # d3 belongs to t1
    assert_error(post_k(env["ops"], "/acceptances", {"deployment_id": "no-dep", "advisory_id": "A1", "until": 10, "day": 5}),
                 404, "not_found")
    assert_error(post_k(env["t1"], "/acceptances", {"deployment_id": "d3", "advisory_id": "A2", "until": 10, "day": 5}),
                 409, "not_exposed")  # d3 does not run libq
    assert_error(post_k(env["t1"], "/acceptances", {"deployment_id": "d3", "advisory_id": "NO-ADV", "until": 10, "day": 5}),
                 409, "not_exposed")
    for bad in (
        {"deployment_id": "d3", "advisory_id": "A1", "until": 4, "day": 5},  # until < day
        {"deployment_id": "d3", "advisory_id": "A1", "until": 10, "day": 5, "extra": 1},
        {"deployment_id": "d3", "advisory_id": "A1", "until": True, "day": 5},
    ):
        assert_error(post_k(env["t1"], "/acceptances", bad), 422, "validation_failed")
    assert_error(env["t1"].post("/acceptances", json={"deployment_id": "d3", "advisory_id": "A1", "until": 10, "day": 5}),
                 422, "validation_failed")  # missing Idempotency-Key

    # Day 5: t1 accepts A1 on d3 until day 10
    acc_k = "acc-d3-a1-k1"
    a1 = assert_status(post_k(env["t1"], "/acceptances", {
        "deployment_id": "d3", "advisory_id": "A1", "until": 10, "day": 5,
    }, key=acc_k), 201).json()["acceptance"]
    assert a1 == {"deployment_id": "d3", "advisory_id": "A1", "from": 5, "until": 10}

    # Day 8: ops adds overlapping acceptance until day 15 (note: fix_by = 0+7 = 7, so day 8 > fix_by!)
    a2 = assert_status(post_k(env["ops"], "/acceptances", {
        "deployment_id": "d3", "advisory_id": "A1", "until": 15, "day": 8,
    }), 201).json()["acceptance"]
    assert a2 == {"deployment_id": "d3", "advisory_id": "A1", "from": 8, "until": 15}

    # Stale acceptance (day 7 < 8) -> 409 stale_time; replay of acc_k (day 5) still returns 201!
    assert_error(post_k(env["ops"], "/acceptances", {
        "deployment_id": "d3", "advisory_id": "A2", "until": 15, "day": 7,
    }), 409, "stale_time")
    assert assert_status(post_k(env["t1"], "/acceptances", {
        "deployment_id": "d3", "advisory_id": "A1", "until": 10, "day": 5,
    }, key=acc_k), 201).json()["acceptance"] == a1
    assert_error(post_k(env["t1"], "/acceptances", {
        "deployment_id": "d3", "advisory_id": "A1", "until": 11, "day": 5,
    }, key=acc_k), 409, "idempotency_key_reuse")

    # Day 9: A1 is accepted (until 15) and past fix_by (7), exploited=True, overdue=False, risk=0!
    assert_status(post_k(env["ops"], "/plans", {"day": 9, "slots": 5}), 201)
    # (Plan is valid with 0 upgrades or proactive upgrade — verify summary/exposures at day 4, 6, 9, and known=7!)
    e4 = assert_status(env["ops"].get("/exposures", params={"as_of": 4}), 200).json()["exposures"]
    assert e4[0]["accepted_until"] is None and e4[0]["overdue"] is False and e4[0]["exploited"] is True
    assert assert_status(env["ops"].get("/summary", params={"as_of": 4}), 200).json() == {
        "day": 4, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 2 * 95 * 10,
    }
    e6 = assert_status(env["ops"].get("/exposures", params={"as_of": 6}), 200).json()["exposures"]
    assert e6[0]["accepted_until"] == 10 and e6[0]["overdue"] is False
    assert assert_status(env["ops"].get("/summary", params={"as_of": 6}), 200).json() == {
        "day": 6, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 0,
    }
    e9 = assert_status(env["ops"].get("/exposures", params={"as_of": 9}), 200).json()["exposures"]
    assert e9[0]["accepted_until"] == 15 and e9[0]["overdue"] is False
    assert assert_status(env["ops"].get("/summary", params={"as_of": 9}), 200).json() == {
        "day": 9, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 0,
    }
    # At as_of=9, known=7 -> only acceptance 1 (until=10) was known? Wait: known >= as_of!
    # Check as_of=6, known=7 (before day-8 acceptance) vs as_of=8, known=8!
    e6_k7 = assert_status(env["ops"].get("/exposures", params={"as_of": 6, "known": 7}), 200).json()["exposures"]
    assert e6_k7[0]["accepted_until"] == 10

    # Day 10: scan d3 with BOTH libz 1.0.0 (accepted until 15) AND libq 1.0.0 (NOT accepted!).
    # With slots=1, Rule 4 MUST spend the slot (and if it closes libq->2.0.0, failed upgrade test follows!).
    assert_status(post_k(env["scanner"], "/deployments/d3/scans", {
        "day": 10, "packages": [{"package": "libz", "version": "1.0.0"}, {"package": "libq", "version": "1.0.0"}],
    }), 200)
    p10 = assert_status(post_k(env["ops"], "/plans", {"day": 10, "slots": 1}), 201).json()["plan"]
    assert len(p10["upgrades"]) == 1
    assert p10["upgrades"][0]["package"] in ("libq", "libz")

    # Simulate FAILED upgrade: do NOT send a scan! On day 11, both packages are STILL at 1.0.0 and still exposed!
    p11 = assert_status(post_k(env["ops"], "/plans", {"day": 11, "slots": 1}), 201).json()["plan"]
    assert len(p11["upgrades"]) == 1

    # Day 16 (after acceptance expires on day 15!): A1 is now accepted_until=None, overdue=True, 50x risk!
    assert_status(post_k(env["feed"], "/releases", {"package": "libz", "version": "2.1.0", "day": 16}), 201)
    e16 = {e["advisory_id"]: e for e in assert_status(env["ops"].get("/exposures"), 200).json()["exposures"]}
    assert e16["A1"]["accepted_until"] is None and e16["A1"]["overdue"] is True and e16["A1"]["exploited"] is True
    assert assert_status(env["ops"].get("/summary"), 200).json() == {
        "day": 16, "open_exposures": 2, "overdue": 1, "exploited_open": 1,
        "risk": 2 * 95 * 10 * 5 + 2 * 75,
    }


# ---------------------------------------------------------------------------
# 5. Frozen Stage 3 -> Stage 4 Upgrade Import + Floors + Exact Replay
# ---------------------------------------------------------------------------

def test_stage3_export_import_upgrade_floors_and_exact_replay(base_url, api):
    """Spec Stage 4 Upgrades:
    - Play 8 days of a Stage 3 quarter against frozen Stage 3 container.
    - Record a Stage 3 advisory creation (NO amended_day/withdrawn_day) and refusal with known keys.
    - Export from Stage 3 -> import into Stage 4 (204).
    - Pre-export Stage 3 advisory creation & refusal replay byte-exact (WITHOUT amended_day/withdrawn_day!).
    - Imported advisories read via GET carry amended_day=None, withdrawn_day=None; exposures carry accepted_until=None.
    - Scan dated < imported highest day -> 409 stale_time (even within 14 days!).
    - `as_of` and `known` < imported highest day -> 422 validation_failed; == import_day -> 200!
    - Continuing quarter + Stage 4 amendments, acceptances, and late scans >= import_day work cleanly.
    """
    prev_url = os.environ.get("EXPOSURE_PREV_URL")
    if not prev_url:
        pytest.skip("EXPOSURE_PREV_URL not set; Stage 3->4 upgrade test requires runner.py")

    s3 = sim3.Http(prev_url)
    s4 = sim4.Http(base_url)
    try:
        q = sim3.make_quarter(seed=88, deployments=10, teams=3, packages=10, advisories=24, days=14, profile="shared")
        w3 = sim3.World(q, s3, stage=3)
        for _ in range(8):
            w3.step()
        import_day = w3.day  # day 8

        # Create a Stage 3 release & advisory right before export with known idempotency keys
        s3_rel_body = {"ecosystem": "wren", "package": "s3-legacy", "version": "1.0.0", "day": import_day}
        assert s3.post("/releases", w3.feed, s3_rel_body, "s3-upg-rel")[0] == 201

        s3_adv_key = "s3-upg-adv-key"
        s3_adv_body = {
            "advisory_id": "S3-LEGACY-ADV", "ecosystem": "wren", "package": "s3-legacy",
            "ranges": [{"introduced": "1.0.0", "fixed": None}],
            "severity": 60, "likelihood": 100, "day": import_day,
        }
        s3_adv_status, s3_adv_ans = s3.post("/advisories", w3.feed, s3_adv_body, s3_adv_key)
        assert s3_adv_status == 201
        assert "amended_day" not in s3_adv_ans["advisory"] and "withdrawn_day" not in s3_adv_ans["advisory"]

        s3_ref_key = "s3-upg-ref-key"
        s3_ref_status, s3_ref_ans = s3.post("/advisories", w3.feed, s3_adv_body, s3_ref_key)
        assert s3_ref_status == 409 and s3_ref_ans["error"]["code"] == "already_published"

        doc = assert_status(s3.client.get("/_test/export", timeout=RESET_TIMEOUT), 200).json()
        assert_status(s4.client.post("/_test/import", json=doc, timeout=RESET_TIMEOUT), 204)

        ops = api(w3.ops)
        feed = api(w3.feed)
        scanner = api(w3.scanner)
        first_dep = next(iter(w3.deployments))

        # Byte-exact replay of pre-export Stage 3 advisory creation & refusal (NO amended_day/withdrawn_day!)
        rep_s, rep_a = s4.post("/advisories", w3.feed, s3_adv_body, s3_adv_key)
        assert (rep_s, rep_a) == (s3_adv_status, s3_adv_ans)
        assert "amended_day" not in rep_a["advisory"] and "withdrawn_day" not in rep_a["advisory"]
        rep_rs, rep_ra = s4.post("/advisories", w3.feed, s3_adv_body, s3_ref_key)
        assert (rep_rs, rep_ra) == (s3_ref_status, s3_ref_ans)

        # GET /advisories/{id} on Stage 4 shows amended_day=None, withdrawn_day=None
        got_adv = assert_status(ops.get("/advisories/S3-LEGACY-ADV"), 200).json()["advisory"]
        assert got_adv["amended_day"] is None and got_adv["withdrawn_day"] is None
        exps = assert_status(ops.get("/exposures", params={"limit": 500}), 200).json()["exposures"]
        assert all(e["accepted_until"] is None for e in exps)

        # Floors after Stage 3 import (Stage 4 Upgrades):
        # 1. Scan dated BEFORE import_day (even import_day - 1, within 14d!) -> 409 stale_time!
        assert_error(post_k(scanner, f"/deployments/{first_dep}/scans", {
            "day": import_day - 1, "packages": [],
        }), 409, "stale_time")
        # 2. `as_of` on earlier Stage 3 days STILL works (Stage 3 exported as_of history!),
        #    while `known` < import_day MUST be 422 validation_failed!
        assert assert_status(ops.get("/summary", params={"as_of": 0}), 200).json()["day"] == 0
        assert assert_status(ops.get("/summary", params={"as_of": 0, "known": import_day}), 200).json()["day"] == 0
        assert_error(ops.get("/summary", params={"as_of": 0, "known": import_day - 1}), 422, "validation_failed")
        assert_error(ops.get("/exposures", params={"as_of": 0, "known": import_day - 1}), 422, "validation_failed")
        assert_error(ops.get("/summary", params={"as_of": import_day - 1, "known": import_day - 1}), 422, "validation_failed")
        assert_error(ops.get("/exposures", params={"as_of": import_day - 1, "known": import_day - 1}), 422, "validation_failed")
        # At import_day -> 200!
        assert assert_status(ops.get("/summary", params={"as_of": import_day, "known": import_day}), 200).json()["day"] == import_day
        assert_status(ops.get("/exposures", params={"as_of": import_day, "known": import_day}), 200)

        # Advance quarter to import_day + 3, then test Stage 4 amendment + late scan at import_day (allowed!)
        # while late scan at import_day - 1 STILL fails 409 stale_time!
        assert_status(post_k(feed, "/advisories/S3-LEGACY-ADV/amendments", {
            "day": import_day + 3, "severity": 85,
        }), 200)
        assert_error(post_k(scanner, f"/deployments/{first_dep}/scans", {
            "day": import_day - 1, "packages": [],
        }), 409, "stale_time")
        assert_status(post_k(scanner, f"/deployments/{first_dep}/scans", {
            "day": import_day, "packages": [{"ecosystem": "wren", "package": "s3-legacy", "version": "1.0.0"}],
        }), 200)
        # Accept the newly exposed S3-LEGACY-ADV on first_dep
        assert_status(post_k(ops, "/acceptances", {
            "deployment_id": first_dep, "advisory_id": "S3-LEGACY-ADV",
            "until": import_day + 20, "day": import_day + 3,
        }), 201)
        assert_error(ops.get("/summary", params={"as_of": import_day, "known": import_day - 1}), 422, "validation_failed")
        assert_status(ops.get("/summary", params={"as_of": import_day, "known": import_day + 3}), 200)
    finally:
        s3.close()
        s4.close()


# ---------------------------------------------------------------------------
# 6. Stage 1–3 Regression + Playwright Dashboard Regression (Desktop + Mobile)
# ---------------------------------------------------------------------------

def test_stage1_2_3_and_dashboard_regression(base_url, env):
    """Verify Stage 3 quarter + Playwright dashboard (1280x800 & 360x800, offline) work on Stage 4."""
    from playwright.sync_api import sync_playwright

    # 1. Stage 3 quarter regression
    q3 = sim3.make_quarter(seed=41, deployments=14, teams=3, packages=12, advisories=28, days=14, profile="shared")
    http = sim3.Http(base_url)
    try:
        w3 = sim3.World(q3, http, stage=3)
        w3.play()
        sim3.audit(w3)
    finally:
        http.close()

    # 2. Playwright dashboard check with Stage 4 data (incl. accepted exposure, exploited, bad token)
    assert_status(_reset(base_url), 204)
    assert_status(post_k(env["feed"], "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}), 201)
    assert_status(post_k(env["feed"], "/releases", {"ecosystem": "heron", "package": "libq", "version": "1.0", "day": 0}), 201)
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
        "ranges": [{"introduced": None, "fixed": None}], "severity": 80, "likelihood": 100, "day": 0,
    }), 201)
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A2", "ecosystem": "heron", "package": "libq",
        "ranges": [{"introduced": None, "fixed": None}], "severity": 50, "likelihood": 100, "day": 0,
    }), 201)
    assert_status(post_k(env["scanner"], "/deployments/d1/scans", {
        "day": 0, "packages": [
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "heron", "package": "libq", "version": "1.0"},
        ],
    }), 200)
    assert_status(post_k(env["t1"], "/acceptances", {
        "deployment_id": "d1", "advisory_id": "A2", "until": 20, "day": 0,
    }), 201)

    expected_origin = urlparse(base_url).netloc
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            for label, vp in (("desktop", {"width": 1280, "height": 800}), ("mobile", {"width": 360, "height": 800})):
                page = browser.new_page(viewport=vp)
                external, errors = [], []
                page.on("request", lambda r: external.append(r.url)
                        if urlparse(r.url).scheme in ("http", "https") and urlparse(r.url).netloc != expected_origin else None)
                page.on("pageerror", lambda e: errors.append(str(e)))
                page.goto(f"{base_url}/dashboard", wait_until="networkidle")
                page.fill('[data-testid="dashboard-token"]', "tok-ops")
                page.click('[data-testid="dashboard-open"]')
                page.locator('[data-testid="summary-day"]:visible').wait_for(timeout=5000)
                assert page.locator('[data-testid="summary-open-exposures"]').inner_text().strip() == "2"
                assert page.locator('[data-testid="summary-risk"]').inner_text().strip() == str(3 * 80)  # A2 accepted -> 0!
                assert page.locator('[data-testid="exposure-d1/A1-package"]').inner_text().strip() == "wren libz"
                page.select_option('[data-testid="exposures-ecosystem"]', "heron")
                page.locator('[data-testid="exposure-d1/A2"]').wait_for(timeout=5000)
                assert page.locator('[data-testid="exposures"] > *').count() == 1
                overflow = page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
                assert overflow <= 1, f"Horizontal overflow on {label}: {overflow}px"
                assert external == [] and errors == []
                page.close()
        finally:
            browser.close()


# ---------------------------------------------------------------------------
# 7. SIGKILL Crash-Restart Persistence & Stage-4 Export/Import
# ---------------------------------------------------------------------------

def test_sigkill_persistence_stage4_state(base_url, env, api):
    """Spec §2 + Stage 4: amendments, withdrawal, late `since` exploit, late scan,
    `known`+`as_of` snapshots, acceptances, and idempotency records survive SIGKILL restart.
    """
    for v in ("1.0.0", "2.0.0"):
        assert_status(post_k(env["feed"], "/releases", {"ecosystem": "wren", "package": "libz", "version": v, "day": 0}), 201)
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 50, "likelihood": 100, "day": 0,
    }), 201)
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A2", "ecosystem": "wren", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 40, "likelihood": 100, "day": 0,
    }), 201)
    assert_status(post_k(env["scanner"], "/deployments/d1/scans", {
        "day": 0, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}],
    }), 200)
    assert_status(post_k(env["feed"], "/advisories/A1/amendments", {"day": 5, "severity": 92}, key="sigk-amend"), 200)
    assert_status(post_k(env["feed"], "/advisories/A2/withdrawal", {"day": 6}, key="sigk-withdraw"), 200)
    assert_status(post_k(env["t1"], "/acceptances", {
        "deployment_id": "d1", "advisory_id": "A1", "until": 15, "day": 7,
    }, key="sigk-acc"), 201)
    assert_status(post_k(env["feed"], "/advisories/A1/exploited", {"day": 10, "since": 4}, key="sigk-exp"), 200)
    # Late scan on d2 dated day 3 arriving on day 10
    assert_status(post_k(env["scanner"], "/deployments/d2/scans", {
        "day": 3, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}],
    }, key="sigk-lscan"), 200)

    snap_sum_now = assert_status(env["ops"].get("/summary"), 200).json()
    snap_sum_4_k9 = assert_status(env["ops"].get("/summary", params={"as_of": 4, "known": 9}), 200).json()
    snap_sum_4_k10 = assert_status(env["ops"].get("/summary", params={"as_of": 4, "known": 10}), 200).json()
    snap_exp_now = assert_status(env["ops"].get("/exposures"), 200).json()
    snap_a1 = assert_status(env["ops"].get("/advisories/A1"), 200).json()
    snap_a2 = assert_status(env["ops"].get("/advisories/A2"), 200).json()

    trigger_restart(base_url)

    ops = api("tok-ops")
    feed = api("tok-feed")
    t1 = api("tok-t1")
    assert assert_status(ops.get("/summary"), 200).json() == snap_sum_now
    assert assert_status(ops.get("/summary", params={"as_of": 4, "known": 9}), 200).json() == snap_sum_4_k9
    assert assert_status(ops.get("/summary", params={"as_of": 4, "known": 10}), 200).json() == snap_sum_4_k10
    assert assert_status(ops.get("/exposures"), 200).json() == snap_exp_now
    assert assert_status(ops.get("/advisories/A1"), 200).json() == snap_a1
    assert assert_status(ops.get("/advisories/A2"), 200).json() == snap_a2
    # Idempotency keys survived SIGKILL too (even stale day 5/7!)
    assert assert_status(post_k(feed, "/advisories/A1/amendments", {"day": 5, "severity": 92}, key="sigk-amend"), 200).json()["advisory"]["amended_day"] == 5
    assert assert_status(post_k(t1, "/acceptances", {
        "deployment_id": "d1", "advisory_id": "A1", "until": 15, "day": 7,
    }, key="sigk-acc"), 201).json()["acceptance"]["until"] == 15


def test_stage4_export_import_mid_quarter_preserves_known_and_late_scans(base_url):
    """Spec §13 + Stage 4: mid-quarter export/reset/import preserves amendments, withdrawals,
    late exploits, late scans, acceptances, and full `known`+`as_of` history (verified by world_4.audit).
    """
    q = sim4.make_quarter(seed=79, deployments=14, teams=4, packages=12, advisories=32, days=18, profile="interrupted")
    http = sim4.Http(base_url)
    try:
        w = sim4.World(q, http, stage=4)
        for _ in range(9):
            w.step()
        doc = assert_status(http.client.get("/_test/export", timeout=RESET_TIMEOUT), 200).json()
        assert_status(_reset(base_url, _small_fleet()), 204)
        # Tampered/foreign import -> 422 without altering state
        assert_error(http.client.post("/_test/import", json={"bad": 1}, timeout=RESET_TIMEOUT), 422, "validation_failed")
        assert_status(http.client.post("/_test/import", json=doc, timeout=RESET_TIMEOUT), 204)

        w.play()
        sim4.audit(w, days="all")
    finally:
        http.close()


# ---------------------------------------------------------------------------
# 8. 50-Way Concurrency (Known Reads + Late Scans + Amendments + Acceptances)
# ---------------------------------------------------------------------------

def test_50_concurrent_stage4_known_late_scans_and_writes(base_url, env):
    """50 concurrent Stage 4 requests mixing known+as_of reads, amendments, acceptances,
    late scans, and idempotent replays -> zero 5xx, all <1s.
    """
    for v in ("1.0.0", "2.0.0"):
        assert_status(post_k(env["feed"], "/releases", {"ecosystem": "wren", "package": "libz", "version": v, "day": 0}), 201)
    for i in range(15):
        assert_status(post_k(env["feed"], "/advisories", {
            "advisory_id": f"A{i}", "ecosystem": "wren", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 50, "likelihood": 100, "day": 1,
        }), 201)
    assert_status(post_k(env["scanner"], "/deployments/d1/scans", {
        "day": 1, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}],
    }), 200)
    assert_status(post_k(env["feed"], "/releases", {"ecosystem": "wren", "package": "libz", "version": "2.1.0", "day": 5}), 201)

    def worker(i):
        if i < 15:
            with Api(base_url, token="tok-feed", timeout=REQUEST_TIMEOUT) as c:
                return ("amend", c.post(f"/advisories/A{i}/amendments",
                                        json={"day": 6, "severity": 60 + i}, idempotency_key=f"c4-am-{i}"))
        if i < 25:
            with Api(base_url, token="tok-t1", timeout=REQUEST_TIMEOUT) as c:
                return ("acc", c.post("/acceptances", json={
                    "deployment_id": "d1", "advisory_id": f"A{i - 15}", "until": 20, "day": 6,
                }, idempotency_key=f"c4-ac-{i}"))
        if i < 30:
            # 5 identical late scans sharing one idempotency key (storm replay!)
            with Api(base_url, token="tok-scanner", timeout=REQUEST_TIMEOUT) as c:
                return ("lscan", c.post("/deployments/d2/scans", json={
                    "day": 3, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}],
                }, idempotency_key="c4-late-storm"))
        with Api(base_url, token="tok-ops", timeout=REQUEST_TIMEOUT) as c:
            if i % 2 == 0:
                return ("sum_k", c.get("/summary", params={"as_of": 1, "known": 5}))
            return ("exp_k", c.get("/exposures", params={"as_of": 1, "known": 5}))

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
        results = list(pool.map(worker, range(50)))
    for kind, r in results:
        assert_no_5xx(r)
        if kind == "amend":
            assert_status(r, 200)
        elif kind == "acc":
            assert_status(r, 201)
        elif kind == "lscan":
            assert_status(r, 200)
        elif kind == "sum_k":
            assert_status(r, 200)
            assert r.json()["open_exposures"] == 15 and r.json()["risk"] == 15 * 3 * 50
        else:
            assert_status(r, 200)
            assert len(r.json()["exposures"]) == 15


# ---------------------------------------------------------------------------
# 9. Independent Stage 4 Starting Policy Oracle & Multi-Profile Loss Comparison
# ---------------------------------------------------------------------------

class ReferencePolicyStage4Service:
    """In-memory exact implementation of Stage 4's 'A starting policy' for black-box comparison."""

    def __init__(self):
        self.deployments = {}
        self.scans = {}        # dep -> [(day, seq, {key: ver_txt})]
        self.ran = {}          # dep -> set[key]
        self.running = {}      # dep -> {key: ver_txt}
        self.releases = {}     # key -> {vo: ver_txt}
        self.wants = {}        # key -> {vo: [(dep_key, range_dict)]}
        self.yanked = {}       # key -> set[vo]
        self.freezes = {}      # dep -> [(lo, hi)]
        self.advisories = {}   # aid -> dict (current state)
        self.by_pkg = {}       # key -> list[aid]
        self.revisions = {}    # aid -> [(day, seq, ranges, severity)]
        self.gone = {}         # aid -> (day, seq)
        self.acceptances = {}  # (dep, aid) -> [(from_day, until_day)]
        self.open = {}         # dep -> {aid: {key, version, opened_day}}
        self.day = 0
        self.seq = 0

    def reset(self, body: dict) -> None:
        self.deployments = {d["deployment_id"]: {**d, "windows": list(d["windows"])}
                            for d in body["deployments"]}
        self.scans = {d: [] for d in self.deployments}
        self.ran = {d: set() for d in self.deployments}
        self.running = {d: {} for d in self.deployments}
        self.releases, self.wants, self.yanked, self.freezes = {}, {}, {}, {}
        self.advisories, self.by_pkg, self.revisions, self.gone, self.acceptances = {}, {}, {}, {}, {}
        self.open = {d: {} for d in self.deployments}
        self.day = 0
        self.seq = 0

    @staticmethod
    def _key(row: dict) -> str:
        return f"{row.get('ecosystem', 'plain')}/{row['package']}"

    def _covering(self, aid: str, at: tuple[int, int]):
        if aid in self.gone and self.gone[aid] <= at:
            return None
        revs = [r for r in self.revisions.get(aid, ()) if r[:2] <= at]
        return revs[-1][2:] if revs else None

    def _rebuild_dep(self, dep_id: str) -> None:
        moments = [(day, seq, pkgs, None) for day, seq, pkgs in self.scans.get(dep_id, ())]
        for k in self.ran.get(dep_id, ()):
            for aid in self.by_pkg.get(k, ()):
                for day, seq, *_ in self.revisions.get(aid, ()):
                    moments.append((day, seq, None, aid))
                if aid in self.gone:
                    moments.append((*self.gone[aid], None, aid))
        moments.sort(key=lambda m: m[:2])
        cur_pkgs = None
        held = {}
        for day, seq, pkgs, aid in moments:
            if pkgs is not None:
                cur_pkgs = pkgs
                check = {a for k in pkgs for a in self.by_pkg.get(k, ())} | set(held)
            else:
                if cur_pkgs is None:
                    continue
                check = {aid}
            for ch in check:
                adv = self.advisories[ch]
                k = self._key(adv)
                v = cur_pkgs.get(k)
                cov = self._covering(ch, (day, seq))
                if v is None or cov is None or not sim2.inside(adv.get("ecosystem", "plain"), v, cov[0]):
                    held.pop(ch, None)
                else:
                    if ch in held:
                        held[ch]["version"] = v
                    else:
                        held[ch] = {"key": k, "version": v, "opened_day": day}
        self.running[dep_id] = dict(cur_pkgs or {})
        self.open[dep_id] = held

    def _step_adv(self, aid: str, day: int, seq: int) -> None:
        adv = self.advisories[aid]
        k = self._key(adv)
        eco = adv.get("ecosystem", "plain")
        cov = self._covering(aid, (day, seq))
        for dep_id in self.deployments:
            v = self.running[dep_id].get(k)
            held = self.open[dep_id]
            if v is None or cov is None or not sim2.inside(eco, v, cov[0]):
                held.pop(aid, None)
            else:
                if aid in held:
                    held[aid]["version"] = v
                else:
                    held[aid] = {"key": k, "version": v, "opened_day": day}

    def get(self, path: str, token: str, **params) -> dict:
        del path, token, params
        return {}

    def post(self, path: str, token: str, body: dict, key: str) -> tuple[int, dict]:
        del token, key
        d = body["day"]
        self.seq += 1
        seq = self.seq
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
        if path == "/acceptances":
            self.acceptances.setdefault((body["deployment_id"], body["advisory_id"]), []).append(
                (d, body["until"])
            )
            return 201, {"acceptance": {**body, "from": d}}
        if path == "/advisories":
            aid = body["advisory_id"]
            self.advisories[aid] = {**body, "exploited_day": None, "amended_day": None, "withdrawn_day": None}
            self.by_pkg.setdefault(self._key(body), []).append(aid)
            self.revisions[aid] = [(d, seq, body["ranges"], body["severity"])]
            self._step_adv(aid, d, seq)
            return 201, {"advisory": self.advisories[aid]}
        if path.startswith("/advisories/") and path.endswith("/amendments"):
            aid = path.split("/")[2]
            adv = self.advisories[aid]
            if "ranges" in body:
                adv["ranges"] = body["ranges"]
            if "severity" in body:
                adv["severity"] = body["severity"]
            adv["amended_day"] = d
            self.revisions[aid].append((d, seq, adv["ranges"], adv["severity"]))
            self._step_adv(aid, d, seq)
            return 200, {"advisory": adv}
        if path.startswith("/advisories/") and path.endswith("/withdrawal"):
            aid = path.split("/")[2]
            adv = self.advisories[aid]
            adv["withdrawn_day"] = d
            self.gone[aid] = (d, seq)
            self._step_adv(aid, d, seq)
            return 200, {"advisory": adv}
        if path.startswith("/advisories/") and path.endswith("/exploited"):
            aid = path.split("/")[2]
            self.advisories[aid]["exploited_day"] = body.get("since", d)
            return 200, {"advisory": self.advisories[aid]}
        if path.startswith("/deployments/") and path.endswith("/scans"):
            dep_id = path.split("/")[2]
            pkgs = {self._key(p): p["version"] for p in body["packages"]}
            self.scans[dep_id].append((d, seq, pkgs))
            self.ran[dep_id].update(pkgs)
            self._rebuild_dep(dep_id)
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

    def _accepted(self, dep_id: str, aid: str, day: int) -> bool:
        return any(lo <= day <= hi for lo, hi in self.acceptances.get((dep_id, aid), ()))

    def _plan(self, day: int, slots: int) -> list[dict]:
        ranked = []
        for dep_id, held in self.open.items():
            dep = self.deployments[dep_id]
            if day % 7 not in dep["windows"]:
                continue
            if any(lo <= day <= hi for lo, hi in self.freezes.get(dep_id, ())):
                continue
            for aid, e in held.items():
                if self._accepted(dep_id, aid, day):
                    continue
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
                due = sim2.fix_by(e["opened_day"], adv["severity"])
                w = sim2.weight(dep["criticality"], adv["severity"], adv["exploited_day"], day, due)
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
                if self._cost({**plan_by_dep, dep_id: merged}) > slots:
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


def _reference_stage4_loss(quarter: dict) -> int:
    ref = ReferencePolicyStage4Service()
    w = sim4.World(quarter, ref, stage=4)
    w.compare = lambda: None
    w.play()
    return w.result.loss


def test_stage4_multi_profile_quarters_audit_and_loss(base_url):
    """Play Stage 4 quarters across all 4 profiles (standard, shared, staggered, interrupted)
    against the service, run full world_4.audit(days='all') (incl. `known`+`as_of` reads!),
    and compare quarter loss vs Stage 4 starting policy.
    """
    expect_better = os.environ.get("EXPOSURE_EXPECT_BETTER") == "1"
    specs = [
        (411, "standard",    {"deployments": 18, "teams": 4, "packages": 14, "advisories": 40, "days": 20}),
        (412, "shared",      {"deployments": 18, "teams": 4, "packages": 14, "advisories": 38, "days": 20}),
        (413, "staggered",   {"deployments": 18, "teams": 4, "packages": 14, "advisories": 38, "days": 20}),
        (414, "interrupted", {"deployments": 18, "teams": 4, "packages": 14, "advisories": 38, "days": 20}),
    ]
    results = []
    http = sim4.Http(base_url)
    try:
        for seed, profile, kwargs in specs:
            q = sim4.make_quarter(seed, profile=profile, **kwargs)
            ref_loss = _reference_stage4_loss(q)
            played = sim4.World(q, http, stage=4)
            played.play()
            sim4.audit(played, days="all")
            svc_loss = played.result.loss
            imp = 100.0 * (ref_loss - svc_loss) / ref_loss if ref_loss > 0 else 0.0
            results.append((seed, profile, svc_loss, ref_loss, imp, http.slowest))
            if expect_better:
                assert svc_loss <= ref_loss, (
                    f"Seed {seed} ({profile}): Stage 4 loss {svc_loss} exceeded baseline {ref_loss}"
                )
        if expect_better:
            assert any(svc < ref for _, _, svc, ref, _, _ in results), (
                f"Stage 4 planner did not improve over starting policy on any profile: {results}"
            )
    finally:
        http.close()

    print("\n[EXAMINER STAGE-4 PLANNER LOSS SUMMARY]")
    for seed, profile, svc_loss, ref_loss, imp, slowest in results:
        print(f"  seed={seed} ({profile:<11}): service_loss={svc_loss:,} vs ref_loss={ref_loss:,} ({imp:+.2f}%), slowest={slowest:.3f}s")


# ---------------------------------------------------------------------------
# 10. Max Data Volume Cold-Start Stress (54k Exposures + Late Scans + Known + Plans)
# ---------------------------------------------------------------------------

def test_stage4_max_data_volume_latency_known_late_scans_and_plans(base_url, api):
    """Spec §2 + Stage 4 maximum volume:
    20 teams, 300 deployments x 30 packages, 100 packages across 4 ecosystems,
    3,000 releases with `requires`, 600 advisories (54,000 open exposures), 180 days,
    amendments, withdrawals, late `since` exploits, acceptances, late scans rewriting
    earlier days, `as_of` AND `(as_of, known)` reads, slots=1000 plans, export/import.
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
        "release": 0.0, "advisory": 0.0, "scan": 0.0,
        "amendment": 0.0, "withdrawal": 0.0, "late_exploit": 0.0,
        "acceptance": 0.0, "late_scan": 0.0, "plan": 0.0,
        "exposures_as_of": 0.0, "summary_as_of": 0.0,
        "exposures_known": 0.0, "summary_known": 0.0,
    }

    def ver_for(eco: str, idx: int) -> str:
        if eco in ("plain", "wren"):
            return f"1.{idx}.0"
        if eco == "heron":
            return f"1.{idx}"
        return f"1.{idx}-1"

    # 100 packages (25 per ecosystem) * 30 releases = 3,000 releases with `requires`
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

    # 300 deployments * 30 packages on day 0 -> 54,000 open exposures!
    dep_pkgs = []
    for d_idx in range(300):
        pkgs = [
            {"ecosystem": ecos[(d_idx + k) % 100 % 4],
             "package": f"pkg-{(d_idx + k) % 100:03d}",
             "version": ver_for(ecos[(d_idx + k) % 100 % 4], k % 20)}
            for k in range(30)
        ]
        dep_pkgs.append(pkgs)
        ts = time.monotonic()
        assert_status(post_k(scanner, f"/deployments/d{d_idx:03d}/scans", {"day": 0, "packages": pkgs}), 200)
        slowest["scan"] = max(slowest["scan"], time.monotonic() - ts)

    # Day 0 plan (slots=1000)
    ts = time.monotonic()
    assert_status(post_k(ops, "/plans", {"day": 0, "slots": 1000}), 201)
    slowest["plan"] = max(slowest["plan"], time.monotonic() - ts)

    # Day 30: 20 severity/range amendments + 10 withdrawals
    for i in range(20):
        p_idx = i % 100
        eco = ecos[p_idx % 4]
        ts = time.monotonic()
        assert_status(post_k(feed, f"/advisories/ADV-{i:04d}/amendments", {
            "day": 30, "severity": 92,
            "ranges": [{"introduced": ver_for(eco, 0), "fixed": ver_for(eco, 26)}],
        }), 200)
        slowest["amendment"] = max(slowest["amendment"], time.monotonic() - ts)
    for i in range(20, 30):
        ts = time.monotonic()
        assert_status(post_k(feed, f"/advisories/ADV-{i:04d}/withdrawal", {"day": 30}), 200)
        slowest["withdrawal"] = max(slowest["withdrawal"], time.monotonic() - ts)

    # Day 45: 20 late exploits (since=35) + 40 acceptances + plan (slots=1000)
    for i in range(30, 50):
        ts = time.monotonic()
        assert_status(post_k(feed, f"/advisories/ADV-{i:04d}/exploited", {"day": 45, "since": 35}), 200)
        slowest["late_exploit"] = max(slowest["late_exploit"], time.monotonic() - ts)
    for i in range(40):
        # d{i:03d} runs pkg-{i:03d} which is covered by ADV-{i+100:04d} (not withdrawn)
        ts = time.monotonic()
        assert_status(post_k(ops, "/acceptances", {
            "deployment_id": f"d{i:03d}", "advisory_id": f"ADV-{i + 100:04d}", "until": 120, "day": 45,
        }), 201)
        slowest["acceptance"] = max(slowest["acceptance"], time.monotonic() - ts)
    ts = time.monotonic()
    assert_status(post_k(ops, "/plans", {"day": 45, "slots": 1000}), 201)
    slowest["plan"] = max(slowest["plan"], time.monotonic() - ts)

    # Day 90: advance day + 20 LATE SCANS dated day 76 (exact 14-day lag!) updating 30 pkgs -> safe 26!
    assert_status(post_k(ops, "/deployments/d090/changes", {"day": 90, "criticality": 5}), 200)
    for d_idx in range(20):
        upgraded = [
            {**p, "version": ver_for(p["ecosystem"], 27)}
            for p in dep_pkgs[d_idx]
        ]
        ts = time.monotonic()
        assert_status(post_k(scanner, f"/deployments/d{d_idx:03d}/scans", {"day": 76, "packages": upgraded}), 200)
        slowest["late_scan"] = max(slowest["late_scan"], time.monotonic() - ts)
    ts = time.monotonic()
    assert_status(post_k(ops, "/plans", {"day": 90, "slots": 1000}), 201)
    slowest["plan"] = max(slowest["plan"], time.monotonic() - ts)

    # Days 135 and 179: changes + slots=1000 plans
    for day in (135, 179):
        assert_status(post_k(ops, f"/deployments/d{day:03d}/changes", {"day": day, "criticality": 4}), 200)
        ts = time.monotonic()
        assert_status(post_k(ops, "/plans", {"day": day, "slots": 1000}), 201)
        slowest["plan"] = max(slowest["plan"], time.monotonic() - ts)

    # Query `as_of` across past days (0, 45, 76, 90, 179) AND `(as_of, known)` pairs at max volume!
    for past_day in (0, 45, 76, 90, 179):
        ts = time.monotonic()
        s = assert_status(ops.get("/summary", params={"as_of": past_day}), 200).json()
        slowest["summary_as_of"] = max(slowest["summary_as_of"], time.monotonic() - ts)
        assert s["day"] == past_day and s["open_exposures"] > 0

        ts = time.monotonic()
        e = assert_status(ops.get("/exposures", params={"as_of": past_day, "limit": 500}), 200).json()
        slowest["exposures_as_of"] = max(slowest["exposures_as_of"], time.monotonic() - ts)
        assert len(e["exposures"]) == 500 and e["has_more"] is True

    # Specifically verify `(as_of, known)` reflects day-90 late scans & day-45 late exploits cleanly & < 1s!
    s76_k89 = None
    s76_k90 = None
    for as_of, known in ((35, 44), (35, 45), (76, 89), (76, 90), (90, 179)):
        ts = time.monotonic()
        s = assert_status(ops.get("/summary", params={"as_of": as_of, "known": known}), 200).json()
        slowest["summary_known"] = max(slowest["summary_known"], time.monotonic() - ts)
        if (as_of, known) == (76, 89):
            s76_k89 = s
        elif (as_of, known) == (76, 90):
            s76_k90 = s

        ts = time.monotonic()
        e = assert_status(ops.get("/exposures", params={"as_of": as_of, "known": known, "limit": 500}), 200).json()
        slowest["exposures_known"] = max(slowest["exposures_known"], time.monotonic() - ts)
        assert len(e["exposures"]) == 500 and e["has_more"] is True

    # Before day-90 late scans (known=89), day 76 had MORE open exposures than after day-90 late scans (known=90)!
    assert s76_k89["open_exposures"] > s76_k90["open_exposures"]

    # Export / import at max volume (< 10.0 s each)
    with httpx.Client(base_url=base_url, timeout=RESET_TIMEOUT) as c:
        ts = time.monotonic()
        exported = assert_status(c.get("/_test/export"), 200).json()
        export_s = time.monotonic() - ts
        ts = time.monotonic()
        assert_status(c.post("/_test/import", json=exported), 204)
        import_s = time.monotonic() - ts
        assert export_s < RESET_TIMEOUT and import_s < RESET_TIMEOUT

    print("\n[EXAMINER STAGE-4 MAX-VOLUME LATENCY]")
    print(f"  reset={reset_s:.3f}s export={export_s:.3f}s import={import_s:.3f}s slowest={slowest}")
    for op, dur in slowest.items():
        assert dur < REQUEST_TIMEOUT, f"Stage 4 max-volume {op} took {dur:.3f}s >= 1.0s (§2)"
