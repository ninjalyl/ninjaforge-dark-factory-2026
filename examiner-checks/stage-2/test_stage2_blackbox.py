"""Independent black-box acceptance suite for Exposure — Stage 2.

Authored strictly from the Stage 1 + Stage 2 specifications without reading
product implementation internals.

Environment variables (set by runner.py or pytest directly):
  EXPOSURE_BASE_URL       Target Stage 2 service base URL (required)
  EXPOSURE_PREV_URL       Frozen Stage 1 service base URL for upgrade tests (optional)
  EXPOSURE_CONTROL_DIR    Control dir for SIGKILL container restarts (optional)
  EXPOSURE_RUN_STRESS     "1" to run full max-volume stress
  EXPOSURE_EXPECT_BETTER  "1" to assert Stage 2 planner beats Stage 2 starting policy
"""
from __future__ import annotations

import concurrent.futures
import json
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
# 1. Ecosystems, Defaulting, Sorting & Filtering (Stage 2 Ecosystems)
# ---------------------------------------------------------------------------

def test_ecosystems_isolation_defaulting_sorting_and_filter(env):
    """Packages are (ecosystem, name). Missing ecosystem defaults to plain.
    Unknown ecosystem is 422. Deployment packages sort by (ecosystem, package).
    GET /exposures?ecosystem=... filters accurately and rejects invalid values.
    """
    # Release libz in all 4 ecosystems (omitting ecosystem for plain)
    r_plain = assert_status(post_k(env["feed"], "/releases", {"package": "libz", "version": "1.0.0", "day": 0}), 201).json()
    assert r_plain == {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0}}
    for eco, ver in [("wren", "1.0.0"), ("heron", "1.0"), ("crane", "1.0-1")]:
        r = assert_status(post_k(env["feed"], "/releases", {
            "ecosystem": eco, "package": "libz", "version": ver, "day": 0,
        }), 201).json()
        assert r == {"release": {"ecosystem": eco, "package": "libz", "version": ver, "day": 0}}

    # Invalid ecosystems -> 422
    for bad_eco in ("pip", "npm", "PLAIN", "", None, 123):
        assert_error(post_k(env["feed"], "/releases", {
            "ecosystem": bad_eco, "package": "libz", "version": "2.0.0", "day": 0,
        }), 422, "validation_failed")
        assert_error(post_k(env["feed"], "/advisories", {
            "advisory_id": "A-BAD", "ecosystem": bad_eco, "package": "libz",
            "ranges": [{"introduced": None, "fixed": None}], "severity": 50, "likelihood": 10, "day": 0,
        }), 422, "validation_failed")
        assert_error(post_k(env["scanner"], "/deployments/d1/scans", {
            "day": 0, "packages": [{"ecosystem": bad_eco, "package": "libz", "version": "1.0.0"}],
        }), 422, "validation_failed")

    # Duplicate (ecosystem, package) in scan -> 422, including omitted ecosystem vs explicit "plain"!
    assert_error(post_k(env["scanner"], "/deployments/d1/scans", {
        "day": 0, "packages": [
            {"package": "libz", "version": "1.0.0"},
            {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
        ],
    }), 422, "validation_failed")

    # Scan d1 with all 4 ecosystems for libz in unsorted order -> allowed & sorted (crane, heron, plain, wren)!
    scan = assert_status(post_k(env["scanner"], "/deployments/d1/scans", {
        "day": 0,
        "packages": [
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            {"package": "libz", "version": "1.0.0"},  # defaults to plain
            {"ecosystem": "crane", "package": "libz", "version": "1.0-1"},
            {"ecosystem": "heron", "package": "libz", "version": "1.0"},
        ],
    }), 200).json()["deployment"]
    assert [(p["ecosystem"], p["package"], p["version"]) for p in scan["packages"]] == [
        ("crane", "libz", "1.0-1"),
        ("heron", "libz", "1.0"),
        ("plain", "libz", "1.0.0"),
        ("wren", "libz", "1.0.0"),
    ]

    # Publish one advisory per ecosystem for libz (omitting ecosystem for plain)
    a_plain = assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A-PLAIN", "package": "libz",
        "ranges": [{"introduced": None, "fixed": None}], "severity": 50, "likelihood": 10, "day": 0,
    }), 201).json()["advisory"]
    assert a_plain["ecosystem"] == "plain"
    for eco, aid in [("wren", "A-WREN"), ("heron", "A-HERON"), ("crane", "A-CRANE")]:
        a = assert_status(post_k(env["feed"], "/advisories", {
            "advisory_id": aid, "ecosystem": eco, "package": "libz",
            "ranges": [{"introduced": None, "fixed": None}], "severity": 50, "likelihood": 10, "day": 0,
        }), 201).json()["advisory"]
        assert a["ecosystem"] == eco

    # GET /exposures unfiltered returns all 4, each with ecosystem
    all_exps = assert_status(env["ops"].get("/exposures"), 200).json()["exposures"]
    assert [(e["advisory_id"], e["ecosystem"]) for e in all_exps] == [
        ("A-CRANE", "crane"), ("A-HERON", "heron"), ("A-PLAIN", "plain"), ("A-WREN", "wren"),
    ]
    # Filtered by each ecosystem
    for eco, aid in [("crane", "A-CRANE"), ("heron", "A-HERON"), ("plain", "A-PLAIN"), ("wren", "A-WREN")]:
        filtered = assert_status(env["ops"].get("/exposures", params={"ecosystem": eco}), 200).json()["exposures"]
        assert [e["advisory_id"] for e in filtered] == [aid]
    # Invalid ecosystem query param -> 422
    for bad in ("pip", "", "WREN"):
        assert_error(env["ops"].get("/exposures", params={"ecosystem": bad}), 422, "validation_failed")


# ---------------------------------------------------------------------------
# 2. Version Grammars, 64-char Limit, Exact Order, Same Version & Retention
# ---------------------------------------------------------------------------

def test_version_grammars_rejections_and_64_char_limit(env):
    """Spec Stage 2 Versions: accept valid boundary versions (incl. 64 chars) and
    reject invalid syntax, >64 chars, leading zeros where disallowed, >9 digit runs, non-ASCII.
    """
    # Exact 64-char valid versions in wren, heron, crane
    wren_64 = "1.0.0-" + "a" * 58
    heron_64 = "1!1.2.3.4." + "9" * 9 + ".post" + "1" * 9  # <= 64
    crane_64 = "1:1.0+" + "a" * 56 + "-1"
    assert len(wren_64) == 64 and len(crane_64) == 64 and len(heron_64) <= 64

    valid_cases = [
        ("wren", "0.0.0"),
        ("wren", "1.4.0-rc.2+001.exp-7"),  # build metadata MAY have leading zeros
        ("wren", "1.0.0-0.0a.a-b"),        # 0 is valid numeric, 0a is alphanumeric
        ("wren", wren_64),
        ("heron", "0"),
        ("heron", "1!0.3"),
        ("heron", "1.2.3.4.5"),
        ("heron", "2.0a0"),
        ("heron", "2.0b10"),
        ("heron", "2.0rc1"),
        ("heron", "2.0.post3"),
        ("heron", "3.1.dev0"),
        ("heron", heron_64),
        ("crane", "0"),
        ("crane", "1.2"),
        ("crane", "1.2-3"),
        ("crane", "2:0.9~rc1-1"),
        ("crane", "1.002+dfsg.001-003"),   # leading zeros allowed in crane digit runs <= 9 digits
        ("crane", "1.123456789-987654321"),
        ("crane", crane_64),
    ]
    for i, (eco, ver) in enumerate(valid_cases):
        assert_status(post_k(env["feed"], "/releases", {
            "ecosystem": eco, "package": f"p-{i}", "version": ver, "day": 0,
        }), 201)

    invalid_cases = [
        # > 64 chars
        ("wren", "1.0.0-" + "a" * 59),
        ("crane", "1.0+" + "a" * 61),
        ("heron", "123456789!123456789.123456789.123456789.123456789.123456789.post1"),
        # non-ASCII
        ("plain", "١.0.0"),
        ("wren", "1.0.0-α"),
        # plain rejects wren/heron/crane syntax
        ("plain", "1.0"),
        ("plain", "1.0.0-rc.1"),
        # wren invalid
        ("wren", "1.0"),
        ("wren", "01.0.0"),
        ("wren", "1.0.0-"),
        ("wren", "1.0.0+"),
        ("wren", "1.0.0-01"),              # numeric pre-release with leading zero!
        ("wren", "1.0.0-1000000000"),      # 10-digit numeric pre-release!
        ("wren", "1.0.0-a..b"),
        ("wren", "1.0.0+a..b"),
        ("wren", "1.0.0-a_b"),
        ("wren", "1.0.0+a_b"),
        # heron invalid
        ("heron", "1.2.3.4.5.6"),          # 6 release numbers
        ("heron", "01!1.0"),               # leading zero epoch
        ("heron", "1.01"),                 # leading zero release component
        ("heron", "!1.0"),
        ("heron", "1.0.a1"),               # dot before a
        ("heron", "1.0post1"),             # missing dot before post
        ("heron", "1.0dev0"),              # missing dot before dev
        ("heron", "1.0a1.post1"),          # two suffixes
        ("heron", "1.0rc01"),              # leading zero in suffix number
        ("heron", "1.0-rc1"),
        ("heron", "1.0a"),
        # crane invalid
        ("crane", "a1.0"),                 # upstream must start with digit
        ("crane", "~1.0"),                 # upstream must start with digit
        ("crane", "01:1.0"),               # epoch is a number (no leading zero)
        ("crane", ":1.0"),
        ("crane", "1.1234567890"),         # 10-digit run in upstream
        ("crane", "1.0-1234567890"),       # 10-digit run in revision
        ("crane", "1.0-"),                 # empty revision
        ("crane", "1.0-1-2"),              # two hyphens
        ("crane", "1.0_1"),                # underscore forbidden
    ]
    for eco, ver in invalid_cases:
        assert_error(post_k(env["feed"], "/releases", {
            "ecosystem": eco, "package": "badpkg", "version": ver, "day": 0,
        }), 422, "validation_failed")


def test_version_total_order_equivalence_and_text_retention(env):
    """Spec Stage 2 Versions:
    - Verify strict total order chains for wren (incl. numeric > alphanumeric!), heron, crane.
    - Verify equal-but-differently-written versions:
      * 409 already_released on duplicate release written differently
      * 422 validation_failed on range with introduced == fixed written differently
      * scan accepts alternate spelling and retains scan's text
      * plan emits the release's text as it was released
    """
    chains = {
        # Note wren rule 3: numeric pre-release identifier is NEWER than alphanumeric!
        "wren": [
            "1.0.0-alpha",
            "1.0.0-alpha.beta",
            "1.0.0-alpha.0",
            "1.0.0-alpha.1",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0-0",
            "1.0.0-1",
            "1.0.0-1.0",
            "1.0.0",
            "1.0.1-alpha",
        ],
        "heron": [
            "1.0.dev0",
            "1.0.dev1",
            "1.0a0",
            "1.0a2",
            "1.0a10",
            "1.0b0",
            "1.0rc0",
            "1.0",
            "1.0.post0",
            "1.0.post1",
            "1.0.1.dev0",
            "1.0.1",
            "99.0",
            "1!0.0.dev0",
            "1!0.0",
        ],
        "crane": [
            "1.0~~",
            "1.0~",
            "1.0~rc1",
            "1.0~rc2",
            "1.0",
            "1.0-1",
            "1.0-2",
            "1.0-10",
            "1.0A",
            "1.0a",
            "1.0.1",
            "1.0+dfsg",
            "1.1~a",
            "1.1",
            "1:0.0~a",
        ],
    }

    # For every consecutive pair (lo, hi) in each chain, verify lo < hi via range acceptance
    # (introduced=lo, fixed=hi -> 201) and reverse rejection (introduced=hi, fixed=lo -> 422)!
    adv_idx = 0
    for eco, chain in chains.items():
        for lo, hi in zip(chain, chain[1:]):
            adv_idx += 1
            assert_status(post_k(env["feed"], "/advisories", {
                "advisory_id": f"ORD-{adv_idx}", "ecosystem": eco, "package": "ordpkg",
                "ranges": [{"introduced": lo, "fixed": hi}], "severity": 50, "likelihood": 10, "day": 0,
            }), 201)
            assert_error(post_k(env["feed"], "/advisories", {
                "advisory_id": f"REV-{adv_idx}", "ecosystem": eco, "package": "ordpkg",
                "ranges": [{"introduced": hi, "fixed": lo}], "severity": 50, "likelihood": 10, "day": 0,
            }), 422, "validation_failed")

    # Equivalence tests across wren, heron, crane
    equiv_groups = [
        ("wren",  "1.4.0+build.1", ["1.4.0", "1.4.0+other.99"]),
        ("heron", "2.0",           ["0!2", "2.0.0", "0!2.0.0.0.0"]),
        ("crane", "1.2",           ["0:1.2", "1.2-0", "0:1.02-00"]),
    ]
    for eco, released_txt, alts in equiv_groups:
        pkg = f"eq-{eco}"
        assert_status(post_k(env["feed"], "/releases", {
            "ecosystem": eco, "package": pkg, "version": released_txt, "day": 0,
        }), 201)
        for alt in alts:
            # Releasing alternate spelling -> 409 already_released
            assert_error(post_k(env["feed"], "/releases", {
                "ecosystem": eco, "package": pkg, "version": alt, "day": 0,
            }), 409, "already_released")
            # Range with introduced == fixed via alternate spelling -> 422 validation_failed
            assert_error(post_k(env["feed"], "/advisories", {
                "advisory_id": f"EQ-{eco}-{len(alt)}", "ecosystem": eco, "package": pkg,
                "ranges": [{"introduced": released_txt, "fixed": alt}],
                "severity": 50, "likelihood": 10, "day": 0,
            }), 422, "validation_failed")

    # Release a newer heron version as "3.0" (not "3.0.0"), scan d1 on "0!2.0.0", verify text retention
    assert_status(post_k(env["feed"], "/releases", {
        "ecosystem": "heron", "package": "eq-heron", "version": "3.0", "day": 0,
    }), 201)
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A-HERON-EQ", "ecosystem": "heron", "package": "eq-heron",
        "ranges": [{"introduced": "2.0.0.0", "fixed": "0!3.0.0"}],
        "severity": 80, "likelihood": 100, "day": 0,
    }), 201)
    scan = assert_status(post_k(env["scanner"], "/deployments/d1/scans", {
        "day": 0, "packages": [{"ecosystem": "heron", "package": "eq-heron", "version": "0!2.0.0"}],
    }), 200).json()["deployment"]
    assert scan["packages"] == [{"ecosystem": "heron", "package": "eq-heron", "version": "0!2.0.0"}]
    exps = assert_status(env["ops"].get("/exposures"), 200).json()["exposures"]
    assert len(exps) == 1 and exps[0]["version"] == "0!2.0.0"

    # Plan must upgrade to "3.0" (the text as released, NOT "0!3.0.0"!)
    plan = assert_status(post_k(env["ops"], "/plans", {"day": 0, "slots": 1}), 201).json()["plan"]
    assert plan["upgrades"] == [{"deployment_id": "d1", "ecosystem": "heron", "package": "eq-heron", "version": "3.0"}]


# ---------------------------------------------------------------------------
# 3. Shared Slot Counting, Yanks & Freezes (Stage 2 Plans, Yanks, Freezes)
# ---------------------------------------------------------------------------

def test_shared_slot_counting_and_rules_3_4(env):
    """Spec Stage 2 Plans:
    - Upgrades of one wren/heron/crane package to same version share 1 slot across deployments.
    - Each plain upgrade takes 1 slot of its own.
    - Same package name in different ecosystems takes separate slots.
    """
    for eco, pkg, vers in [
        ("heron", "libz", ["1.0", "2.0"]),
        ("wren",  "libz", ["1.0.0", "2.0.0"]),
        ("plain", "libp", ["1.0.0", "2.0.0"]),
    ]:
        for v in vers:
            assert_status(post_k(env["feed"], "/releases", {
                "ecosystem": eco, "package": pkg, "version": v, "day": 0,
            }), 201)

    for aid, eco, pkg, fix in [
        ("A-H", "heron", "libz", "2.0"),
        ("A-W", "wren",  "libz", "2.0.0"),
        ("A-P", "plain", "libp", "2.0.0"),
    ]:
        assert_status(post_k(env["feed"], "/advisories", {
            "advisory_id": aid, "ecosystem": eco, "package": pkg,
            "ranges": [{"introduced": None, "fixed": fix}], "severity": 80, "likelihood": 100, "day": 0,
        }), 201)

    # On day 0, d1, d2, d3 are ALL in windows!
    # All 3 run heron/libz 1.0, wren/libz 1.0.0, plain/libp 1.0.0.
    for dep in ("d1", "d2", "d3"):
        assert_status(post_k(env["scanner"], f"/deployments/{dep}/scans", {
            "day": 0,
            "packages": [
                {"ecosystem": "heron", "package": "libz", "version": "1.0"},
                {"ecosystem": "wren",  "package": "libz", "version": "1.0.0"},
                {"ecosystem": "plain", "package": "libp", "version": "1.0.0"},
            ],
        }), 200)

    # Total slots needed for ALL 9 upgrades = 1 (heron/libz) + 1 (wren/libz) + 3 (plain/libp) = 5 slots!
    # With slots=5, all 9 upgrades MUST be taken (by rule 4)!
    p0 = assert_status(post_k(env["ops"], "/plans", {"day": 0, "slots": 5}), 201).json()["plan"]
    assert len(p0["upgrades"]) == 9
    grouped = {(u["ecosystem"], u["package"], sim2.order(u["ecosystem"], u["version"]))
               for u in p0["upgrades"] if u["ecosystem"] != "plain"}
    cost = len(grouped) + sum(u["ecosystem"] == "plain" for u in p0["upgrades"])
    assert cost == 5

    # With slots=2 on day 7 (also day mod 7 == 0): cost must be exactly 2 (not > 2!).
    p7 = assert_status(post_k(env["ops"], "/plans", {"day": 7, "slots": 2}), 201).json()["plan"]
    grouped7 = {(u["ecosystem"], u["package"], sim2.order(u["ecosystem"], u["version"]))
                for u in p7["upgrades"] if u["ecosystem"] != "plain"}
    cost7 = len(grouped7) + sum(u["ecosystem"] == "plain" for u in p7["upgrades"])
    assert cost7 == 2


def test_yanks_contract_and_plan_exclusion(env):
    """Spec Stage 2 Yanked releases:
    - Auth: feed only (403 for scanner/team/ops; 401 unauth).
    - Idempotency-Key required (§12), replay & reuse conflict, check order (§4).
    - Version matches by same-version semantics, answer echoes version as released.
    - 409 unknown_release, 409 already_yanked (even with alternate spelling!).
    - Plans never upgrade to yanked; scans may still report yanked!
    """
    for v in ("1.0", "2.0", "3.0"):
        assert_status(post_k(env["feed"], "/releases", {
            "ecosystem": "heron", "package": "libz", "version": v, "day": 1,
        }), 201)
    assert_status(post_k(env["feed"], "/releases", {
        "package": "plainpkg", "version": "1.0.0", "day": 1,
    }), 201)

    # Auth checks
    assert_error(post_k(env["anon"], "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 1}), 401, "unauthenticated")
    for role in ("scanner", "t1", "ops"):
        assert_error(post_k(env[role], "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 1}), 403, "forbidden")

    # Missing Idempotency-Key / unknown field / bad version -> 422
    assert_error(env["feed"].post("/yanks", json={"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 1}), 422, "validation_failed")
    assert_error(post_k(env["feed"], "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 1, "extra": 1}), 422, "validation_failed")
    assert_error(post_k(env["feed"], "/yanks", {"ecosystem": "heron", "package": "libz", "version": "1.2.3.4.5.6", "day": 1}), 422, "validation_failed")

    # Stale day before unknown_release (§4 check order)
    assert_error(post_k(env["feed"], "/yanks", {"ecosystem": "heron", "package": "libz", "version": "9.9", "day": 0}), 409, "stale_time")

    # Unknown release -> 409 unknown_release
    assert_error(post_k(env["feed"], "/yanks", {"ecosystem": "heron", "package": "libz", "version": "9.9", "day": 1}), 409, "unknown_release")

    # Yank 2.0 using alternate spelling "0!2.0.0" -> returns 200 echoing "2.0" as released!
    k_yank = "yank-heron-2"
    y = assert_status(post_k(env["feed"], "/yanks", {
        "ecosystem": "heron", "package": "libz", "version": "0!2.0.0", "day": 2,
    }, key=k_yank), 200).json()
    assert y == {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 2}}

    # Yank plain package without ecosystem field -> defaults to plain
    yp = assert_status(post_k(env["feed"], "/yanks", {
        "package": "plainpkg", "version": "1.0.0", "day": 2,
    }), 200).json()
    assert yp == {"yank": {"ecosystem": "plain", "package": "plainpkg", "version": "1.0.0", "day": 2}}

    # Already yanked (different key, different spelling) -> 409 already_yanked
    assert_error(post_k(env["feed"], "/yanks", {
        "ecosystem": "heron", "package": "libz", "version": "2.0", "day": 2,
    }), 409, "already_yanked")

    # Idempotency replay after day advances past day 2 -> replays 200!
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A1", "ecosystem": "heron", "package": "libz",
        "ranges": [{"introduced": "1.0", "fixed": "2.0"}], "severity": 80, "likelihood": 100, "day": 3,
    }), 201)
    y_rep = assert_status(post_k(env["feed"], "/yanks", {
        "ecosystem": "heron", "package": "libz", "version": "0!2.0.0", "day": 2,
    }, key=k_yank), 200).json()
    assert y_rep == y

    # Scan may STILL report the yanked release 2.0 (200 OK!)
    assert_status(post_k(env["scanner"], "/deployments/d1/scans", {
        "day": 3, "packages": [{"ecosystem": "heron", "package": "libz", "version": "2.0"}],
    }), 200)

    # Scan d3 running vulnerable 1.0 -> plan on day 3 must skip yanked 2.0 and pick 3.0!
    assert_status(post_k(env["scanner"], "/deployments/d3/scans", {
        "day": 3, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}],
    }), 200)
    p3 = assert_status(post_k(env["ops"], "/plans", {"day": 3, "slots": 2}), 201).json()["plan"]
    assert p3["upgrades"] == [{"deployment_id": "d3", "ecosystem": "heron", "package": "libz", "version": "3.0"}]

    # Yank 3.0 as well -> now NO un-yanked release closes A1 -> plan on day 4 makes 0 upgrades!
    assert_status(post_k(env["feed"], "/yanks", {
        "ecosystem": "heron", "package": "libz", "version": "3.0", "day": 4,
    }), 200)
    p4 = assert_status(post_k(env["ops"], "/plans", {"day": 4, "slots": 5}), 201).json()["plan"]
    assert p4["upgrades"] == []


def test_freezes_contract_auth_and_plan_exclusion(env):
    """Spec Stage 2 Freezes:
    - Auth: team (own deployments) and ops; feed/scanner -> 403; unauth -> 401.
    - Other team's deployment or unknown deployment -> 404 not_found (after stale_time!).
    - from >= day, until >= from; violations -> 422.
    - Plan skips frozen deployment on [from, until], includes on from-1 and until+1.
    """
    for v in ("1.0.0", "2.0.0"):
        assert_status(post_k(env["feed"], "/releases", {"package": "libz", "version": v, "day": 5}), 201)
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 80, "likelihood": 100, "day": 5,
    }), 201)
    assert_status(post_k(env["scanner"], "/deployments/d3/scans", {
        "day": 5, "packages": [{"package": "libz", "version": "1.0.0"}],
    }), 200)

    # Auth
    assert_error(post_k(env["anon"], "/freezes", {"deployment_id": "d3", "from": 6, "until": 7, "day": 5}), 401, "unauthenticated")
    for role in ("feed", "scanner"):
        assert_error(post_k(env[role], "/freezes", {"deployment_id": "d3", "from": 6, "until": 7, "day": 5}), 403, "forbidden")

    # Validation: from < day, until < from, bools, extra field, missing key
    for bad in [
        {"deployment_id": "d3", "from": 4, "until": 6, "day": 5},
        {"deployment_id": "d3", "from": 7, "until": 6, "day": 5},
        {"deployment_id": "d3", "from": True, "until": 6, "day": 5},
        {"deployment_id": "d3", "from": 6, "until": 7, "day": 5, "extra": 1},
    ]:
        assert_error(post_k(env["ops"], "/freezes", bad), 422, "validation_failed")
    assert_error(env["ops"].post("/freezes", json={"deployment_id": "d3", "from": 6, "until": 7, "day": 5}), 422, "validation_failed")

    # Check order: stale_time (day=4 < 5) BEFORE body deployment_id 404!
    assert_error(post_k(env["ops"], "/freezes", {"deployment_id": "no-such", "from": 4, "until": 5, "day": 4}), 409, "stale_time")

    # Unknown deployment & another team's deployment -> 404 not_found
    assert_error(post_k(env["ops"], "/freezes", {"deployment_id": "no-such", "from": 6, "until": 7, "day": 5}), 404, "not_found")
    assert_error(post_k(env["t2"], "/freezes", {"deployment_id": "d3", "from": 6, "until": 7, "day": 5}), 404, "not_found")

    # Valid freeze by owning team t1 on d3 for [7, 8] (on day 5)
    k_frz = "freeze-d3-7-8"
    f = assert_status(post_k(env["t1"], "/freezes", {"deployment_id": "d3", "from": 7, "until": 8, "day": 5}, key=k_frz), 201).json()
    assert f == {"freeze": {"deployment_id": "d3", "from": 7, "until": 8, "day": 5}}

    # Valid 1-day freeze by ops (from == until == day) on d1
    f_ops = assert_status(post_k(env["ops"], "/freezes", {"deployment_id": "d1", "from": 5, "until": 5, "day": 5}), 201).json()
    assert f_ops == {"freeze": {"deployment_id": "d1", "from": 5, "until": 5, "day": 5}}

    # Day 6 (from - 1): d3 is NOT frozen -> upgraded!
    p6 = assert_status(post_k(env["ops"], "/plans", {"day": 6, "slots": 1}), 201).json()["plan"]
    assert len(p6["upgrades"]) == 1 and p6["upgrades"][0]["deployment_id"] == "d3"

    # Days 7 and 8 (inside [7, 8]): d3 IS frozen -> 0 upgrades!
    for day in (7, 8):
        p = assert_status(post_k(env["ops"], "/plans", {"day": day, "slots": 5}), 201).json()["plan"]
        assert p["upgrades"] == [], f"d3 should be frozen on day {day}"

    # Day 9 (until + 1): d3 is unfrozen -> upgraded again!
    p9 = assert_status(post_k(env["ops"], "/plans", {"day": 9, "slots": 1}), 201).json()["plan"]
    assert len(p9["upgrades"]) == 1 and p9["upgrades"][0]["deployment_id"] == "d3"

    # Idempotency replay of freeze from day 5 (now stale vs day 9) -> replays 201!
    f_rep = assert_status(post_k(env["t1"], "/freezes", {"deployment_id": "d3", "from": 7, "until": 8, "day": 5}, key=k_frz), 201).json()
    assert f_rep == f


# ---------------------------------------------------------------------------
# 4. Stage-1 Export -> Stage-2 Import Upgrade & Stage-1 Regression
# ---------------------------------------------------------------------------

def test_stage1_export_import_upgrade_and_exact_replay(base_url, api):
    """Spec Stage 2 Upgrades:
    - Play a Stage-1 quarter against the frozen Stage-1 service (with releases,
      advisories, scans, exploit flags, changes, token rotation, plans, and a refusal).
    - Export from Stage 1, import into Stage 2 -> 204.
    - Every package is in `plain`.
    - Completed Stage-1 responses replay EXACTLY as they were (without added `ecosystem`!).
    - Continuing with Stage-2 features (wren/heron/crane, yanks, freezes) works cleanly.
    """
    prev_url = os.environ.get("EXPOSURE_PREV_URL")
    if not prev_url:
        pytest.skip("EXPOSURE_PREV_URL not set; Stage 1->2 upgrade test requires runner.py")

    s1 = sim1.Http(prev_url)
    s2 = sim2.Http(base_url)
    try:
        # Play first 8 days of a 14-day Stage-1 quarter against frozen Stage-1 service
        q = sim1.make_quarter(seed=55, deployments=10, teams=3, packages=8, advisories=20, days=14)
        w1 = sim1.World(q, s1, stage=1)
        for _ in range(8):
            w1.step()

        # Also record a specific Stage-1 release & refusal with known keys right before export
        s1_rel_key = "s1-upgrade-rel-key"
        s1_rel_body = {"package": "legacy-pkg", "version": "1.0.0", "day": w1.day}
        s1_rel_status, s1_rel_ans = s1.post("/releases", w1.feed, s1_rel_body, s1_rel_key)
        assert s1_rel_status == 201
        assert "ecosystem" not in s1_rel_ans["release"]  # Stage 1 response had NO ecosystem field!

        s1_ref_key = "s1-upgrade-refusal-key"
        s1_ref_status, s1_ref_ans = s1.post("/releases", w1.feed, s1_rel_body, s1_ref_key)
        assert s1_ref_status == 409 and s1_ref_ans["error"]["code"] == "already_released"

        # Export from Stage 1 -> Import into Stage 2
        doc = assert_status(s1.client.get("/_test/export", timeout=RESET_TIMEOUT), 200).json()
        assert_status(s2.client.post("/_test/import", json=doc, timeout=RESET_TIMEOUT), 204)

        # Replay the completed Stage-1 release & refusal on Stage 2:
        # MUST return the exact Stage-1 response (WITHOUT ecosystem added)!
        rep_status, rep_ans = s2.post("/releases", w1.feed, s1_rel_body, s1_rel_key)
        assert (rep_status, rep_ans) == (s1_rel_status, s1_rel_ans)
        assert "ecosystem" not in rep_ans["release"]

        rep_ref_s, rep_ref_a = s2.post("/releases", w1.feed, s1_rel_body, s1_ref_key)
        assert (rep_ref_s, rep_ref_a) == (s1_ref_status, s1_ref_ans)

        # Verify imported records report ecosystem == "plain" on Stage 2 reads
        exps = assert_status(api(w1.ops).get("/exposures", params={"limit": 500}), 200).json()["exposures"]
        assert all(e["ecosystem"] == "plain" for e in exps)

        # Verify Stage 1's remaining days continue cleanly on Stage 2 (treating w1's plain requests)
        w1.service = s2
        w1.releases.setdefault("legacy-pkg", set()).add("1.0.0")
        w1.accepted = max(w1.accepted, w1.day)
        w1.play()
        sim1.audit(w1)

        # Verify Stage 2 features (wren release, yank, freeze) work immediately on the upgraded state!
        next_day = w1.day
        assert_status(post_k(api(w1.feed), "/releases", {
            "ecosystem": "wren", "package": "newpkg", "version": "1.0.0-rc.1", "day": next_day,
        }), 201)
        assert_status(post_k(api(w1.feed), "/yanks", {
            "ecosystem": "wren", "package": "newpkg", "version": "1.0.0-rc.1", "day": next_day,
        }), 200)
        first_dep = next(iter(w1.deployments))
        assert_status(post_k(api(w1.ops), "/freezes", {
            "deployment_id": first_dep, "from": next_day, "until": next_day + 2, "day": next_day,
        }), 201)
    finally:
        s1.close()
        s2.close()


def test_stage1_regression_quarter(base_url):
    """Ensure Stage 2 service remains backwards-compatible with a full Stage 1 quarter (no ecosystem fields)."""
    q = sim1.make_quarter(seed=19, deployments=20, teams=4, packages=12, advisories=40, days=20)
    http = sim1.Http(base_url)
    try:
        w = sim1.World(q, http, stage=1)
        w.play()
        sim1.audit(w)
    finally:
        http.close()


# ---------------------------------------------------------------------------
# 5. Browser UI Dashboard Verification (Playwright Chromium, Offline, Visual/Layout)
# ---------------------------------------------------------------------------

def test_dashboard_functional_offline_and_visual_layout(base_url, env):
    """Spec Stage 2 Dashboard + Examiner UI mandate:
    - GET /dashboard needs no token, loads zero external resources, zero console/page errors.
    - Before open succeeds: no summary-* or exposure-* visible, dashboard-error hidden/absent.
    - Invalid token AND valid non-ops token (team/feed): dashboard-error visible with message,
      NO summary-* or exposure-* visible (also when re-opening with bad token after valid open!).
    - Valid ops token: exact summary-*, exposures-ecosystem options, first 50 exposures in order,
      exact package/version/due/state (exploited > overdue > open).
    - Ecosystem filter & refresh keep token/filter and reflect live backend changes.
    - Visual & layout discipline at 1280x800 and narrow 360x740: styled, legible, no horizontal overflow.
    """
    from playwright.sync_api import sync_playwright

    # Set up a rich fleet with >50 exposures across all 4 ecosystems, covering open, overdue, exploited!
    for eco, pkg, ver in [
        ("plain", "liba", "1.0.0"),
        ("wren",  "libb", "1.0.0-rc.1"),
        ("heron", "libc", "2.0"),
        ("crane", "libd", "1.0~rc1-1"),
    ]:
        assert_status(post_k(env["feed"], "/releases", {
            "ecosystem": eco, "package": pkg, "version": ver, "day": 0,
        }), 201)

    # Scan d1 on day 0 with all 4 packages
    assert_status(post_k(env["scanner"], "/deployments/d1/scans", {
        "day": 0,
        "packages": [
            {"ecosystem": "plain", "package": "liba", "version": "1.0.0"},
            {"ecosystem": "wren",  "package": "libb", "version": "1.0.0-rc.1"},
            {"ecosystem": "heron", "package": "libc", "version": "2.0"},
            {"ecosystem": "crane", "package": "libd", "version": "1.0~rc1-1"},
        ],
    }), 200)

    # Create 55 advisories on day 0:
    # A00 (heron, sev 95 -> fix_by 7, flagged exploited on day 10 -> BOTH exploited & overdue -> state MUST be "exploited"!)
    # A01 (wren,  sev 92 -> fix_by 7, NOT exploited -> on day 10 overdue -> state MUST be "overdue"!)
    # A02 (crane, sev 50 -> fix_by 90, NOT exploited -> on day 10 open -> state MUST be "open"!)
    # A03..A54 (plain, sev 45 -> fix_by 90 -> pushes total to 55 > 50 cap!)
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A00", "ecosystem": "heron", "package": "libc",
        "ranges": [{"introduced": None, "fixed": None}], "severity": 95, "likelihood": 500, "day": 0,
    }), 201)
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A01", "ecosystem": "wren", "package": "libb",
        "ranges": [{"introduced": None, "fixed": None}], "severity": 92, "likelihood": 100, "day": 0,
    }), 201)
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A02", "ecosystem": "crane", "package": "libd",
        "ranges": [{"introduced": None, "fixed": None}], "severity": 50, "likelihood": 100, "day": 0,
    }), 201)
    for i in range(3, 55):
        assert_status(post_k(env["feed"], "/advisories", {
            "advisory_id": f"A{i:02d}", "ecosystem": "plain", "package": "liba",
            "ranges": [{"introduced": None, "fixed": None}], "severity": 45, "likelihood": 10, "day": 0,
        }), 201)

    # Advance day to 10 by flagging A00 exploited -> A00 is exploited+overdue, A01 is overdue, A02..A54 open
    assert_status(post_k(env["feed"], "/advisories/A00/exploited", {"day": 10}), 200)

    expected_origin = urlparse(base_url).netloc

    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            context = browser.new_context(viewport={"width": 1280, "height": 800})
            page = context.new_page()

            external_requests: list[str] = []
            console_errors: list[str] = []
            page_errors: list[str] = []
            allow_http_auth_console = [False]

            def on_req(req):
                u = urlparse(req.url)
                if u.scheme in ("http", "https") and u.netloc != expected_origin:
                    external_requests.append(req.url)

            def on_console(msg):
                if msg.type != "error":
                    return
                if allow_http_auth_console[0] and (
                    "status of 401" in msg.text or "status of 403" in msg.text
                ):
                    return
                console_errors.append(msg.text)

            page.on("request", on_req)
            page.on("console", on_console)
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            tid = lambda name: f'[data-testid="{name}"]'

            # 1. Load /dashboard with no token
            resp = page.goto(f"{base_url}/dashboard", wait_until="networkidle")
            assert resp is not None and resp.status == 200

            # Before open succeeds: no summary-* or exposure-* visible; dashboard-error not visible
            for s_id in ("summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk"):
                assert not page.locator(tid(s_id)).is_visible(), f"{s_id} must not be visible before open"
            assert page.locator('[data-testid^="exposure-"]').count() == 0 or not page.locator('[data-testid^="exposure-"]').first.is_visible()
            assert not page.locator(tid("dashboard-error")).is_visible()

            # 2. Invalid token -> dashboard-error visible with message, no fleet shown
            allow_http_auth_console[0] = True
            page.fill(tid("dashboard-token"), "wrong-token")
            page.click(tid("dashboard-open"))
            page.locator(f"{tid('dashboard-error')}:visible").wait_for(timeout=5000)
            assert page.locator(tid("dashboard-error")).inner_text().strip() != ""
            assert not page.locator(tid("summary-day")).is_visible()

            # 3. Valid NON-ops token (team t1 token -> 403 on /summary!) -> dashboard-error visible, no fleet shown!
            page.fill(tid("dashboard-token"), "tok-t1")
            page.click(tid("dashboard-open"))
            page.locator(f"{tid('dashboard-error')}:visible").wait_for(timeout=5000)
            assert page.locator(tid("dashboard-error")).inner_text().strip() != ""
            assert not page.locator(tid("summary-day")).is_visible()
            allow_http_auth_console[0] = False

            # 4. Valid ops token -> fleet visible, error hidden
            page.fill(tid("dashboard-token"), "tok-ops")
            page.click(tid("dashboard-open"))
            page.locator(f"{tid('summary-day')}:visible").wait_for(timeout=5000)
            assert not page.locator(tid("dashboard-error")).is_visible()

            summary = assert_status(env["ops"].get("/summary"), 200).json()
            for field in ("day", "open_exposures", "overdue", "exploited_open", "risk"):
                got = page.locator(tid(f"summary-{field.replace('_', '-')}")).inner_text().strip()
                assert got == str(summary[field]), f"summary-{field}: got {got!r}, want {summary[field]}"

            # Check exposures-ecosystem select has exact 5 option values
            opt_values = page.locator(f"{tid('exposures-ecosystem')} option").evaluate_all(
                "els => els.map(e => e.value)"
            )
            assert set(opt_values) == {"", "plain", "wren", "heron", "crane"} and len(opt_values) == 5

            # Check first 50 exposures in order (we have 55 total -> MUST cap at 50!)
            rows = page.locator(f"{tid('exposures')} > *")
            assert rows.count() == 50, f"Expected 50 exposure rows, got {rows.count()}"
            first_50 = assert_status(env["ops"].get("/exposures", params={"limit": 50}), 200).json()["exposures"]
            row_testids = rows.evaluate_all("els => els.map(e => e.getAttribute('data-testid'))")
            assert row_testids == [f"exposure-{e['deployment_id']}/{e['advisory_id']}" for e in first_50]

            # Verify exact cells on A00 (exploited > overdue), A01 (overdue), A02 (open)
            expected_cells = {
                "d1/A00": ("heron libc", "2.0",        "7",  "exploited"),
                "d1/A01": ("wren libb",  "1.0.0-rc.1", "7",  "overdue"),
                "d1/A02": ("crane libd", "1.0~rc1-1",  "90", "open"),
            }
            for key, (pkg_txt, ver_txt, due_txt, st_txt) in expected_cells.items():
                assert page.locator(tid(f"exposure-{key}-package")).inner_text().strip() == pkg_txt
                assert page.locator(tid(f"exposure-{key}-version")).inner_text().strip() == ver_txt
                assert page.locator(tid(f"exposure-{key}-due")).inner_text().strip() == due_txt
                assert page.locator(tid(f"exposure-{key}-state")).inner_text().strip() == st_txt

            # 5. Visual & layout checks at desktop (1280x800)
            desktop_metrics = page.evaluate("""() => {
                const bodyStyle = getComputedStyle(document.body);
                const expBadge = document.querySelector('[data-testid="exposure-d1/A00-state"]');
                const ovBadge = document.querySelector('[data-testid="exposure-d1/A01-state"]');
                const openBadge = document.querySelector('[data-testid="exposure-d1/A02-state"]');
                return {
                    scrollWidth: document.documentElement.scrollWidth,
                    innerWidth: window.innerWidth,
                    fontFamily: bodyStyle.fontFamily,
                    bg: bodyStyle.backgroundColor,
                    hasStyleSheets: document.styleSheets.length,
                    badges: [expBadge, ovBadge, openBadge].map(el => el ? {
                        bg: getComputedStyle(el).backgroundColor,
                        color: getComputedStyle(el).color,
                        w: el.getBoundingClientRect().width,
                        h: el.getBoundingClientRect().height,
                    } : null),
                };
            }""")
            assert desktop_metrics["hasStyleSheets"] >= 1, "Dashboard appears unstyled (no stylesheet)"
            assert desktop_metrics["scrollWidth"] <= desktop_metrics["innerWidth"] + 1, (
                f"Desktop horizontal overflow: scrollWidth={desktop_metrics['scrollWidth']} > {desktop_metrics['innerWidth']}"
            )
            for b in desktop_metrics["badges"]:
                assert b is not None and b["w"] > 0 and b["h"] > 0
            # Verify state badges are visually distinct (exploited vs open)
            assert (desktop_metrics["badges"][0]["bg"], desktop_metrics["badges"][0]["color"]) != (
                desktop_metrics["badges"][2]["bg"], desktop_metrics["badges"][2]["color"]
            ), "Exploited and open state badges must be visually distinct"

            # 6. Ecosystem filter -> heron shows only d1/A00; refresh keeps token + heron filter!
            page.select_option(tid("exposures-ecosystem"), "heron")
            page.wait_for_function(
                "() => document.querySelectorAll('[data-testid=\"exposures\"] > *').length === 1",
                timeout=5000,
            )
            assert page.locator(tid("exposure-d1/A00")).is_visible()

            # Mutate backend state (flag A01 exploited on day 11) and click dashboard-refresh
            assert_status(post_k(env["feed"], "/advisories/A01/exploited", {"day": 11}), 200)
            page.click(tid("dashboard-refresh"))
            page.wait_for_function(
                "() => document.querySelector('[data-testid=\"summary-day\"]').innerText.trim() === '11'",
                timeout=5000,
            )
            assert page.locator(tid("summary-exploited-open")).inner_text().strip() == "2"
            # Ecosystem filter MUST still be heron (1 row)!
            assert page.locator(tid("exposures-ecosystem")).input_value() == "heron"
            assert page.locator(f"{tid('exposures')} > *").count() == 1

            # Switch back to all ecosystems and verify narrow viewport (360x740) has zero horizontal overflow!
            page.select_option(tid("exposures-ecosystem"), "")
            page.wait_for_function(
                "() => document.querySelectorAll('[data-testid=\"exposures\"] > *').length === 50",
                timeout=5000,
            )
            page.set_viewport_size({"width": 360, "height": 740})
            narrow = page.evaluate("""() => ({
                scrollWidth: document.documentElement.scrollWidth,
                innerWidth: window.innerWidth,
            })""")
            assert narrow["scrollWidth"] <= narrow["innerWidth"] + 1, (
                f"Narrow 360px horizontal overflow: scrollWidth={narrow['scrollWidth']} > {narrow['innerWidth']}"
            )

            # 7. Re-submitting an invalid token after a valid session MUST hide all fleet data!
            allow_http_auth_console[0] = True
            page.fill(tid("dashboard-token"), "bad-after-good")
            page.click(tid("dashboard-open"))
            page.locator(f"{tid('dashboard-error')}:visible").wait_for(timeout=5000)
            assert not page.locator(tid("summary-day")).is_visible()
            assert page.locator('[data-testid^="exposure-"]:visible').count() == 0
            allow_http_auth_console[0] = False

            # 8. Zero external network requests and zero console/page errors!
            assert external_requests == [], f"Dashboard made external network requests: {external_requests}"
            assert console_errors == [], f"Dashboard logged console errors: {console_errors}"
            assert page_errors == [], f"Dashboard threw uncaught page errors: {page_errors}"
        finally:
            browser.close()


# ---------------------------------------------------------------------------
# 6. SIGKILL Crash-Restart Persistence & Stage-2 Export/Import
# ---------------------------------------------------------------------------

def test_sigkill_persistence_yanks_freezes_ecosystems(base_url, env, api):
    """Spec §2 + Stage 2: ecosystems, yanks, freezes, idempotency survive SIGKILL restart."""
    k_yank = "persist-yank-k"
    k_frz = "persist-freeze-k"

    for v in ("1.0", "2.0", "3.0"):
        assert_status(post_k(env["feed"], "/releases", {"ecosystem": "heron", "package": "libz", "version": v, "day": 1}), 201)
    assert_status(post_k(env["feed"], "/advisories", {
        "advisory_id": "A1", "ecosystem": "heron", "package": "libz",
        "ranges": [{"introduced": "1.0", "fixed": "2.0"}], "severity": 80, "likelihood": 100, "day": 1,
    }), 201)
    assert_status(post_k(env["scanner"], "/deployments/d3/scans", {
        "day": 2, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0.0"}],
    }), 200)
    y_before = assert_status(post_k(env["feed"], "/yanks", {
        "ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 2,
    }, key=k_yank), 200).json()
    f_before = assert_status(post_k(env["t1"], "/freezes", {
        "deployment_id": "d3", "from": 3, "until": 3, "day": 2,
    }, key=k_frz), 201).json()

    trigger_restart(base_url)

    feed, ops, t1 = api("tok-feed"), api("tok-ops"), api("tok-t1")
    # Yank & freeze idempotency replay survive crash
    assert assert_status(post_k(feed, "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 2}, key=k_yank), 200).json() == y_before
    assert assert_status(post_k(t1, "/freezes", {"deployment_id": "d3", "from": 3, "until": 3, "day": 2}, key=k_frz), 201).json() == f_before
    # Already yanked persists
    assert_error(post_k(feed, "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 3}), 409, "already_yanked")
    # Freeze on day 3 persists -> plan on day 3 skips d3
    assert assert_status(post_k(ops, "/plans", {"day": 3, "slots": 5}), 201).json()["plan"]["upgrades"] == []
    # On day 4 (unfrozen), yank of 2.0 persists -> plan skips 2.0 and chooses 3.0!
    p4 = assert_status(post_k(ops, "/plans", {"day": 4, "slots": 5}), 201).json()["plan"]
    assert p4["upgrades"] == [{"deployment_id": "d3", "ecosystem": "heron", "package": "libz", "version": "3.0"}]


def test_stage2_export_import_mid_quarter_roundtrip(base_url, api):
    """Spec §13 + Stage 2: mid-quarter export/reset/import preserves ecosystems, yanks, freezes, idempotency."""
    q = sim2.make_quarter(seed=88, deployments=15, teams=4, packages=12, advisories=30, days=18)
    http = sim2.Http(base_url)
    try:
        w = sim2.World(q, http, stage=2)
        for _ in range(9):
            w.step()
        last_path, last_tok, last_body, last_key = w.last
        last_ans = w.last_answer

        doc = assert_status(http.client.get("/_test/export", timeout=RESET_TIMEOUT), 200).json()
        assert_status(_reset(base_url, _small_fleet()), 204)
        # Invalid import is 422 and leaves small fleet intact
        assert_error(http.client.post("/_test/import", json={"bad": 1}, timeout=RESET_TIMEOUT), 422, "validation_failed")
        assert_status(api("tok-ops").get("/deployments/d1"), 200)

        assert_status(http.client.post("/_test/import", json=doc, timeout=RESET_TIMEOUT), 204)
        assert http.post(last_path, last_tok, last_body, last_key) == last_ans
        w.play()
        sim2.audit(w)
    finally:
        http.close()


# ---------------------------------------------------------------------------
# 7. 50-Way Concurrency (Yanks, Freezes, Shared-Slot Plans)
# ---------------------------------------------------------------------------

def test_50_concurrent_stage2_contention(base_url, env):
    """50 concurrent requests racing on yanks (exact 1 x 200, 49 x 409 already_yanked),
    freezes (same key idempotent replay), and reads — zero 5xx, <1s each.
    """
    assert_status(post_k(env["feed"], "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}), 201)

    def race_yank(i):
        with Api(base_url, token="tok-feed", timeout=REQUEST_TIMEOUT) as c:
            return c.post("/yanks", json={"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 1},
                          idempotency_key=f"race-yank-{i}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
        resps = list(pool.map(race_yank, range(50)))
    for r in resps:
        assert_no_5xx(r)
    assert [r.status_code for r in resps].count(200) == 1
    assert [r.status_code for r in resps].count(409) == 49
    for r in resps:
        if r.status_code == 409:
            assert error_code(r) == "already_yanked"

    # 50 concurrent identical freeze requests with same key -> all 50 get 201 with identical body
    def same_freeze(_i):
        with Api(base_url, token="tok-t1", timeout=REQUEST_TIMEOUT) as c:
            return c.post("/freezes", json={"deployment_id": "d1", "from": 2, "until": 4, "day": 1},
                          idempotency_key="same-freeze-key")

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
        fresps = list(pool.map(same_freeze, range(50)))
    for r in fresps:
        assert_status(r, 201)
        assert r.json() == fresps[0].json()


# ---------------------------------------------------------------------------
# 8. Independent Stage 2 Starting Policy Oracle & Quarter Loss Comparison
# ---------------------------------------------------------------------------

class ReferencePolicyStage2Service:
    """In-memory exact implementation of Stage 2's 'A starting policy' for black-box comparison."""

    def __init__(self):
        self.deployments = {}
        self.running = {}     # dep -> {key: version_text}
        self.releases = {}    # key -> {ver_order: version_text_as_released}
        self.yanked = {}      # key -> set[ver_order]
        self.freezes = {}     # dep -> [(from, until)]
        self.advisories = {}  # adv_id -> dict
        self.open = {}        # dep -> {adv_id: dict}
        self.day = 0

    def reset(self, body: dict) -> None:
        self.deployments = {d["deployment_id"]: {**d, "windows": list(d["windows"])}
                            for d in body["deployments"]}
        self.running = {d: {} for d in self.deployments}
        self.releases, self.yanked, self.freezes, self.advisories = {}, {}, {}, {}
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
            self.releases.setdefault(k, {})[sim2.order(eco, body["version"])] = body["version"]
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
            aid = path.split("/")[2]
            self.advisories[aid]["exploited_day"] = d
            return 200, {"advisory": self.advisories[aid]}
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

    def _plan(self, day: int, slots: int) -> list[dict]:
        """Exact Stage 2 starting policy: rank fixable exposures by (-weight, dep_id, adv_id);
        for each, if (dep, pkg) not yet upgraded, pick oldest un-yanked newer release closing
        that advisory that keeps total slot cost <= slots; skip if none, walk to end."""
        candidates = []
        for dep_id, held in self.open.items():
            dep = self.deployments[dep_id]
            if day % 7 not in dep["windows"]:
                continue
            if any(lo <= day <= hi for lo, hi in self.freezes.get(dep_id, ())):
                continue
            for aid, e in held.items():
                adv = self.advisories[aid]
                k = e["key"]
                eco, pkg = k.split("/")
                cur = sim2.order(eco, e["version"])
                gone = self.yanked.get(k, set())
                closers = sorted(
                    (vo, txt) for vo, txt in self.releases.get(k, {}).items()
                    if vo not in gone and vo > cur and not sim2.inside(eco, txt, adv["ranges"])
                )
                if not closers:
                    continue
                w = sim2.weight(dep["criticality"], adv["severity"], adv["exploited_day"], day, e["fix_by"])
                candidates.append((-w, dep_id, aid, eco, pkg, closers))
        candidates.sort(key=lambda x: (x[0], x[1], x[2]))

        upgrades: list[dict] = []
        used_dep_pkg: set[tuple[str, str, str]] = set()
        shared_groups: set[tuple[str, str, tuple]] = set()
        plain_count = 0

        for _, dep_id, _, eco, pkg, closers in candidates:
            if (dep_id, eco, pkg) in used_dep_pkg:
                continue
            chosen = None
            for vo, txt in closers:
                if eco == "plain":
                    new_cost = len(shared_groups) + plain_count + 1
                else:
                    new_cost = len(shared_groups | {(eco, pkg, vo)}) + plain_count
                if new_cost <= slots:
                    chosen = (vo, txt)
                    break
            if chosen is None:
                continue
            vo, txt = chosen
            used_dep_pkg.add((dep_id, eco, pkg))
            if eco == "plain":
                plain_count += 1
            else:
                shared_groups.add((eco, pkg, vo))
            upgrades.append({"deployment_id": dep_id, "ecosystem": eco, "package": pkg, "version": txt})
        return upgrades


def _reference_stage2_loss(quarter: dict) -> int:
    ref = ReferencePolicyStage2Service()
    w = sim2.World(quarter, ref, stage=2)
    w.compare = lambda: None
    w.play()
    return w.result.loss


def test_stage2_quarters_and_planner_loss_comparison(base_url):
    """Play multi-ecosystem quarters against Stage 2 service, audit every rule/exposure/yank/freeze,
    and compare quarter loss against the exact Stage 2 starting policy.
    """
    expect_better = os.environ.get("EXPOSURE_EXPECT_BETTER") == "1"
    specs = [
        (211, {"deployments": 30, "teams": 5, "packages": 20, "advisories": 80, "days": 40}),
        (212, {"deployments": 50, "teams": 8, "packages": 30, "advisories": 130, "days": 50}),
    ]
    results = []
    http = sim2.Http(base_url)
    try:
        for seed, kwargs in specs:
            q = sim2.make_quarter(seed, **kwargs)
            ref_loss = _reference_stage2_loss(q)
            played = sim2.World(q, http, stage=2)
            played.play()
            sim2.audit(played)
            svc_loss = played.result.loss
            imp = 100.0 * (ref_loss - svc_loss) / ref_loss if ref_loss > 0 else 0.0
            results.append((seed, svc_loss, ref_loss, imp, http.slowest))
            if expect_better:
                assert svc_loss <= ref_loss, (
                    f"Seed {seed}: Stage 2 loss {svc_loss} exceeded Stage 2 baseline {ref_loss}"
                )
        if expect_better:
            assert any(svc < ref for _, svc, ref, _, _ in results), (
                f"Stage 2 planner did not improve over starting policy on any quarter: {results}"
            )
    finally:
        http.close()

    print("\n[EXAMINER STAGE-2 PLANNER LOSS SUMMARY]")
    for seed, svc_loss, ref_loss, imp, slowest in results:
        print(f"  seed={seed}: service_loss={svc_loss:,} vs ref_loss={ref_loss:,} ({imp:+.2f}%), slowest={slowest:.3f}s")


# ---------------------------------------------------------------------------
# 9. Max Data Volume Stress (4 Ecosystems + Yanks + Freezes + Shared Slots)
# ---------------------------------------------------------------------------

def test_stage2_max_data_volume_latency_and_scale(base_url, api):
    """Spec §2 maximum volume across all 4 ecosystems (20 teams, 300 deployments x 30 packages,
    100 packages, 3,000 releases, 600 advisories, yanks, freezes, 180 days, slots=1000).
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
    slowest = {"release": 0.0, "advisory": 0.0, "scan": 0.0, "yank": 0.0, "freeze": 0.0,
               "plan": 0.0, "exposures": 0.0, "summary": 0.0}

    def ver_for(eco: str, idx: int) -> str:
        if eco == "plain":
            return f"1.{idx}.0"
        if eco == "wren":
            return f"1.{idx}.0-rc.1" if idx % 3 == 0 else f"1.{idx}.0"
        if eco == "heron":
            return f"1.{idx}"
        return f"1.{idx}-1"

    # 100 packages (25 per ecosystem) * 30 releases = 3,000 releases
    for p_idx in range(100):
        eco = ecos[p_idx % 4]
        pkg = f"pkg-{p_idx:03d}"
        for v_idx in range(30):
            ts = time.monotonic()
            assert_status(post_k(feed, "/releases", {
                "ecosystem": eco, "package": pkg, "version": ver_for(eco, v_idx), "day": 0,
            }), 201)
            slowest["release"] = max(slowest["release"], time.monotonic() - ts)

    # Yank 1 release per package (v_idx=25)
    for p_idx in range(100):
        eco = ecos[p_idx % 4]
        ts = time.monotonic()
        assert_status(post_k(feed, "/yanks", {
            "ecosystem": eco, "package": f"pkg-{p_idx:03d}", "version": ver_for(eco, 25), "day": 0,
        }), 200)
        slowest["yank"] = max(slowest["yank"], time.monotonic() - ts)

    # 600 advisories (6 per package, fixed at v_idx=25 which is yanked -> must upgrade to 26+!)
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

    # 300 deployments * 30 packages each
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

    # Freeze 20 deployments on day 90
    for d_idx in range(20):
        ts = time.monotonic()
        assert_status(post_k(ops, "/freezes", {
            "deployment_id": f"d{d_idx:03d}", "from": 90, "until": 92, "day": 0,
        }), 201)
        slowest["freeze"] = max(slowest["freeze"], time.monotonic() - ts)

    # Plans spanning 180 days (days 0, 90, 179) with slots=1000
    for day in (0, 90, 179):
        ts = time.monotonic()
        p = assert_status(post_k(ops, "/plans", {"day": day, "slots": 1000}), 201).json()["plan"]
        slowest["plan"] = max(slowest["plan"], time.monotonic() - ts)
        if day == 90:
            assert all(u["deployment_id"] not in {f"d{i:03d}" for i in range(20)} for u in p["upgrades"])
        assert all(u["version"] != ver_for(u["ecosystem"], 25) for u in p["upgrades"])

        ts = time.monotonic()
        s = assert_status(ops.get("/summary"), 200).json()
        slowest["summary"] = max(slowest["summary"], time.monotonic() - ts)
        assert s["day"] == day and s["open_exposures"] == 300 * 30 * 6

    ts = time.monotonic()
    page = assert_status(ops.get("/exposures", params={"limit": 500, "ecosystem": "heron"}), 200).json()
    slowest["exposures"] = max(slowest["exposures"], time.monotonic() - ts)
    assert len(page["exposures"]) == 500 and page["has_more"] is True

    with httpx.Client(base_url=base_url, timeout=RESET_TIMEOUT) as c:
        ts = time.monotonic()
        exported = assert_status(c.get("/_test/export"), 200).json()
        export_s = time.monotonic() - ts
        ts = time.monotonic()
        assert_status(c.post("/_test/import", json=exported), 204)
        import_s = time.monotonic() - ts
        assert export_s < RESET_TIMEOUT and import_s < RESET_TIMEOUT

    print("\n[EXAMINER STAGE-2 MAX-VOLUME LATENCY]")
    print(f"  reset={reset_s:.3f}s export={export_s:.3f}s import={import_s:.3f}s slowest={slowest}")
    for op, dur in slowest.items():
        assert dur < REQUEST_TIMEOUT, f"Stage 2 max-volume {op} took {dur:.3f}s >= 1.0s (§2)"
