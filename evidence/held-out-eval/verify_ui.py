#!/usr/bin/env python3
"""Offline Playwright UI verification + high-DPI screenshot capture for Exposure Stage 2 & Stage 4.

Runs inside df-harness-runner:latest (started by `run_eval.py ui`) against one stage container on an
internal-only Docker network. Post-run operator check; not part of the band's run or the graded suite.
"""
from __future__ import annotations

import argparse
import importlib
import json
import pathlib
import sys
import time
import urllib.parse
import httpx
from playwright.sync_api import sync_playwright

sys.path.insert(0, "/eval/test")


def wait_health(base_url: str, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if httpx.get(f"{base_url}/health", timeout=1.0).status_code == 200:
                return
        except Exception:
            pass
        time.sleep(0.2)
    raise RuntimeError(f"health timeout for {base_url}")


def seed_mid_quarter(base_url: str, stage: int, seed: int, stop_day: int, profile: str | None = None) -> str:
    sim = importlib.import_module(f"world_{stage}")
    kw = {"deployments": 120, "teams": 6, "packages": 45, "advisories": 280, "days": 60}
    if stage == 4 and profile:
        kw["profile"] = profile
    q = sim.make_quarter(seed, **kw)
    svc = sim.Http(base_url, limit=5.0)
    played = sim.World(q, svc, stage)
    for _ in range(stop_day):
        played.step()
    ops_token = q["reset"]["ops_token"]
    svc.close()
    return ops_token


def run_ui_checks(base_url: str, stage: int, ops_token: str, desktop_png: str, mobile_png: str | None) -> dict:
    parsed_origin = urllib.parse.urlparse(base_url)
    expected_host = parsed_origin.netloc
    api = httpx.Client(base_url=base_url, headers={"Authorization": f"Bearer {ops_token}"}, timeout=5.0)
    summary = api.get("/summary").json()
    top50 = api.get("/exposures", params={"state": "open", "limit": 50}).json()["exposures"]
    wren50 = api.get("/exposures", params={"state": "open", "ecosystem": "wren", "limit": 50}).json()["exposures"]
    api.close()

    checks: dict[str, object] = {
        "stage": stage,
        "summary": summary,
        "top50_count": len(top50),
        "wren50_count": len(wren50),
    }

    outbound_requests: list[str] = []
    same_origin_requests: int = 0
    page_errors: list[str] = []
    console_errors_main: list[str] = []
    console_errors_bad_token: list[str] = []
    in_bad_token_phase = False

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=2)
        page = context.new_page()

        def on_request(req):
            nonlocal same_origin_requests
            u = urllib.parse.urlparse(req.url)
            if u.scheme in ("http", "https"):
                if u.netloc == expected_host:
                    same_origin_requests += 1
                else:
                    outbound_requests.append(req.url)

        def on_console(msg):
            if msg.type == "error":
                if in_bad_token_phase:
                    console_errors_bad_token.append(msg.text)
                else:
                    console_errors_main.append(msg.text)

        page.on("request", on_request)
        page.on("pageerror", lambda err: page_errors.append(str(err)))
        page.on("console", on_console)

        # 1. Unauthenticated initial state
        page.goto(f"{base_url}/dashboard", wait_until="networkidle")
        vis_summary_unauth = page.locator('[data-testid^="summary-"]:visible').count()
        vis_exp_unauth = page.locator('[data-testid^="exposure-"]:visible').count()
        checks["unauth_no_data"] = (vis_summary_unauth == 0 and vis_exp_unauth == 0)

        # 2. Wrong token -> shows dashboard-error, no data leaked
        in_bad_token_phase = True
        page.fill('[data-testid="dashboard-token"]', "invalid-wrong-token-000")
        page.click('[data-testid="dashboard-open"]')
        page.locator('[data-testid="dashboard-error"]:visible').wait_for(timeout=10000)
        vis_summary_bad = page.locator('[data-testid^="summary-"]:visible').count()
        vis_exp_bad = page.locator('[data-testid^="exposure-"]:visible').count()
        checks["bad_token_error_no_leak"] = (
            page.locator('[data-testid="dashboard-error"]').is_visible()
            and vis_summary_bad == 0
            and vis_exp_bad == 0
        )
        in_bad_token_phase = False

        # 3. Valid ops token -> exact summary + exact top-50 rows + error hidden
        page.fill('[data-testid="dashboard-token"]', ops_token)
        page.click('[data-testid="dashboard-open"]')
        page.locator('[data-testid="summary-day"]:visible').wait_for(timeout=10000)
        page.wait_for_timeout(300)
        err_hidden = not page.locator('[data-testid="dashboard-error"]').is_visible()
        checks["error_hidden_after_login"] = err_hidden

        summary_matches = True
        for name in ("day", "open_exposures", "overdue", "exploited_open", "risk"):
            tid = f"summary-{name.replace('_', '-')}"
            got = page.locator(f'[data-testid="{tid}"]').inner_text().strip()
            if got != str(summary[name]):
                summary_matches = False
                checks[f"mismatch_{tid}"] = {"got": got, "want": str(summary[name])}
        checks["summary_5_of_5_exact"] = summary_matches

        # Top-50 order & field contracts
        rows_ok = True
        rendered_rows = page.locator('[data-testid^="exposure-"][data-testid$="-package"]')
        checks["rendered_row_count"] = rendered_rows.count()
        if rendered_rows.count() != len(top50):
            rows_ok = False
        else:
            for idx, exp in enumerate(top50):
                key = f"exposure-{exp['deployment_id']}/{exp['advisory_id']}"
                got_pkg = page.locator(f'[data-testid="{key}-package"]').inner_text().strip()
                got_ver = page.locator(f'[data-testid="{key}-version"]').inner_text().strip()
                got_due = page.locator(f'[data-testid="{key}-due"]').inner_text().strip()
                got_state = page.locator(f'[data-testid="{key}-state"]').inner_text().strip()
                want_pkg = f"{exp['ecosystem']} {exp['package']}"
                want_state = "exploited" if exp.get("exploited") else ("overdue" if exp.get("overdue") else "open")
                if (got_pkg != want_pkg or got_ver != str(exp["version"])
                        or got_due != str(exp["fix_by"]) or got_state != want_state):
                    rows_ok = False
                    checks["first_row_mismatch"] = {
                        "idx": idx, "key": key,
                        "got": [got_pkg, got_ver, got_due, got_state],
                        "want": [want_pkg, str(exp["version"]), str(exp["fix_by"]), want_state],
                    }
                    break
        checks["top50_rows_exact"] = rows_ok

        # Desktop 1440x900 overflow check + full clean screenshot
        desk_dims = page.evaluate("() => ({scrollW: document.documentElement.scrollWidth, clientW: document.documentElement.clientWidth})")
        checks["desktop_dims"] = desk_dims
        checks["desktop_zero_overflow"] = desk_dims["scrollW"] <= desk_dims["clientW"]
        page.screenshot(path=desktop_png, full_page=False)

        # 4. Ecosystem dropdown options + filter + refresh persistence
        sel = page.locator('[data-testid="exposures-ecosystem"]')
        opts = sel.locator("option").evaluate_all("els => els.map(e => e.value)")
        checks["ecosystem_options"] = opts
        checks["ecosystem_all_5_present"] = set(["", "plain", "wren", "heron", "crane"]).issubset(set(opts))

        sel.select_option("wren")
        page.wait_for_timeout(400)
        wren_count_before = page.locator('[data-testid^="exposure-"][data-testid$="-package"]').count()
        page.click('[data-testid="dashboard-refresh"]')
        page.wait_for_timeout(400)
        sel_val_after = sel.input_value()
        wren_count_after = page.locator('[data-testid^="exposure-"][data-testid$="-package"]').count()
        checks["filter_refresh_persisted"] = (
            sel_val_after == "wren"
            and wren_count_before == len(wren50)
            and wren_count_after == len(wren50)
        )

        # Reset filter to "" for clean mobile viewport check & screenshot
        sel.select_option("")
        page.wait_for_timeout(400)

        # 5. Mobile 390x844 viewport overflow check + screenshot
        page.set_viewport_size({"width": 390, "height": 844})
        page.wait_for_timeout(300)
        mob_dims = page.evaluate("() => ({scrollW: document.documentElement.scrollWidth, clientW: document.documentElement.clientWidth})")
        checks["mobile_dims"] = mob_dims
        checks["mobile_zero_overflow"] = mob_dims["scrollW"] <= mob_dims["clientW"]
        if mobile_png:
            page.screenshot(path=mobile_png, full_page=False)

        browser.close()

    checks["outbound_requests"] = outbound_requests
    checks["zero_outbound_requests"] = len(outbound_requests) == 0
    checks["same_origin_requests"] = same_origin_requests
    checks["console_errors_main"] = console_errors_main
    checks["console_errors_bad_token_expected_401"] = console_errors_bad_token
    checks["page_errors"] = page_errors
    checks["zero_main_errors"] = (len(console_errors_main) == 0 and len(page_errors) == 0)

    bool_keys = [
        "unauth_no_data",
        "bad_token_error_no_leak",
        "error_hidden_after_login",
        "summary_5_of_5_exact",
        "top50_rows_exact",
        "ecosystem_all_5_present",
        "filter_refresh_persisted",
        "desktop_zero_overflow",
        "mobile_zero_overflow",
        "zero_outbound_requests",
        "zero_main_errors",
    ]
    checks["passed_count"] = sum(1 for k in bool_keys if checks.get(k) is True)
    checks["total_checks"] = len(bool_keys)
    checks["all_passed"] = checks["passed_count"] == checks["total_checks"]
    return checks


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", type=int, required=True)
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--stop-day", type=int, required=True)
    ap.add_argument("--profile", default=None)
    ap.add_argument("--desktop-png", required=True)
    ap.add_argument("--mobile-png", default=None)
    ap.add_argument("--out-json", required=True)
    args = ap.parse_args()

    wait_health(args.base_url)
    ops_token = seed_mid_quarter(args.base_url, args.stage, args.seed, args.stop_day, args.profile)
    res = run_ui_checks(args.base_url, args.stage, ops_token, args.desktop_png, args.mobile_png)
    pathlib.Path(args.out_json).write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: res[k] for k in ("stage", "passed_count", "total_checks", "all_passed", "summary", "desktop_dims", "mobile_dims", "outbound_requests", "console_errors_main", "page_errors")}, indent=2))
    if not res["all_passed"]:
        print("FAILED CHECKS:", {k: v for k, v in res.items() if v is False})


if __name__ == "__main__":
    main()
