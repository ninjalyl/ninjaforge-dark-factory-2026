"""Self-check for stage-2/dashboard.html at desktop (1280x800) and mobile (360x800)."""
from __future__ import annotations

import http.server
import json
import pathlib
import threading
import urllib.parse

from playwright.sync_api import sync_playwright

DASHBOARD_PATH = pathlib.Path(__file__).resolve().parents[1] / "dashboard.html"


def make_handler(state: dict):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            pass

        def _send(self, code: int, body: bytes, ctype: str = "application/json"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/dashboard":
                self._send(200, DASHBOARD_PATH.read_bytes(), "text/html; charset=utf-8")
                return
            auth = self.headers.get("Authorization", "")
            if auth == "Bearer team-tok":
                self._send(403, json.dumps({"error": {"code": "forbidden", "message": "ops required"}}).encode())
                return
            if auth != f"Bearer {state['ops_token']}":
                self._send(401, json.dumps({"error": {"code": "unauthenticated", "message": "bad token"}}).encode())
                return
            if parsed.path == "/summary":
                self._send(200, json.dumps(state["summary"]).encode())
                return
            if parsed.path == "/exposures":
                qs = urllib.parse.parse_qs(parsed.query)
                eco = qs.get("ecosystem", [None])[0]
                limit = int(qs.get("limit", ["100"])[0])
                rows = [e for e in state["exposures"] if eco is None or e["ecosystem"] == eco]
                has_more = len(rows) > limit
                self._send(200, json.dumps({"exposures": rows[:limit], "has_more": has_more}).encode())
                return
            self._send(404, b'{"error":{"code":"not_found","message":"nope"}}')

    return Handler


def check_no_overflow(page, label: str) -> None:
    sw, cw = page.evaluate("[document.documentElement.scrollWidth, document.documentElement.clientWidth]")
    assert sw <= cw, f"{label}: horizontal overflow! scrollWidth={sw} > clientWidth={cw}"


def main() -> None:
    state = {
        "ops_token": "ops-secret-123",
        "summary": {"day": 14, "open_exposures": 62, "overdue": 3, "exploited_open": 2, "risk": 184500},
        "exposures": [
            {"deployment_id": "d001", "advisory_id": "ADV-0001", "ecosystem": "heron", "package": "libz",
             "version": "1!2.0.0rc1", "opened_day": 1, "fix_by": 8, "exploited": True, "overdue": True},
            {"deployment_id": "d001", "advisory_id": "ADV-0002", "ecosystem": "wren", "package": "libq",
             "version": "1.4.0-rc.2+exp.7", "opened_day": 2, "fix_by": 9, "exploited": False, "overdue": True},
            {"deployment_id": "d002", "advisory_id": "ADV-0003", "ecosystem": "plain", "package": "lib-very-long-package-name-for-mobile-wrap-check",
             "version": "12.345.6789", "opened_day": 10, "fix_by": 40, "exploited": False, "overdue": False},
        ] + [
            {"deployment_id": f"d{i:03}", "advisory_id": f"ADV-{i:04}", "ecosystem": "wren", "package": "libw",
             "version": "1.0.0", "opened_day": 10, "fix_by": 40, "exploited": False, "overdue": False}
            for i in range(10, 70)
        ],
    }

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"

    try:
        with sync_playwright() as p:
            chrome = pathlib.Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
            browser = p.chromium.launch(executable_path=str(chrome)) if chrome.exists() else p.chromium.launch()
            for vp_name, vp in [("desktop", {"width": 1280, "height": 800}), ("mobile360", {"width": 360, "height": 800})]:
                ctx = browser.new_context(viewport=vp)
                page = ctx.new_page()
                external_reqs = []
                page_errors = []
                page.on("request", lambda req: external_reqs.append(req.url) if not req.url.startswith(base) else None)
                page.on("pageerror", lambda err: page_errors.append(str(err)))

                page.goto(f"{base}/dashboard")
                # 1. Initial state
                for tid in ("summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk", "dashboard-error"):
                    assert not page.locator(f'[data-testid="{tid}"]').is_visible(), f"{vp_name}: {tid} visible initially"
                assert page.locator('[data-testid^="exposure-"]').count() == 0
                check_no_overflow(page, f"{vp_name}/initial")

                # 2. Bad token (401)
                page.fill('[data-testid="dashboard-token"]', "wrong")
                page.click('[data-testid="dashboard-open"]')
                page.locator('[data-testid="dashboard-error"]:visible').wait_for()
                assert page.locator('[data-testid="dashboard-error"]').inner_text().strip() != ""
                assert not page.locator('[data-testid="summary-day"]').is_visible()
                assert page.locator('[data-testid^="exposure-"]').count() == 0
                check_no_overflow(page, f"{vp_name}/401")

                # 3. Team token (403)
                page.fill('[data-testid="dashboard-token"]', "team-tok")
                page.click('[data-testid="dashboard-open"]')
                page.locator('[data-testid="dashboard-error"]:visible').wait_for()
                assert not page.locator('[data-testid="summary-day"]').is_visible()
                check_no_overflow(page, f"{vp_name}/403")

                # 4. Valid ops token
                page.fill('[data-testid="dashboard-token"]', "ops-secret-123")
                page.click('[data-testid="dashboard-open"]')
                page.locator('[data-testid="summary-day"]:visible').wait_for()
                assert not page.locator('[data-testid="dashboard-error"]').is_visible()

                # Summary exact decimal strings
                for k, tid in [
                    ("day", "summary-day"),
                    ("open_exposures", "summary-open-exposures"),
                    ("overdue", "summary-overdue"),
                    ("exploited_open", "summary-exploited-open"),
                    ("risk", "summary-risk"),
                ]:
                    assert page.locator(f'[data-testid="{tid}"]').inner_text().strip() == str(state["summary"][k])

                # Ecosystem select options
                opts = page.locator('[data-testid="exposures-ecosystem"] option').evaluate_all("els => els.map(e => e.value)")
                assert opts == ["", "plain", "wren", "heron", "crane"], opts

                # First 50 exposures only, direct children of exposures
                assert page.locator('[data-testid="exposures"] > *').count() == 50

                # Row 1: exploited + overdue -> "exploited"
                r1 = "exposure-d001/ADV-0001"
                assert page.locator(f'[data-testid="{r1}-package"]').inner_text().strip() == "heron libz"
                assert page.locator(f'[data-testid="{r1}-version"]').inner_text().strip() == "1!2.0.0rc1"
                assert page.locator(f'[data-testid="{r1}-due"]').inner_text().strip() == "8"
                assert page.locator(f'[data-testid="{r1}-state"]').inner_text().strip() == "exploited"

                # Row 2: overdue only -> "overdue"
                r2 = "exposure-d001/ADV-0002"
                assert page.locator(f'[data-testid="{r2}-state"]').inner_text().strip() == "overdue"

                # Row 3: open -> "open"
                r3 = "exposure-d002/ADV-0003"
                assert page.locator(f'[data-testid="{r3}-state"]').inner_text().strip() == "open"
                check_no_overflow(page, f"{vp_name}/loaded")

                # 5. Filter by heron -> 1 row
                page.select_option('[data-testid="exposures-ecosystem"]', "heron")
                page.wait_for_function("() => document.querySelectorAll('[data-testid=\"exposures\"] > *').length === 1")
                assert page.locator(f'[data-testid="{r1}"]').is_visible()

                # 6. Refresh keeps token and heron filter, picks up new summary day
                state["summary"]["day"] = 15
                page.click('[data-testid="dashboard-refresh"]')
                page.wait_for_function("() => document.querySelector('[data-testid=\"summary-day\"]').textContent.trim() === '15'")
                assert page.locator('[data-testid="exposures-ecosystem"]').input_value() == "heron"
                assert page.locator('[data-testid="exposures"] > *').count() == 1
                state["summary"]["day"] = 14

                # 7. Filter by crane -> 0 rows (empty container!)
                page.select_option('[data-testid="exposures-ecosystem"]', "crane")
                page.wait_for_function("() => document.querySelectorAll('[data-testid=\"exposures\"] > *').length === 0")
                check_no_overflow(page, f"{vp_name}/empty-filter")

                # 8. Switch back to bad token -> error shown, fleet hidden
                page.fill('[data-testid="dashboard-token"]', "expired")
                page.click('[data-testid="dashboard-open"]')
                page.locator('[data-testid="dashboard-error"]:visible').wait_for()
                assert not page.locator('[data-testid="summary-day"]').is_visible()
                assert page.locator('[data-testid="exposures"] > *').count() == 0

                assert external_reqs == [], f"External requests detected: {external_reqs}"
                assert page_errors == [], f"JS errors detected: {page_errors}"
                ctx.close()
                print(f"PASS {vp_name} (0 overflow, 0 external reqs, 0 JS errors)")
            browser.close()
    finally:
        server.shutdown()


if __name__ == "__main__":
    main()
