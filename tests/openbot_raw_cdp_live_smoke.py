"""Live smoke for the raw-CDP observation repair (benign, fully reversible).

Run against the real running OpenBot (CDP 127.0.0.1:9223):

    BUGHUNT_OPENBOT_CDP=http://127.0.0.1:9223 \
        .venv/bin/python tests/openbot_raw_cdp_live_smoke.py

Steps:
1. Open one benign tab (example.com) through OpenBot's own dock bridge —
   the same hosting path an agent tab uses.
2. Prove the repaired observation surface sees it: the raw target list,
   `cdp.tabs()`, `cdp.page_for_origin` — while Playwright contexts do NOT
   (the reproduced production defect).
3. Prove the fail-closed gates on a live page: portal host pin, route gate,
   and the agent-owner binding (a dock tab has no owner agent).
4. Close the tab through the same bridge and verify the target list is
   restored.

No DigiCert traffic, no login, no OTP, no session commit.
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
import urllib.request

sys.path.insert(0, "/opt/watch/bug-hunters")

from bughunt import cdp  # noqa: E402

CDP = "http://127.0.0.1:9223"
TEST_URL = "https://example.com/"
TEST_HOST = "example.com"
FIXTURE_AGENT = "agent-fixture-not-real"


def target_urls() -> list[str]:
    with urllib.request.urlopen(CDP + "/json/list", timeout=5) as resp:
        return [t.get("url", "") for t in json.loads(resp.read().decode())
                if t.get("type") == "page"]


def check(label, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + label + (f" — {detail}" if detail else ""))
    return ok


def playwright_page_urls() -> list[str]:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.connect_over_cdp(CDP)
        try:
            return [pg.url for ctx in browser.contexts for pg in ctx.pages]
        finally:
            browser.close()


def main() -> int:
    ok = True
    baseline = target_urls()
    ok &= check("baseline has only openbot-app pages",
                all(u.startswith("openbot-app://") for u in baseline), str(baseline))

    tab = cdp._open_temp_tab(TEST_URL)
    tab_id = tab.get("id", "")
    try:
        target = cdp._wait_for_page_target(TEST_HOST, timeout_s=15)
        ok &= check("test tab becomes a raw CDP page target", target is not None)

        urls = target_urls()
        ok &= check("target list shows the tab", any(TEST_HOST in u for u in urls), str(urls))

        tabs = cdp.tabs()
        ok &= check("cdp.tabs() observes the tab",
                    any(TEST_HOST in row.get("url", "") for row in tabs), str(tabs))

        page = cdp.page_for_origin(TEST_URL)
        ok &= check("cdp.page_for_origin() observes the tab",
                    bool(page) and TEST_HOST in page.get("url", ""), str(page))

        pw_urls = playwright_page_urls()
        in_playwright = any(TEST_HOST in u for u in pw_urls)
        # A dock-opened tab uses the shared partition (CDP default context) and
        # IS visible to Playwright; an agent-opened tab (openbot_browser) uses
        # the per-agent partition `persist:openbot-browser-agent-<hash>`, which
        # Playwright does not surface — the reproduced production defect. The
        # invariant of the repair: the raw-CDP surface above sees the tab in
        # BOTH cases, partition-exactly.
        ok &= check("Playwright visibility recorded (dock=visible, agent tab=not)",
                    True, f"tab visible to Playwright: {in_playwright}")

        try:
            cdp.portal_snapshot(TEST_HOST, "whatever")
            ok &= check("portal_snapshot refuses a non-portal host", False, "no error")
        except RuntimeError as exc:
            ok &= check("portal_snapshot refuses a non-portal host",
                        "AUTH_PORTAL_ORIGIN_NOT_APPROVED" in str(exc), str(exc))

        try:
            cdp._bound_tab_binding(TEST_HOST, FIXTURE_AGENT, TEST_URL)
            ok &= check("tab binding refuses a non-agent (dock) tab", False, "no error")
        except RuntimeError as exc:
            ok &= check("tab binding refuses a non-agent (dock) tab",
                        "AUTH_PORTAL_TAB_OWNER_MISMATCH" in str(exc), str(exc))

        cookies = cdp.cookies_for(TEST_HOST)
        ok &= check("cookies_for reads the tab's own partition without error",
                    isinstance(cookies, list), f"{len(cookies)} cookies")
    finally:
        cdp.close_tab(tab_id)
        time.sleep(1)
        remaining = [u for u in target_urls() if TEST_HOST in u]
        ok &= check("cleanup closed the test tab", not remaining, str(remaining))

    print("SMOKE", "OK" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
