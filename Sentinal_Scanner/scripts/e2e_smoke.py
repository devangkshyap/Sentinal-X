"""End-to-end Playwright smoke verification for Sentinal X web UI."""

import os
import sys
from pathlib import Path
from playwright.sync_api import sync_playwright

BACKEND = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

from scanner.utils.omen import get_omen_engine  # noqa: E402

BASE_URL = os.environ.get("SENTINAL_UI_URL", "http://127.0.0.1:8443").rstrip("/")

ROUTES = [
    "/dashboard",
    "/attack-surface",
    "/threat-map",
    "/attack-paths",
    "/scan-orbit",
    "/workflows",
    "/scans",
    "/nuclei-scanner",
    "/findings",
    "/ai-security-analyst",
    "/compliance",
    "/reports",
    "/settings",
]


def main() -> int:
    console_errors: list[str] = []
    http_errors: list[str] = []

    with sync_playwright() as p:
        browser = get_omen_engine(p).launch(headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
        page.on("response", lambda res: http_errors.append(f"{res.status} {res.url}") if res.status >= 400 else None)

        page.goto(f"{BASE_URL}/dashboard", wait_until="networkidle")
        page.wait_for_selector(".dashboard-stat-card", timeout=15000)

        for route in ROUTES:
            page.goto(f"{BASE_URL}{route}", wait_until="networkidle")

        # Verify Global Search shortcut & dropdown
        page.keyboard.press("Control+k")
        search = page.locator("input[aria-label='Global search']")
        search.fill("Compliance")
        assert page.locator(".global-search-results").is_visible(), "Global search results did not open"

        # Verify Scans Diff UI
        page.goto(f"{BASE_URL}/scans", wait_until="networkidle")
        assert page.locator("text=SCAN COMPARISON (DIFF)").is_visible(), "Scan comparison section missing"

        # Verify Reports layout & Executive PDF button
        page.goto(f"{BASE_URL}/reports", wait_until="networkidle")
        assert page.locator(".report-export-actions button", has_text="Exec PDF").first.is_visible()

        browser.close()

    if console_errors or http_errors:
        print("E2E smoke failed:")
        print("console_errors:", console_errors)
        print("http_errors:", http_errors)
        return 1

    print(f"E2E smoke passed across {len(ROUTES)} routes with 0 console/HTTP errors.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
