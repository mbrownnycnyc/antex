"""Screenshot every console view of a running ANTEX (or ARTREKHA) console with the installed Chrome.

Usage: .venv\\Scripts\\python.exe tools\\shoot_console.py <base_url> <out_dir> [user] [password]
Logs in through the console's own form, then visits each hash route. Reports console errors.
"""
import sys
from pathlib import Path
from playwright.sync_api import sync_playwright

base, out = sys.argv[1], Path(sys.argv[2])
user = sys.argv[3] if len(sys.argv) > 3 else "lee"
password = sys.argv[4] if len(sys.argv) > 4 else "lab-lee-pass-001"
views = ["overview", "clients", "narrative", "canaries", "decoys", "signatures", "respond", "learn", "engage", "events", "policy", "admin"]
out.mkdir(parents=True, exist_ok=True)
errors = []
with sync_playwright() as pw:
    browser = pw.chromium.launch(channel="chrome", headless=True)
    page = browser.new_page(viewport={"width": 1480, "height": 960})
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(base + "/")
    page.screenshot(path=str(out / "00-login.png"))
    page.fill("input[autocomplete=username]", user)
    page.fill("input[type=password]", password)
    page.click("button[type=submit]")
    page.wait_for_selector(".side-nav")
    for i, v in enumerate(views, 1):
        page.goto(f"{base}/#{v}")
        page.wait_for_timeout(900)
        page.screenshot(path=str(out / f"{i:02d}-{v}.png"), full_page=True)
    page.goto(f"{base}/#clients")
    page.wait_for_timeout(800)
    rows = page.locator("tr.clickable")
    if rows.count():
        rows.first.click()
        page.wait_for_timeout(900)
        page.screenshot(path=str(out / "13-client-drawer.png"))
    page.set_viewport_size({"width": 390, "height": 844})
    page.goto(f"{base}/#overview")
    page.wait_for_timeout(900)
    page.screenshot(path=str(out / "14-mobile-overview.png"), full_page=True)
    width = page.evaluate("document.documentElement.scrollWidth")
    browser.close()
print("console errors:", errors or "none")
print("mobile scrollWidth:", width)
