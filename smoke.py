"""Optional browser test. Start the local docs server first."""
import shutil
from playwright.sync_api import sync_playwright

with sync_playwright() as api:
    browser = api.chromium.launch(executable_path=shutil.which("chromium"))
    for width in (360, 1280):
        page = browser.new_page(viewport={"width": width, "height": 850})
        page.goto("http://127.0.0.1:8000/")
        page.wait_for_selector("#proof:not(:empty)")
        for index, name in [(0, "X25519"), (1, "X25519MLKEM768"), (0, "X25519")]:
            page.locator("button").nth(index).click()
            assert page.locator("#first").inner_text() == "X25519MLKEM768"
            assert page.locator("#second").inner_text() == name
            assert page.locator("tbody .active").first.inner_text() == ("1216" if index else "32")
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        print(width, "px: both cases and return passed")
        page.close()
    browser.close()
