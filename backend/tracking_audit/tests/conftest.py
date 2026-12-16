from __future__ import annotations

import pytest


async def ensure_chromium_available() -> None:
    playwright_api = pytest.importorskip("playwright.async_api")
    try:
        async with playwright_api.async_playwright() as playwright:
            browser = await playwright.chromium.launch(headless=True)
            await browser.close()
    except Exception as exc:
        pytest.skip(f"Playwright Chromium is not available: {exc}")
