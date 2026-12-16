from __future__ import annotations

import pytest

from backend.tracking_audit.detectors import (
    build_tracking_audit_init_script,
    collect_hook_events,
)

from .conftest import ensure_chromium_available


@pytest.mark.asyncio
async def test_fingerprinting_hooks_capture_browser_api_usage() -> None:
    await ensure_chromium_available()

    from playwright.async_api import async_playwright

    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch(headless=True)
        context = await browser.new_context()
        page = await context.new_page()
        await page.add_init_script(build_tracking_audit_init_script())
        await page.goto("data:text/html,<html><body></body></html>")

        capabilities = await page.evaluate(
            """() => {
              const canvas = document.createElement("canvas");
              canvas.width = 4;
              canvas.height = 4;
              const context2d = canvas.getContext("2d");
              context2d.fillRect(0, 0, 1, 1);
              canvas.toDataURL();
              context2d.getImageData(0, 0, 1, 1);

              const webgl = canvas.getContext("webgl");
              if (webgl) {
                webgl.getParameter(webgl.VERSION);
              }

              const AudioConstructor = window.AudioContext || window.webkitAudioContext;
              let audio = false;
              if (AudioConstructor) {
                const audioContext = new AudioConstructor();
                audio = true;
                if (audioContext.close) {
                  audioContext.close();
                }
              }

              return { webgl: Boolean(webgl), audio };
            }"""
        )

        hook_events = await collect_hook_events(page)
        await context.close()
        await browser.close()

    apis = {event.api for event in hook_events.fingerprinting}
    assert "canvas.toDataURL" in apis
    assert "canvas.getImageData" in apis
    if capabilities["webgl"]:
        assert "webgl.getParameter" in apis
    if capabilities["audio"]:
        assert any(api.startswith("audio.") for api in apis)
