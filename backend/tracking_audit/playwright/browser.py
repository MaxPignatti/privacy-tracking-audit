from __future__ import annotations

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from backend.tracking_audit.models import ScanConfig

# Required for Chromium in Docker / Render (small /dev/shm, no sandbox).
CONTAINER_CHROMIUM_ARGS = (
    "--no-sandbox",
    "--disable-setuid-sandbox",
    "--disable-dev-shm-usage",
    "--disable-gpu",
)


def running_in_container() -> bool:
    if os.environ.get("PLAYWRIGHT_DOCKER", "").lower() in ("1", "true", "yes"):
        return True
    if os.environ.get("RENDER"):
        return True
    return Path("/.dockerenv").exists()


def chromium_launch_args(config: ScanConfig) -> list[str]:
    if config.chromium_args is not None:
        return list(config.chromium_args)
    if running_in_container():
        return list(CONTAINER_CHROMIUM_ARGS)
    return []


@asynccontextmanager
async def chromium_context(config: ScanConfig) -> AsyncIterator[Any]:
    try:
        from playwright.async_api import Error as PlaywrightError
        from playwright.async_api import async_playwright
    except ImportError as exc:  # pragma: no cover - exercised only without dependency.
        raise RuntimeError(
            "Playwright is not installed. Install dependencies with "
            "`pip install -r backend/requirements.txt`."
        ) from exc

    playwright = await async_playwright().start()
    browser = None
    context = None
    launch_args = chromium_launch_args(config)
    try:
        try:
            browser = await playwright.chromium.launch(
                headless=config.headless,
                args=launch_args or None,
            )
        except PlaywrightError as exc:
            message = str(exc)
            if "Executable doesn't exist" in message or "playwright install" in message:
                raise RuntimeError(
                    "Playwright Chromium is not installed. Run "
                    "`python -m playwright install chromium`."
                ) from exc
            raise

        context_kwargs: dict[str, Any] = {"viewport": config.viewport}
        if config.user_agent:
            context_kwargs["user_agent"] = config.user_agent
        context = await browser.new_context(**context_kwargs)
        yield context
    finally:
        if context is not None:
            await context.close()
        if browser is not None:
            await browser.close()
        await playwright.stop()
