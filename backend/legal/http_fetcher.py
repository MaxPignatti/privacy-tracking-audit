"""HTTP fetch layer for legal discovery."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

import requests

from legal.url_candidates import is_ipv6_literal_url, normalize_http_url

# Optional CLI / RequestsFetcher default when sites reject ``LegalFetcher/1.0`` (many CDNs allow a common browser UA).
BROWSER_LIKE_USER_AGENT: str = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0.0.0 Safari/537.36"
)

# Default Accept-Language header so sites always serve English content.
DEFAULT_ACCEPT_LANGUAGE: str = "en, en-US;q=0.9"


@dataclass(frozen=True)
class FetchResponse:
    url: str
    status_code: int
    content: bytes
    final_url: str | None = None
    error: str | None = None
    content_type: str | None = None


@runtime_checkable
class Fetcher(Protocol):
    def get(self, url: str) -> FetchResponse:
        ...


class RequestsFetcher:
    """Requests-based fetcher with retry and redirect limits."""

    def __init__(
        self,
        *,
        timeout_seconds: float = 15.0,
        max_redirects: int = 5,
        max_retries: int = 2,
        retry_backoff_seconds: float = 0.5,
        user_agent: str = "LegalFetcher/1.0",
        accept_language: str = DEFAULT_ACCEPT_LANGUAGE,
    ) -> None:
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self.retry_backoff_seconds = retry_backoff_seconds
        self.accept_language = accept_language
        self._session = requests.Session()
        self._session.max_redirects = max_redirects
        self._session.headers.update({"User-Agent": user_agent, "Accept-Language": accept_language})

    @property
    def user_agent(self) -> str:
        return (self._session.headers.get("User-Agent") or "").strip()

    @property
    def max_redirects(self) -> int:
        return int(self._session.max_redirects)

    def get(self, url: str) -> FetchResponse:
        last_error: str | None = None
        normalized = normalize_http_url(url)
        if is_ipv6_literal_url(normalized):
            return FetchResponse(url=normalized, status_code=0, content=b"", error="ipv6_literal_skipped")
        for attempt in range(self.max_retries + 1):
            try:
                resp = self._session.get(normalized, timeout=self.timeout_seconds, allow_redirects=True)
                raw_ct = resp.headers.get("Content-Type")
                content_type = raw_ct.split(";", 1)[0].strip().lower() if raw_ct else None
                return FetchResponse(
                    url=normalized,
                    status_code=resp.status_code,
                    content=resp.content or b"",
                    final_url=resp.url,
                    content_type=content_type,
                )
            except (requests.RequestException, ValueError) as exc:
                # ValueError covers urllib3 LocationValueError (e.g. redirect to an IPv6 literal)
                # which some requests versions do not re-wrap as RequestException.
                last_error = str(exc)
                if attempt < self.max_retries:
                    time.sleep(self.retry_backoff_seconds * (attempt + 1))
                    continue
                return FetchResponse(
                    url=normalized,
                    status_code=0,
                    content=b"",
                    error=last_error,
                )
        return FetchResponse(
            url=normalized,
            status_code=0,
            content=b"",
            error=last_error or "unknown_error",
        )


def requests_fetcher_like(base: RequestsFetcher, *, user_agent: str) -> RequestsFetcher:
    """New ``RequestsFetcher`` with the same timeouts/retries and a different User-Agent."""
    return RequestsFetcher(
        timeout_seconds=base.timeout_seconds,
        max_redirects=base.max_redirects,
        max_retries=base.max_retries,
        retry_backoff_seconds=base.retry_backoff_seconds,
        user_agent=user_agent,
        accept_language=base.accept_language,
    )


_PLAYWRIGHT_IMPORT_ERROR: str | None = None
try:
    from playwright.sync_api import sync_playwright as _sync_playwright
except ImportError as _e:  # pragma: no cover - exercised when playwright is absent
    _sync_playwright = None
    _PLAYWRIGHT_IMPORT_ERROR = str(_e)


def playwright_available() -> bool:
    """True when ``playwright.sync_api`` can be imported (browsers may still need ``playwright install``)."""
    return _sync_playwright is not None


def playwright_import_help() -> str:
    """Human-readable install hint for optional Playwright support."""
    if _PLAYWRIGHT_IMPORT_ERROR:
        return (
            "The playwright package is not installed. For headless-browser fetching (Cloudflare and "
            "similar bot protection), run: pip install playwright && playwright install chromium. "
            f"Import error: {_PLAYWRIGHT_IMPORT_ERROR}"
        )
    return (
        "Install Chromium for Playwright: playwright install chromium "
        "(after pip install playwright)."
    )


class PlaywrightFetcher:
    """
    Headless Chromium fetcher using Playwright (TLS + runtime closer to a real browser).

    Implements the same ``get(url) -> FetchResponse`` contract as :class:`RequestsFetcher`.
    Call :meth:`close` after the scan so the browser process exits cleanly.
    """

    def __init__(
        self,
        *,
        timeout_seconds: float = 30.0,
        headless: bool = True,
        user_agent: str | None = None,
        accept_language: str = DEFAULT_ACCEPT_LANGUAGE,
    ) -> None:
        if _sync_playwright is None:
            raise RuntimeError(playwright_import_help())
        self._timeout_ms = max(1000, int(timeout_seconds * 1000))
        self._headless = headless
        self._ua = (user_agent or BROWSER_LIKE_USER_AGENT).strip()
        self._accept_language = accept_language
        self._playwright = _sync_playwright().start()
        self._browser = self._playwright.chromium.launch(headless=headless)

    def get(self, url: str) -> FetchResponse:
        normalized = normalize_http_url(url)
        page = self._browser.new_page(
            user_agent=self._ua,
            extra_http_headers={"Accept-Language": self._accept_language},
        )
        try:
            resp = page.goto(normalized, wait_until="domcontentloaded", timeout=self._timeout_ms)
            status = int(resp.status) if resp is not None else 200
            content = page.content().encode("utf-8", errors="replace")
            final = page.url
            return FetchResponse(
                url=normalized,
                status_code=status,
                content=content,
                final_url=final,
                content_type="text/html",
            )
        except Exception as exc:
            return FetchResponse(
                url=normalized,
                status_code=0,
                content=b"",
                error=str(exc),
            )
        finally:
            page.close()

    def close(self) -> None:
        if getattr(self, "_browser", None) is not None:
            self._browser.close()
            self._browser = None  # type: ignore[assignment]
        if getattr(self, "_playwright", None) is not None:
            self._playwright.stop()
            self._playwright = None  # type: ignore[assignment]


class StubFetcher:
    """Simple URL map-based fetcher for tests."""

    def __init__(
        self,
        mapping: dict[str, tuple[int, str | bytes] | tuple[int, str | bytes, str | None]],
    ) -> None:
        self._mapping: dict[str, tuple[int, bytes, str | None]] = {}
        for raw_url, tup in mapping.items():
            key = self._normalize(raw_url)
            if len(tup) == 3:
                status, body, err = tup[0], tup[1], tup[2]
            else:
                status, body, err = tup[0], tup[1], None
            encoded = body.encode("utf-8") if isinstance(body, str) else body
            self._mapping[key] = (status, encoded, err)

    @staticmethod
    def _normalize(url: str) -> str:
        from legal.url_candidates import normalize_http_url

        return normalize_http_url(url).rstrip("/")

    def get(self, url: str) -> FetchResponse:
        key = self._normalize(url)
        if key not in self._mapping:
            return FetchResponse(
                url=key,
                status_code=404,
                content=b"",
                error="stub_not_found",
            )
        status, body, err = self._mapping[key]
        return FetchResponse(
            url=key,
            status_code=status,
            content=body,
            final_url=key,
            error=err,
        )
