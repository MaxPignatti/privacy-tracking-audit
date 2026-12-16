"""Fallback URL discovery via robots.txt and sitemap.xml.

These sources are queried in addition to homepage link parsing and the
deterministic candidate path list. They are bounded by a strict crawl
budget so they remain a cheap auxiliary signal: a fixed number of
sitemaps is fetched and only URLs that look legal-related are kept.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse
from xml.etree import ElementTree as ET

from legal.http_fetcher import Fetcher


_LEGAL_PATH_HINTS: tuple[str, ...] = (
    "terms",
    "termini",
    "tos",
    "eula",
    "legal",
    "privacy",
    "cookie",
    "policy",
    "policies",
    "agreement",
    "condizioni",
    "informativa",
    "acceptable-use",
    "aup",
    "user-agreement",
    "data-processing",
    "guidelines",
    "community",
)


@dataclass(frozen=True)
class FallbackURL:
    """A candidate URL discovered via robots.txt or a sitemap."""

    url: str
    source: str  # "robots_sitemap" or "sitemap"
    score: float


def parse_robots_sitemaps(robots_text: str, base_url: str) -> list[str]:
    """Extract `Sitemap:` directives from a robots.txt body.

    Relative paths are resolved against ``base_url``.
    """
    sitemaps: list[str] = []
    seen: set[str] = set()
    for raw_line in robots_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        if key.strip().lower() != "sitemap":
            continue
        url = value.strip()
        if not url:
            continue
        absolute = urljoin(base_url, url)
        key_url = absolute.rstrip("/")
        if key_url in seen:
            continue
        seen.add(key_url)
        sitemaps.append(absolute)
    return sitemaps


def _strip_xml_namespace(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def parse_sitemap_urls(sitemap_xml: str) -> tuple[list[str], list[str]]:
    """Parse a sitemap or sitemap-index document.

    Returns ``(page_urls, sub_sitemaps)``. Either list may be empty. Malformed
    XML is treated as empty input.
    """
    try:
        root = ET.fromstring(sitemap_xml)
    except ET.ParseError:
        return [], []

    root_name = _strip_xml_namespace(root.tag).lower()
    page_urls: list[str] = []
    sub_sitemaps: list[str] = []

    if root_name == "sitemapindex":
        for child in root:
            if _strip_xml_namespace(child.tag).lower() != "sitemap":
                continue
            for sub in child:
                if _strip_xml_namespace(sub.tag).lower() == "loc" and (sub.text or "").strip():
                    sub_sitemaps.append(sub.text.strip())
    elif root_name == "urlset":
        for child in root:
            if _strip_xml_namespace(child.tag).lower() != "url":
                continue
            for sub in child:
                if _strip_xml_namespace(sub.tag).lower() == "loc" and (sub.text or "").strip():
                    page_urls.append(sub.text.strip())
    return page_urls, sub_sitemaps


def looks_legal_url(url: str) -> bool:
    """Cheap heuristic: does the URL path mention a legal-document keyword."""
    path = urlparse(url).path.lower()
    if not path:
        return False
    return any(re.search(rf"(^|[/\-_]){re.escape(k)}([/\-_.]|$)", path) for k in _LEGAL_PATH_HINTS)


def _same_origin(url: str, origin_host: str) -> bool:
    host = urlparse(url).netloc.lower()
    if not host:
        return False
    return host == origin_host or host.endswith("." + origin_host)


def discover_fallback_urls(
    origin: str,
    *,
    fetcher: Fetcher,
    max_sitemaps: int = 3,
    max_urls: int = 40,
) -> list[FallbackURL]:
    """Discover legal-looking URLs via robots.txt and sitemap.xml.

    ``max_sitemaps`` caps the number of sitemap documents fetched in total
    (including those linked from a sitemap index). ``max_urls`` caps the
    number of candidate URLs returned. Failures are absorbed silently.
    """
    if max_sitemaps <= 0 or max_urls <= 0:
        return []

    base_host = urlparse(origin).netloc.lower()
    if not base_host:
        return []

    seen: set[str] = set()
    out: list[FallbackURL] = []

    sitemap_queue: list[tuple[str, str]] = []  # (url, source)
    sitemap_seen: set[str] = set()

    def queue_sitemap(url: str, source: str) -> None:
        key = url.rstrip("/")
        if key in sitemap_seen:
            return
        sitemap_seen.add(key)
        sitemap_queue.append((url, source))

    robots_url = origin.rstrip("/") + "/robots.txt"
    try:
        robots_resp = fetcher.get(robots_url)
    except Exception:
        robots_resp = None
    if robots_resp is not None and robots_resp.status_code == 200 and robots_resp.content:
        try:
            robots_text = robots_resp.content.decode("utf-8", errors="replace")
        except Exception:
            robots_text = ""
        for sm_url in parse_robots_sitemaps(robots_text, origin.rstrip("/") + "/"):
            queue_sitemap(sm_url, "robots_sitemap")

    for default in ("/sitemap.xml", "/sitemap_index.xml"):
        queue_sitemap(origin.rstrip("/") + default, "sitemap")

    fetched_sitemaps = 0
    queue_idx = 0
    while queue_idx < len(sitemap_queue) and fetched_sitemaps < max_sitemaps and len(out) < max_urls:
        sm_url, source = sitemap_queue[queue_idx]
        queue_idx += 1
        if not _same_origin(sm_url, base_host):
            continue
        try:
            resp = fetcher.get(sm_url)
        except Exception:
            continue
        fetched_sitemaps += 1
        if resp.status_code != 200 or not resp.content:
            continue
        try:
            xml_text = resp.content.decode("utf-8", errors="replace")
        except Exception:
            continue
        page_urls, sub_sitemaps = parse_sitemap_urls(xml_text)
        for sub in sub_sitemaps:
            queue_sitemap(sub, source)
        for page in page_urls:
            if len(out) >= max_urls:
                break
            if not _same_origin(page, base_host):
                continue
            if not looks_legal_url(page):
                continue
            key = page.rstrip("/")
            if key in seen:
                continue
            seen.add(key)
            out.append(FallbackURL(url=page, source=source, score=0.35))

    return out
