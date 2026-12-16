"""Discovery orchestrator: homepage links + URL candidates probing."""

from __future__ import annotations

import heapq
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Protocol

from urllib.parse import urljoin, urlparse, urlunparse

from legal.document_types import classify_document, _cookie_primary_path
from legal.extraction import ExtractedDocument, extract_document, extraction_confidence
from legal.fallback_sources import discover_fallback_urls
from legal.http_fetcher import FetchResponse, Fetcher
from legal.link_discovery import (
    ScoredLink,
    _path_score,
    _strong_legal_discovered_links,
    count_footer_legal_http_links,
    discover_links,
    footer_like_roots,
    homepage_needs_js_render,
    resolve_legal_anchor_href,
)
from legal.metadata import extract_metadata
from legal.platform_legal_urls import is_privacy_policy_length_exempt, platform_probe_entries
from legal.schema import (
    AttemptedUrlLogEntry,
    DiscoveredDocument,
    DocumentQuality,
    DocumentType,
    ExtractionStatus,
)
from legal.url_candidates import (
    apex_www_mirror_probe_urls,
    extract_locale_hints,
    generate_candidates,
    info_subdomain_policy_probe_urls,
    is_ipv6_literal_url,
    looks_like_static_implementation_asset,
    normalize_http_url,
    normalize_origin,
    regional_host_variant_probe_urls,
    static_legal_probes,
)
from legal.validation import validate_legal_page

_MIN_PRIVACY_POLICY_WORDS = 400
_MIN_COOKIE_POLICY_WORDS = 250

# One hop of follow-up URLs mined from fetched HTML (policy index pages, hub lists).
_NESTED_LINK_TOTAL_CAP = 28
_NESTED_LINKS_PER_PAGE_CAP = 14
_NESTED_MIN_LINK_SCORE = 0.34
_NESTED_HINT_MIN_SCORE = 0.22


def _discovery_homepage_url(input_url: str, origin: str) -> str:
    """
    Prefer the concrete URL the user supplied (including non-root paths) so SPA shells
    can still surface same-origin footer links; fall back to origin root when no path.
    """
    n = normalize_http_url(input_url)
    p = urlparse(n)
    path = (p.path or "/").strip("/")
    if path:
        return n
    return origin.rstrip("/") + "/"


def _http_error_probe_detail(status_code: int, error: str | None) -> str:
    """Machine-readable probe failure reason (distinct from transport errors)."""
    if status_code == 401:
        return "http_401_authentication_required"
    if status_code == 403:
        return "http_403_forbidden"
    if status_code == 404:
        return "http_404_not_found"
    if status_code == 429:
        return "http_429_rate_limited"
    if status_code >= 500:
        return f"http_{status_code}_server_error"
    if status_code > 0:
        return f"http_{status_code}"
    return error or "request_failed"

_FOOTER_HINTS: tuple[tuple[tuple[str, ...], tuple[str, ...], float], ...] = (
    (
        ("term", "terms", "terms of use", "terms of service", "termin", "termini", "termini di servizio"),
        ("/terms", "/legal/terms", "/it/termini"),
        0.35,
    ),
    (("privacy", "informativa privacy", "protezione dei dati"), ("/privacy", "/privacy-policy", "/about/privacy"), 0.3),
    (("cookie", "cookie settings", "impostazioni cookie", "politica cookie"), ("/cookie", "/cookie-policy", "/privacy/cookie_settings"), 0.3),
    (("contact uploading", "non-users", "non utenti", "non-utenti"), ("/contact", "/legal"), 0.15),
)


def _legal_probe_hints(url: str, title: str | None) -> bool:
    """True when URL or title suggests a legal or governance page worth keeping."""
    blob = f"{url}\n{(title or '')}".lower()
    needles = (
        "privacy",
        "cookie",
        "termini",
        "terms",
        "/tos",
        "legal",
        "informativa",
        "policy",
        "statuto",
        "regolamento",
        "condizioni",
        "gdpr",
        "datenschutz",
        "protezione dei dati",
        "trattamento dei dati",
        "diritti dell",
        "consenso",
        "eula",
        "acceptable-use",
        "/aup",
        "/dpa",
        "guidelines",
    )
    return any(n in blob for n in needles)


@dataclass(frozen=True)
class AcceptedPage:
    url: str
    document: DiscoveredDocument
    extracted: ExtractedDocument


@dataclass(frozen=True)
class DiscoveryResult:
    accepted_pages: tuple[AcceptedPage, ...]
    attempted_url_log: tuple[AttemptedUrlLogEntry, ...]
    homepage_url: str


_STUB_FILTER_THRESHOLDS: dict[DocumentType, tuple[int, int]] = {
    DocumentType.TERMS_OF_SERVICE: (800, 450),
    DocumentType.PRIVACY_POLICY: (600, 350),
    DocumentType.COOKIE_POLICY: (200, 120),
}
_STUB_MAX_RATIO_OF_BEST = 0.45


class _AcceptedPageLike(Protocol):
    url: str

    @property
    def document(self): ...


def filter_superseded_stub_documents(
    accepted: list[_AcceptedPageLike],
    attempted: list[AttemptedUrlLogEntry],
) -> tuple[list[_AcceptedPageLike], list[AttemptedUrlLogEntry]]:
    """Drop short stub pages when a much longer document of the same type exists."""
    if len(accepted) < 2:
        return accepted, attempted

    by_type: dict[DocumentType, list[_AcceptedPageLike]] = {}
    for page in accepted:
        by_type.setdefault(page.document.document_type, []).append(page)

    drop_urls: set[str] = set()
    for doc_type, thresholds in _STUB_FILTER_THRESHOLDS.items():
        pages = by_type.get(doc_type)
        if not pages or len(pages) < 2:
            continue
        min_full, max_stub_words = thresholds
        best_wc = max(p.document.word_count for p in pages)
        if best_wc < min_full:
            continue
        ratio_cutoff = best_wc * _STUB_MAX_RATIO_OF_BEST
        for page in pages:
            wc = page.document.word_count
            if wc <= max_stub_words and wc < ratio_cutoff:
                drop_urls.add(page.url)

    if not drop_urls:
        return accepted, attempted

    kept = [p for p in accepted if p.url not in drop_urls]
    log = list(attempted)
    for url in sorted(drop_urls):
        log.append(
            AttemptedUrlLogEntry(
                url=url,
                status_code=200,
                outcome="rejected_validation",
                detail="stub_superseded_by_fuller_document",
            )
        )
    return kept, log


def _maybe_render_homepage_for_legal_links(
    homepage_url: str,
    homepage_html: str,
    *,
    rendered_html_getter: Callable[[str], str | None] | None,
    force: bool = False,
) -> tuple[str, str | None]:
    """
    Re-fetch homepage with a headless browser when legal footer links need client rendering.

    Returns ``(html, detail)`` where ``detail`` is set when rendered HTML replaced the fetch.
    """
    if not force and not homepage_needs_js_render(homepage_html, homepage_url):
        return homepage_html, None
    renderer = rendered_html_getter or try_render_html
    rendered = renderer(homepage_url)
    if not rendered:
        return homepage_html, None
    before = count_footer_legal_http_links(homepage_html, homepage_url, include_external=True)
    after = count_footer_legal_http_links(rendered, homepage_url, include_external=True)
    if not force and after <= before:
        return homepage_html, None
    detail = "homepage_rendered_after_block" if force else "homepage_rendered_for_legal_footer_links"
    return rendered, detail


def _redirect_recovery_urls(requested_url: str, final_url: str) -> list[str]:
    """
    When a legal-looking URL redirects to an unrelated page, retry the same path on the final host.
    """
    requested = normalize_http_url(requested_url).rstrip("/")
    final = normalize_http_url(final_url).rstrip("/")
    if _attempt_key(requested) == _attempt_key(final):
        return []
    if not _legal_probe_hints(requested, None):
        return []
    req_parsed = urlparse(requested)
    if _path_score(req_parsed.path) < 0.7:
        return []
    fin_parsed = urlparse(final)
    candidate = normalize_http_url(
        urlunparse((fin_parsed.scheme, fin_parsed.netloc, req_parsed.path, "", "", ""))
    ).rstrip("/")
    if _attempt_key(candidate) in (_attempt_key(requested), _attempt_key(final)):
        return []
    return [candidate]


def try_render_html(url: str, *, timeout_ms: int = 12000) -> str | None:
    """Best-effort Playwright render for JS-heavy legal pages."""
    try:
        from playwright.sync_api import sync_playwright
    except Exception:
        return None

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            try:
                page = browser.new_page()
                page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                page.wait_for_timeout(1200)
                return page.content()
            finally:
                browser.close()
    except Exception:
        return None


def _is_cookie_policy_url(url: str, effective_url: str | None = None) -> bool:
    for candidate in (effective_url, url):
        if candidate and _cookie_primary_path(candidate):
            return True
    blob = f"{url}\n{effective_url or ''}".lower()
    return any(
        needle in blob
        for needle in (
            "/policies/cookies",
            "cookie_settings",
            "cookie-policy",
            "cookie_policy",
        )
    )


def _maybe_render_js_heavy_legal_page(
    url: str,
    *,
    html: str,
    extracted: ExtractedDocument,
    effective_url: str,
    title: str | None,
    rendered_html_getter: Callable[[str], str | None] | None,
) -> tuple[str, ExtractedDocument]:
    """
    Retry extraction with rendered HTML for JS shells and thin cookie-policy pages.
    """
    hint_blob = f"{url}\n{effective_url}"
    needs_render = extracted.word_count == 0 and _legal_probe_hints(hint_blob, title)
    if not needs_render and _legal_probe_hints(hint_blob, title) and extracted.word_count < 120:
        needs_render = True
    if not needs_render and extracted.word_count < _MIN_COOKIE_POLICY_WORDS:
        needs_render = _is_cookie_policy_url(url, effective_url)
    if not needs_render and _legal_probe_hints(hint_blob, title) and extracted.word_count < _MIN_PRIVACY_POLICY_WORDS:
        needs_render = True
    if not needs_render:
        return html, extracted

    renderer = rendered_html_getter or try_render_html
    rendered_html = renderer(url)
    if not rendered_html:
        return html, extracted
    rendered_extracted = extract_document(rendered_html, url=url)
    if rendered_extracted.word_count > extracted.word_count:
        return rendered_html, rendered_extracted
    return html, extracted


def _quality_from_signals(word_count: int, val_score: float, ext_conf: float, legal_density: float) -> DocumentQuality:
    if word_count >= 500 and val_score >= 0.65 and ext_conf >= 0.65 and legal_density >= 0.025:
        return DocumentQuality.HIGH
    if word_count >= 120 and val_score >= 0.35 and legal_density >= 0.02:
        return DocumentQuality.MEDIUM
    return DocumentQuality.LOW


def _footer_hint_bonus(homepage_html: str, candidate_url: str) -> float:
    low_html = homepage_html.lower()
    low_url = candidate_url.lower()
    bonus = 0.0
    for keywords, url_needles, weight in _FOOTER_HINTS:
        if any(k in low_html for k in keywords) and any(n in low_url for n in url_needles):
            bonus += weight
    return min(0.75, bonus)


def _attempt_key(url: str) -> str:
    return normalize_http_url(url).rstrip("/")


_BS_LEGAL_NEEDLES: tuple[str, ...] = (
    "privacy",
    "terms",
    "cookie",
    "legal",
    "tos",
    "gdpr",
    "conditions",
    "condizioni",
    "datenschutz",
    "mentions-legales",
    "mentionslegales",
)
_MAX_HOMEPAGE_SOUP_LEGAL_ANCHORS = 48


def homepage_soup_legal_probe_rows(homepage_html: str, homepage_url: str) -> list[tuple[str, str, float]]:
    """
    Extract legal-looking ``<a href>`` targets from homepage HTML, scanning ``<footer>`` first.

    Returns ``(url, source, score)`` rows to merge ahead of generic path probes.
    """
    if not homepage_html or not homepage_html.strip():
        return []
    try:
        from bs4 import BeautifulSoup
    except ImportError:
        return []
    soup = BeautifulSoup(homepage_html, "lxml")
    rows: list[tuple[str, str, float]] = []
    seen: set[str] = set()

    def consider(href: str, text: str, *, from_footer: bool) -> None:
        href = (href or "").strip()
        if not href or href.startswith("#") or href.lower().startswith("javascript:"):
            return
        text_l = (text or "").strip().lower()
        href_l = href.lower()
        blob = f"{href_l} {text_l}"
        if not any(n in blob for n in _BS_LEGAL_NEEDLES):
            return
        if href.startswith("//"):
            abs_u = "https:" + href
        elif href.startswith(("http://", "https://")):
            abs_u = href
        else:
            abs_u = urljoin(homepage_url, href)
        abs_u = normalize_http_url(abs_u).split("#", 1)[0].rstrip("/")
        if not abs_u.startswith("http"):
            return
        if is_ipv6_literal_url(abs_u):
            return
        key = _attempt_key(abs_u)
        if key in seen or len(rows) >= _MAX_HOMEPAGE_SOUP_LEGAL_ANCHORS:
            return
        seen.add(key)
        score = 0.97 if from_footer else 0.955
        src = "homepage_legal_anchor_footer" if from_footer else "homepage_legal_anchor"
        rows.append((abs_u, src, score))

    footer_anchor_ids: set[int] = set()
    for ft in footer_like_roots(soup):
        for a in ft.find_all("a"):
            href = resolve_legal_anchor_href(a, homepage_url)
            if not href:
                continue
            footer_anchor_ids.add(id(a))
            consider(href, a.get_text(), from_footer=True)
    for a in soup.find_all("a"):
        if id(a) in footer_anchor_ids:
            continue
        href = resolve_legal_anchor_href(a, homepage_url)
        if not href:
            continue
        consider(href, a.get_text(), from_footer=False)
    return rows


def _reject_as_implementation_asset(url: str, response: FetchResponse) -> bool:
    if looks_like_static_implementation_asset(url):
        return True
    ct = (response.content_type or "").lower()
    return ct in ("application/javascript", "text/javascript", "text/css", "text/x-javascript")


def _legal_followup_urls_from_page(
    html: str,
    page_url: str,
    page_title: str | None,
    *,
    attempted_keys: set[str],
    queued_probe_keys: set[str],
    remaining_budget: int,
) -> list[tuple[str, float]]:
    """
    Extract same-site links from a fetched page when the page itself looks policy-related.

    Anchor text is weighted heavily by ``discover_links``; nested URLs are capped to avoid crawl blow-ups.
    """
    if remaining_budget <= 0:
        return []
    if not _legal_probe_hints(page_url, page_title):
        return []
    out: list[tuple[str, float]] = []
    for sl in discover_links(html, page_url):
        if len(out) >= min(_NESTED_LINKS_PER_PAGE_CAP, remaining_budget):
            break
        key = _attempt_key(sl.url)
        if key in attempted_keys or key in queued_probe_keys:
            continue
        anchor_or_url_legal = _legal_probe_hints(sl.url, sl.anchor_text)
        strong_score = sl.score >= _NESTED_MIN_LINK_SCORE
        hinted = anchor_or_url_legal and sl.score >= _NESTED_HINT_MIN_SCORE
        if not (strong_score or hinted):
            continue
        out.append((normalize_http_url(sl.url).rstrip("/"), sl.score))
    return out


def _rank_probe_urls(
    homepage_url: str,
    homepage_html: str,
    fallback_entries: list[tuple[str, str, float]] | None = None,
    link_results: list[ScoredLink] | None = None,
) -> list[tuple[str, str, float]]:
    # source: link_discovery, candidate_path, robots_sitemap, sitemap
    links = link_results if link_results is not None else discover_links(homepage_html, homepage_url)
    # Homepage links must rank above generic path candidates (score 0.2): a
    # small float bump (e.g. 0.18 + 0.02) can still sort below 0.2, so use a floor.
    # Do not lift irrelevant links (e.g. /track/...) to 0.21 or they consume the whole
    # probe budget before deterministic /terms and /legal/* candidates run.
    _link_floor, _link_floor_min_natural = 0.21, 0.14
    from_links = [
        (
            x.url.rstrip("/"),
            "link_discovery",
            max(x.score, _link_floor) if x.score >= _link_floor_min_natural else x.score,
        )
        for x in links
    ]

    origin = normalize_origin(homepage_url)
    platform_rows = platform_probe_entries(origin)
    candidate_results = generate_candidates(origin)
    from_candidates: list[tuple[str, str, float]] = []
    for c in candidate_results:
        candidate_url = c.absolute_url.rstrip("/")
        score = 0.2
        score += _footer_hint_bonus(homepage_html, candidate_url)
        from_candidates.append((candidate_url, "candidate_path", score))

    from_fallback = fallback_entries or []

    seen: set[str] = set()
    ordered: list[tuple[str, str, float]] = []
    for url, source, score in platform_rows + from_links + from_fallback + from_candidates:
        if url in seen:
            continue
        if is_ipv6_literal_url(url):
            continue
        seen.add(url)
        ordered.append((url, source, score))

    ordered.sort(key=lambda item: item[2], reverse=True)
    return ordered


def run_discovery(
    input_url: str,
    *,
    fetcher: Fetcher,
    max_probe_urls: int = 30,
    max_fallback_sitemaps: int = 3,
    max_fallback_urls: int = 40,
    rendered_html_getter: Callable[[str], str | None] | None = None,
) -> DiscoveryResult:
    """
    Discover legal documents by combining scored homepage links and path candidates.

    Robots.txt and sitemap.xml are queried as auxiliary fallback sources, bounded
    by ``max_fallback_sitemaps`` (sitemap documents fetched) and
    ``max_fallback_urls`` (URLs surfaced from sitemaps).

    When the homepage returns HTTP 403, 429, or a transport failure (status ``0``), discovery
    continues with side channels (``info.*``, mirror hosts, regional TLD variants, and path probes).
    """
    origin = normalize_origin(normalize_http_url(input_url))
    homepage_url = _discovery_homepage_url(input_url, origin)

    attempted: list[AttemptedUrlLogEntry] = []
    accepted: list[AcceptedPage] = []
    seen_hashes: set[str] = set()

    home = fetcher.get(homepage_url)
    home_detail = home.error
    if home.status_code in (403, 429) and not home_detail:
        home_detail = "homepage_blocked_trying_side_channels"
    attempted.append(
        AttemptedUrlLogEntry(
            url=homepage_url,
            status_code=home.status_code,
            outcome="ok" if home.status_code == 200 else "http_error",
            detail=home_detail,
        )
    )
    if home.status_code not in (200, 403, 429, 0):
        return DiscoveryResult(accepted_pages=tuple(), attempted_url_log=tuple(attempted), homepage_url=homepage_url)

    homepage_html = ""
    if home.status_code in (200, 403, 429) and home.content:
        homepage_html = home.content.decode("utf-8", errors="replace")
    render_detail: str | None = None
    if home.status_code == 200 and homepage_html.strip():
        homepage_html, render_detail = _maybe_render_homepage_for_legal_links(
            homepage_url,
            homepage_html,
            rendered_html_getter=rendered_html_getter,
        )
    elif home.status_code in (403, 429):
        blocked_without_legal_links = not homepage_html.strip() or not _strong_legal_discovered_links(
            homepage_html, homepage_url
        )
        if blocked_without_legal_links:
            homepage_html, render_detail = _maybe_render_homepage_for_legal_links(
                homepage_url,
                homepage_html,
                rendered_html_getter=rendered_html_getter,
                force=True,
            )
    if render_detail:
        attempted[-1] = AttemptedUrlLogEntry(
            url=homepage_url,
            status_code=home.status_code,
            outcome="ok" if home.status_code == 200 else attempted[-1].outcome,
            detail=render_detail,
        )

    fallback_results = discover_fallback_urls(
        origin,
        fetcher=fetcher,
        max_sitemaps=max_fallback_sitemaps,
        max_urls=max_fallback_urls,
    )
    fallback_entries = [(f.url.rstrip("/"), f.source, f.score) for f in fallback_results]
    link_results = discover_links(homepage_html, homepage_url)
    ranked = _rank_probe_urls(homepage_url, homepage_html, fallback_entries, link_results)

    if homepage_html.strip() and home.status_code in (200, 403, 429):
        soup_rows = homepage_soup_legal_probe_rows(homepage_html, homepage_url)
        if soup_rows:
            merged_soup: dict[str, tuple[str, str, float]] = {}
            for u, src, sc in soup_rows + ranked:
                k = _attempt_key(u)
                prev = merged_soup.get(k)
                if prev is None or sc > prev[2]:
                    merged_soup[k] = (u.rstrip("/"), src, sc)
            ranked = sorted(merged_soup.values(), key=lambda item: item[2], reverse=True)

    if home.status_code in (403, 429, 0):
        info_rows = [
            (u.rstrip("/"), "info_policy_host", 0.92) for u in info_subdomain_policy_probe_urls(origin)
        ]
        home_host = (urlparse(homepage_url).hostname or "").lower()
        # Apex-blocked sites often answer on ``www`` early; ``www``-origins already get same-host
        # candidates in ``ranked`` — keep bare-host mirror probes cheap so they do not crowd out
        # ``www`` path guesses (regression: info hub pages that enqueue nested policy URLs).
        mirror_score = 0.19 if home_host.startswith("www.") else 0.905
        mirror_rows = [
            (u.rstrip("/"), "apex_www_mirror_host", mirror_score) for u in apex_www_mirror_probe_urls(origin)
        ]
        regional_rows = [
            (u.rstrip("/"), "regional_host_variant", 0.168) for u in regional_host_variant_probe_urls(origin)
        ]
        merged_by_key: dict[str, tuple[str, str, float]] = {}
        for u, src, sc in info_rows + mirror_rows + regional_rows + ranked:
            k = _attempt_key(u)
            prev = merged_by_key.get(k)
            if prev is None or sc > prev[2]:
                merged_by_key[k] = (u.rstrip("/"), src, sc)
        ranked = sorted(merged_by_key.values(), key=lambda item: item[2], reverse=True)

    attempted_keys: set[str] = {_attempt_key(homepage_url)}
    queued_probe_keys: set[str] = set()
    nested_enqueued = 0

    probe_heap: list[tuple[float, int, str, str, bool]] = []
    heap_seq = 0

    def push_probe(url: str, source: str, score: float, may_emit_nested: bool) -> None:
        nonlocal heap_seq, nested_enqueued
        key = _attempt_key(url)
        if key in attempted_keys or key in queued_probe_keys:
            return
        if not may_emit_nested and nested_enqueued >= _NESTED_LINK_TOTAL_CAP:
            return
        if not may_emit_nested:
            nested_enqueued += 1
        queued_probe_keys.add(key)
        heapq.heappush(probe_heap, (-score, heap_seq, url, source, may_emit_nested))
        heap_seq += 1

    for u, src, sc in ranked:
        push_probe(u, src, sc, True)

    def try_discover_one(url: str, source: str, score: float, *, may_emit_nested: bool) -> None:
        url = normalize_http_url(url)
        key = _attempt_key(url)
        if key in attempted_keys:
            return
        static_probe = source == "static_probe"

        response = fetcher.get(url)
        if response.status_code != 200:
            detail = _http_error_probe_detail(response.status_code, response.error)
            if static_probe:
                detail = f"static_probe:{detail}"
            attempted.append(
                AttemptedUrlLogEntry(
                    url=url,
                    status_code=response.status_code,
                    outcome="http_error",
                    detail=detail,
                )
            )
            attempted_keys.add(key)
            return

        if _reject_as_implementation_asset(url, response):
            attempted.append(
                AttemptedUrlLogEntry(
                    url=url,
                    status_code=response.status_code,
                    outcome="rejected_validation",
                    detail="static_probe" if static_probe else "implementation_asset",
                )
            )
            attempted_keys.add(key)
            return

        effective_url = normalize_http_url(response.final_url or url).rstrip("/")
        html = response.content.decode("utf-8", errors="replace")
        extracted = extract_document(html, url=url)
        if may_emit_nested and nested_enqueued < _NESTED_LINK_TOTAL_CAP:
            followups = _legal_followup_urls_from_page(
                html,
                url,
                extracted.title,
                attempted_keys=attempted_keys,
                queued_probe_keys=queued_probe_keys,
                remaining_budget=_NESTED_LINK_TOTAL_CAP - nested_enqueued,
            )
            for n_url, link_score in followups:
                push_probe(n_url, "nested_legal_link", link_score * 0.88, False)
        html, extracted = _maybe_render_js_heavy_legal_page(
            url,
            html=html,
            extracted=extracted,
            effective_url=effective_url,
            title=extracted.title,
            rendered_html_getter=rendered_html_getter,
        )
        text = "\n\n".join(extracted.paragraphs)
        hint_url_blob = f"{url}\n{effective_url}"
        validation = validate_legal_page(text, extracted.title, url=url)
        doc_type, type_conf = classify_document(url, extracted.title, text, effective_url=effective_url)

        if not validation.ok:
            if (
                not static_probe
                and validation.reason == "low_legal_density"
                and may_emit_nested
            ):
                for recovery_url in _redirect_recovery_urls(url, effective_url):
                    push_probe(recovery_url, "redirect_path_recovery", max(score, 0.2) * 0.88, False)
            attempted.append(
                AttemptedUrlLogEntry(
                    url=url,
                    status_code=response.status_code,
                    outcome="rejected_validation",
                    detail="static_probe" if static_probe else validation.reason,
                )
            )
            attempted_keys.add(key)
            return

        if doc_type == DocumentType.UNKNOWN_LEGAL and type_conf < 0.45 and not _legal_probe_hints(
            hint_url_blob, extracted.title
        ):
            attempted.append(
                AttemptedUrlLogEntry(
                    url=url,
                    status_code=response.status_code,
                    outcome="rejected_validation",
                    detail="static_probe" if static_probe else "not_identified_as_legal_page",
                )
            )
            attempted_keys.add(key)
            return

        if (
            doc_type == DocumentType.PRIVACY_POLICY
            and extracted.word_count < _MIN_PRIVACY_POLICY_WORDS
            and not is_privacy_policy_length_exempt(origin, url)
            and not is_privacy_policy_length_exempt(origin, effective_url)
        ):
            attempted.append(
                AttemptedUrlLogEntry(
                    url=url,
                    status_code=response.status_code,
                    outcome="rejected_validation",
                    detail="static_probe" if static_probe else "privacy_policy_too_short",
                )
            )
            attempted_keys.add(key)
            return

        if (
            (doc_type == DocumentType.COOKIE_POLICY or _is_cookie_policy_url(url, effective_url))
            and extracted.word_count < _MIN_COOKIE_POLICY_WORDS
        ):
            attempted.append(
                AttemptedUrlLogEntry(
                    url=url,
                    status_code=response.status_code,
                    outcome="rejected_validation",
                    detail="static_probe" if static_probe else "cookie_policy_too_short",
                )
            )
            attempted_keys.add(key)
            return

        if extracted.content_hash in seen_hashes:
            attempted.append(
                AttemptedUrlLogEntry(
                    url=effective_url,
                    status_code=response.status_code,
                    outcome="duplicate_content",
                    detail="static_probe" if static_probe else source,
                )
            )
            attempted_keys.add(key)
            return
        seen_hashes.add(extracted.content_hash)

        ext_conf = extraction_confidence(extracted)
        status = ExtractionStatus.FOUND
        quality = _quality_from_signals(
            extracted.word_count,
            validation.score,
            ext_conf,
            validation.legal_keyword_density,
        )
        metadata = extract_metadata(text)
        document = DiscoveredDocument(
            url=effective_url,
            document_type=doc_type if doc_type else DocumentType.UNKNOWN_LEGAL,
            document_type_confidence=type_conf,
            language=extracted.language,
            title=extracted.title,
            status=status,
            quality=quality,
            word_count=extracted.word_count,
            last_updated=metadata.last_updated,
            content_hash=extracted.content_hash,
            extracted_at=datetime.now(timezone.utc),
            extraction_confidence=ext_conf,
            effective_date=metadata.effective_date,
            jurisdiction=metadata.jurisdiction,
            region=metadata.region,
        )
        accepted.append(AcceptedPage(url=effective_url, document=document, extracted=extracted))
        attempted.append(
            AttemptedUrlLogEntry(
                url=url,
                status_code=response.status_code,
                outcome="accepted",
                detail="static_probe" if static_probe else source,
            )
        )
        attempted_keys.add(key)

    probes_done = 0
    while probe_heap and probes_done < max_probe_urls:
        neg_sc, _, url, source, may_emit_nested = heapq.heappop(probe_heap)
        pkey = _attempt_key(url)
        queued_probe_keys.discard(pkey)
        if pkey in attempted_keys:
            continue
        probes_done += 1
        try_discover_one(url, source, -neg_sc, may_emit_nested=may_emit_nested)

    primary_accepted = sum(1 for e in attempted if e.outcome == "accepted")
    if primary_accepted < 2:
        locale_urls = [e.url for e in attempted] + [x.url for x in link_results]
        locale_hints = extract_locale_hints(locale_urls)
        for probe_url in static_legal_probes(origin, locale_hints):
            try_discover_one(probe_url, "static_probe", 0.24, may_emit_nested=True)

    accepted, attempted = filter_superseded_stub_documents(accepted, attempted)

    return DiscoveryResult(
        accepted_pages=tuple(accepted),
        attempted_url_log=tuple(attempted),
        homepage_url=homepage_url,
    )
