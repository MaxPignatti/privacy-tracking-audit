"""Homepage link discovery and scoring."""

from __future__ import annotations

from dataclasses import dataclass
import re
from urllib.parse import urljoin, urlparse

from legal.url_candidates import normalize_http_url


def _safe_urlparse(url: str):
    """urlparse wrapper that returns None for URLs that fail strict validation.

    Python 3.14 raises ValueError for malformed IPv6 bracketed hosts; this guard
    allows the caller to skip such URLs instead of crashing.
    """
    try:
        return urlparse(url)
    except ValueError:
        return None

from bs4 import BeautifulSoup


POSITIVE_KEYWORDS: tuple[str, ...] = (
    "terms",
    "terms of service",
    "terms of use",
    "terms and conditions",
    "legal",
    "privacy",
    "cookie",
    "cookies",
    "user agreement",
    "acceptable use",
    "eula",
    "termini",
    "condizioni",
    # EU / IT policy hubs often use anchor labels like these (not always reflected in the URL slug).
    "informativa",
    "gdpr",
    "datenschutz",
    "data protection",
    "personal data",
    "tecnologie",
    "similar technologies",
    "business",
    "professionist",
    "utenti",
)

NEGATIVE_KEYWORDS: tuple[str, ...] = (
    "blog",
    "news",
    "pricing",
    "careers",
    "contact",
    "support",
    "faq",
    "press",
    "login",
    "sign in",
)

_FOOTER_LEGAL_SIGNALS: tuple[str, ...] = (
    "privacy",
    "cookie policy",
    "cookie-policy",
    "politica cookie",
    "informativa",
    "terms",
    "termini",
    "condizioni",
    "legal",
    "note legali",
)

_EMBEDDED_ASSET_SUFFIXES: tuple[str, ...] = (
    ".js",
    ".css",
    ".svg",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".woff",
    ".woff2",
    ".ico",
)


@dataclass(frozen=True)
class ScoredLink:
    url: str
    anchor_text: str
    score: float
    region: str


def _anchor_score(anchor_text: str) -> float:
    text = anchor_text.lower().strip()
    if not text:
        return 0.0
    score = 0.0
    for kw in POSITIVE_KEYWORDS:
        if kw in text:
            score = max(score, 0.65)
    for kw in NEGATIVE_KEYWORDS:
        if kw in text:
            score -= 0.35
    return max(0.0, min(1.0, score))


def _path_score(path: str) -> float:
    low = path.lower()
    if any(
        x in low
        for x in (
            "terms",
            "legal",
            "privacy",
            "cookie",
            "eula",
            "tos",
            "termini",
            "condizioni",
            "/policies/",
            "policy",
            "informativa",
        )
    ):
        return 0.7
    return 0.1


def _region_score(tag) -> tuple[str, float]:
    current = tag
    max_depth = 10
    depth = 0
    while current is not None and depth < max_depth:
        name = (current.name or "").lower()
        attrs = getattr(current, "attrs", {}) or {}
        classes = " ".join(attrs.get("class", [])).lower()
        elem_id = str(attrs.get("id", "")).lower()
        blob = f"{name} {classes} {elem_id}"

        if "footer" in blob:
            return "footer", 0.9
        if "header" in blob:
            return "header", 0.7
        if "nav" in blob:
            return "nav", 0.6

        current = current.parent
        depth += 1

    return "content", 0.35


def _is_placeholder_href(href: str | None) -> bool:
    h = (href or "").strip().lower()
    return not h or h.startswith("#") or h.startswith("javascript:")


def _looks_like_legal_target(url: str, anchor_text: str = "") -> bool:
    blob = f"{url} {anchor_text}".lower()
    if _path_score(urlparse(url).path) >= 0.7:
        return True
    return any(signal in blob for signal in _FOOTER_LEGAL_SIGNALS)


def resolve_legal_anchor_href(anchor, homepage_url: str) -> str | None:
    """Return a usable href when the anchor is not a JS/hash placeholder."""
    href = (anchor.get("href") or "").strip()
    if href and not _is_placeholder_href(href):
        return href
    return None


def _footer_has_legal_anchor_text(homepage_html: str) -> bool:
    if not homepage_html.strip():
        return False
    soup = BeautifulSoup(homepage_html, "lxml")
    for anchor in soup.find_all("a"):
        region, _ = _region_score(anchor)
        if region != "footer":
            continue
        text = anchor.get_text(" ", strip=True).lower()
        if any(signal in text for signal in _FOOTER_LEGAL_SIGNALS):
            return True
    return False


def homepage_footer_legal_placeholders(homepage_html: str) -> bool:
    """True when footer-like regions contain legal anchors with placeholder hrefs."""
    if not homepage_html.strip():
        return False
    soup = BeautifulSoup(homepage_html, "lxml")
    for anchor in soup.find_all("a"):
        if not _is_placeholder_href(anchor.get("href")):
            continue
        region, _ = _region_score(anchor)
        if region != "footer":
            continue
        text = anchor.get_text(" ", strip=True).lower()
        if any(signal in text for signal in _FOOTER_LEGAL_SIGNALS):
            return True
    return False


def _strong_legal_discovered_links(homepage_html: str, homepage_url: str) -> list[ScoredLink]:
    return [
        link
        for link in discover_links(homepage_html, homepage_url)
        if link.score >= 0.34
        and (
            _path_score(urlparse(link.url).path) >= 0.7
            or _looks_like_legal_target(link.url, link.anchor_text)
        )
    ]


def _homepage_is_large_shell_without_links(homepage_html: str, homepage_url: str) -> bool:
    """Large HTML payloads with almost no probeable anchors are usually client-rendered shells."""
    if len(homepage_html) < 15_000:
        return False
    soup = BeautifulSoup(homepage_html, "lxml")
    probeable = sum(1 for anchor in soup.find_all("a") if resolve_legal_anchor_href(anchor, homepage_url))
    return probeable < 8


def homepage_likely_spa_without_legal_links(homepage_html: str, homepage_url: str) -> bool:
    """True when the shell mentions policies in text but exposes no probeable legal URLs yet."""
    if not homepage_html.strip() or len(homepage_html) < 12_000:
        return False
    if count_footer_legal_http_links(homepage_html, homepage_url, include_external=True) > 0:
        return False
    if _strong_legal_discovered_links(homepage_html, homepage_url):
        return False
    low = homepage_html.lower()
    textual_signals = (
        "privacy policy",
        "cookie policy",
        "politica cookie",
        "informativa privacy",
        "termini di utilizzo",
        "terms of use",
        "terms of service",
    )
    return any(signal in low for signal in textual_signals)


def homepage_needs_js_render(homepage_html: str, homepage_url: str) -> bool:
    """
    True when client-side rendering is likely needed to surface footer legal links.

    Covers JS placeholder hrefs and SPAs whose static HTML mentions legal topics in the
    footer but exposes no probeable URLs yet.
    """
    if homepage_footer_legal_placeholders(homepage_html):
        return True
    if not homepage_html.strip():
        return False
    if count_footer_legal_http_links(homepage_html, homepage_url, include_external=True) > 0:
        return False
    if _footer_has_legal_anchor_text(homepage_html):
        return True
    if _homepage_is_large_shell_without_links(homepage_html, homepage_url):
        return True
    return homepage_likely_spa_without_legal_links(homepage_html, homepage_url)


def count_footer_legal_http_links(
    homepage_html: str,
    homepage_url: str,
    *,
    include_external: bool = False,
) -> int:
    """Count footer anchors that resolve to legal-looking HTTP(S) targets."""
    if not homepage_html.strip():
        return 0
    soup = BeautifulSoup(homepage_html, "lxml")
    base = urlparse(homepage_url)
    base_host = base.netloc.lower()
    count = 0
    for anchor in soup.find_all("a"):
        href = resolve_legal_anchor_href(anchor, homepage_url)
        if not href or _is_placeholder_href(href):
            continue
        region, _ = _region_score(anchor)
        if region != "footer":
            continue
        absolute = normalize_http_url(urljoin(homepage_url, href).split("#")[0])
        parsed = _safe_urlparse(absolute)
        if parsed is None or parsed.scheme not in ("http", "https"):
            continue
        host = parsed.netloc.lower()
        anchor_text = anchor.get_text(" ", strip=True)
        if not include_external and not _is_allowed_host(base_host, host):
            continue
        if include_external and not _is_allowed_host(base_host, host) and not _looks_like_legal_target(
            absolute, anchor_text
        ):
            continue
        if not _looks_like_legal_target(absolute, anchor_text):
            continue
        count += 1
    return count


def _resolve_embedded_path(homepage_url: str, path: str) -> str:
    path = (path or "").strip()
    if not path:
        return ""
    if path.startswith("//"):
        return normalize_http_url("https:" + path.split("#", 1)[0])
    if path.startswith(("http://", "https://")):
        return normalize_http_url(path.split("#", 1)[0])
    # Payloads sometimes omit the scheme for off-site legal hosts (e.g. legal.example.com/terms).
    if re.match(r"[a-z0-9][a-z0-9.-]*\.[a-z]{2,}/", path, flags=re.IGNORECASE):
        return normalize_http_url("https://" + path.lstrip("/").split("#", 1)[0])
    return normalize_http_url(urljoin(homepage_url, path).split("#", 1)[0])


def _embedded_url_is_probe_candidate(absolute: str) -> bool:
    path = (urlparse(absolute).path or "").lower()
    if any(path.endswith(suffix) for suffix in _EMBEDDED_ASSET_SUFFIXES):
        return False
    return _path_score(path) >= 0.7


def _link_host_allowed(base_host: str, host: str, *, region: str, url: str, anchor_text: str) -> bool:
    if _is_allowed_host(base_host, host):
        return True
    if region == "footer" and _looks_like_legal_target(url, anchor_text):
        return True
    return False


def footer_like_roots(soup: BeautifulSoup) -> list:
    """``<footer>`` elements plus containers whose class/id contains ``footer``."""
    roots: list = []
    seen: set[int] = set()
    for ft in soup.find_all("footer"):
        roots.append(ft)
        seen.add(id(ft))
    for el in soup.find_all(True):
        if id(el) in seen:
            continue
        classes = " ".join(el.get("class") or []).lower()
        elem_id = str(el.get("id") or "").lower()
        if "footer" in f"{classes} {elem_id}":
            roots.append(el)
            seen.add(id(el))
    return roots


def _is_allowed_host(base_host: str, host: str) -> bool:
    if host == base_host:
        return True
    if host.endswith("." + base_host):
        return True
    # Accept sibling subdomains under the same registrable domain (e.g.
    # www.example.com -> help.example.com) so help-center legal pages linked
    # from the footer are discoverable.
    base_parts = [p for p in base_host.split(".") if p]
    host_parts = [p for p in host.split(".") if p]
    if len(base_parts) >= 2 and len(host_parts) >= 2:
        if ".".join(base_parts[-2:]) == ".".join(host_parts[-2:]):
            return True
    return False


def discover_links(homepage_html: str, homepage_url: str) -> list[ScoredLink]:
    """
    Parse and score homepage links.
    - Normalizes relative links.
    - Filters to same-site links (including subdomains).
    - Scores with anchor text + href path + DOM region.
    """
    soup = BeautifulSoup(homepage_html, "lxml")
    base = urlparse(homepage_url)
    base_host = base.netloc.lower()
    seen: set[str] = set()
    out: list[ScoredLink] = []

    for a in soup.find_all("a"):
        href = resolve_legal_anchor_href(a, homepage_url)
        if not href or _is_placeholder_href(href):
            continue

        absolute = normalize_http_url(urljoin(homepage_url, href).split("#")[0])
        parsed = _safe_urlparse(absolute)
        if parsed is None:
            continue
        host = parsed.netloc.lower()
        if parsed.scheme not in ("http", "https"):
            continue

        anchor_text = a.get_text(" ", strip=True)
        region, region_weight = _region_score(a)
        if not _link_host_allowed(base_host, host, region=region, url=absolute, anchor_text=anchor_text):
            continue

        key = absolute.rstrip("/")
        if key in seen:
            continue
        seen.add(key)
        score = 0.45 * _anchor_score(anchor_text) + 0.30 * _path_score(parsed.path) + 0.25 * region_weight
        out.append(
            ScoredLink(
                url=absolute,
                anchor_text=anchor_text,
                score=round(max(0.0, min(1.0, score)), 4),
                region=region,
            )
        )

    # JS-heavy pages may hide footer links in embedded payloads instead of real <a> tags.
    # Probe legal-looking URL strings as a global fallback.
    decoded_html = homepage_html.replace("\\/", "/")
    embedded_urls = set(re.findall(r"https?://[^\s\"'<>\\]+", decoded_html, flags=re.IGNORECASE))
    for path in re.findall(
        r"(?:https?://[^\s\"'<>\\]+|/?[a-z0-9][a-z0-9.-]*\.[a-z]{2,}/[^\s\"'<>?\\]+|/(?:legal|terms|privacy|cookie)[^\s\"'<>?\\]+)",
        decoded_html,
        flags=re.IGNORECASE,
    ):
        resolved = _resolve_embedded_path(homepage_url, path)
        if resolved:
            embedded_urls.add(resolved)
    for absolute in embedded_urls:
        absolute = normalize_http_url(absolute.split("#")[0]).rstrip("/")
        if not absolute:
            continue
        parsed = _safe_urlparse(absolute)
        if parsed is None:
            continue
        host = parsed.netloc.lower()
        if parsed.scheme not in ("http", "https"):
            continue
        if not _is_allowed_host(base_host, host) and not _looks_like_legal_target(absolute):
            continue
        if absolute in seen:
            continue
        if not _embedded_url_is_probe_candidate(absolute):
            continue
        path_score = _path_score(parsed.path)
        if path_score < 0.7:
            continue
        seen.add(absolute)
        out.append(
            ScoredLink(
                url=absolute,
                anchor_text="[embedded_legal_url]",
                score=round(max(0.0, min(1.0, 0.62 + 0.25 * path_score)), 4),
                region="content",
            )
        )

    out.sort(key=lambda item: item.score, reverse=True)
    return out
