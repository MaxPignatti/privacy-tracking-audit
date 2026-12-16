"""URL normalization and legal page path candidates."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

_LOCALE_FIRST_SEGMENT = re.compile(
    r"^/([a-z]{2}(?:-[a-zA-Z]{2})?)(/|$)",
    re.IGNORECASE,
)

LEGAL_PATH_PROBES: tuple[str, ...] = (
    "/legal/",
    "/legal/terms-of-use",
    "/legal/privacy-policy",
    "/legal/cookie-policy",
    "/terms",
    "/terms-of-service",
    "/terms-of-use",
    "/tos",
    "/privacy",
    "/privacy-policy",
    "/cookie-policy",
    "/cookies",
    # Twitch and streaming-platform style
    "/p/legal/terms-of-service",
    "/p/legal/privacy-notice",
    "/p/legal/cookie-policy",
    # Microsoft-style
    "/en-us/servicesagreement",
)

_STATIC_PROBE_CAP = 40


@dataclass(frozen=True)
class CandidateURL:
    path: str
    absolute_url: str


COMMON_PATHS: tuple[str, ...] = (
    "/terms",
    "/terms/",
    "/terms-of-service",
    "/terms-of-use",
    "/terms-and-conditions",
    "/terms_conditions",
    "/legal",
    "/legal/terms",
    "/legal/terms-of-service",
    "/legal/terms-of-use",
    "/legal/privacy-policy",
    "/legal/cookie-policy",
    "/policy/terms",
    "/policies/terms",
    "/policies/privacy",
    "/policies/cookies",
    "/privacy",
    "/privacy-policy",
    "/privacy/cookie_settings",
    "/privacy/cookie_settings/",
    "/cookie-policy",
    "/user-agreement",
    "/agreement",
    "/service-terms",
    "/conditions",
    "/tos",
    "/eula",
    "/acceptable-use-policy",
    "/aup",
    "/about/legal/terms",
    "/about/legal/terms/",
    # Microsoft
    "/en-us/servicesagreement",
    "/servicesagreement",
    # Apple
    "/legal/internet-services/",
    # Twitch / streaming
    "/p/legal/terms-of-service",
    "/p/legal/privacy-policy",
    "/p/legal/cookie-policy",
    # PayPal / financial
    "/legalhub/useragreement-full",
    "/webapps/mpp/ua/useragreement-full",
    # LinkedIn
    "/legal/user-agreement",
    # TikTok
    "/legal/page/us/terms-of-service/en",
    "/legal/page/us/privacy-policy/en",
    # eBay
    "/help/policies/member-behavior-policies/user-agreement",
    # TripAdvisor
    "/pages/privacy_policy",
    "/pages/terms",
)


LOCALIZED_PATHS: tuple[str, ...] = (
    "/en/terms",
    "/en-us/terms",
    "/en-gb/terms",
    "/it/termini",
    "/it/condizioni",
    "/it/termini-e-condizioni",
    "/legal/it/terms",
)


def extract_locale_hints(urls: list[str]) -> list[str]:
    """
    Scan absolute URLs and return locale-like first path segments that appear
    in at least two distinct URLs (majority-style filter for noise).
    """
    counts: Counter[str] = Counter()
    for raw in urls:
        parsed = urlparse(raw.strip())
        path = parsed.path or "/"
        m = _LOCALE_FIRST_SEGMENT.match(path)
        if not m:
            continue
        slug = m.group(1).lower()
        counts[slug] += 1
    return [slug for slug, n in counts.most_common() if n >= 2]


def static_legal_probes(origin: str, locale_hints: list[str] | None = None) -> list[str]:
    """
    Build absolute URLs for common legal paths under ``origin``, optionally
    prefixed with locale segments. Output length is capped for a lean fetch budget.
    """
    base = normalize_origin(origin).rstrip("/") + "/"
    hints = [h.strip().strip("/") for h in (locale_hints or []) if h.strip()]
    seen: set[str] = set()
    out: list[str] = []

    def add_for_rel(rel: str) -> None:
        if len(out) >= _STATIC_PROBE_CAP:
            return
        absolute = urljoin(base, rel.lstrip("/")).split("#")[0]
        key = absolute.rstrip("/")
        if not key or key in seen:
            return
        seen.add(key)
        out.append(absolute)

    for path in LEGAL_PATH_PROBES:
        if len(out) >= _STATIC_PROBE_CAP:
            break
        add_for_rel(path.lstrip("/"))

    for hint in hints:
        if len(out) >= _STATIC_PROBE_CAP:
            break
        for path in LEGAL_PATH_PROBES:
            if len(out) >= _STATIC_PROBE_CAP:
                break
            add_for_rel(f"{hint}{path}")

    return out


# Logical stems on ``info.<registrable>`` when ``www`` is bot-blocked. Many policy sites
# publish the same resource as extensionless, ``.htm``, or ``.html``; extensionless URLs
# often 404 while ``privacy.htm``-style paths are the real hub (nested links find the rest).
_INFO_HOST_POLICY_PATH_STEMS: tuple[str, ...] = (
    "/policies/privacy",
    "/policies/terms",
    "/policies/cookies",
    "/policies/condizioni-generali",
    "/legal/terms",
    "/privacy",
)

_INFO_HOST_RESOURCE_SUFFIXES: tuple[str, ...] = ("", ".htm", ".html")
_INFO_HOST_PROBE_CAP = 25

# When the apex host is WAF-blocked, the same paths on ``www.`` (or the inverse) sometimes answer.
_MIRROR_HOST_PATHS: tuple[str, ...] = (
    "/terms",
    "/privacy",
    "/legal/terms",
    "/legal/privacy-policy",
    "/cookie-policy",
    "/policies/privacy",
    "/policies/terms",
)
_MIRROR_HOST_PROBE_CAP = 14


def apex_www_mirror_probe_urls(origin: str) -> tuple[str, ...]:
    """
    Same legal path guesses on the ``www`` / non-www sibling of ``origin``'s host.

    Many sites normalize to one hostname while the other still serves static policy paths.
    """
    norm = normalize_origin(origin)
    parsed = urlparse(norm)
    host = (parsed.hostname or "").lower()
    if not host or "." not in host:
        return ()
    scheme = parsed.scheme or "https"
    if host.startswith("www."):
        alt = host[4:]
    else:
        alt = f"www.{host}"
    if not alt or alt == host:
        return ()
    base = f"{scheme}://{alt}".rstrip("/") + "/"
    seen: set[str] = set()
    out: list[str] = []
    for rel in _MIRROR_HOST_PATHS:
        if len(out) >= _MIRROR_HOST_PROBE_CAP:
            break
        absolute = urljoin(base, rel.lstrip("/")).split("#")[0]
        key = absolute.rstrip("/")
        if key in seen:
            continue
        seen.add(key)
        out.append(absolute)
    return tuple(out)


def info_subdomain_policy_probe_urls(origin: str) -> tuple[str, ...]:
    """
    Build absolute URLs on ``info.<registrable>`` for common policy paths.

    Many consumer sites serve the marketing host from ``www`` (often 403 to non-browser
    clients) while policies live on a sibling ``info`` host, sometimes as static ``.htm``.
    """
    norm = normalize_origin(origin)
    parsed = urlparse(norm)
    host = (parsed.hostname or "").lower()
    if not host or host.startswith("info."):
        return ()
    registrable = host[4:] if host.startswith("www.") else host
    if "." not in registrable:
        return ()
    scheme = parsed.scheme or "https"
    base = f"{scheme}://info.{registrable}".rstrip("/") + "/"
    seen: set[str] = set()
    out: list[str] = []
    for stem in _INFO_HOST_POLICY_PATH_STEMS:
        if len(out) >= _INFO_HOST_PROBE_CAP:
            break
        stem_clean = stem.rstrip("/")
        for sfx in _INFO_HOST_RESOURCE_SUFFIXES:
            if len(out) >= _INFO_HOST_PROBE_CAP:
                break
            rel = f"{stem_clean}{sfx}".lstrip("/")
            absolute = urljoin(base, rel).split("#")[0]
            key = absolute.rstrip("/")
            if key in seen:
                continue
            seen.add(key)
            out.append(absolute)
    return tuple(out)


_REGIONAL_TLD_SUFFIXES: tuple[str, ...] = (
    "it",
    "co.uk",
    "com.au",
    "de",
    "fr",
    "es",
    "nl",
    "ca",
    "eu",
    "jp",
)
_REGIONAL_PATH_PREFIXES: tuple[str, ...] = ("/", "/en/", "/it/", "/de/", "/fr/")
_REGIONAL_VARIANT_CAP = 28


def regional_host_variant_probe_urls(origin: str, *, max_urls: int = _REGIONAL_VARIANT_CAP) -> tuple[str, ...]:
    """
    Best-effort alternate hostnames with common regional TLDs (e.g. ``downdetector.com`` → ``downdetector.it/en/``).

    Uses the leftmost label of the hostname as the slug (``foo.bar.com`` → ``foo``): a small heuristic,
    not full public-suffix parsing.
    """
    norm = normalize_origin(origin)
    parsed = urlparse(norm)
    host_full = (parsed.hostname or "").lower()
    if not host_full or "." not in host_full:
        return ()
    scheme = parsed.scheme or "https"
    host = host_full[4:] if host_full.startswith("www.") else host_full
    parts = host.split(".")
    if len(parts) < 2:
        return ()
    sld = parts[0]
    if not sld or sld == "localhost":
        return ()
    seen: set[str] = set()
    out: list[str] = []
    for tld in _REGIONAL_TLD_SUFFIXES:
        alt_host = f"{sld}.{tld}"
        if alt_host == host:
            continue
        base = f"{scheme}://{alt_host}/"
        for pref in _REGIONAL_PATH_PREFIXES:
            if len(out) >= max_urls:
                return tuple(out)
            path = pref if pref.startswith("/") else f"/{pref}"
            absolute = urljoin(base, path.lstrip("/")).split("#")[0]
            key = absolute.rstrip("/")
            if key in seen:
                continue
            seen.add(key)
            out.append(absolute)
    return tuple(out)


def normalize_http_url(url: str) -> str:
    """
    Normalize a probe/fetch URL: strip fragments, trim ASCII whitespace, and drop
    stray trailing backslashes (often introduced by broken JSON/HTML escapes).
    """
    u = url.strip().split("#", 1)[0].strip()
    while u.endswith("\\"):
        u = u[:-1].rstrip()
    return u


def looks_like_static_implementation_asset(url: str) -> bool:
    """
    True for typical JS/CSS bundles and sourcemaps that are not HTML legal policies.

    Used to avoid treating compliance plugin scripts as first-class policy documents.
    """
    parsed = urlparse(url.strip())
    path = (parsed.path or "").lower()
    if path.endswith((".js", ".mjs", ".cjs", ".css", ".map", ".ts", ".tsx", ".jsx")):
        return True
    low = url.lower()
    if "/_next/static/" in low and path.endswith(".js"):
        return True
    if "/wp-content/plugins/" in low and path.endswith(".js"):
        return True
    return False


def is_ipv6_literal_url(url: str) -> bool:
    """True when the URL's host is a bare IPv6 literal such as ``https://[::1]/path``.

    Policy pages are never served from raw IP literals; returning True allows callers
    to skip such URLs without attempting a fetch that would raise a socket error.

    Returns True for malformed bracketed hosts as well (Python 3.14 raises ValueError
    for these via urlparse), ensuring they are always skipped rather than propagated.
    """
    try:
        host = urlparse(url).hostname or ""
        return ":" in host  # urlparse strips brackets; colons are only present for IPv6
    except ValueError:
        # Python 3.14+ raises ValueError for malformed IPv6 bracketed netlocs.
        return True
    except Exception:
        return False


def normalize_origin(url_or_domain: str) -> str:
    """Normalize input to `scheme://host`."""
    raw = url_or_domain.strip()
    parsed = urlparse(raw)
    if not parsed.scheme:
        parsed = urlparse("https://" + raw.lstrip("/"))

    scheme = parsed.scheme or "https"
    host = parsed.netloc.lower()
    if not host:
        raise ValueError(f"Cannot parse host from input: {url_or_domain!r}")

    # Remove userinfo if present.
    if "@" in host:
        host = host.split("@", 1)[1]
    return f"{scheme}://{host}"


def site_nickname(url_or_domain: str) -> str:
    """
    Filesystem-safe site label for scan outputs (e.g. ``amazon.it`` → ``amazon-it``,
    ``www.netflix.com`` → ``netflix``).
    """
    host = urlparse(normalize_origin(url_or_domain)).netloc
    if host.startswith("www."):
        host = host[4:]
    labels = host.split(".")
    if len(labels) == 2 and len(labels[1]) == 2 and labels[1].isalpha():
        return f"{labels[0]}-{labels[1]}"
    return labels[0]


def generate_candidates(origin: str) -> list[CandidateURL]:
    """
    Create deterministic, de-duplicated candidate URLs from a normalized origin.
    """
    base = origin.rstrip("/") + "/"
    seen: set[str] = set()
    out: list[CandidateURL] = []

    def add(path: str) -> None:
        absolute = urljoin(base, path.lstrip("/"))
        key = absolute.rstrip("/")
        if key in seen:
            return
        seen.add(key)
        out.append(CandidateURL(path=path, absolute_url=absolute))

    for path in COMMON_PATHS:
        add(path)
    for path in LOCALIZED_PATHS:
        add(path)

    return out
