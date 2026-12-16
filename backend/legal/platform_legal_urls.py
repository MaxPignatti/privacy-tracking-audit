"""Optional cross-origin canonical legal URLs (empty by default; load from JSON for specific sites)."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from legal.url_candidates import normalize_origin

# Populated only via ``set_platform_registry`` / ``load_platform_registry_from_json``. Stays empty so
# discovery is generic unless you opt in with a registry file.
_PLATFORM_LEGAL_DOC_URLS: dict[str, dict[str, tuple[str, ...]]] = {}


def _normalize_section_urls(urls: Any) -> tuple[str, ...]:
    if isinstance(urls, str):
        return (urls.rstrip("/"),)
    if isinstance(urls, Sequence) and not isinstance(urls, (str, bytes)):
        return tuple(str(u).rstrip("/") for u in urls)
    return ()


def clear_platform_registry() -> None:
    """Remove all registered URLs (e.g. between tests)."""
    _PLATFORM_LEGAL_DOC_URLS.clear()


def set_platform_registry(data: dict[str, Any]) -> None:
    """
    Replace the in-memory registry.

    ``origin`` keys are normalized; each ``www`` / non-``www`` host variant receives the same map
    so lookups match ``normalize_origin`` output from crawls.
    """
    clear_platform_registry()
    for origin, sections in data.items():
        if not isinstance(sections, dict):
            continue
        norm = normalize_origin(str(origin)).rstrip("/")
        inner: dict[str, tuple[str, ...]] = {}
        for doc_key, urls in sections.items():
            tu = _normalize_section_urls(urls)
            if tu:
                inner[str(doc_key)] = tu
        if not inner:
            continue
        for key in _origin_lookup_keys(norm):
            _PLATFORM_LEGAL_DOC_URLS[key] = inner


def load_platform_registry_from_json(path: str | Path) -> None:
    """
    Load registry from JSON (replaces any previous registry).

    Example file::

        {
          "https://www.example.com": {
            "privacy_policy": ["https://help.example.com/privacy"],
            "cookie_policy": ["https://www.example.com/policies/cookies"]
          }
        }
    """
    p = Path(path)
    raw: Any = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Platform registry JSON must be a top-level object")
    set_platform_registry(raw)


def _origin_lookup_keys(origin: str) -> tuple[str, ...]:
    o = origin.rstrip("/")
    parsed = urlparse(o)
    host = (parsed.netloc or "").lower()
    scheme = parsed.scheme or "https"
    keys: list[str] = [o]
    if host.startswith("www."):
        keys.append(f"{scheme}://{host[4:]}")
    elif host:
        keys.append(f"{scheme}://www.{host}")
    out: list[str] = []
    seen: set[str] = set()
    for k in keys:
        if k not in seen:
            seen.add(k)
            out.append(k)
    return tuple(out)


def platform_probe_entries(origin: str) -> list[tuple[str, str, float]]:
    """High-priority ``(url, source, score)`` rows to prepend to the discovery queue."""
    rows: list[tuple[str, str, float]] = []
    seen: set[str] = set()
    norm = normalize_origin(origin).rstrip("/")
    for key in _origin_lookup_keys(norm):
        pack = _PLATFORM_LEGAL_DOC_URLS.get(key)
        if not pack:
            continue
        for urls in pack.values():
            for raw in urls:
                u = raw.rstrip("/")
                if u in seen:
                    continue
                seen.add(u)
                rows.append((u, "platform_registry", 0.99))
    return rows


def is_privacy_policy_length_exempt(origin: str, page_url: str) -> bool:
    """Registered canonical privacy URLs may pass below the word-count floor."""
    norm = normalize_origin(origin).rstrip("/")
    cand = page_url.split("#")[0].strip().rstrip("/")
    for key in _origin_lookup_keys(norm):
        pack = _PLATFORM_LEGAL_DOC_URLS.get(key) or {}
        for canonical in pack.get("privacy_policy", ()):
            if cand.rstrip("/") == canonical.rstrip("/"):
                return True
    return False
