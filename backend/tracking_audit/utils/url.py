from __future__ import annotations

from urllib.parse import parse_qs, urlparse


COMMON_SECOND_LEVEL_SUFFIXES = {
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "com.au",
    "net.au",
    "org.au",
    "co.nz",
    "co.jp",
    "com.br",
    "com.mx",
    "com.ar",
    "co.in",
}


def hostname_from_url(url: str | None) -> str:
    if not url:
        return ""
    parsed = urlparse(url)
    return normalize_hostname(parsed.hostname or "")


def normalize_hostname(hostname: str | None) -> str:
    if not hostname:
        return ""
    return hostname.strip().strip(".").lower()


def registrable_domain(hostname: str | None) -> str:
    host = normalize_hostname(hostname)
    if not host:
        return ""
    parts = host.split(".")
    if len(parts) <= 2:
        return host

    suffix = ".".join(parts[-2:])
    if suffix in COMMON_SECOND_LEVEL_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return suffix


def same_registrable_domain(left: str | None, right: str | None) -> bool:
    return bool(left and right and registrable_domain(left) == registrable_domain(right))


def query_params_from_url(url: str) -> dict[str, list[str]]:
    return parse_qs(urlparse(url).query, keep_blank_values=True)
