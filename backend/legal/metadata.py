"""Best-effort metadata extraction from legal page text.

Pulls four optional fields when they are clearly stated in the text:

* ``effective_date`` and ``last_updated`` (ISO ``YYYY-MM-DD`` strings)
* ``jurisdiction`` (short label, e.g. ``"State of California, USA"``)
* ``region`` (coarse code, e.g. ``"EU"``, ``"US"``, ``"UK"``, ``"IT"``)

The extractors are intentionally conservative: when no clear cue is found
the fields stay ``None``. The caller is responsible for deciding how to
display or score the absence of metadata.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class DocumentMetadata:
    effective_date: str | None = None
    last_updated: str | None = None
    jurisdiction: str | None = None
    region: str | None = None


_MONTHS_EN = {
    "january": 1, "february": 2, "march": 3, "april": 4, "may": 5, "june": 6,
    "july": 7, "august": 8, "september": 9, "october": 10, "november": 11, "december": 12,
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "jun": 6, "jul": 7, "aug": 8,
    "sept": 9, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}
_MONTHS_IT = {
    "gennaio": 1, "febbraio": 2, "marzo": 3, "aprile": 4, "maggio": 5, "giugno": 6,
    "luglio": 7, "agosto": 8, "settembre": 9, "ottobre": 10, "novembre": 11, "dicembre": 12,
}
_MONTHS_ALL = {**_MONTHS_EN, **_MONTHS_IT}

_MONTH_NAME_PATTERN = "|".join(sorted(_MONTHS_ALL.keys(), key=len, reverse=True))


_LAST_UPDATED_CUES = (
    r"last updated",
    r"last revised",
    r"last modified",
    r"last revision",
    r"updated on",
    r"revised on",
    r"ultimo aggiornamento",
    r"aggiornata? il",
    r"ultima revisione",
)
_EFFECTIVE_CUES = (
    r"effective date",
    r"effective as of",
    r"effective from",
    r"in effect from",
    r"data di entrata in vigore",
    r"in vigore (?:dal|da)",
    r"decorre dal",
)


def _safe_date(year: int, month: int, day: int) -> str | None:
    if not (1 <= month <= 12):
        return None
    if not (1 <= day <= 31):
        return None
    if year < 1990 or year > 2100:
        return None
    return f"{year:04d}-{month:02d}-{day:02d}"


def _parse_iso(s: str) -> str | None:
    m = re.search(r"\b(\d{4})-(\d{1,2})-(\d{1,2})\b", s)
    if not m:
        return None
    return _safe_date(int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _parse_numeric(s: str) -> str | None:
    # DD/MM/YYYY or D-M-YYYY (preferred for European text, used as fallback for US too)
    m = re.search(r"\b(\d{1,2})[\/\-.](\d{1,2})[\/\-.](\d{4})\b", s)
    if not m:
        return None
    a, b, year = int(m.group(1)), int(m.group(2)), int(m.group(3))
    # Heuristic: if first part > 12 it must be the day.
    if a > 12 and b <= 12:
        return _safe_date(year, b, a)
    if b > 12 and a <= 12:
        return _safe_date(year, a, b)
    return _safe_date(year, b, a)


def _parse_named_month(s: str) -> str | None:
    pattern_en = re.compile(
        rf"\b({_MONTH_NAME_PATTERN})\b\.?\s+(\d{{1,2}})(?:st|nd|rd|th)?,?\s+(\d{{4}})",
        re.IGNORECASE,
    )
    m = pattern_en.search(s)
    if m:
        month = _MONTHS_ALL.get(m.group(1).lower())
        if month is not None:
            return _safe_date(int(m.group(3)), month, int(m.group(2)))
    pattern_eu = re.compile(
        rf"\b(\d{{1,2}})(?:st|nd|rd|th)?\s+(?:di\s+|of\s+)?({_MONTH_NAME_PATTERN})\b\.?\s+(\d{{4}})",
        re.IGNORECASE,
    )
    m = pattern_eu.search(s)
    if m:
        month = _MONTHS_ALL.get(m.group(2).lower())
        if month is not None:
            return _safe_date(int(m.group(3)), month, int(m.group(1)))
    return None


def _parse_date(s: str) -> str | None:
    return _parse_iso(s) or _parse_named_month(s) or _parse_numeric(s)


def _find_date_after_cue(text: str, cues: tuple[str, ...]) -> str | None:
    low = text.lower()
    for cue in cues:
        for match in re.finditer(cue, low):
            window = text[match.end(): match.end() + 120]
            iso = _parse_date(window)
            if iso:
                return iso
    return None


_GOVERNING_LAW_PATTERNS = (
    re.compile(
        r"governed by(?: and construed in accordance with)?\s+the\s+laws\s+of\s+([^.,;\n]+)",
        re.IGNORECASE,
    ),
    re.compile(r"laws\s+of\s+([^.,;\n]+?)\s+(?:shall|will)\s+govern", re.IGNORECASE),
    re.compile(r"subject to the laws of\s+([^.,;\n]+)", re.IGNORECASE),
    re.compile(
        r"(?:il presente|le presenti).{0,40}?regolat[oa]\s+(?:dalle leggi|dal diritto)\s+(?:di|della|dello|dell['’])\s*([^.,;\n]+)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:soggett[oi]|disciplinat[oi])\s+(?:alle leggi|al diritto)\s+(?:di|della|dello|dell['’])\s*([^.,;\n]+)",
        re.IGNORECASE,
    ),
)
_COURTS_PATTERNS = (
    re.compile(r"courts? located in\s+([^.,;\n]+)", re.IGNORECASE),
    re.compile(r"courts? of\s+([^.,;\n]+)\s+(?:shall|will|have)\b", re.IGNORECASE),
    re.compile(r"foro (?:competente|esclusivo|di)\s+(?:di\s+)?([^.,;\n]+)", re.IGNORECASE),
)


_JURISDICTION_TRAILERS = re.compile(
    r"\s+(?:without\s+regard\s+to|"
    r"and\s+(?:any|the|applicable|all)\s+|"
    r"shall\s+|will\s+|have\s+|in\s+accordance\s+with\s+|"
    r"senza\s+riguardo|"
    r"avranno\s+|"
    r"per\s+ogni)\b.*$",
    re.IGNORECASE,
)


def _clean_jurisdiction(value: str) -> str | None:
    cleaned = re.sub(r"\s+", " ", value).strip(" .,;:-")
    cleaned = _JURISDICTION_TRAILERS.sub("", cleaned).strip(" .,;:-")
    cleaned = re.sub(r"^(the\s+)", "", cleaned, flags=re.IGNORECASE)
    if not cleaned or len(cleaned) > 80:
        return None
    return cleaned


def extract_jurisdiction(text: str) -> str | None:
    for pattern in _GOVERNING_LAW_PATTERNS:
        m = pattern.search(text)
        if m:
            cleaned = _clean_jurisdiction(m.group(1))
            if cleaned:
                return cleaned
    for pattern in _COURTS_PATTERNS:
        m = pattern.search(text)
        if m:
            cleaned = _clean_jurisdiction(m.group(1))
            if cleaned:
                return cleaned
    return None


_REGION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("EU", re.compile(r"\b(european union|european economic area|eu/eea|gdpr|unione europea|spazio economico europeo)\b", re.IGNORECASE)),
    ("UK", re.compile(r"\bunited kingdom\b|\bgreat britain\b|\bengland and wales\b|\benglish law\b", re.IGNORECASE)),
    ("US", re.compile(r"\bunited states\b|\bu\.s\.a?\b|\bstate of (?:california|delaware|new york|texas|washington)\b|\bccpa\b", re.IGNORECASE)),
    ("IT", re.compile(r"\bitalia\b|\bitalian(?:o|a)?\b|\bcodice del consumo\b|\bcodice civile italiano\b", re.IGNORECASE)),
)


def extract_region(text: str, jurisdiction: str | None = None) -> str | None:
    haystack = text
    if jurisdiction:
        haystack = f"{jurisdiction}\n{text}"
    for code, pattern in _REGION_PATTERNS:
        if pattern.search(haystack):
            return code
    return None


def extract_metadata(text: str) -> DocumentMetadata:
    """Return best-effort metadata extracted from policy text."""
    if not text or not text.strip():
        return DocumentMetadata()
    last_updated = _find_date_after_cue(text, _LAST_UPDATED_CUES)
    effective_date = _find_date_after_cue(text, _EFFECTIVE_CUES)
    jurisdiction = extract_jurisdiction(text)
    region = extract_region(text, jurisdiction)
    return DocumentMetadata(
        effective_date=effective_date,
        last_updated=last_updated,
        jurisdiction=jurisdiction,
        region=region,
    )
