"""Validation heuristics for legal document candidates."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse


@dataclass(frozen=True)
class ValidationResult:
    ok: bool
    score: float
    word_count: int
    reason: str
    legal_keyword_density: float = 0.0


def _word_count(text: str) -> int:
    return len(re.findall(r"\b[\w'-]+\b", text, flags=re.UNICODE))


_LEGAL_PREFIXES: frozenset[str] = frozenset(
    {
        "terms",
        "privacy",
        "data",
        "cookie",
        "agreement",
        "service",
        "policy",
        "rights",
        "information",
        "processing",
        "consent",
        "liability",
        "terminate",
        "governing",
        "indemnif",
        "warranty",
        # Italian / EU-style policy vocabulary (startswith matches; keep stems short)
        "termin",
        "condiz",
        "utilizz",
        "serviz",
        "accett",
        "contratt",
        "legale",
        "informat",
        "trattament",
        "diritt",
        "utent",
        "regolament",
        "obblig",
        "respons",
        "garanz",
        "licenz",
        "sospend",
        "risarc",
    }
)

MIN_LEGAL_WORDS = 150
MIN_LEGAL_DENSITY = 0.015


def _legal_keyword_density(low_text: str) -> float:
    words = re.findall(r"\b[\w'-]+\b", low_text, flags=re.UNICODE)
    if not words:
        return 0.0
    hits = sum(1 for w in words if any(w.lower().startswith(p) for p in _LEGAL_PREFIXES))
    return hits / len(words)


def validate_legal_page(text: str, title: str | None = None, url: str | None = None) -> ValidationResult:
    """
    Basic legal-page validation using content size + legal signal terms.
    """
    wc = _word_count(text)
    low_text = text.lower()
    density = _legal_keyword_density(low_text)
    low_title = (title or "").lower()
    low_url = (url or "").lower()
    if url and "/jobs/" in urlparse(low_url).path:
        return ValidationResult(False, 0.0, wc, "non_policy_path", density)
    is_profile_page = (
        "instagram photos and videos" in low_title
        and "(@" in (title or "")
        and "/legal/" not in low_url
    )
    unavailable_signals = (
        "page isn't available",
        "profile isn't available",
        "page couldn't load",
        "this page is unavailable",
        "content isn't available",
        "something went wrong",
        "sorry, this page",
    )

    positive_terms = (
        "terms",
        "terms of service",
        "privacy policy",
        "cookie policy",
        "termini e condizioni",
        "termini di servizio",
        "informativa privacy",
        "politica cookie",
        "you agree",
        "governing law",
        "limitation of liability",
        "last updated",
        "effective date",
    )
    negative_terms = (
        "404",
        "not found",
        "access denied",
        "sign in",
        "log in",
        "captcha",
    )

    signal_score = 0.0
    if wc >= 120:
        signal_score += 0.45
    elif wc >= 60:
        signal_score += 0.25
    elif wc >= 30:
        signal_score += 0.1

    if any(t in low_title for t in positive_terms):
        signal_score += 0.2
    term_hits = sum(1 for t in positive_terms if t in low_text)
    signal_score += min(0.35, term_hits * 0.08)

    if any(t in low_text[:500] or t in low_title for t in negative_terms):
        signal_score -= 0.4

    score = max(0.0, min(1.0, signal_score))
    if is_profile_page:
        return ValidationResult(False, score, wc, "profile_page", density)
    if any(s in low_title for s in unavailable_signals):
        return ValidationResult(False, score, wc, "unavailable_page", density)
    if sum(1 for s in unavailable_signals if s in low_text[:1500]) >= 2:
        return ValidationResult(False, score, wc, "unavailable_page", density)
    if wc < MIN_LEGAL_WORDS:
        return ValidationResult(False, score, wc, "too_short", density)
    if density < MIN_LEGAL_DENSITY:
        return ValidationResult(False, score, wc, "low_legal_density", density)
    if score < 0.35:
        return ValidationResult(False, score, wc, "weak_signals", density)
    return ValidationResult(True, score, wc, "accepted", density)
