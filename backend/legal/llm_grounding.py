"""Quote grounding: verify LLM-cited text appears in the source document."""

from __future__ import annotations

import re
from dataclasses import dataclass

# Minimum token-overlap ratio to accept a fuzzy match.
_TOKEN_OVERLAP_THRESHOLD = 0.6

# Scores below this cause drop when ``drop_ungrounded`` is enabled.
MIN_GROUNDING_SCORE = 0.5


@dataclass(frozen=True)
class GroundingResult:
    ok: bool
    score: float
    method: str


def normalize_for_match(text: str) -> str:
    """Collapse whitespace and strip punctuation for fuzzy comparison."""
    collapsed = re.sub(r"\s+", " ", text.strip().lower())
    return re.sub(r"[^\w\s]", "", collapsed)


def _token_overlap_score(needle: str, haystack: str) -> float:
    needle_tokens = set(re.findall(r"\b\w+\b", needle.lower()))
    if not needle_tokens:
        return 0.0
    haystack_tokens = set(re.findall(r"\b\w+\b", haystack.lower()))
    if not haystack_tokens:
        return 0.0
    return len(needle_tokens & haystack_tokens) / len(needle_tokens)


def quote_grounded_in_text(quote: str, full_text: str) -> GroundingResult:
    """
    Check whether ``quote`` is supported by ``full_text``.

    Returns a score in [0, 1] and a method label describing how the match was found.
    """
    quote = quote.strip()
    if not quote or not full_text.strip():
        return GroundingResult(ok=False, score=0.0, method="empty")

    if quote.lower() in full_text.lower():
        return GroundingResult(ok=True, score=1.0, method="exact_substring")

    norm_quote = normalize_for_match(quote)
    norm_full = normalize_for_match(full_text)
    if norm_quote and norm_quote in norm_full:
        return GroundingResult(ok=True, score=0.95, method="normalized_substring")

    sample = quote[:120]
    overlap = _token_overlap_score(sample, full_text)
    if overlap >= _TOKEN_OVERLAP_THRESHOLD:
        return GroundingResult(ok=True, score=round(overlap, 4), method="token_overlap")

    return GroundingResult(ok=False, score=round(overlap, 4), method="no_match")


def full_document_text(paragraphs: tuple[str, ...]) -> str:
    return "\n\n".join(p for p in paragraphs if p.strip())


def apply_grounding_to_confidence(
    confidence: float,
    grounding: GroundingResult,
    *,
    drop_ungrounded: bool,
    ungrounded_confidence_cap: float,
) -> tuple[float | None, dict[str, object]]:
    """
    Adjust confidence from grounding result.

    Returns ``(None, trace)`` when the finding should be dropped, else
    ``(adjusted_confidence, trace)``.
    """
    trace: dict[str, object] = {
        "grounding_ok": grounding.ok,
        "grounding_score": grounding.score,
        "grounding_method": grounding.method,
    }
    if grounding.ok:
        return confidence, trace

    if drop_ungrounded and grounding.score < MIN_GROUNDING_SCORE:
        trace["grounding_dropped"] = True
        return None, trace

    capped = round(min(confidence, ungrounded_confidence_cap), 4)
    trace["grounding_confidence_capped"] = capped
    return capped, trace
