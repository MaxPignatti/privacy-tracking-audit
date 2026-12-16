"""Tests for quote grounding (offline, no API calls)."""

from __future__ import annotations

from legal.llm_grounding import (
    apply_grounding_to_confidence,
    quote_grounded_in_text,
)


def test_hallucinated_quote_rejected() -> None:
    doc = "We provide email support during business hours."
    quote = "We sell your personal data to advertisers."
    result = quote_grounded_in_text(quote, doc)
    assert result.ok is False
    assert result.method == "no_match"


def test_drop_ungrounded_finding() -> None:
    doc = "Standard support terms apply."
    quote = "Unlimited liability waiver for all users."
    grounding = quote_grounded_in_text(quote, doc)
    adjusted, trace = apply_grounding_to_confidence(
        0.9,
        grounding,
        drop_ungrounded=True,
        ungrounded_confidence_cap=0.65,
    )
    assert adjusted is None
    assert trace.get("grounding_dropped") is True


def test_weak_match_caps_confidence() -> None:
    doc = "Users may terminate their account at any time without penalty."
    # Partial overlap but not exact — token overlap may pass or fail depending on quote
    quote = "terminate account any time penalty fee"
    grounding = quote_grounded_in_text(quote, doc)
    adjusted, trace = apply_grounding_to_confidence(
        0.92,
        grounding,
        drop_ungrounded=False,
        ungrounded_confidence_cap=0.65,
    )
    if grounding.ok:
        assert adjusted == 0.92
    else:
        assert adjusted == 0.65
        assert trace.get("grounding_confidence_capped") == 0.65
