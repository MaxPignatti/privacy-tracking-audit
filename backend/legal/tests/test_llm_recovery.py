"""Tests for LLM JSON-recovery + per-document failure isolation."""

from __future__ import annotations

from unittest.mock import patch

from legal.llm_classifier import LLMDocEntry
from legal.llm_json_recovery import parse_findings_response
from legal.llm_pipeline import LlmPipelineConfig, run_llm_hybrid_pipeline


_CLEAN_RESPONSE = """{
  "findings": [
    {
      "document_url": "https://example.com/terms",
      "category": "limitation_of_liability",
      "user_impact": "concerning",
      "severity": "high",
      "confidence": 0.95,
      "label": "Liability cap",
      "rationale": "Limits company liability.",
      "text": "We shall not be liable for any indirect or consequential damages."
    }
  ]
}"""


def _doc(url: str) -> LLMDocEntry:
    paragraphs = (
        "We shall not be liable for any indirect or consequential damages.",
        "These terms may be updated from time to time.",
    )
    return (paragraphs, url, "terms of service", None, None)


# ---------------------------------------------------------------------------
# Recovery API unit tests
# ---------------------------------------------------------------------------


def test_recovery_trailing_comma_repaired() -> None:
    raw = '{"findings": [{"text": "a", "category": "other",},]}'
    result = parse_findings_response(raw)
    assert result.status == "repaired"
    assert isinstance(result.data, dict)
    assert len(result.data["findings"]) == 1


def test_recovery_truncated_mid_item_salvages_complete_ones() -> None:
    # Two complete items, third truncated mid-string.
    raw = (
        '{"findings": ['
        '{"document_url": "u", "category": "a", "user_impact": "concerning", '
        '"severity": "low", "confidence": 0.9, "label": "L1", "rationale": "r", '
        '"text": "t1"},'
        '{"document_url": "u", "category": "b", "user_impact": "concerning", '
        '"severity": "low", "confidence": 0.9, "label": "L2", "rationale": "r", '
        '"text": "t2"},'
        '{"document_url": "u", "category": "c", "user_impact": "concerning", '
        '"severity": "low", "confidence": 0.9, "label": "L3", "rationale": "r unterm'
    )
    result = parse_findings_response(raw)
    assert result.status == "truncated_recovered"
    assert result.data is not None
    assert len(result.data["findings"]) == 2
    assert result.dropped_items >= 1


def test_recovery_unparseable_marked_failed() -> None:
    result = parse_findings_response("definitely not json")
    assert result.status == "failed"
    assert result.data is None
    assert result.error


# ---------------------------------------------------------------------------
# Pipeline-level: per-document failure must not lose sibling findings
# ---------------------------------------------------------------------------


@patch("legal.llm_classifier._call_gemini")
def test_pipeline_per_document_isolates_one_bad_doc(mock_call) -> None:
    """Doc 1 truncates mid-array; doc 2 returns clean — clean findings must survive."""
    truncated = (
        '{"findings": [{"document_url": "https://example.com/tos1", '
        '"category": "limitation_of_liability", "user_impact": "concerning", '
        '"severity": "high", "confidence": 0.95, "label": "L", "rationale": "r", '
        '"text": "We shall not be liable for any indirect or consequential damages."'
        '}, {"document_url": "https://example.com/tos1", "category": "trunc'
    )
    clean = _CLEAN_RESPONSE.replace("https://example.com/terms", "https://example.com/tos2")
    mock_call.side_effect = [truncated, clean]

    result = run_llm_hybrid_pipeline(
        [_doc("https://example.com/tos1"), _doc("https://example.com/tos2")],
        config=LlmPipelineConfig(scope="per_document", verify="off"),
    )

    # Both per-document records are present.
    per_doc = result.meta["per_document"]
    assert len(per_doc) == 2
    statuses = {r["url"]: r["parse_status"] for r in per_doc}
    assert statuses["https://example.com/tos1"] == "truncated_recovered"
    assert statuses["https://example.com/tos2"] == "clean"

    # At least the clean doc's finding survives; counters reflect both calls.
    assert result.meta["llm_api_calls"] == 2
    assert result.meta["parse_status_counts"]["truncated_recovered"] == 1
    assert result.meta["parse_status_counts"]["clean"] == 1
    assert len(result.findings) >= 1
    urls = {f.evidence.url for f in result.findings}
    assert "https://example.com/tos2" in urls


@patch("legal.llm_classifier._call_gemini")
def test_pipeline_api_error_on_one_doc_does_not_abort(mock_call) -> None:
    """An API exception on doc 1 must not prevent doc 2 from being scanned."""
    mock_call.side_effect = [RuntimeError("rate limited"), _CLEAN_RESPONSE]

    result = run_llm_hybrid_pipeline(
        [_doc("https://example.com/terms"), _doc("https://example.com/terms")],
        config=LlmPipelineConfig(scope="per_document", verify="off"),
    )

    statuses = [r["parse_status"] for r in result.meta["per_document"]]
    assert statuses.count("api_error") == 1
    assert statuses.count("clean") == 1
    assert result.meta["llm_api_calls"] == 2
    assert len(result.findings) >= 1


@patch("legal.llm_classifier._call_gemini")
def test_pipeline_emits_meta_even_when_all_docs_fail(mock_call) -> None:
    """`llm_pipeline_meta` must be populated even when nothing parses."""
    mock_call.side_effect = ["totally broken response", "also broken"]

    result = run_llm_hybrid_pipeline(
        [_doc("https://example.com/a"), _doc("https://example.com/b")],
        config=LlmPipelineConfig(scope="per_document", verify="off"),
    )

    assert result.findings == tuple()
    assert result.meta["llm_api_calls"] == 2
    assert result.meta["parse_status_counts"]["failed"] == 2
    assert all(r["parse_status"] == "failed" for r in result.meta["per_document"])
