"""Tests for the ``detector`` provenance field on findings."""

from __future__ import annotations

from unittest.mock import patch

from legal.llm_classifier import LLMDocEntry
from legal.llm_pipeline import LlmPipelineConfig, run_llm_hybrid_pipeline
from legal.rules import CLAUDETTE_RULES, apply_rules
from legal.scan_output import _compact_finding_dict
from legal.schema import Evidence, Finding, Severity


_DISCOVERY_RESPONSE = """{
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


_VERIFY_ACCEPT = """{
  "verifications": [
    {
      "index": 0,
      "accepted": true,
      "category": "limitation_of_liability",
      "user_impact": "concerning",
      "confidence": 0.97,
      "reason": "Quote explicitly limits liability."
    }
  ]
}"""


def _doc() -> LLMDocEntry:
    paragraphs = (
        "We shall not be liable for any indirect or consequential damages.",
        "These terms may be updated from time to time.",
    )
    return (paragraphs, "https://example.com/terms", "terms of service", None, None)


def test_regex_findings_carry_detector_regex() -> None:
    paragraphs = (
        "These terms may be modified at any time at our sole discretion. "
        "We may change these terms unilaterally without notice.",
    )
    findings = apply_rules(paragraphs, url="https://example.com/terms", rules=CLAUDETTE_RULES)
    assert findings, "at least one regex finding expected"
    for f in findings:
        assert f.detector == "regex"


@patch("legal.llm_classifier._call_gemini")
def test_llm_findings_carry_detector_llm_then_verified(mock_call) -> None:
    mock_call.side_effect = [_DISCOVERY_RESPONSE, _VERIFY_ACCEPT]

    result = run_llm_hybrid_pipeline(
        [_doc()],
        config=LlmPipelineConfig(scope="batch", verify="auto", verify_confidence_threshold=0.99),
    )
    assert len(result.findings) == 1
    assert result.findings[0].detector == "verified"


@patch("legal.llm_classifier._call_gemini")
def test_llm_findings_verify_off_keeps_detector_llm(mock_call) -> None:
    mock_call.return_value = _DISCOVERY_RESPONSE
    result = run_llm_hybrid_pipeline([_doc()], config=LlmPipelineConfig(verify="off"))
    assert len(result.findings) == 1
    assert result.findings[0].detector == "llm"


def test_compact_finding_dict_exposes_detector() -> None:
    for detector, fairness in (("verified", "potentially_unfair"), ("regex", "worth_review")):
        f = Finding(
            id="r_test",
            category_id="cat_test",
            category="test",
            risk_category="test",
            severity=Severity.MEDIUM,
            confidence=0.8,
            label="L",
            rationale="r",
            detector=detector,
            score_trace={},
            evidence=Evidence(
                url="https://example.com/x",
                section=None,
                paragraph_index=0,
                sentence_index=0,
                text="x",
                char_offset=10,
            ),
        )
        row = _compact_finding_dict(f, fairness=fairness)
        assert row["detector"] == detector
        assert "score_trace" not in row
