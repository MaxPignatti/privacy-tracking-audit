"""Tests for hybrid LLM pipeline orchestration (mocked API)."""

from __future__ import annotations

from unittest.mock import patch

from legal.llm_classifier import (
    LLMDocEntry,
    _discovery_prompt_for_doc_type,
)
from legal.llm_pipeline import LlmPipelineConfig, run_llm_hybrid_pipeline


_DISCOVERY_RESPONSE = """{
  "findings": [
    {
      "document_url": "https://example.com/terms",
      "category": "limitation_of_liability",
      "user_impact": "concerning",
      "severity": "high",
      "confidence": 0.95,
      "label": "Broad liability limitation",
      "rationale": "Limits company liability for damages.",
      "text": "We shall not be liable for any indirect or consequential damages."
    },
    {
      "document_url": "https://example.com/terms",
      "category": "other",
      "user_impact": "concerning",
      "severity": "low",
      "confidence": 0.55,
      "label": "Hallucinated clause",
      "rationale": "This clause does not exist.",
      "text": "We will never change these terms under any circumstances ever."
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


def _doc_entry() -> LLMDocEntry:
    paragraphs = (
        "We shall not be liable for any indirect or consequential damages.",
        "These terms may be updated from time to time.",
    )
    return (paragraphs, "https://example.com/terms", "terms of service", None, None)


@patch("legal.llm_classifier._call_gemini")
def test_hybrid_pipeline_drops_ungrounded_and_verifies_high(mock_call) -> None:
    mock_call.side_effect = [_DISCOVERY_RESPONSE, _VERIFY_ACCEPT]

    result = run_llm_hybrid_pipeline(
        [_doc_entry()],
        config=LlmPipelineConfig.deep_accurate(),
        model_id="test-model",
    )

    assert mock_call.call_count == 2
    assert result.meta["llm_api_calls"] == 2
    assert result.meta["llm_discovered"] == 2
    assert result.meta["llm_dropped_ungrounded"] == 1
    assert result.meta["llm_after_grounding"] == 1
    assert len(result.findings) == 1
    assert result.findings[0].category == "limitation_of_liability"
    assert result.findings[0].score_trace.get("verify_accepted") is True


@patch("legal.llm_classifier._call_gemini")
def test_hybrid_pipeline_verify_off_single_call(mock_call) -> None:
    mock_call.return_value = _DISCOVERY_RESPONSE

    result = run_llm_hybrid_pipeline(
        [_doc_entry()],
        config=LlmPipelineConfig(verify="off"),
    )

    assert mock_call.call_count == 1
    assert result.meta["llm_api_calls"] == 1
    assert len(result.findings) == 1


def test_tos_uses_exhaustive_discovery_prompt() -> None:
    tos = _discovery_prompt_for_doc_type("terms of service")
    privacy = _discovery_prompt_for_doc_type("privacy policy")
    assert "exhaustive clause-by-clause review" in tos
    assert "exhaustive clause-by-clause review" not in privacy
