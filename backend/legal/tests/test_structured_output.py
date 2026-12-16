"""
Tests for schema-constrained Gemini generation (Task 7).

We exercise:

* the schema is attached to the SDK config by default;
* the recovery ladder is still the parsing path (so cached unstructured
  responses keep working);
* the env opt-out works;
* a SDK rejection of the schema (older model variant) gracefully degrades to
  unstructured generation and the per-document ``generation_mode`` reflects
  what actually happened;
* aggregate ``generation_mode_counts`` reaches the pipeline meta.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from google import genai as real_genai

from legal import llm_classifier
from legal.llm_classifier import (
    LLMDocEntry,
)
from legal.llm_pipeline import LlmPipelineConfig, run_llm_hybrid_pipeline


_RESPONSE = """{"findings": [
  {"document_url": "https://example.com/terms",
   "category": "limitation_of_liability",
   "user_impact": "concerning",
   "severity": "high",
   "confidence": 0.95,
   "label": "L",
   "rationale": "r",
   "text": "We shall not be liable for any indirect or consequential damages."}
]}"""


def _doc(url: str = "https://example.com/terms") -> LLMDocEntry:
    paragraphs = (
        "We shall not be liable for any indirect or consequential damages.",
        "These terms may be updated from time to time.",
    )
    return (paragraphs, url, "terms of service", None, None)


@pytest.fixture
def fresh_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("LEGAL_LLM_CACHE_DIR", str(tmp_path))
    monkeypatch.delenv("LEGAL_LLM_CACHE_DISABLED", raising=False)
    monkeypatch.setenv("GEMINI_API_KEY", "stub-key")
    # The default per-request pacing sleep is 5s to stay under the free-tier
    # rate limit; tests don't hit the real API so we skip it via ``time.sleep``.
    monkeypatch.setattr(llm_classifier.time, "sleep", lambda _s: None)
    return tmp_path


# ---------------------------------------------------------------------------
# Schema is passed to the SDK by default; pipeline reports structured mode
# ---------------------------------------------------------------------------


def test_default_call_passes_response_json_schema_to_config(fresh_cache: Path) -> None:
    captured_configs: list[object] = []
    fake_response = MagicMock()
    fake_response.text = _RESPONSE
    fake_client = MagicMock()

    def _generate(model, contents, config):
        captured_configs.append(config)
        return fake_response

    fake_client.models.generate_content.side_effect = _generate

    with patch.object(real_genai, "Client", return_value=fake_client):
        result = run_llm_hybrid_pipeline(
            [_doc()],
            config=LlmPipelineConfig(scope="per_document", verify="off"),
        )

    assert len(captured_configs) == 1
    schema = getattr(captured_configs[0], "response_json_schema", None)
    assert schema is not None
    # The pipeline meta records this run as structured.
    assert result.meta["generation_mode_counts"]["structured"] == 1
    assert result.meta["generation_mode_counts"]["unstructured"] == 0
    assert result.meta["per_document"][0]["generation_mode"] == "structured"


# ---------------------------------------------------------------------------
# Env opt-out turns schema off, recovery still parses the body
# ---------------------------------------------------------------------------


def test_env_opt_out_disables_structured_output(
    fresh_cache: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LEGAL_LLM_STRUCTURED_OUTPUT_DISABLED", "1")

    captured_configs: list[object] = []
    fake_response = MagicMock()
    fake_response.text = _RESPONSE
    fake_client = MagicMock()

    def _generate(model, contents, config):
        captured_configs.append(config)
        return fake_response

    fake_client.models.generate_content.side_effect = _generate

    with patch.object(real_genai, "Client", return_value=fake_client):
        result = run_llm_hybrid_pipeline(
            [_doc()],
            config=LlmPipelineConfig(scope="per_document", verify="off"),
        )

    assert getattr(captured_configs[0], "response_json_schema", None) is None
    assert result.meta["generation_mode_counts"]["unstructured"] == 1
    assert result.meta["generation_mode_counts"]["structured"] == 0


# ---------------------------------------------------------------------------
# Graceful degrade: SDK rejects schema → retry without it → success recorded as unstructured
# ---------------------------------------------------------------------------


def test_schema_rejection_falls_back_to_unstructured(fresh_cache: Path) -> None:
    fake_response = MagicMock()
    fake_response.text = _RESPONSE
    fake_client = MagicMock()
    captured_configs: list[object] = []

    def _generate(model, contents, config):
        captured_configs.append(config)
        # First call (schema attached) → raise an error mentioning the schema field.
        if getattr(config, "response_json_schema", None) is not None:
            raise ValueError("response_json_schema is not supported by this model variant")
        return fake_response

    fake_client.models.generate_content.side_effect = _generate

    with patch.object(real_genai, "Client", return_value=fake_client):
        result = run_llm_hybrid_pipeline(
            [_doc()],
            config=LlmPipelineConfig(scope="per_document", verify="off"),
        )

    assert len(captured_configs) == 2
    assert getattr(captured_configs[0], "response_json_schema", None) is not None
    assert getattr(captured_configs[1], "response_json_schema", None) is None
    assert result.meta["generation_mode_counts"]["unstructured"] == 1
    assert result.meta["generation_mode_counts"]["structured"] == 0
    # Findings still parse — the recovery ladder picks up the unstructured response.
    assert len(result.findings) == 1


# ---------------------------------------------------------------------------
# Cache served entries report ``cache`` rather than re-claiming the live mode
# ---------------------------------------------------------------------------


def test_cache_hit_records_generation_mode_cache(fresh_cache: Path) -> None:
    fake_response = MagicMock()
    fake_response.text = _RESPONSE
    fake_client = MagicMock()
    fake_client.models.generate_content.return_value = fake_response

    with patch.object(real_genai, "Client", return_value=fake_client):
        run_llm_hybrid_pipeline(
            [_doc()],
            config=LlmPipelineConfig(scope="per_document", verify="off"),
        )
        # Second run — same inputs — must come from cache.
        result = run_llm_hybrid_pipeline(
            [_doc()],
            config=LlmPipelineConfig(scope="per_document", verify="off"),
        )

    assert result.meta["generation_mode_counts"]["cache"] == 1
    assert result.meta["per_document"][0]["generation_mode"] == "cache"
