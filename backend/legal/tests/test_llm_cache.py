"""Tests for the file-based LLM response cache."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from legal import llm_cache
from legal.llm_classifier import _build_cache_key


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


@pytest.fixture
def cache_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("LEGAL_LLM_CACHE_DIR", str(tmp_path))
    monkeypatch.delenv("LEGAL_LLM_CACHE_DISABLED", raising=False)
    monkeypatch.setenv("GEMINI_API_KEY", "stub-key-for-tests")
    yield tmp_path / "llm"


# ---------------------------------------------------------------------------
# Key composition
# ---------------------------------------------------------------------------


def test_cache_key_changes_with_prompt_version() -> None:
    k1 = llm_cache.cache_key(
        document_content_hash="abc",
        prompt_version="v1.0",
        model_id="gemini-2.5-flash",
    )
    k2 = llm_cache.cache_key(
        document_content_hash="abc",
        prompt_version="v2.0",
        model_id="gemini-2.5-flash",
    )
    assert k1 != k2


def test_cache_key_changes_with_model_id() -> None:
    k1 = llm_cache.cache_key(
        document_content_hash="abc",
        prompt_version="v1.0",
        model_id="gemini-2.5-flash",
    )
    k2 = llm_cache.cache_key(
        document_content_hash="abc",
        prompt_version="v1.0",
        model_id="gemini-3.0-pro",
    )
    assert k1 != k2


def test_cache_key_changes_with_content_hash() -> None:
    k1 = llm_cache.cache_key(
        document_content_hash="abc",
        prompt_version="v1.0",
        model_id="gemini-2.5-flash",
    )
    k2 = llm_cache.cache_key(
        document_content_hash="def",
        prompt_version="v1.0",
        model_id="gemini-2.5-flash",
    )
    assert k1 != k2


def test_cache_key_discovery_vs_verify_distinct() -> None:
    k_disc = llm_cache.cache_key(
        document_content_hash="abc", prompt_version="v1.0", model_id="m", stage="discovery"
    )
    k_ver = llm_cache.cache_key(
        document_content_hash="abc", prompt_version="v1.0", model_id="m", stage="verify"
    )
    assert k_disc != k_ver


# ---------------------------------------------------------------------------
# Round-trip
# ---------------------------------------------------------------------------


def test_put_then_get_roundtrip(cache_dir: Path) -> None:
    key = "abcdef0123456789" * 4
    ok = llm_cache.put(
        key,
        response_text='{"findings": []}',
        model_id="gemini-2.5-flash",
        prompt_version="v1.0",
        document_content_hash="ddd",
    )
    assert ok
    entry = llm_cache.get(key)
    assert entry is not None
    assert entry.response_text == '{"findings": []}'
    assert entry.model_id == "gemini-2.5-flash"
    assert entry.prompt_version == "v1.0"


def test_get_miss_returns_none(cache_dir: Path) -> None:
    assert llm_cache.get("nonexistent" * 4) is None


def test_cache_disabled_short_circuits(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LEGAL_LLM_CACHE_DIR", str(tmp_path))
    monkeypatch.setenv("LEGAL_LLM_CACHE_DISABLED", "1")
    key = "deadbeef" * 8
    assert llm_cache.put(
        key,
        response_text="x",
        model_id="m",
        prompt_version="v",
        document_content_hash="h",
    ) is False
    assert llm_cache.get(key) is None


def test_clear_removes_all_entries(cache_dir: Path) -> None:
    for i in range(3):
        llm_cache.put(
            f"key{i:0>62}",
            response_text=f"r{i}",
            model_id="m",
            prompt_version="v",
            document_content_hash=f"h{i}",
        )
    removed = llm_cache.clear()
    assert removed == 3


# ---------------------------------------------------------------------------
# Integration with _call_gemini (cache hit skips the API)
# ---------------------------------------------------------------------------


def test_call_gemini_caches_response_then_serves_from_cache(cache_dir: Path) -> None:
    """First call hits the SDK; second identical call returns cached text without an SDK call."""
    from google import genai as real_genai

    from legal import llm_classifier

    captured: dict[str, int] = {"sdk_calls": 0}
    fake_response = MagicMock()
    fake_response.text = _RESPONSE
    fake_client = MagicMock()

    def _generate(*args, **kwargs):
        captured["sdk_calls"] += 1
        return fake_response

    fake_client.models.generate_content.side_effect = _generate

    with patch.object(real_genai, "Client", return_value=fake_client):
        # First call → live SDK, cache write.
        text1 = llm_classifier._call_gemini(
            "user message",
            request_delay=0.0,
            system_instruction="sys",
            model_chain=("gemini-2.5-flash",),
        )
        # Second call → must come from cache; SDK count must not increase.
        text2 = llm_classifier._call_gemini(
            "user message",
            request_delay=0.0,
            system_instruction="sys",
            model_chain=("gemini-2.5-flash",),
        )
        assert text1 == text2 == _RESPONSE
        assert captured["sdk_calls"] == 1

        # Different model id ⇒ different key ⇒ live call again.
        llm_classifier._call_gemini(
            "user message",
            request_delay=0.0,
            system_instruction="sys",
            model_chain=("gemini-3.0-pro",),
        )
        assert captured["sdk_calls"] == 2


def test_build_cache_key_stable_for_same_inputs() -> None:
    k1 = _build_cache_key(
        user_message="hello",
        system_instruction="sys",
        model_id="gemini-2.5-flash",
        stage="discovery",
    )
    k2 = _build_cache_key(
        user_message="hello",
        system_instruction="sys",
        model_id="gemini-2.5-flash",
        stage="discovery",
    )
    assert k1 == k2


def test_build_cache_key_differs_on_user_message() -> None:
    k1 = _build_cache_key(
        user_message="hello",
        system_instruction="sys",
        model_id="m",
        stage="discovery",
    )
    k2 = _build_cache_key(
        user_message="world",
        system_instruction="sys",
        model_id="m",
        stage="discovery",
    )
    assert k1 != k2
