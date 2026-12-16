"""Tests for Gemini retry/backoff and deep-scan failure telemetry."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from legal.llm_classifier import LLMDocEntry, _call_gemini, apply_llm_discovery_detailed
from legal.llm_retry import (
    GeminiCallFailed,
    call_with_gemini_retry,
    call_with_model_chain,
    classify_gemini_error,
)


_DISCOVERY_OK = '{"findings": []}'


def _doc(url: str, marker: str) -> LLMDocEntry:
    return (
        (f"Paragraph about liability for {marker}.",),
        url,
        "terms of service",
        None,
        None,
    )


def test_classify_429_is_retryable() -> None:
    info = classify_gemini_error(Exception("429 Too Many Requests RESOURCE_EXHAUSTED"))
    assert info.retryable is True
    assert info.status_code == 429
    assert info.reason == "RESOURCE_EXHAUSTED"
    info503 = classify_gemini_error(Exception("503 Service Unavailable UNAVAILABLE"))
    assert info503.retryable is True
    assert info503.status_code == 503


def test_call_with_gemini_retry_recovers_after_429() -> None:
    calls = {"n": 0}
    sleeps: list[float] = []

    def fn() -> str:
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("429 RESOURCE_EXHAUSTED")
        return "ok"

    value, meta = call_with_gemini_retry(
        fn,
        stage="discovery",
        model_id="test-model",
        max_retries=2,
        sleep_fn=sleeps.append,
    )
    assert value == "ok"
    assert meta.outcome == "recovered"
    assert meta.retries == 1
    assert len(sleeps) == 1


def test_call_with_gemini_retry_does_not_retry_auth_errors() -> None:
    with pytest.raises(GeminiCallFailed) as excinfo:
        call_with_gemini_retry(
            lambda: (_ for _ in ()).throw(RuntimeError("401 invalid API key")),
            stage="discovery",
            model_id="test-model",
            max_retries=3,
            sleep_fn=lambda _s: None,
        )
    assert excinfo.value.meta.retries == 0
    assert excinfo.value.meta.outcome == "failed"
    assert excinfo.value.meta.status_code is None


def test_call_with_model_chain_falls_back_on_429() -> None:
    calls: list[str] = []

    def fn(model_id: str) -> str:
        calls.append(model_id)
        if model_id == "model-a":
            raise RuntimeError("429 RESOURCE_EXHAUSTED")
        return "ok"

    value, meta = call_with_model_chain(
        fn,
        model_chain=("model-a", "model-b"),
        stage="discovery",
        sleep_fn=lambda _s: None,
        max_retries_per_model=0,
    )
    assert value == "ok"
    assert calls == ["model-a", "model-b"]
    assert meta.used_model == "model-b"
    assert meta.fallback_chain_index == 1
    assert meta.fallback_reason == "quota_exhausted"


def test_call_with_model_chain_no_fallback_on_auth_error() -> None:
    with pytest.raises(GeminiCallFailed):
        call_with_model_chain(
            lambda _model_id: (_ for _ in ()).throw(RuntimeError("401 invalid API key")),
            model_chain=("model-a", "model-b"),
            stage="discovery",
            sleep_fn=lambda _s: None,
            max_retries_per_model=0,
        )


@patch("legal.llm_classifier._call_gemini")
def test_deep_discovery_continues_when_one_document_api_fails(mock_call) -> None:
    import legal.llm_classifier as lc
    from legal.llm_retry import GeminiCallMeta

    def _dispatch(user_message: str, **kwargs: object) -> str:
        if "doc-a" in user_message:
            lc._last_call_meta = GeminiCallMeta(
                outcome="failed",
                attempts=4,
                retries=3,
                status_code=429,
                error_reason="RESOURCE_EXHAUSTED",
                last_error="quota exceeded",
            )
            raise RuntimeError(
                "Gemini API failed for stage=discovery model=gemini-2.5-flash "
                "(status=429, reason=RESOURCE_EXHAUSTED, retries=3): quota exceeded"
            )
        lc._last_call_meta = GeminiCallMeta(
                outcome="ok",
                attempts=1,
                retries=0,
                used_model="gemini-2.5-flash",
                fallback_chain_index=1,
                fallback_reason="quota_exhausted",
            )
        return _DISCOVERY_OK

    mock_call.side_effect = _dispatch

    result = apply_llm_discovery_detailed(
        [
            _doc("https://example.com/doc-a", "a"),
            _doc("https://example.com/doc-b", "b"),
        ],
        scope="per_document",
        request_delay=0.0,
    )

    assert len(result.per_document) == 2
    failed = next(r for r in result.per_document if r.url.endswith("doc-a"))
    ok = next(r for r in result.per_document if r.url.endswith("doc-b"))
    assert failed.parse_status == "api_error"
    assert failed.api_status_code == 429
    assert failed.retry_attempts == 3
    assert failed.api_outcome == "failed"
    assert ok.parse_status == "clean"
    assert ok.api_outcome == "ok"
    assert ok.used_model == "gemini-2.5-flash"
    assert ok.fallback_chain_index == 1


@patch("legal.llm_classifier.llm_cache.get", return_value=None)
@patch("legal.llm_classifier.llm_cache.put")
@patch("legal.llm_classifier.time.sleep")
@patch("legal.llm_classifier.paced_delay_seconds", return_value=0.0)
def test_call_gemini_retries_429_then_succeeds(
    _paced,
    mock_sleep,
    _cache_put,
    _cache_get,
    monkeypatch,
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    calls = {"n": 0}
    fake_response = MagicMock()
    fake_response.text = _DISCOVERY_OK
    fake_client = MagicMock()

    def _generate(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("429 RESOURCE_EXHAUSTED retry in 1s")
        return fake_response

    fake_client.models.generate_content.side_effect = _generate

    with patch("google.genai.Client", return_value=fake_client):
        text = _call_gemini(
            "analyze this",
            request_delay=0.0,
            model_chain=("gemini-2.5-flash",),
        )

    assert text == _DISCOVERY_OK
    assert calls["n"] == 2
    assert mock_sleep.call_count >= 1
    import legal.llm_classifier as lc

    assert lc._last_call_meta is not None
    assert lc._last_call_meta.used_model == "gemini-2.5-flash"
