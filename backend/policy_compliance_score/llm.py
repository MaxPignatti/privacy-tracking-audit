from __future__ import annotations

import json
import logging
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

from .models import PolicyLlmResult


PROMPT_VERSION = "policy-compliance-v1"
DEFAULT_REQUEST_DELAY = 5.0
STAGE = "policy_compliance"

logger = logging.getLogger("policy_compliance_score.llm")

_BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from legal import llm_cache  # noqa: E402
from legal.llm_retry import (  # noqa: E402
    DEEP_MODEL_CHAIN,
    DEFAULT_LLM_MODEL,
    GeminiCallFailed,
    GeminiCallMeta,
    call_with_model_chain,
    ensure_llm_logging,
    paced_delay_seconds,
)


_SYSTEM_PROMPT = """\
You are a privacy compliance evaluator.
Compare legal policy claims with observed browser behaviour from a tracking audit.

Use only the JSON provided by the user. Do not invent domains, clauses, legal findings,
or audit signals. Your job is to identify whether what the site actually does matches
what its policy says.

Evaluate the GDPR topics supplied in gdpr_evaluation_framework when evidence is
available: transparency, purpose limitation, data minimization, lawfulness/consent,
profiling and automated decision-making, third-party sharing, international transfers,
consent quality, and user-rights coverage.

Return one JSON object only:
{
  "overall_alignment": "<aligned|mostly_aligned|partially_aligned|misaligned|unknown>",
  "confidence": <float 0.0-1.0>,
  "summary": "<one concise sentence>",
  "findings": [
    {
      "topic": "<data-use topic>",
      "status": "<aligned|potential_mismatch|mismatch|insufficient_policy|insufficient_audit>",
      "severity": "<info|low|medium|high>",
      "confidence": <float 0.0-1.0>,
      "penalty": <number 0-20>,
      "policy_claim": "<what the policy says or fails to say>",
      "observed_behavior": "<what the audit observed>",
      "rationale": "<why this is aligned or not>",
      "legal_finding_ids": ["<ids from legal findings when relevant>"],
      "audit_signal_keys": ["<tracking_audit fields used>"]
    }
  ]
}

Status rules:
- aligned: policy clearly discloses the observed behaviour and no contradiction is visible.
- potential_mismatch: behaviour may be broader or earlier than the policy suggests, but evidence is ambiguous.
- mismatch: observed behaviour contradicts a specific policy claim or protective limitation.
- insufficient_policy: material behaviour is observed but no relevant policy disclosure/claim is present.
- insufficient_audit: policy claim cannot be checked with the available audit signals.

Penalty rules:
- Penalize only mismatch, potential_mismatch, and insufficient_policy.
- Do not penalize risky behaviour merely because it exists; the separate tracking_score already measures technical privacy risk.
- Use higher penalties for concrete contradictions involving consent, profiling, third-party sharing, PII, or tracking after reject.
- Use 0 penalty for aligned and insufficient_audit findings.
- Do not treat post-reject behaviour as a concrete mismatch unless the audit shows the reject interaction succeeded.
- Retention and user-rights coverage may be treated as transparency gaps when the policy evidence is available.
- Do not create scored findings for topics outside privacy compliance, such as generic contract terms or security headers.

Return raw JSON, with no markdown fences and no explanation outside JSON.\
"""

_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["overall_alignment", "confidence", "summary", "findings"],
    "properties": {
        "overall_alignment": {
            "type": "string",
            "enum": [
                "aligned",
                "mostly_aligned",
                "partially_aligned",
                "misaligned",
                "unknown",
            ],
        },
        "confidence": {"type": "number"},
        "summary": {"type": "string"},
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "required": [
                    "topic",
                    "status",
                    "severity",
                    "confidence",
                    "penalty",
                    "policy_claim",
                    "observed_behavior",
                    "rationale",
                    "legal_finding_ids",
                    "audit_signal_keys",
                ],
                "properties": {
                    "topic": {"type": "string"},
                    "status": {
                        "type": "string",
                        "enum": [
                            "aligned",
                            "potential_mismatch",
                            "mismatch",
                            "insufficient_policy",
                            "insufficient_audit",
                        ],
                    },
                    "severity": {
                        "type": "string",
                        "enum": ["info", "low", "medium", "high"],
                    },
                    "confidence": {"type": "number"},
                    "penalty": {"type": "number"},
                    "policy_claim": {"type": "string"},
                    "observed_behavior": {"type": "string"},
                    "rationale": {"type": "string"},
                    "legal_finding_ids": {
                        "type": "array",
                        "items": {"type": "string"},
                    },
                    "audit_signal_keys": {
                        "type": "array",
                        "items": {"type": "string"},
                    },
                },
            },
        },
    },
}


def call_policy_alignment_llm(
    comparison_input: dict[str, Any],
    *,
    request_delay: float = DEFAULT_REQUEST_DELAY,
    model_chain: tuple[str, ...] | None = None,
) -> PolicyLlmResult:
    chain = model_chain or DEEP_MODEL_CHAIN
    user_message = json.dumps(
        comparison_input,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    primary_model = chain[0]
    content_fingerprint = _content_fingerprint(user_message)
    cache_key = _cache_key(
        content_fingerprint=content_fingerprint,
        model_id=primary_model,
    )
    cached = llm_cache.get(cache_key)
    if cached is not None:
        return PolicyLlmResult(
            payload=parse_policy_alignment_response(cached.response_text),
            meta={
                "prompt_version": PROMPT_VERSION,
                "stage": STAGE,
                "generation_mode": "cache",
                "used_model": cached.model_id,
                "primary_model": primary_model,
                "model_chain": list(chain),
                "api_outcome": "cache",
            },
        )

    raw_text, call_meta, generation_mode = _call_gemini(
        user_message,
        request_delay=request_delay,
        model_chain=chain,
    )
    used_model = call_meta.used_model or primary_model
    llm_cache.put(
        _cache_key(content_fingerprint=content_fingerprint, model_id=used_model),
        response_text=raw_text,
        model_id=used_model,
        prompt_version=PROMPT_VERSION,
        document_content_hash=content_fingerprint,
        stage=STAGE,
    )

    return PolicyLlmResult(
        payload=parse_policy_alignment_response(raw_text),
        meta={
            "prompt_version": PROMPT_VERSION,
            "stage": STAGE,
            "generation_mode": generation_mode,
            "used_model": used_model,
            "primary_model": primary_model,
            "model_chain": list(chain),
            "api_outcome": call_meta.outcome,
            "retry_attempts": call_meta.retries,
            "api_status_code": call_meta.status_code,
            "fallback_chain_index": call_meta.fallback_chain_index,
            "fallback_reason": call_meta.fallback_reason,
        },
    )


def parse_policy_alignment_response(raw: str) -> dict[str, Any]:
    text = raw.strip()
    fence = re.match(r"^```(?:json)?\s*(.*?)\s*```$", text, flags=re.IGNORECASE | re.DOTALL)
    if fence:
        text = fence.group(1).strip()

    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        start = text.find("{")
        end = text.rfind("}")
        if start == -1 or end == -1 or end <= start:
            raise
        data = json.loads(text[start : end + 1])

    if not isinstance(data, dict):
        raise ValueError("policy alignment LLM response must be a JSON object")
    if not isinstance(data.get("findings", []), list):
        raise ValueError("policy alignment LLM response field 'findings' must be a list")
    return data


def _call_gemini(
    user_message: str,
    *,
    request_delay: float,
    model_chain: tuple[str, ...],
) -> tuple[str, GeminiCallMeta, str]:
    from google import genai
    from google.genai import types

    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError(
            "GEMINI_API_KEY is not set. Add it to your .env file or environment."
        )

    client = genai.Client(api_key=api_key)
    pacing = paced_delay_seconds(request_delay)
    if pacing > 0:
        time.sleep(pacing)

    generation_mode = "structured" if _structured_output_enabled() else "unstructured"

    def _live_call_for_model(model_id: str) -> str:
        nonlocal generation_mode
        logger.info("gemini_request stage=%s model=%s", STAGE, model_id)
        config_kwargs: dict[str, Any] = {
            "system_instruction": _SYSTEM_PROMPT,
            "response_mime_type": "application/json",
            "temperature": 0.1,
            "max_output_tokens": 8192,
        }
        thinking = _thinking_config_for_model(model_id)
        if thinking is not None:
            config_kwargs["thinking_config"] = thinking
        if _structured_output_enabled():
            config_kwargs["response_json_schema"] = _RESPONSE_SCHEMA
        config = types.GenerateContentConfig(**config_kwargs)
        while True:
            try:
                response = client.models.generate_content(
                    model=model_id,
                    contents=user_message,
                    config=config,
                )
                return response.text
            except Exception as exc:
                if "response_json_schema" in config_kwargs and _is_schema_rejection(exc):
                    config_kwargs.pop("response_json_schema", None)
                    config = types.GenerateContentConfig(**config_kwargs)
                    generation_mode = "unstructured"
                    logger.warning(
                        "gemini_schema_degrade stage=%s model=%s error=%s",
                        STAGE,
                        model_id,
                        str(exc)[:240],
                    )
                    continue
                raise

    try:
        text, meta = call_with_model_chain(
            _live_call_for_model,
            model_chain=model_chain,
            stage=STAGE,
            sleep_fn=time.sleep,
        )
        return text, meta, generation_mode
    except GeminiCallFailed as exc:
        raise RuntimeError(
            f"Gemini API failed for stage={STAGE} model={exc.meta.used_model} "
            f"(status={exc.meta.status_code}, reason={exc.meta.error_reason}, "
            f"retries={exc.meta.retries}, chain_index={exc.meta.fallback_chain_index}): "
            f"{exc.meta.last_error}"
        ) from exc.original


def _thinking_config_for_model(model_id: str):
    from google.genai import types

    lower = model_id.lower()
    if "gemini-3" in lower:
        return types.ThinkingConfig(thinking_level=types.ThinkingLevel.HIGH)
    if "gemini-2.5" in lower:
        return types.ThinkingConfig(thinking_budget=8000)
    return None


def _structured_output_enabled() -> bool:
    return os.environ.get(
        "POLICY_COMPLIANCE_LLM_STRUCTURED_OUTPUT_DISABLED",
        "",
    ).strip() not in ("1", "true", "TRUE", "yes")


def _is_schema_rejection(exc: Exception) -> bool:
    msg = str(exc).lower()
    return (
        "response_json_schema" in msg
        or "response_schema" in msg
        or ("schema" in msg and "support" in msg)
    )


def _content_fingerprint(user_message: str) -> str:
    return llm_cache.content_hash(f"{_SYSTEM_PROMPT}\n--USER--\n{user_message}")


def _cache_key(*, content_fingerprint: str, model_id: str) -> str:
    return llm_cache.cache_key(
        document_content_hash=content_fingerprint,
        prompt_version=PROMPT_VERSION,
        model_id=model_id,
        stage=STAGE,
    )


__all__ = [
    "DEFAULT_LLM_MODEL",
    "PROMPT_VERSION",
    "call_policy_alignment_llm",
    "ensure_llm_logging",
    "parse_policy_alignment_response",
]
