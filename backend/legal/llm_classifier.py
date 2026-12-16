"""LLM-based clause classification using Google Gemini (free API tier).

Supports any document language (English, Italian, …).  The rationale field
is always written in English so it is consistent with the rest of the pipeline.

Requires:
  pip install -r requirements-llm.txt          # google-genai
  GEMINI_API_KEY in .env or environment         # https://aistudio.google.com/apikey
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
from dataclasses import dataclass
from typing import Literal

from legal import llm_cache
from legal.llm_grounding import apply_grounding_to_confidence, full_document_text, quote_grounded_in_text
from legal.llm_json_recovery import RecoveryResult, parse_findings_response
from legal.llm_retry import (
    DEEP_MODEL_CHAIN,
    DEFAULT_LLM_MODEL,
    GeminiCallFailed,
    GeminiCallMeta,
    call_with_model_chain,
    call_with_gemini_retry,
    paced_delay_seconds,
)
from legal.schema import Evidence, Finding, Severity

logger = logging.getLogger("legal.llm")

# Stable identifier for the discovery+verify prompts; bumped when prompt text changes
# in a way that should invalidate cached responses or benchmark snapshots. Bumping
# also invalidates the on-disk LLM response cache.
PROMPT_VERSION = "v1.2-high-thinking"

# JSON schemas for structured Gemini output; recovery in llm_json_recovery is the fallback.

_DISCOVERY_RESPONSE_SCHEMA: dict[str, object] = {
    "type": "object",
    "required": ["findings"],
    "properties": {
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "required": [
                    "document_url",
                    "category",
                    "user_impact",
                    "severity",
                    "confidence",
                    "label",
                    "rationale",
                    "text",
                ],
                "properties": {
                    "document_url": {"type": "string"},
                    "category": {"type": "string"},
                    "user_impact": {
                        "type": "string",
                        "enum": ["concerning", "protective", "informational", "mixed"],
                    },
                    "severity": {
                        "type": "string",
                        "enum": ["low", "medium", "high"],
                    },
                    "confidence": {"type": "number"},
                    "label": {"type": "string"},
                    "rationale": {"type": "string"},
                    "text": {"type": "string"},
                },
            },
        }
    },
}

_VERIFY_RESPONSE_SCHEMA: dict[str, object] = {
    "type": "object",
    "required": ["verifications"],
    "properties": {
        "verifications": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["index", "accepted"],
                "properties": {
                    "index": {"type": "integer"},
                    "accepted": {"type": "boolean"},
                    "category": {"type": "string"},
                    "user_impact": {
                        "type": "string",
                        "enum": ["concerning", "protective", "informational", "mixed"],
                    },
                    "confidence": {"type": "number"},
                    "reason": {"type": "string"},
                },
            },
        }
    },
}


def _structured_output_enabled() -> bool:
    """Module-level toggle, env-overridable so CI / tests can disable it."""
    return os.environ.get("LEGAL_LLM_STRUCTURED_OUTPUT_DISABLED", "").strip() not in (
        "1",
        "true",
        "TRUE",
        "yes",
    )

# Default deep-scan model and ordered fallback chain live in legal.llm_retry.

# Minimum gap between requests (seconds) to stay under 15 req/min free-tier RPM.
_DEFAULT_REQUEST_DELAY = 5.0

# Generous reasoning budget for Gemini 2.5 models (tokens). Deep scans prioritise
# clause-detection accuracy over token savings; quota headroom is typically ample.
_THINKING_BUDGET_25 = 8000

# Map LLM category strings → (rule_id, category_id, category_label, default_severity).
_CATEGORY_MAP: dict[str, tuple[str, str, str, Severity]] = {
    "limitation_of_liability": (
        "r_limitation_liability_llm",
        "cat_limitation_of_liability",
        "limitation_of_liability",
        Severity.HIGH,
    ),
    "unilateral_change": (
        "r_unilateral_change_llm",
        "cat_unilateral_change",
        "unilateral_change",
        Severity.MEDIUM,
    ),
    "unilateral_termination": (
        "r_unilateral_termination_llm",
        "cat_unilateral_termination",
        "unilateral_termination",
        Severity.MEDIUM,
    ),
    "arbitration": (
        "r_arbitration_llm",
        "cat_arbitration",
        "arbitration",
        Severity.MEDIUM,
    ),
    "jurisdiction": (
        "r_jurisdiction_llm",
        "cat_jurisdiction",
        "jurisdiction",
        Severity.MEDIUM,
    ),
    "choice_of_law": (
        "r_choice_of_law_llm",
        "cat_choice_of_law",
        "choice_of_law",
        Severity.MEDIUM,
    ),
    "content_removal": (
        "r_content_removal_llm",
        "cat_content_removal",
        "content_removal",
        Severity.MEDIUM,
    ),
    "broad_license_grant": (
        "e_broad_license_grant_llm",
        "cat_broad_license_grant",
        "broad_license_grant",
        Severity.HIGH,
    ),
    "data_sharing": (
        "r_data_sharing_llm",
        "cat_data_sharing",
        "data_sharing",
        Severity.MEDIUM,
    ),
    "class_action_waiver": (
        "r_class_action_waiver_llm",
        "cat_class_action_waiver",
        "class_action_waiver",
        Severity.HIGH,
    ),
    "tracking": (
        "r_tracking_llm",
        "cat_tracking",
        "tracking",
        Severity.LOW,
    ),
    "positive_disclosure": (
        "r_positive_disclosure_llm",
        "cat_positive_disclosure",
        "positive_disclosure",
        Severity.INFO,
    ),
    "other": (
        "r_other_llm",
        "cat_other",
        "other",
        Severity.LOW,
    ),
}

_SEVERITY_MAP: dict[str, Severity] = {
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}

_DISCOVERY_SYSTEM_PROMPT = """\
You are a legal analyst specializing in consumer protection and digital rights.
You will receive one or more legal documents (Terms of Service, Privacy Policy, Cookie Policy, etc.) \
for the same website, each clearly delimited. Analyze ALL of them and identify every clause \
that is important for users to know about — both problematic and protective.

Return a single JSON object in this EXACT format (no other text, no markdown fences):
{
  "findings": [
    {
      "document_url": "<exact URL of the document this finding comes from>",
      "category": "<category>",
      "user_impact": "<protective|informational|concerning|mixed>",
      "severity": "<high|medium|low|info>",
      "confidence": <float 0.0–1.0>,
      "label": "<short descriptive label, max 60 chars>",
      "rationale": "<one sentence explanation in English, max 200 chars>",
      "text": "<exact quoted text from the document, max 400 chars>"
    }
  ]
}

The "confidence" field must reflect how certain you are that the clause is genuinely present and
correctly categorized:
- 0.95–1.0  → clause is explicit, unambiguous, exact wording confirms it
- 0.80–0.94 → clause is clearly present but slightly implicit or paraphrased
- 0.60–0.79 → clause is probable but requires interpretation
- below 0.6 → uncertain; only include if still worth flagging

Valid categories:
- limitation_of_liability   → Company limits responsibility for damages (severity: high)
- unilateral_change         → Company can change terms without user consent (severity: medium)
- unilateral_termination    → Company can terminate account/service at will (severity: medium)
- arbitration               → Forces disputes to arbitration, waives jury trial (severity: medium)
- jurisdiction              → Specifies courts/jurisdiction unfavorable to users (severity: medium)
- choice_of_law             → Specifies governing law unfavorable to users (severity: medium)
- content_removal           → Company can remove user content without notice (severity: medium)
- broad_license_grant       → Company claims broad/perpetual rights to user content (severity: high)
- data_sharing              → Shares or sells user data with third parties (severity: medium)
- class_action_waiver       → Prohibits class action lawsuits against the company (severity: high)
- tracking                  → Extensive tracking, profiling, or behavioral monitoring (severity: low)
- positive_disclosure       → User-protective clause, transparency, or explicit user right (severity: info, user_impact: protective or informational)
- other                     → Other notable clause not covered above (severity: low)

user_impact (REQUIRED for every finding):
- protective      → Clause limits company power or grants a concrete user right (no sale, deletion, opt-out, EU-only storage, ownership retained)
- informational   → Transparency / GDPR rights explanation without strong user benefit
- concerning      → Clause is unfavorable to users (use with risk categories above)
- mixed           → Both benefits and drawbacks, or conditional on user action

Rules:
- Include BOTH concerning and user-protective clauses when present; aim for at least 2 protective/informational findings per document when they exist.
- Set user_impact=protective for no-sale commitments, easy account deletion, advance change notice, arbitration opt-out, liability carve-outs, content ownership retained.
- Set user_impact=concerning for genuinely unfavorable clauses; do not mark risk clauses as protective unless the quote itself is user-favorable.
- Documents may be in ANY language (English, Italian, French, German…). Analyze them correctly.
- Always set "document_url" to the exact URL printed in the document header.
- Quote the actual clause text from the document verbatim (truncate if too long).
- Write "rationale" ALWAYS in English, regardless of the document language.
- Be precise: only flag clauses that are genuinely present, not inferred or assumed.
- Use severity "info" for positive_disclosure or any finding with user_impact protective/informational.
- Use severity high/medium/low only when user_impact is concerning or mixed.
- Return ONLY the raw JSON object, no markdown, no explanation.\
"""

_TOS_DISCOVERY_EXTRA = """\

This document is a Terms of Service / Terms of Use agreement. Perform an exhaustive clause-by-clause review:
- Read the ENTIRE document; do not stop after the first few sections.
- Pay special attention to: limitation of liability, indemnification, unilateral change/termination,
  arbitration, class action waiver, jurisdiction, choice of law, broad license grants, and content removal.
- Contractual clauses are often buried in numbered sections — scan all of them.
- Flag both user-harmful clauses AND user-protective disclosures (positive_disclosure).\
"""

_VERIFY_SYSTEM_PROMPT = """\
You verify proposed legal clause findings against source documents.
For each proposed finding, decide whether the quoted text genuinely supports the claimed category.

Return a single JSON object in this EXACT format (no other text, no markdown fences):
{
  "verifications": [
    {
      "index": <0-based index matching the input list>,
      "accepted": <true|false>,
      "category": "<category from the valid list>",
      "user_impact": "<protective|informational|concerning|mixed>",
      "confidence": <float 0.0–1.0>,
      "reason": "<one sentence in English, max 200 chars>"
    }
  ]
}

Valid categories (same as discovery):
limitation_of_liability, unilateral_change, unilateral_termination, arbitration, jurisdiction,
choice_of_law, content_removal, broad_license_grant, data_sharing, class_action_waiver,
tracking, positive_disclosure, other

Rules:
- Set accepted=false if the quote is missing, hallucinated, or does not support the category.
- Set accepted=true only when the quote clearly supports the category.
- Adjust confidence down when the match is implicit or ambiguous.
- Return ONLY the raw JSON object.\
"""

# Backward-compatible alias.
_SYSTEM_PROMPT = _DISCOVERY_SYSTEM_PROMPT


def _is_terms_of_service_doc_type(doc_type: str) -> bool:
    normalized = doc_type.strip().lower().replace("_", " ")
    return "terms" in normalized or normalized in {"tos", "terms of use", "terms and conditions"}


def _discovery_prompt_for_doc_type(doc_type: str) -> str:
    """Return a focused discovery prompt; ToS documents get exhaustive instructions."""
    if _is_terms_of_service_doc_type(doc_type):
        return _DISCOVERY_SYSTEM_PROMPT + _TOS_DISCOVERY_EXTRA
    return _DISCOVERY_SYSTEM_PROMPT


def llm_classifier_available() -> bool:
    """Return True if google-genai is importable and GEMINI_API_KEY is set."""
    if not os.environ.get("GEMINI_API_KEY"):
        return False
    try:
        from google import genai  # noqa: F401

        return True
    except ImportError:
        return False


def _find_paragraph_index(quoted: str, paragraphs: tuple[str, ...]) -> int:
    """Return the 0-based paragraph index that best contains the quoted text."""
    needle = quoted.strip()[:120]
    if not needle:
        return 0
    needle_lower = needle.lower()
    for i, para in enumerate(paragraphs):
        if needle_lower in para.lower():
            return i
    needle_tokens = set(re.findall(r"\b\w+\b", needle_lower))
    best_idx, best_score = 0, -1
    for i, para in enumerate(paragraphs):
        score = len(needle_tokens & set(re.findall(r"\b\w+\b", para.lower())))
        if score > best_score:
            best_score, best_idx = score, i
    return best_idx


def _decode_json(raw: str) -> dict:
    """Strip optional markdown fences and parse JSON.

    Uses :func:`legal.llm_json_recovery.parse_findings_response` so verify
    responses inherit the same recovery ladder as discovery (markdown fences,
    trailing commas, unterminated trailing string). When recovery cannot
    salvage the payload this still raises ``ValueError`` so callers that have
    not been migrated to the recovery API keep working unchanged.
    """
    result = parse_findings_response(raw)
    if result.data is not None:
        return result.data
    raise ValueError(
        f"LLM returned invalid JSON: {result.error}\nRaw response (first 400 chars): {raw[:400]}"
    )


def _parse_confidence(raw: object) -> float:
    """Clamp and validate the LLM-provided confidence to [0.5, 1.0]."""
    try:
        val = float(raw)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0.85
    return round(max(0.5, min(1.0, val)), 4)


def _parse_user_impact(raw: object, *, category: str) -> str:
    if isinstance(raw, str):
        normalized = raw.strip().lower()
        if normalized in ("protective", "informational", "concerning", "mixed"):
            return normalized
    if category == "positive_disclosure":
        return "protective"
    return "concerning"


def _severity_for_finding(
    severity_raw: str,
    default_severity: Severity,
    user_impact: str,
    category: str,
) -> Severity:
    if user_impact in ("protective", "informational"):
        return Severity.INFO
    if category == "positive_disclosure":
        return Severity.INFO
    return _SEVERITY_MAP.get(severity_raw, default_severity)


def _make_finding(
    item: dict,
    *,
    url: str,
    model_id: str,
    paragraphs: tuple[str, ...],
    paragraph_spans: tuple[tuple[int, int], ...] | None,
    section_labels: tuple[str | None, ...] | None,
    drop_ungrounded: bool = True,
    ungrounded_confidence_cap: float = 0.65,
) -> Finding | None:
    """Convert one LLM finding dict into a Finding, or return None if invalid."""
    category = str(item.get("category", "other")).strip().lower()
    severity_raw = str(item.get("severity", "low")).strip().lower()
    label = str(item.get("label", category)).strip()[:80]
    rationale = str(item.get("rationale", "")).strip()[:250]
    quoted = str(item.get("text", "")).strip()[:500]

    if not quoted or not rationale:
        return None

    cat_info = _CATEGORY_MAP.get(category, _CATEGORY_MAP["other"])
    rule_id, category_id, category_label, default_severity = cat_info
    user_impact = _parse_user_impact(item.get("user_impact"), category=category)
    severity = _severity_for_finding(severity_raw, default_severity, user_impact, category)
    confidence = _parse_confidence(item.get("confidence", 0.85))

    doc_text = full_document_text(paragraphs)
    grounding = quote_grounded_in_text(quoted, doc_text)
    adjusted_conf, grounding_trace = apply_grounding_to_confidence(
        confidence,
        grounding,
        drop_ungrounded=drop_ungrounded,
        ungrounded_confidence_cap=ungrounded_confidence_cap,
    )
    if adjusted_conf is None:
        return None
    confidence = adjusted_conf

    p_idx = _find_paragraph_index(quoted, paragraphs)
    use_spans = paragraph_spans is not None and len(paragraph_spans) == len(paragraphs)
    use_sections = section_labels is not None and len(section_labels) == len(paragraphs)

    char_offset: int | None = (
        paragraph_spans[p_idx][0] if use_spans and p_idx < len(paragraph_spans) else None
    )
    section: str | None = (
        section_labels[p_idx] if use_sections and p_idx < len(section_labels) else None
    )

    score_trace: dict[str, object] = {
        "detector": "llm",
        "model": model_id,
        "llm_category": category,
        "llm_user_impact": user_impact,
        "user_impact": user_impact,
        "llm_confidence_raw": _parse_confidence(item.get("confidence", 0.85)),
        "final_confidence": confidence,
    }
    score_trace.update(grounding_trace)

    return Finding(
        id=rule_id,
        category_id=category_id,
        category=category_label,
        risk_category=category_label,
        severity=severity,
        confidence=confidence,
        label=label,
        rationale=rationale,
        detector="llm",
        score_trace=score_trace,
        evidence=Evidence(
            url=url,
            section=section,
            paragraph_index=p_idx,
            sentence_index=0,
            text=quoted,
            char_offset=char_offset,
        ),
    )


def _parse_discovery_response(
    raw: str,
    *,
    doc_by_url: dict[str, LLMDocEntry],
    fallback_url: str,
    model_id: str,
    drop_ungrounded: bool,
    ungrounded_confidence_cap: float,
) -> tuple[list[Finding], int, RecoveryResult]:
    """
    Parse a discovery LLM response with best-effort JSON recovery.

    Returns ``(findings, raw_item_count, recovery_result)`` where
    ``recovery_result.status`` is one of ``clean | repaired |
    truncated_recovered | failed``. When status is ``failed`` the caller
    receives an empty findings list and zero raw items, but no exception
    is raised — robust per-document isolation is the responsibility of
    :func:`_discovery_per_document` / :func:`run_llm_hybrid_pipeline`.
    """
    recovery = parse_findings_response(raw)
    if recovery.data is None:
        return [], 0, recovery

    raw_items = recovery.data.get("findings", [])
    if not isinstance(raw_items, list):
        return (
            [],
            0,
            RecoveryResult(
                status="failed",
                data=None,
                error=f"'findings' is not a list in LLM response (got {type(raw_items).__name__})",
            ),
        )

    raw_count = len(raw_items)
    results: list[Finding] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        doc_url = str(item.get("document_url", "")).strip()
        if doc_url not in doc_by_url:
            doc_url = fallback_url
        paragraphs, url, _, paragraph_spans, section_labels = doc_by_url[doc_url]
        f = _make_finding(
            item,
            url=url,
            model_id=model_id,
            paragraphs=paragraphs,
            paragraph_spans=paragraph_spans,
            section_labels=section_labels,
            drop_ungrounded=drop_ungrounded,
            ungrounded_confidence_cap=ungrounded_confidence_cap,
        )
        if f is not None:
            results.append(f)
    return results, raw_count, recovery


# Type alias for a single document entry passed to the batch classifier.
# (paragraphs, url, doc_type, paragraph_spans, section_labels)
LLMDocEntry = tuple[
    tuple[str, ...],
    str,
    str,
    tuple[tuple[int, int], ...] | None,
    tuple[str | None, ...] | None,
]


def _build_discovery_sections(documents: list[LLMDocEntry]) -> list[str]:
    sections: list[str] = []
    for idx, (paragraphs, url, doc_type, _, _) in enumerate(documents, 1):
        full_text = full_document_text(paragraphs)
        if not full_text.strip():
            continue
        if len(full_text) > 300_000:
            full_text = full_text[:300_000]
        sections.append(
            f"=== DOCUMENT {idx} ===\n"
            f"Type: {doc_type}\n"
            f"URL: {url}\n\n"
            f"{full_text}"
        )
    return sections


def _build_cache_key(
    *,
    user_message: str,
    system_instruction: str,
    model_id: str,
    stage: str,
) -> str:
    """
    Stable cache key for one Gemini call.

    The hash binds the user message, system prompt, model id, and prompt
    version — any change in any of those invalidates the cached response.
    Structured-output mode is deliberately *not* part of the cache key: the
    raw text response from either mode is fed through the same recovery /
    parsing pipeline, so cached payloads stay compatible across the toggle.
    """
    content_fingerprint = llm_cache.content_hash(
        f"{system_instruction}\n--USER--\n{user_message}"
    )
    return llm_cache.cache_key(
        document_content_hash=content_fingerprint,
        prompt_version=PROMPT_VERSION,
        model_id=model_id,
        stage=stage,
    )


# Tracks whether the most recent live Gemini call (i.e. cache miss) used
# schema-constrained generation. Read by the discovery loop right after each
# ``_call_gemini`` invocation so per-document records can carry the bit.
# Reset on cache hit so callers can distinguish "served from cache" from
# "produced live with structured output". Module-level state is acceptable
# here because Gemini calls are intrinsically serialised by the rate limiter.
_last_call_used_structured: bool | None = None
_last_call_meta: GeminiCallMeta | None = None


def _is_schema_rejection(exc: Exception, use_structured: bool) -> bool:
    if not use_structured:
        return False
    msg = str(exc)
    return (
        "response_json_schema" in msg
        or "response_schema" in msg
        or ("schema" in msg.lower() and "support" in msg.lower())
    )


def _current_call_meta() -> GeminiCallMeta:
    if _last_call_meta is not None:
        return _last_call_meta
    return GeminiCallMeta(outcome="failed", attempts=0, retries=0)


def _thinking_config_for_model(model_id: str):
    """High reasoning settings for deep-scan legal clause analysis.

    Accuracy matters more than token economy here — callers typically have ample
    Gemini quota, and missed or weakly reasoned clauses are costlier than extra
    thinking tokens.
    """
    from google.genai import types

    lower = model_id.lower()
    if "gemini-3" in lower:
        return types.ThinkingConfig(thinking_level=types.ThinkingLevel.HIGH)
    if "gemini-2.5-flash-lite" in lower:
        return types.ThinkingConfig(thinking_budget=_THINKING_BUDGET_25)
    if "gemini-2.5" in lower:
        return types.ThinkingConfig(thinking_budget=_THINKING_BUDGET_25)
    return None


def _call_gemini(
    user_message: str,
    *,
    request_delay: float,
    system_instruction: str = _DISCOVERY_SYSTEM_PROMPT,
    cache_stage: str = "discovery",
    model_chain: tuple[str, ...] | None = None,
) -> str:
    """
    Send one request to the Gemini API and return the raw response text.

    Cache behaviour
    ---------------
    The raw response is cached on disk keyed by
    ``(content_hash(system+user), prompt_version, model_id, cache_stage)``.
    On a hit the network call is skipped entirely; on a miss the live
    response is fetched and persisted.

    Cache is disabled by setting ``LEGAL_LLM_CACHE_DISABLED=1``; the directory
    is controlled by ``LEGAL_LLM_CACHE_DIR`` (default ``.legal_cache/llm``).

    Retries automatically on 429 / 503 with back-off, then falls back through
    :data:`legal.llm_retry.DEEP_MODEL_CHAIN` on quota or overload exhaustion.
    """
    global _last_call_used_structured, _last_call_meta

    chain = model_chain or DEEP_MODEL_CHAIN
    primary_model = chain[0]

    # Only reuse cache for the primary model. Older fallback-model entries must not
    # shadow a live call on the current default when the chain or thinking settings change.
    cache_key = _build_cache_key(
        user_message=user_message,
        system_instruction=system_instruction,
        model_id=primary_model,
        stage=cache_stage,
    )
    cached = llm_cache.get(cache_key)
    if cached is not None:
        _last_call_used_structured = None
        _last_call_meta = GeminiCallMeta(
            outcome="cache",
            attempts=0,
            retries=0,
            used_model=primary_model,
            fallback_chain_index=0,
        )
        logger.info(
            "gemini_cache_hit stage=%s model=%s chain_index=0",
            cache_stage,
            primary_model,
        )
        return cached.response_text

    from google import genai
    from google.genai import types

    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError(
            "GEMINI_API_KEY is not set. "
            "Add it to your .env file or environment. "
            "Get a free key at: https://aistudio.google.com/apikey"
        )

    client = genai.Client(api_key=api_key)

    pacing = paced_delay_seconds(request_delay)
    if pacing > 0:
        time.sleep(pacing)

    def _live_call_for_model(model_id: str) -> str:
        global _last_call_used_structured
        logger.info(
            "gemini_request stage=%s model=%s",
            cache_stage,
            model_id,
        )
        config_kwargs: dict[str, object] = {
            "system_instruction": system_instruction,
            "response_mime_type": "application/json",
            "temperature": 0.1,
            "max_output_tokens": 8192,
        }
        thinking = _thinking_config_for_model(model_id)
        if thinking is not None:
            config_kwargs["thinking_config"] = thinking
        use_structured = _structured_output_enabled()
        if use_structured:
            config_kwargs["response_json_schema"] = (
                _VERIFY_RESPONSE_SCHEMA if cache_stage == "verify" else _DISCOVERY_RESPONSE_SCHEMA
            )
        config = types.GenerateContentConfig(**config_kwargs)
        _last_call_used_structured = use_structured

        while True:
            try:
                response = client.models.generate_content(
                    model=model_id,
                    contents=user_message,
                    config=config,
                )
                return response.text
            except Exception as exc:
                if _is_schema_rejection(exc, use_structured):
                    config_kwargs.pop("response_json_schema", None)
                    config = types.GenerateContentConfig(**config_kwargs)
                    use_structured = False
                    _last_call_used_structured = False
                    logger.warning(
                        "gemini_schema_degrade stage=%s model=%s error=%s",
                        cache_stage,
                        model_id,
                        str(exc)[:240],
                    )
                    continue
                raise

    try:
        text, call_meta = call_with_model_chain(
            _live_call_for_model,
            model_chain=chain,
            stage=cache_stage,
            sleep_fn=time.sleep,
        )
        _last_call_meta = call_meta
        used_model = call_meta.used_model or chain[0]
        logger.info(
            "gemini_request_ok stage=%s model=%s outcome=%s retries=%d chain_index=%d",
            cache_stage,
            used_model,
            call_meta.outcome,
            call_meta.retries,
            call_meta.fallback_chain_index,
        )
        llm_cache.put(
            _build_cache_key(
                user_message=user_message,
                system_instruction=system_instruction,
                model_id=used_model,
                stage=cache_stage,
            ),
            response_text=text,
            model_id=used_model,
            prompt_version=PROMPT_VERSION,
            document_content_hash=llm_cache.content_hash(
                f"{system_instruction}\n--USER--\n{user_message}"
            ),
            stage=cache_stage,
        )
        return text
    except GeminiCallFailed as exc:
        _last_call_meta = GeminiCallMeta(
            outcome="failed",
            attempts=exc.meta.attempts,
            retries=exc.meta.retries,
            status_code=exc.meta.status_code,
            error_reason=exc.meta.error_reason,
            last_error=exc.meta.last_error,
            used_model=exc.meta.used_model,
            fallback_chain_index=exc.meta.fallback_chain_index,
            fallback_reason=exc.meta.fallback_reason or "other",
        )
        raise RuntimeError(
            f"Gemini API failed for stage={cache_stage} model={exc.meta.used_model} "
            f"(status={exc.meta.status_code}, reason={exc.meta.error_reason}, "
            f"retries={exc.meta.retries}, chain_index={exc.meta.fallback_chain_index}): "
            f"{exc.meta.last_error}"
        ) from exc.original
    except Exception as exc:
        info_meta = GeminiCallMeta(
            outcome="failed",
            attempts=1,
            retries=0,
            status_code=None,
            last_error=str(exc)[:240],
            used_model=chain[0],
            fallback_chain_index=0,
            fallback_reason="other",
        )
        _last_call_meta = info_meta
        raise RuntimeError(
            f"Gemini API failed for stage={cache_stage} model={chain[0]}: {info_meta.last_error}"
        ) from exc


def _describe_last_generation_mode() -> str:
    """
    Translate the module-level structured-output flag set by
    :func:`_call_gemini` into the per-document ``generation_mode`` literal.
    """
    if _last_call_used_structured is None:
        return "cache"
    return "structured" if _last_call_used_structured else "unstructured"


@dataclass(frozen=True)
class _DocParseRecord:
    """Per-document outcome from a discovery LLM call."""

    url: str
    parse_status: str  # clean | repaired | truncated_recovered | failed | api_error
    raw_items: int = 0
    accepted_findings: int = 0
    dropped_items: int = 0  # tail items lost during truncation recovery
    error: str | None = None
    generation_mode: str = "unstructured"
    api_status_code: int | None = None
    retry_attempts: int = 0
    api_outcome: str | None = None  # ok | recovered | failed | cache | skipped
    used_model: str | None = None
    fallback_chain_index: int | None = None
    fallback_reason: str | None = None


def _record_api_fields() -> tuple[int | None, int, str | None, str | None, int | None, str | None]:
    meta = _current_call_meta()
    return (
        meta.status_code,
        meta.retries,
        meta.outcome,
        meta.used_model,
        meta.fallback_chain_index,
        meta.fallback_reason,
    )


def _api_error_record(url: str, detail: str) -> _DocParseRecord:
    meta = _current_call_meta()
    return _DocParseRecord(
        url=url,
        parse_status="api_error",
        error=detail,
        generation_mode=_describe_last_generation_mode(),
        api_status_code=meta.status_code,
        retry_attempts=meta.retries,
        api_outcome=meta.outcome,
        used_model=meta.used_model,
        fallback_chain_index=meta.fallback_chain_index,
        fallback_reason=meta.fallback_reason,
    )


@dataclass(frozen=True)
class DiscoveryRunResult:
    """Aggregate outcome of one or more discovery calls."""

    findings: list[Finding]
    api_calls: int
    raw_count: int
    per_document: list[_DocParseRecord]


def _discovery_batch(
    documents: list[LLMDocEntry],
    *,
    model_id: str,
    request_delay: float,
    drop_ungrounded: bool,
    ungrounded_confidence_cap: float,
) -> DiscoveryRunResult:
    """Single API call for all documents."""
    sections = _build_discovery_sections(documents)
    if not sections:
        return DiscoveryRunResult(findings=[], api_calls=0, raw_count=0, per_document=[])

    user_message = (
        f"Analyze the following {len(sections)} legal document(s) for the same website.\n\n"
        + "\n\n".join(sections)
    )
    doc_by_url = {entry[1]: entry for entry in documents}
    fallback_url = documents[0][1]

    try:
        raw = _call_gemini(user_message, request_delay=request_delay)
    except Exception as exc:
        detail = str(exc)
        if len(detail) > 280:
            detail = detail[:277] + "..."
        record = _api_error_record(fallback_url, detail)
        return DiscoveryRunResult(findings=[], api_calls=1, raw_count=0, per_document=[record])

    generation_mode = _describe_last_generation_mode()
    api_status_code, retry_attempts, api_outcome, used_model, chain_idx, fb_reason = _record_api_fields()
    findings, raw_count, recovery = _parse_discovery_response(
        raw,
        doc_by_url=doc_by_url,
        fallback_url=fallback_url,
        model_id=model_id,
        drop_ungrounded=drop_ungrounded,
        ungrounded_confidence_cap=ungrounded_confidence_cap,
    )
    record = _DocParseRecord(
        url=fallback_url,
        parse_status=recovery.status,
        raw_items=raw_count,
        accepted_findings=len(findings),
        dropped_items=recovery.dropped_items,
        error=recovery.error if recovery.status in ("failed", "truncated_recovered", "repaired") else None,
        generation_mode=generation_mode,
        api_status_code=api_status_code,
        retry_attempts=retry_attempts,
        api_outcome=api_outcome,
        used_model=used_model,
        fallback_chain_index=chain_idx,
        fallback_reason=fb_reason,
    )
    return DiscoveryRunResult(
        findings=findings,
        api_calls=1,
        raw_count=raw_count,
        per_document=[record],
    )


def _discovery_per_document(
    documents: list[LLMDocEntry],
    *,
    model_id: str,
    request_delay: float,
    drop_ungrounded: bool,
    ungrounded_confidence_cap: float,
) -> DiscoveryRunResult:
    """
    One API call per non-empty document, with per-document error isolation.

    A single failure (transport error, JSON-parse failure that cannot be
    recovered, schema violation) **must not** discard findings from the other
    documents in the same scan. Each document gets its own ``try/except``
    around the API call and the JSON-recovery ladder; the outcome is recorded
    in ``per_document`` and the aggregate ``DiscoveryRunResult`` always
    reflects whatever could be salvaged.
    """
    all_findings: list[Finding] = []
    api_calls = 0
    raw_total = 0
    records: list[_DocParseRecord] = []

    for idx, entry in enumerate(documents):
        paragraphs, url, doc_type, paragraph_spans, section_labels = entry
        sections = _build_discovery_sections([entry])
        if not sections:
            records.append(
                _DocParseRecord(
                    url=url,
                    parse_status="failed",
                    error="document body is empty after extraction",
                )
            )
            continue
        delay = request_delay if idx == 0 else request_delay
        user_message = (
            f"Analyze the following legal document for a website.\n\n" + sections[0]
        )
        doc_by_url = {url: entry}

        try:
            raw = _call_gemini(
                user_message,
                request_delay=delay,
                system_instruction=_discovery_prompt_for_doc_type(doc_type),
            )
        except Exception as exc:  # transport, quota, auth — never break the loop
            detail = str(exc)
            if len(detail) > 280:
                detail = detail[:277] + "..."
            api_calls += 1
            records.append(_api_error_record(url, detail))
            continue

        api_calls += 1
        generation_mode = _describe_last_generation_mode()
        api_status_code, retry_attempts, api_outcome, used_model, chain_idx, fb_reason = _record_api_fields()
        try:
            findings, raw_count, recovery = _parse_discovery_response(
                raw,
                doc_by_url=doc_by_url,
                fallback_url=url,
                model_id=model_id,
                drop_ungrounded=drop_ungrounded,
                ungrounded_confidence_cap=ungrounded_confidence_cap,
            )
        except Exception as exc:  # defensive — recovery API itself is safe, but never raise
            detail = str(exc)
            if len(detail) > 280:
                detail = detail[:277] + "..."
            records.append(
                _DocParseRecord(
                    url=url,
                    parse_status="failed",
                    error=f"unhandled parse error: {detail}",
                    generation_mode=generation_mode,
                )
            )
            continue

        all_findings.extend(findings)
        raw_total += raw_count
        records.append(
            _DocParseRecord(
                url=url,
                parse_status=recovery.status,
                raw_items=raw_count,
                accepted_findings=len(findings),
                dropped_items=recovery.dropped_items,
                error=recovery.error if recovery.status in ("failed", "truncated_recovered", "repaired") else None,
                generation_mode=generation_mode,
                api_status_code=api_status_code,
                retry_attempts=retry_attempts,
                api_outcome=api_outcome,
                used_model=used_model,
                fallback_chain_index=chain_idx,
                fallback_reason=fb_reason,
            )
        )

    return DiscoveryRunResult(
        findings=all_findings,
        api_calls=api_calls,
        raw_count=raw_total,
        per_document=records,
    )


def apply_llm_discovery(
    documents: list[LLMDocEntry],
    *,
    scope: Literal["batch", "per_document"] = "batch",
    model_id: str = DEFAULT_LLM_MODEL,
    request_delay: float = _DEFAULT_REQUEST_DELAY,
    drop_ungrounded: bool = True,
    ungrounded_confidence_cap: float = 0.65,
) -> tuple[list[Finding], int, int]:
    """
    Stage 1: LLM discovery with quote grounding applied to each finding.

    Returns ``(findings, api_calls_made, raw_item_count)``.

    For richer per-document telemetry (parse status, drops, errors) call
    :func:`apply_llm_discovery_detailed` instead.
    """
    detailed = apply_llm_discovery_detailed(
        documents,
        scope=scope,
        model_id=model_id,
        request_delay=request_delay,
        drop_ungrounded=drop_ungrounded,
        ungrounded_confidence_cap=ungrounded_confidence_cap,
    )
    return detailed.findings, detailed.api_calls, detailed.raw_count


def apply_llm_discovery_detailed(
    documents: list[LLMDocEntry],
    *,
    scope: Literal["batch", "per_document"] = "batch",
    model_id: str = DEFAULT_LLM_MODEL,
    request_delay: float = _DEFAULT_REQUEST_DELAY,
    drop_ungrounded: bool = True,
    ungrounded_confidence_cap: float = 0.65,
) -> DiscoveryRunResult:
    """
    Same as :func:`apply_llm_discovery` but returns the full
    :class:`DiscoveryRunResult` with per-document parse status.
    """
    if not documents:
        return DiscoveryRunResult(findings=[], api_calls=0, raw_count=0, per_document=[])

    if scope == "per_document":
        return _discovery_per_document(
            documents,
            model_id=model_id,
            request_delay=request_delay,
            drop_ungrounded=drop_ungrounded,
            ungrounded_confidence_cap=ungrounded_confidence_cap,
        )
    return _discovery_batch(
        documents,
        model_id=model_id,
        request_delay=request_delay,
        drop_ungrounded=drop_ungrounded,
        ungrounded_confidence_cap=ungrounded_confidence_cap,
    )


def _context_around_quote(paragraphs: tuple[str, ...], quote: str, *, pad: int = 500) -> str:
    doc_text = full_document_text(paragraphs)
    pos = doc_text.lower().find(quote[:80].lower())
    if pos == -1:
        return doc_text[: min(len(doc_text), pad * 2)]
    lo = max(0, pos - pad)
    hi = min(len(doc_text), pos + len(quote) + pad)
    return doc_text[lo:hi]


def _apply_verify_item(finding: Finding, item: dict, model_id: str) -> Finding | None:
    accepted = bool(item.get("accepted", False))
    if not accepted:
        return None

    category = str(item.get("category", finding.category)).strip().lower()
    cat_info = _CATEGORY_MAP.get(category)
    if cat_info is None:
        category = str((finding.score_trace or {}).get("llm_category", finding.category))
        cat_info = _CATEGORY_MAP.get(category, _CATEGORY_MAP["other"])

    rule_id, category_id, category_label, default_severity = cat_info
    user_impact = _parse_user_impact(
        item.get("user_impact", (finding.score_trace or {}).get("user_impact")),
        category=category,
    )
    confidence = _parse_confidence(item.get("confidence", finding.confidence))
    reason = str(item.get("reason", "")).strip()[:250]
    rationale = reason or finding.rationale

    severity_raw = str(item.get("severity", finding.severity.value)).strip().lower()
    severity = _severity_for_finding(severity_raw, default_severity, user_impact, category)

    trace = dict(finding.score_trace or {})
    trace.update(
        {
            "verify_accepted": True,
            "verify_adjusted_confidence": confidence,
            "llm_user_impact": user_impact,
            "user_impact": user_impact,
            "final_confidence": confidence,
        }
    )

    return Finding(
        id=rule_id,
        category_id=category_id,
        category=category_label,
        risk_category=category_label,
        severity=severity,
        confidence=confidence,
        label=finding.label,
        rationale=rationale,
        detector="verified",
        score_trace=trace,
        evidence=finding.evidence,
    )


def verify_llm_findings(
    findings: list[Finding],
    documents: list[LLMDocEntry],
    *,
    model_id: str = DEFAULT_LLM_MODEL,
    candidates: list[Finding] | None = None,
    max_verify_calls: int = 3,
    verify_batch_size: int = 5,
    request_delay: float = _DEFAULT_REQUEST_DELAY,
) -> tuple[list[Finding], int, dict[str, int]]:
    """
    Stage 3: verify selected findings in batched API calls.

    Returns ``(updated_findings, api_calls_made, stats)``.
    """
    if not findings:
        return findings, 0, {"accepted": 0, "rejected": 0}

    doc_by_url = {entry[1]: entry for entry in documents}
    to_verify = list(candidates or [])
    if not to_verify:
        return findings, 0, {"accepted": 0, "rejected": 0}

    verify_set = {id(f) for f in to_verify}
    rejected_ids: set[int] = set()
    accepted_count = 0
    rejected_count = 0
    api_calls = 0
    updated: dict[int, Finding] = {}

    batches: list[list[Finding]] = []
    for i in range(0, len(to_verify), verify_batch_size):
        batches.append(to_verify[i : i + verify_batch_size])

    for batch_idx, batch in enumerate(batches):
        if batch_idx >= max_verify_calls:
            break

        lines: list[str] = []
        for i, f in enumerate(batch):
            entry = doc_by_url.get(f.evidence.url)
            if entry is None:
                context = f.evidence.text
            else:
                context = _context_around_quote(entry[0], f.evidence.text)
            lines.append(
                f"--- FINDING {i} ---\n"
                f"URL: {f.evidence.url}\n"
                f"Proposed category: {f.category}\n"
                f"Proposed severity: {f.severity.value}\n"
                f"Proposed confidence: {f.confidence}\n"
                f"Label: {f.label}\n"
                f"Quote: {f.evidence.text}\n"
                f"Rationale: {f.rationale}\n"
                f"Document context:\n{context}\n"
            )

        user_message = (
            f"Verify the following {len(batch)} proposed legal clause finding(s).\n\n"
            + "\n".join(lines)
        )
        raw = _call_gemini(
            user_message,
            request_delay=request_delay if batch_idx == 0 else request_delay,
            system_instruction=_VERIFY_SYSTEM_PROMPT,
            cache_stage="verify",
        )
        api_calls += 1
        data = _decode_json(raw)
        verifications = data.get("verifications", [])
        if not isinstance(verifications, list):
            continue

        by_index: dict[int, dict] = {}
        for v in verifications:
            if isinstance(v, dict) and "index" in v:
                by_index[int(v["index"])] = v

        for i, f in enumerate(batch):
            item = by_index.get(i, {"accepted": False, "reason": "missing verification"})
            verified = _apply_verify_item(f, item, model_id)
            fid = id(f)
            if verified is None:
                rejected_ids.add(fid)
                rejected_count += 1
            else:
                updated[fid] = verified
                accepted_count += 1

    result: list[Finding] = []
    for f in findings:
        fid = id(f)
        if fid in rejected_ids:
            continue
        if fid in updated:
            result.append(updated[fid])
        elif fid in verify_set and fid not in updated and fid not in rejected_ids:
            # Verify batch cap reached — keep original finding.
            result.append(f)
        else:
            result.append(f)

    return result, api_calls, {"accepted": accepted_count, "rejected": rejected_count}


def apply_llm_classifier_batch(
    documents: list[LLMDocEntry],
    *,
    model_id: str = DEFAULT_LLM_MODEL,
    request_delay: float = _DEFAULT_REQUEST_DELAY,
) -> list[Finding]:
    """
    Classify ALL legal documents for one site in a **single** API call.

    Prefer :func:`apply_llm_discovery` or :func:`legal.llm_pipeline.run_llm_hybrid_pipeline`
    for the full hybrid pipeline with grounding and verification.
    """
    findings, _, _ = apply_llm_discovery(
        documents,
        scope="batch",
        model_id=model_id,
        request_delay=request_delay,
    )
    return findings


def apply_llm_classifier(
    paragraphs: tuple[str, ...],
    *,
    url: str,
    doc_type: str = "legal document",
    model_id: str = DEFAULT_LLM_MODEL,
    paragraph_spans: tuple[tuple[int, int], ...] | None = None,
    section_labels: tuple[str | None, ...] | None = None,
    request_delay: float = _DEFAULT_REQUEST_DELAY,
) -> list[Finding]:
    """Classify a single legal document using the Gemini LLM."""
    return apply_llm_classifier_batch(
        [(paragraphs, url, doc_type, paragraph_spans, section_labels)],
        model_id=model_id,
        request_delay=request_delay,
    )
