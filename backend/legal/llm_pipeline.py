"""Hybrid LLM pipeline (internal): discovery → grounding → verification."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

from legal.llm_classifier import (
    DEFAULT_LLM_MODEL,
    LLMDocEntry,
    apply_llm_discovery_detailed,
    verify_llm_findings,
)
from legal.llm_retry import DEEP_MODEL_CHAIN
from legal.schema import Finding, Severity

LlmScope = Literal["batch", "per_document"]
LlmVerifyMode = Literal["auto", "off"]


@dataclass(frozen=True)
class LlmPipelineConfig:
    scope: LlmScope = "batch"
    verify: LlmVerifyMode = "auto"
    verify_confidence_threshold: float = 0.85
    verify_severities: frozenset[Severity] = frozenset({Severity.HIGH})
    max_verify_calls: int = 3
    verify_batch_size: int = 5
    drop_ungrounded: bool = True
    ungrounded_confidence_cap: float = 0.65

    @classmethod
    def deep_accurate(cls) -> LlmPipelineConfig:
        """Fixed preset for ``scan_mode=\"deep\"`` in :func:`legal.analysis.analyze_legal`."""
        return cls(
            scope="per_document",
            verify="auto",
            verify_confidence_threshold=0.90,
            verify_severities=frozenset({Severity.HIGH, Severity.MEDIUM}),
            max_verify_calls=8,
            verify_batch_size=5,
            drop_ungrounded=True,
            ungrounded_confidence_cap=0.65,
        )


@dataclass(frozen=True)
class LlmPipelineResult:
    findings: tuple[Finding, ...]
    meta: dict[str, Any] = field(default_factory=dict)


def _finding_needs_verify(
    finding: Finding,
    config: LlmPipelineConfig,
) -> bool:
    trace = finding.score_trace or {}
    grounding_ok = trace.get("grounding_ok", True)
    if not grounding_ok:
        return True
    if finding.severity in config.verify_severities:
        return True
    return finding.confidence < config.verify_confidence_threshold


def _empty_meta(cfg: LlmPipelineConfig) -> dict[str, Any]:
    return {
        "scope": cfg.scope,
        "verify": cfg.verify,
        "primary_model": DEFAULT_LLM_MODEL,
        "model_chain": list(DEEP_MODEL_CHAIN),
        "llm_api_calls": 0,
        "llm_discovered": 0,
        "llm_after_grounding": 0,
        "llm_dropped_ungrounded": 0,
        "llm_verify_candidates": 0,
        "llm_verify_accepted": 0,
        "llm_verify_rejected": 0,
        "per_document": [],
        "parse_status_counts": {
            "clean": 0,
            "repaired": 0,
            "truncated_recovered": 0,
            "failed": 0,
            "api_error": 0,
        },
        "generation_mode_counts": {
            "structured": 0,
            "unstructured": 0,
            "cache": 0,
        },
    }


def run_llm_hybrid_pipeline(
    documents: list[LLMDocEntry],
    *,
    config: LlmPipelineConfig | None = None,
    model_id: str = DEFAULT_LLM_MODEL,
) -> LlmPipelineResult:
    """
    Run the hybrid LLM pipeline: discovery, quote grounding, optional verify.

    Production scans call this with :meth:`LlmPipelineConfig.deep_accurate` via
    :func:`legal.analysis.analyze_legal`. The ``config`` parameter is for internal tests.

    The returned ``meta`` block always includes per-document parse status
    (``meta["per_document"]``) and an aggregate count by status
    (``meta["parse_status_counts"]``). A single failed document never aborts
    the pipeline; findings from sibling documents are preserved.
    """
    cfg = config or LlmPipelineConfig.deep_accurate()
    meta: dict[str, Any] = _empty_meta(cfg)

    if not documents:
        return LlmPipelineResult(findings=tuple(), meta=meta)

    detailed = apply_llm_discovery_detailed(
        documents,
        scope=cfg.scope,
        model_id=model_id,
        drop_ungrounded=cfg.drop_ungrounded,
        ungrounded_confidence_cap=cfg.ungrounded_confidence_cap,
    )
    discovered = detailed.findings
    raw_count = detailed.raw_count

    meta["llm_api_calls"] += detailed.api_calls
    meta["llm_discovered"] = raw_count
    meta["llm_dropped_ungrounded"] = max(0, raw_count - len(discovered))
    meta["llm_after_grounding"] = len(discovered)
    meta["per_document"] = [
        {
            "url": r.url,
            "parse_status": r.parse_status,
            "raw_items": r.raw_items,
            "accepted_findings": r.accepted_findings,
            "dropped_items": r.dropped_items,
            "error": r.error,
            "generation_mode": r.generation_mode,
            "api_status_code": r.api_status_code,
            "retry_attempts": r.retry_attempts,
            "api_outcome": r.api_outcome,
            "used_model": r.used_model,
            "fallback_chain_index": r.fallback_chain_index,
            "fallback_reason": r.fallback_reason,
        }
        for r in detailed.per_document
    ]
    for r in detailed.per_document:
        bucket = meta["parse_status_counts"]
        bucket[r.parse_status] = bucket.get(r.parse_status, 0) + 1
        gen_bucket = meta["generation_mode_counts"]
        gen_bucket[r.generation_mode] = gen_bucket.get(r.generation_mode, 0) + 1

    findings = list(discovered)
    if cfg.verify == "auto" and findings:
        candidates = [f for f in findings if _finding_needs_verify(f, cfg)]
        meta["llm_verify_candidates"] = len(candidates)
        if candidates:
            try:
                verified, verify_calls, verify_stats = verify_llm_findings(
                    findings,
                    documents,
                    model_id=model_id,
                    candidates=candidates,
                    max_verify_calls=cfg.max_verify_calls,
                    verify_batch_size=cfg.verify_batch_size,
                )
                findings = verified
                meta["llm_api_calls"] += verify_calls
                meta["llm_verify_accepted"] = verify_stats.get("accepted", 0)
                meta["llm_verify_rejected"] = verify_stats.get("rejected", 0)
            except Exception as exc:
                # Verify is optional; keep discovery findings on failure.
                detail = str(exc)
                if len(detail) > 280:
                    detail = detail[:277] + "..."
                meta["llm_verify_error"] = detail

    return LlmPipelineResult(findings=tuple(findings), meta=meta)
