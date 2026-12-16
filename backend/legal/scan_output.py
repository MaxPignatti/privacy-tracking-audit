"""CLI / JSON enrichment: coverage summary, confidence splits, user-facing finding notes."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

from legal.rules.taxonomy import category_meta
from legal.schema import AnalysisResult, DocumentType, ExtractionStatus, Finding

MIN_PRIMARY_FINDING_CONFIDENCE = 0.70

_EU_NO_TRANSFER_SNIPPET = re.compile(
    r"\b(?:non|not|nessun|nessuna|no)\b.{0,140}"
    r"(?:trasferiment[oi]|transfer|trasferit[ei]|oggetto\s+di\s+trasferiment).{0,160}"
    r"(?:fuori|outside|al\s+di\s+fuori|beyond).{0,90}"
    r"(?:ue|eea|eu|unione\s+europea|spazio\s+economico\s+europeo)",
    re.IGNORECASE | re.DOTALL,
)

_PROFILING_EXPLICIT_CONSENT = re.compile(
    r"consenso\s+(?:espresso|esplicito|explicit).{0,200}\bprofilazione\b|"
    r"\bprofilazione\b.{0,180}consenso\s+(?:espresso|esplicito|explicit)|"
    r"previo\s+(?:suo\s+)?(?:espresso\s+)?consenso.{0,160}\bprofilazione\b|"
    r"con\s+il\s+consenso\s+(?:degli\s+interessati|dell['\u2019]?utente|degli\s+utenti|"
    r"dell['\u2019]?interessat[oa]|del\s+titolare).{0,600}\bprofilazione\b|"
    r"\bprofilazione\b.{0,600}con\s+il\s+consenso\s+(?:degli\s+interessati|dell['\u2019]?utente|degli\s+utenti)",
    re.IGNORECASE | re.DOTALL,
)


def user_relevance_explanation(finding: Finding) -> str:
    """
    Plain-language note for the end user: why this clause matters in GDPR / fairness context.
    """
    meta = category_meta(finding.category_id)
    theme = (meta or {}).get("claudette_theme", finding.category.replace("_", " "))
    gdpr = (meta or {}).get("gdpr_note", "")
    parts = [
        f"This passage was flagged under “{finding.label}” ({theme}).",
        finding.rationale.strip(),
    ]
    if gdpr:
        parts.append(f"Regulatory context (informational only): {gdpr}")
    return " ".join(p for p in parts if p)


def _doc_type_label(dt: DocumentType) -> str:
    return dt.value.replace("_", " ")


def build_coverage_summary(result: AnalysisResult) -> dict[str, Any]:
    """Which document types were found, missing, and what cannot be assessed without them."""
    cov = result.coverage
    found: list[str] = []
    missing: list[str] = []
    unassessed: list[str] = []

    mapping: tuple[tuple[DocumentType, ExtractionStatus, str], ...] = (
        (DocumentType.TERMS_OF_SERVICE, cov.tos_status, "terms of service"),
        (DocumentType.PRIVACY_POLICY, cov.privacy_policy_status, "privacy policy"),
        (DocumentType.COOKIE_POLICY, cov.cookie_policy_status, "cookie policy"),
    )
    for _dt, status, label in mapping:
        if status == ExtractionStatus.FOUND:
            found.append(label)
        elif status in (ExtractionStatus.NOT_FOUND, ExtractionStatus.FAILED):
            missing.append(label)
        elif status == ExtractionStatus.BLOCKED:
            missing.append(f"{label} (blocked)")
        elif status == ExtractionStatus.AMBIGUOUS:
            found.append(f"{label} (ambiguous / multiple candidates)")
        elif status == ExtractionStatus.PARTIAL:
            found.append(f"{label} (partial)")

    if cov.tos_status != ExtractionStatus.FOUND:
        unassessed.append(
            "Contractual fairness clauses that normally appear only in Terms of Service "
            "(unilateral changes, liability caps, termination, governing law vs consumer rules) "
            "were not fully assessed."
        )
    if cov.privacy_policy_status != ExtractionStatus.FOUND:
        unassessed.append(
            "GDPR transparency and data-subject rights signals that rely on a dedicated privacy notice "
            "may be incomplete."
        )

    return {
        "document_types_found": found,
        "document_types_missing_or_blocked": missing,
        "risks_unassessed_due_to_coverage": unassessed,
        "coverage_warnings": list(cov.warnings),
    }


def fairness_verdict_block(result: AnalysisResult) -> dict[str, Any]:
    """
    Fairness-style rollup requires an identifiable Terms of Service when the scan is not globally blocked.
    """
    cov = result.coverage
    gate_blocked = all(
        x == ExtractionStatus.BLOCKED for x in (cov.tos_status, cov.privacy_policy_status, cov.cookie_policy_status)
    )
    tos_ready = cov.tos_status == ExtractionStatus.FOUND
    incomplete = not tos_ready and not gate_blocked

    reason: str | None = None
    if gate_blocked:
        reason = "Site or homepage blocked discovery; contract terms may be unreachable."
    elif cov.tos_status == ExtractionStatus.NOT_FOUND:
        reason = "Terms of Service were not found — scan is incomplete for contractual fairness."
    elif cov.tos_status == ExtractionStatus.AMBIGUOUS:
        reason = "Multiple Terms-of-Service candidates were found; resolve ambiguity before a definitive fairness verdict."
    elif cov.tos_status in (ExtractionStatus.FAILED,):
        reason = "Terms of Service discovery failed."

    return {
        "fairness_verdict_available": bool(tos_ready and not gate_blocked),
        "scan_incomplete_for_fairness": bool(incomplete),
        "fairness_verdict_reason": reason,
    }


def _confidence_for_primary_split(finding: Finding) -> float:
    """
    Confidence used to decide primary vs low-confidence export buckets.

    Prefer the conservative minimum of ``Finding.confidence`` and
    ``score_trace["final_confidence"]`` when both are present so the gate stays
    aligned with the post-shim ``final_confidence`` shown in JSON even if those
    two fields were ever out of sync after deduplication.
    """
    c = float(finding.confidence)
    trace = finding.score_trace or {}
    fc = trace.get("final_confidence")
    if isinstance(fc, (int, float)):
        return min(c, float(fc))
    return c


def split_findings_by_confidence(
    findings: Sequence[Finding], *, threshold: float = MIN_PRIMARY_FINDING_CONFIDENCE
) -> tuple[list[Finding], list[Finding]]:
    primary: list[Finding] = []
    low: list[Finding] = []
    for f in findings:
        eff = _confidence_for_primary_split(f)
        (primary if eff >= threshold else low).append(f)
    return primary, low


def eu_non_transfer_clause(text: str) -> bool:
    return bool(_EU_NO_TRANSFER_SNIPPET.search(text))


def profiling_requires_explicit_consent_clause(text: str) -> bool:
    return bool(_PROFILING_EXPLICIT_CONSENT.search(text))


# ---------------------------------------------------------------------------
# Compact / LLM-ready output
# ---------------------------------------------------------------------------

_SEVERITY_RANK: dict[str, int] = {"high": 0, "medium": 1, "low": 2, "info": 3}

# Protective fairness label values — mirrors fairness.py string constants without
# creating a circular import (fairness.py already imports from this module).
_PROTECTIVE_LABELS: frozenset[str] = frozenset(
    {"positive_disclosure", "user_protective_clause", "protective_profiling_consent"}
)

# Maps each data-use topic to the category_ids it covers.
# Topics are designed to align with tracking_audit.v4 signal groups so the LLM
# comparison step can map policy claims directly to observed browser behaviour.
DATA_USE_TOPIC_MAP: dict[str, list[str]] = {
    "profiling": [
        "cat_behavioral_profiling",
        "cat_automated_decisions",
        "cat_data_use_for_ads",
    ],
    "third_party_sharing": [
        "cat_broad_third_party_sharing",
        "cat_cross_platform_data_sharing",
        "cat_data_collected_from_third_parties",
        "cat_contact_data_upload",
    ],
    "tracking_and_off_platform": [
        "cat_third_party_tracking",
        "cat_off_platform_tracking",
    ],
    "consent_and_rights": [
        "cat_consent_withdrawal",
        "cat_right_to_object",
        "cat_data_portability",
        "cat_right_of_access",
        "cat_right_to_rectification",
        "cat_right_to_complaint",
    ],
    "international_transfers": [
        "cat_international_transfer",
    ],
    "sensitive_data": [
        "cat_sensitive_data_collection",
        "cat_minors_data",
    ],
    "data_retention": [
        "cat_ambiguous_retention",
    ],
    "legal_basis": [
        "cat_legal_basis_legitimate_interest",
    ],
    "transparency": [
        "cat_vague_wording",
        "cat_user_protective_disclosures",
    ],
    "ai_and_automation": [
        "cat_ai_generated_content",
        "cat_algorithmic_pricing",
        "cat_automated_decisions",
    ],
}

# Which tracking_audit.v4 top-level fields are most relevant for each topic.
# Used by the LLM comparison step as a structured hint for where to look.
_AUDIT_SIGNAL_KEYS: dict[str, list[str]] = {
    "profiling": ["fingerprint_events", "tracker_classifications", "phase_diffs"],
    "third_party_sharing": ["tracker_classifications", "network_requests"],
    "tracking_and_off_platform": ["background_tracking", "tracker_classifications", "phase_diffs"],
    "consent_and_rights": ["phase_diffs", "phases"],
    "international_transfers": ["tracker_classifications"],
    "sensitive_data": ["pii_findings", "permission_events"],
    "data_retention": ["cookies", "storage"],
    "legal_basis": ["phase_diffs"],
    "transparency": ["security_headers"],
    "ai_and_automation": ["fingerprint_events", "tracker_classifications", "script_analysis"],
}


def _compact_finding_dict(f: Finding, fairness: str) -> dict[str, Any]:
    """
    Compact finding for LLM consumption.

    Keeps the fields that matter for policy-vs-behaviour comparison and drops
    internal debug data: no ``score_trace``, no evidence coordinates
    (paragraph/sentence/char indices), no redundant category slug.

    ``detector`` is preserved as a top-level field (decoupled from
    ``score_trace``) so downstream LLM consumers can separate deterministic
    regex matches from statistical LLM matches without parsing trace data.
    ``user_relevance`` is retained because it is the plain-language summary
    most useful for an LLM reasoning about the clause.
    """
    row: dict[str, Any] = {
        "id": f.id,
        "category_id": f.category_id,
        "severity": f.severity.value,
        "confidence": f.confidence,
        "fairness": fairness,
        "detector": f.detector,
        "label": f.label,
        "rationale": f.rationale,
        "user_relevance": user_relevance_explanation(f),
        "url": f.evidence.url,
        "section": f.evidence.section,
        "text": f.evidence.text,
    }
    trace = f.score_trace or {}
    user_impact = trace.get("user_impact") or trace.get("llm_user_impact")
    if isinstance(user_impact, str) and user_impact.strip():
        row["user_impact"] = user_impact.strip().lower()
    return row


def build_data_use_claims(
    findings_with_labels: Sequence[tuple[Finding, str]],
) -> dict[str, Any]:
    """
    Group primary findings by data-use topic and surface metadata for the LLM comparison step.

    Only topics with at least one matching finding appear in the output.  Each entry
    describes what the scanned policies claim about that topic — whether they mention
    it, whether they contain concerning or protective clauses, the strongest severity
    seen, and which ``tracking_audit.v4`` fields to compare against for divergence
    detection.

    ``findings_with_labels`` should contain all primary-confidence findings paired
    with their fairness label (use ``fairness_by_id`` from ``main.py``).
    """
    out: dict[str, Any] = {}
    for topic, category_ids in DATA_USE_TOPIC_MAP.items():
        cat_set = frozenset(category_ids)
        matched = [(f, lbl) for f, lbl in findings_with_labels if f.category_id in cat_set]
        if not matched:
            continue

        has_protective = any(lbl in _PROTECTIVE_LABELS for _, lbl in matched)
        has_concerning = any(lbl not in _PROTECTIVE_LABELS for _, lbl in matched)

        severities = [f.severity.value for f, _ in matched]
        strongest = min(severities, key=lambda s: _SEVERITY_RANK.get(s, 99))

        entry: dict[str, Any] = {
            "mentioned": True,
            "has_concerning_clauses": has_concerning,
            "has_protective_clauses": has_protective,
            "strongest_severity": strongest,
            "finding_ids": [f.id for f, _ in matched],
            "audit_signal_keys": _AUDIT_SIGNAL_KEYS.get(topic, []),
        }

        if topic == "profiling":
            entry["requires_explicit_consent_claim"] = any(
                lbl == "protective_profiling_consent" for _, lbl in matched
            )

        out[topic] = entry

    return out


def build_compact_payload(
    full_payload: dict[str, Any],
    *,
    concerning_with_labels: Sequence[tuple[Finding, str]],
    protective_with_labels: Sequence[tuple[Finding, str]],
    low_conf_with_labels: Sequence[tuple[Finding, str]],
    include_low_confidence: bool = False,
) -> dict[str, Any]:
    """
    Project the full CLI payload into a compact, LLM-ready form.

    Dropped fields:
    - ``documents`` (superseded by ``accepted_documents``)
    - ``findings``, ``findings_detail``, ``findings_primary`` (duplicate arrays)
    - ``fairness_summary_all_findings`` (second rollup rarely needed by LLM)
    - ``coverage.attempted_url_log`` (URL-level probe log, not policy content)
    - Per-finding ``score_trace`` and evidence coordinates

    Added fields:
    - ``schema`` version marker (``legal.compact.v1``)
    - ``data_use_claims`` topic-level grouping keyed to ``tracking_audit.v4`` signals

    ``findings_low_confidence`` is included only when ``include_low_confidence=True``.
    """
    _TOP_LEVEL_KEYS = (
        "site",
        "input_url",
        "normalized_origin",
        "status",
        "scan_completeness",
        "scan_mode",
        "llm_model",
        "llm_pipeline",
        "scan_started_at",
        "scan_finished_at",
        "total_findings",
        "low_confidence_threshold",
    )

    out: dict[str, Any] = {"schema": "legal.compact.v1"}
    for key in _TOP_LEVEL_KEYS:
        if key in full_payload and full_payload[key] is not None:
            out[key] = full_payload[key]

    out["accepted_documents"] = full_payload.get("accepted_documents", [])
    out["coverage_summary"] = full_payload.get("coverage_summary", {})
    out["fairness_verdict"] = full_payload.get("fairness_verdict", {})
    out["fairness_summary"] = full_payload.get("fairness_summary", {})

    out["findings_concerning"] = [_compact_finding_dict(f, lbl) for f, lbl in concerning_with_labels]
    out["findings_protective"] = [_compact_finding_dict(f, lbl) for f, lbl in protective_with_labels]

    all_primary = list(concerning_with_labels) + list(protective_with_labels)
    out["data_use_claims"] = build_data_use_claims(all_primary)

    if include_low_confidence:
        out["findings_low_confidence"] = [_compact_finding_dict(f, lbl) for f, lbl in low_conf_with_labels]

    return out
