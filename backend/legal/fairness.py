"""Map rule findings to short fairness labels for the CLI output.

Labels distinguish:
- ``user_protective_clause`` — commitments that limit risk (e.g. no transfers outside the EU)
- ``protective_profiling_consent`` — profiling tied to explicit consent requirements
- ``positive_disclosure`` — other transparency / rights mentions (often INFO-severity rules)
- ``potentially_unfair_*`` / ``worth_review`` — clause-level risk hints
- ``fair_exception_detected`` — softening language matched alongside a risk pattern
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from legal.scan_output import eu_non_transfer_clause, profiling_requires_explicit_consent_clause
from legal.schema import Finding, Severity


def _profiling_consent_scan_text(finding: Finding) -> str:
    """
    Profiling rules store sentence-level evidence; consent language often sits in an
    adjacent clause. Prefer ``score_trace["fairness_context"]`` (full paragraph excerpt)
    when present so consent + ``profilazione`` can be evaluated together.
    """
    if finding.category_id not in ("cat_behavioral_profiling", "cat_data_use_for_ads"):
        return finding.evidence.text or ""
    trace = finding.score_trace or {}
    ctx = trace.get("fairness_context")
    if isinstance(ctx, str) and ctx.strip():
        return ctx
    return finding.evidence.text or ""


FAIRNESS_POSITIVE_DISCLOSURE = "positive_disclosure"
FAIRNESS_USER_PROTECTIVE = "user_protective_clause"
FAIRNESS_PROTECTIVE_PROFILING_CONSENT = "protective_profiling_consent"
FAIRNESS_FAIR_EXCEPTION = "fair_exception_detected"
FAIRNESS_POTENTIALLY_UNFAIR_HIGH = "potentially_unfair_high"
FAIRNESS_POTENTIALLY_UNFAIR = "potentially_unfair"
FAIRNESS_WORTH_REVIEW = "worth_review"

# GDPR / transparency rights — fairness is decoupled from severity for these categories.
USER_RIGHTS_CATEGORIES: frozenset[str] = frozenset(
    {
        "cat_consent_withdrawal",
        "cat_right_to_object",
        "cat_data_portability",
        "cat_right_of_access",
        "cat_right_to_rectification",
        "cat_right_to_complaint",
        "cat_legal_basis_legitimate_interest",
        "cat_positive_disclosure",
        "cat_user_protective_disclosures",
    }
)

# Backward-compatible alias.
POSITIVE_DISCLOSURE_CATEGORIES = USER_RIGHTS_CATEGORIES

_PROTECTIVE_FAIRNESS_LABELS: frozenset[str] = frozenset(
    {
        FAIRNESS_POSITIVE_DISCLOSURE,
        FAIRNESS_USER_PROTECTIVE,
        FAIRNESS_PROTECTIVE_PROFILING_CONSENT,
    }
)

_CONCERN_LABELS: frozenset[str] = frozenset(
    {
        FAIRNESS_POTENTIALLY_UNFAIR_HIGH,
        FAIRNESS_POTENTIALLY_UNFAIR,
        FAIRNESS_WORTH_REVIEW,
    }
)

_SEVERITY_ORDER = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2, Severity.INFO: 3}

_VALID_USER_IMPACTS = frozenset({"protective", "informational", "concerning", "mixed"})


def _llm_user_impact(finding: Finding) -> str | None:
    trace = finding.score_trace or {}
    raw = trace.get("user_impact") or trace.get("llm_user_impact")
    if not isinstance(raw, str):
        return None
    normalized = raw.strip().lower()
    return normalized if normalized in _VALID_USER_IMPACTS else None


def _has_softening_exception(finding: Finding) -> bool:
    trace = finding.score_trace or {}
    return bool(trace.get("exception_patterns"))


def is_protective_fairness_label(label: str) -> bool:
    """True for labels that count as user-protective in exports (not generic transparency)."""
    return label in (
        FAIRNESS_USER_PROTECTIVE,
        FAIRNESS_PROTECTIVE_PROFILING_CONSENT,
    )


def is_protective_finding(finding: Finding) -> bool:
    """Protective export bucket: regex user-protective rules, LLM protective impact, EU/profiling specials."""
    text = finding.evidence.text or ""
    user_impact = _llm_user_impact(finding)

    if finding.category_id == "cat_user_protective_disclosures":
        return True
    if finding.category_id == "cat_international_transfer" and eu_non_transfer_clause(text):
        return True
    profiling_scan = _profiling_consent_scan_text(finding)
    if finding.category_id in ("cat_behavioral_profiling", "cat_data_use_for_ads") and profiling_requires_explicit_consent_clause(
        profiling_scan
    ):
        return True
    return user_impact == "protective"


def fairness_label(finding: Finding) -> str:
    """Return a short fairness label for a single finding."""
    text = finding.evidence.text or ""
    user_impact = _llm_user_impact(finding)

    if finding.category_id == "cat_international_transfer" and eu_non_transfer_clause(text):
        return FAIRNESS_USER_PROTECTIVE
    profiling_scan = _profiling_consent_scan_text(finding)
    if finding.category_id in ("cat_behavioral_profiling", "cat_data_use_for_ads") and profiling_requires_explicit_consent_clause(
        profiling_scan
    ):
        return FAIRNESS_PROTECTIVE_PROFILING_CONSENT
    if finding.category_id == "cat_user_protective_disclosures":
        return FAIRNESS_USER_PROTECTIVE

    if user_impact == "informational":
        return FAIRNESS_POSITIVE_DISCLOSURE
    if user_impact == "protective":
        return FAIRNESS_USER_PROTECTIVE
    if user_impact == "mixed":
        return FAIRNESS_WORTH_REVIEW
    if user_impact == "concerning":
        pass  # fall through to severity-based concern labels

    if finding.category_id in USER_RIGHTS_CATEGORIES:
        return FAIRNESS_POSITIVE_DISCLOSURE
    if _has_softening_exception(finding):
        return FAIRNESS_FAIR_EXCEPTION
    if finding.severity == Severity.INFO:
        return FAIRNESS_POSITIVE_DISCLOSURE
    if finding.severity == Severity.HIGH:
        return FAIRNESS_POTENTIALLY_UNFAIR_HIGH
    if finding.severity == Severity.MEDIUM:
        return FAIRNESS_POTENTIALLY_UNFAIR
    return FAIRNESS_WORTH_REVIEW


def summarize_fairness(
    findings: Iterable[Finding],
    *,
    top_concern_limit: int = 3,
    top_protective_limit: int = 3,
    min_concern_confidence: float = 0.0,
) -> dict[str, Any]:
    """Aggregate fairness labels across findings into a small JSON block."""
    counts: dict[str, int] = {
        FAIRNESS_POSITIVE_DISCLOSURE: 0,
        FAIRNESS_USER_PROTECTIVE: 0,
        FAIRNESS_PROTECTIVE_PROFILING_CONSENT: 0,
        FAIRNESS_FAIR_EXCEPTION: 0,
        FAIRNESS_POTENTIALLY_UNFAIR_HIGH: 0,
        FAIRNESS_POTENTIALLY_UNFAIR: 0,
        FAIRNESS_WORTH_REVIEW: 0,
    }
    by_severity: dict[str, int] = {"high": 0, "medium": 0, "low": 0, "info": 0}
    concerns: list[tuple[Finding, str]] = []
    protective: list[tuple[Finding, str]] = []

    for finding in findings:
        label = fairness_label(finding)
        counts[label] = counts.get(label, 0) + 1
        by_severity[finding.severity.value] = by_severity.get(finding.severity.value, 0) + 1
        if label in _CONCERN_LABELS and finding.confidence >= min_concern_confidence:
            concerns.append((finding, label))
        if is_protective_finding(finding) and finding.confidence >= min_concern_confidence:
            protective.append((finding, fairness_label(finding)))

    concerns.sort(
        key=lambda pair: (_SEVERITY_ORDER.get(pair[0].severity, 99), -pair[0].confidence)
    )
    protective.sort(key=lambda pair: -pair[0].confidence)

    top = concerns[:top_concern_limit]
    top_prot = protective[:top_protective_limit]

    concern_count = sum(
        1
        for finding in findings
        if fairness_label(finding) in _CONCERN_LABELS and finding.confidence >= min_concern_confidence
    )
    protective_count = sum(
        1
        for finding in findings
        if is_protective_finding(finding) and finding.confidence >= min_concern_confidence
    )

    def _summary_row(f: Finding, label: str) -> dict[str, Any]:
        trace = f.score_trace or {}
        row: dict[str, Any] = {
            "category_id": f.category_id,
            "category": f.category,
            "severity": f.severity.value,
            "confidence": f.confidence,
            "fairness": label,
            "url": f.evidence.url,
            "text": f.evidence.text,
        }
        impact = trace.get("user_impact") or trace.get("llm_user_impact")
        if isinstance(impact, str) and impact.strip():
            row["user_impact"] = impact.strip().lower()
        return row

    return {
        "counts": counts,
        "by_severity": by_severity,
        "concern_count": concern_count,
        "protective_count": protective_count,
        "positive_count": counts[FAIRNESS_POSITIVE_DISCLOSURE],
        "user_protective_clause_count": counts[FAIRNESS_USER_PROTECTIVE],
        "protective_profiling_consent_count": counts[FAIRNESS_PROTECTIVE_PROFILING_CONSENT],
        "softened_count": counts[FAIRNESS_FAIR_EXCEPTION],
        "min_concern_confidence_applied": min_concern_confidence,
        "top_concerns": [_summary_row(f, label) for f, label in top],
        "top_protective": [_summary_row(f, label) for f, label in top_prot],
    }
