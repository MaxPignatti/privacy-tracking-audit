from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import fields, is_dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable

try:
    from backend.tracking_score import PrivacyScoreReport, score_tracking_report
    from backend.tracking_score.models import ScoreBand
except ModuleNotFoundError:  # pragma: no cover - supports running from backend/
    from tracking_score import PrivacyScoreReport, score_tracking_report
    from tracking_score.models import ScoreBand

from .models import (
    AlignmentSeverity,
    AlignmentStatus,
    PolicyAlignmentFinding,
    PolicyComplianceScoreReport,
    PolicyLlmResult,
    PolicyScoreComponent,
)


SCHEMA_VERSION = "policy_compliance_score.v1"
SUPPORTED_AUDIT_SCHEMA = "tracking_audit.v4"
SUPPORTED_TRACKING_SCORE_SCHEMA = "tracking_score.v2"
SUPPORTED_LEGAL_SCHEMA = "legal.compact.v1"

GDPR_COMPONENTS: tuple[tuple[str, str, float], ...] = (
    ("transparency", "Transparency and disclosure", 0.40),
    ("consent_compliance", "Lawfulness and consent compliance", 0.20),
    ("data_minimization", "Data minimization", 0.15),
    ("profiling_risk", "Profiling and automated decision risk", 0.10),
    ("third_party_sharing", "Third-party sharing and transfers", 0.10),
    ("user_rights", "User rights coverage", 0.05),
)

PolicyLlmClient = Callable[[dict[str, Any]], PolicyLlmResult | dict[str, Any]]

_MAX_LIST_ITEMS = 25
_MAX_FINDINGS_FOR_LLM = 40
_PENALTY_CAP_BY_STATUS: dict[AlignmentStatus, float] = {
    AlignmentStatus.ALIGNED: 0.0,
    AlignmentStatus.POTENTIAL_MISMATCH: 12.0,
    AlignmentStatus.MISMATCH: 20.0,
    AlignmentStatus.INSUFFICIENT_POLICY: 10.0,
    AlignmentStatus.INSUFFICIENT_AUDIT: 0.0,
}
_DEFAULT_PENALTY: dict[AlignmentStatus, dict[AlignmentSeverity, float]] = {
    AlignmentStatus.POTENTIAL_MISMATCH: {
        AlignmentSeverity.HIGH: 12.0,
        AlignmentSeverity.MEDIUM: 8.0,
        AlignmentSeverity.LOW: 4.0,
        AlignmentSeverity.INFO: 0.0,
    },
    AlignmentStatus.MISMATCH: {
        AlignmentSeverity.HIGH: 18.0,
        AlignmentSeverity.MEDIUM: 12.0,
        AlignmentSeverity.LOW: 6.0,
        AlignmentSeverity.INFO: 0.0,
    },
    AlignmentStatus.INSUFFICIENT_POLICY: {
        AlignmentSeverity.HIGH: 10.0,
        AlignmentSeverity.MEDIUM: 6.0,
        AlignmentSeverity.LOW: 3.0,
        AlignmentSeverity.INFO: 0.0,
    },
}
_POLICY_RELEVANT_AUDIT_KEYS = {
    "background_tracking",
    "consent",
    "cookies",
    "fingerprint_events",
    "fingerprinting",
    "known_trackers",
    "network",
    "network_requests",
    "permission_events",
    "phase_diffs",
    "pii_findings",
    "session_replay",
    "storage",
    "tracker_classifications",
    "tracking_score",
}
_POLICY_RELEVANT_TOPIC_KEYWORDS = {
    "background",
    "beacon",
    "consent",
    "cookie",
    "data_collection",
    "data_retention",
    "data_sale",
    "data_sharing",
    "fingerprint",
    "identifier",
    "off_platform",
    "opt_out",
    "personal_data",
    "pii",
    "profiling",
    "reject",
    "session_replay",
    "sharing",
    "storage",
    "telemetry",
    "third_party",
    "tracker",
    "tracking",
}
_OUT_OF_SCOPE_TOPIC_KEYWORDS = {
    "arbitration",
    "contract",
    "governing_law",
    "header",
    "liability",
    "refund",
    "security",
    "termination",
    "terms",
}
_SEVERITY_CALIBRATION_MODIFIER: dict[str, Any] = {
    "id": "severity_calibration_v2",
    "label": "Observed policy issues weigh more heavily than a linear score drop.",
    "amplify_policy_alignment_gap": 1.25,
    "amplify_final_score_gap": 1.25,
}


def score_policy_compliance(
    tracking_report: dict[str, Any] | Any,
    legal_report: dict[str, Any] | Any,
    *,
    tracking_score: PrivacyScoreReport | dict[str, Any] | None = None,
    llm_client: PolicyLlmClient | None = None,
) -> PolicyComplianceScoreReport:
    """
    Compare policy claims from ``legal`` with observed browser behaviour.

    The LLM is used for the semantic alignment judgement only. Input
    normalization, evidence summarization, penalty caps, final weighting, and
    confidence handling remain deterministic and testable.
    """
    audit_payload = _payload_from_report(tracking_report, label="tracking_report")
    legal_payload = _payload_from_report(legal_report, label="legal_report")
    _validate_audit_schema(audit_payload)

    tracking_score_payload = _tracking_score_payload(audit_payload, tracking_score)
    comparison_input = build_policy_comparison_input(
        audit_payload,
        legal_payload,
        tracking_score_payload,
    )

    client = llm_client or _default_llm_client
    llm_result = _coerce_llm_result(client(comparison_input))
    llm_payload = llm_result.payload

    findings = _normalize_findings(
        llm_payload,
        audit_payload=audit_payload,
        legal_payload=legal_payload,
    )
    total_penalty = sum(finding.penalty for finding in findings)
    raw_policy_alignment_score = max(0, min(100, int(round(100.0 - total_penalty))))

    tracking_privacy_score = _int_in_range(
        tracking_score_payload.get("privacy_score"),
        default=0,
        low=0,
        high=100,
    )
    gdpr_components = _gdpr_components(
        audit_payload=audit_payload,
        legal_payload=legal_payload,
        tracking_score_payload=tracking_score_payload,
        findings=findings,
        policy_alignment_score=raw_policy_alignment_score,
    )
    raw_final_score = _weighted_final_score_from_components(gdpr_components)
    confidence = _combined_confidence(
        tracking_score_payload=tracking_score_payload,
        legal_payload=legal_payload,
        llm_payload=llm_payload,
        findings=findings,
    )
    legal_coverage_score = _legal_coverage_score(legal_payload, audit_payload)
    audit_coverage_score = _audit_coverage_score(audit_payload)
    policy_alignment_score = raw_policy_alignment_score
    final_score = raw_final_score
    score_modifiers: list[dict[str, Any]] = []
    for modifier in _score_modifiers(
        legal_payload=legal_payload,
        audit_payload=audit_payload,
    ):
        policy_alignment_score, final_score, confidence = _apply_score_modifier(
            modifier,
            policy_alignment_score=policy_alignment_score,
            final_score=final_score,
            confidence=confidence,
        )
        score_modifiers.append(modifier)
    confidence_modifier = _confidence_score_modifier(confidence)
    if confidence_modifier is not None:
        policy_alignment_score, final_score, confidence = _apply_score_modifier(
            confidence_modifier,
            policy_alignment_score=policy_alignment_score,
            final_score=final_score,
            confidence=confidence,
        )
        score_modifiers.append(confidence_modifier)

    return PolicyComplianceScoreReport(
        schema_version=SCHEMA_VERSION,
        tracking_audit_schema_version=_string_or_none(audit_payload.get("schema_version")),
        legal_schema_version=_legal_schema_version(legal_payload),
        tracking_score_schema_version=_string_or_none(tracking_score_payload.get("schema_version")),
        target_url=_string_or_none(audit_payload.get("target_url"))
        or _string_or_none(legal_payload.get("site"))
        or _string_or_none(legal_payload.get("input_url")),
        final_url=_string_or_none(audit_payload.get("final_url")),
        generated_at=_utc_now_iso(),
        final_score=final_score,
        raw_final_score=raw_final_score,
        band=_band_for_score(final_score),
        policy_alignment_score=policy_alignment_score,
        raw_policy_alignment_score=raw_policy_alignment_score,
        tracking_privacy_score=tracking_privacy_score,
        confidence=confidence,
        legal_coverage_score=legal_coverage_score,
        audit_coverage_score=audit_coverage_score,
        overall_alignment=_overall_alignment(
            llm_payload,
            policy_alignment_score,
            legal_payload=legal_payload,
        ),
        summary=_summary(llm_payload, findings),
        components=gdpr_components,
        findings=findings,
        score_modifiers=score_modifiers,
        llm_meta={
            "prompt_input_schema": comparison_input["schema"],
            **llm_result.meta,
        },
    )


def build_policy_comparison_input(
    audit_payload: dict[str, Any],
    legal_payload: dict[str, Any],
    tracking_score_payload: dict[str, Any],
) -> dict[str, Any]:
    return {
        "schema": "policy_compliance_input.v1",
        "instructions": (
            "Compare legal policy claims against observed browser behaviour. "
            "Penalize contradictions and transparency gaps; do not penalize "
            "technical risk merely because it exists, since tracking_score "
            "already handles that. Retention and user-rights coverage can be "
            "treated as GDPR transparency gaps when policy evidence is available; "
            "do not score generic contract terms or security headers."
        ),
        "tracking_audit_summary": summarize_tracking_audit(audit_payload),
        "legal_policy_summary": summarize_legal_policy(legal_payload),
        "tracking_score": _compact_tracking_score(tracking_score_payload),
        "gdpr_evaluation_framework": _gdpr_evaluation_framework(),
        "gdpr_signal_summary": _gdpr_signal_summary(audit_payload, legal_payload),
    }


def summarize_tracking_audit(payload: dict[str, Any]) -> dict[str, Any]:
    network = _records(payload, "network_requests")
    cookies = _records(payload, "cookies")
    trackers = _known_tracker_records(payload)
    known_tracker_domains = {item["domain"] for item in trackers}

    domains_by_phase: dict[str, set[str]] = defaultdict(set)
    third_party_by_phase: dict[str, set[str]] = defaultdict(set)
    for item in network:
        phase = _string_or_none(item.get("phase")) or "unknown"
        domain = _string_or_none(item.get("domain"))
        if not domain:
            continue
        domains_by_phase[phase].add(domain)
        if _lower(item.get("party")) == "third_party":
            third_party_by_phase[phase].add(domain)

    tracker_domains_by_category: dict[str, set[str]] = defaultdict(set)
    tracker_domains_by_phase: dict[str, set[str]] = defaultdict(set)
    for tracker in trackers:
        domain = tracker["domain"]
        category = _lower(tracker.get("category")) or "unknown"
        tracker_domains_by_category[category].add(domain)
        for request in network:
            if _string_or_none(request.get("domain")) == domain:
                tracker_domains_by_phase[_string_or_none(request.get("phase")) or "unknown"].add(domain)

    phase_diffs = _records(payload, "phase_diffs")
    post_reject_added_trackers = sorted(
        {
            domain
            for diff in phase_diffs
            if _string_or_none(diff.get("compare_phase")) == "post_reject"
            for domain in _string_list(diff, "added_tracker_domains")
        }
    )

    cookie_counter = Counter(_lower(item.get("phase")) or "unknown" for item in cookies)
    third_party_cookies = [
        item for item in cookies if _lower(item.get("party")) == "third_party"
    ]
    persistent_third_party = [
        item
        for item in third_party_cookies
        if _lower(item.get("lifetime")) == "persistent"
    ]
    weak_cookies = [
        item
        for item in cookies
        if not bool(item.get("secure"))
        or (_lower(item.get("same_site")) in {"", "none"} and _lower(item.get("party")) == "third_party")
    ]

    return {
        "schema_version": _string_or_none(payload.get("schema_version")),
        "target_url": _string_or_none(payload.get("target_url")),
        "final_url": _string_or_none(payload.get("final_url")),
        "phase_coverage": sorted(_phase_values(payload)),
        "network": {
            "request_count": len(network),
            "domains_by_phase": {
                phase: _limit_sorted(values)
                for phase, values in sorted(domains_by_phase.items())
            },
            "third_party_domains_by_phase": {
                phase: _limit_sorted(values)
                for phase, values in sorted(third_party_by_phase.items())
            },
        },
        "known_trackers": {
            "domains_by_category": {
                category: _limit_sorted(values)
                for category, values in sorted(tracker_domains_by_category.items())
            },
            "domains_by_phase": {
                phase: _limit_sorted(values)
                for phase, values in sorted(tracker_domains_by_phase.items())
            },
            "pre_consent_domains": _limit_sorted(tracker_domains_by_phase.get("pre_consent", set())),
            "post_reject_added_domains": _limit_list(post_reject_added_trackers),
        },
        "cookies": {
            "count": len(cookies),
            "count_by_phase": dict(sorted(cookie_counter.items())),
            "third_party_count": len(third_party_cookies),
            "persistent_third_party_count": len(persistent_third_party),
            "weak_attribute_count": len(weak_cookies),
            "third_party_domains": _limit_sorted(
                {
                    domain
                    for item in third_party_cookies
                    if (domain := _string_or_none(item.get("domain")))
                }
            ),
        },
        "storage": payload.get("storage") if isinstance(payload.get("storage"), dict) else {},
        "fingerprinting": {
            "apis": _limit_sorted(
                {
                    api
                    for item in _records(payload, "fingerprint_events")
                    if (api := _string_or_none(item.get("api")))
                }
            ),
            "event_count": sum(_record_count(item) for item in _records(payload, "fingerprint_events")),
        },
        "session_replay": {
            "technologies": _limit_sorted(
                {
                    tech
                    for item in _records(payload, "session_replay")
                    if (tech := _string_or_none(item.get("technology")))
                }
            )
        },
        "background_tracking": _summarize_counted_events(
            _records(payload, "background_tracking"),
            keys=("kind", "party"),
        ),
        "permission_events": _summarize_counted_events(
            _records(payload, "permission_events"),
            keys=("permission_type",),
        ),
        "pii_findings": {
            "count": len(_records(payload, "pii_findings")),
            "patterns": _limit_sorted(
                {
                    "/".join(
                        item
                        for item in (
                            _lower(record.get("pattern_type")),
                            _lower(record.get("source")),
                            _lower(record.get("field")),
                        )
                        if item
                    )
                    for record in _records(payload, "pii_findings")
                }
            ),
        },
        "consent": _summarize_consent(payload),
        "security_headers": _summarize_security_headers(payload),
        "errors": _limit_list(
            [
                {
                    "stage": _string_or_none(item.get("stage")),
                    "message": _truncate(_string_or_none(item.get("message")) or "", 180),
                }
                for item in _records(payload, "errors")
            ],
            limit=10,
        ),
    }


def summarize_legal_policy(payload: dict[str, Any]) -> dict[str, Any]:
    findings_concerning = _limit_legal_findings(
        _list_of_dicts(payload.get("findings_concerning"))
        or _list_of_dicts(payload.get("findings"))
        or _list_of_dicts(payload.get("findings_primary"))
    )
    findings_protective = _limit_legal_findings(
        _list_of_dicts(payload.get("findings_protective"))
    )
    return {
        "schema": _legal_schema_version(payload),
        "site": _string_or_none(payload.get("site")) or _string_or_none(payload.get("input_url")),
        "status": _string_or_none(payload.get("status")),
        "scan_completeness": _string_or_none(payload.get("scan_completeness")),
        "scan_mode": _string_or_none(payload.get("scan_mode")),
        "accepted_documents": _limit_list(
            _list_of_dicts(payload.get("accepted_documents")),
            limit=12,
        ),
        "coverage_summary": payload.get("coverage_summary")
        if isinstance(payload.get("coverage_summary"), dict)
        else {},
        "fairness_verdict": payload.get("fairness_verdict")
        if isinstance(payload.get("fairness_verdict"), dict)
        else {},
        "fairness_summary": payload.get("fairness_summary")
        if isinstance(payload.get("fairness_summary"), dict)
        else {},
        "data_use_claims": payload.get("data_use_claims")
        if isinstance(payload.get("data_use_claims"), dict)
        else {},
        "findings_concerning": findings_concerning,
        "findings_protective": findings_protective,
    }


def _gdpr_evaluation_framework() -> dict[str, Any]:
    return {
        "final_score_weights": {
            component_id: weight
            for component_id, _label, weight in GDPR_COMPONENTS
        },
        "required_topics": [
            "transparency",
            "purpose_limitation",
            "data_minimization",
            "lawfulness_of_processing",
            "profiling_detection",
            "automated_decision_making",
            "third_party_data_sharing",
            "international_data_transfers",
            "consent_quality",
            "user_rights_coverage",
        ],
        "risk_layers": [
            "profiling_risk",
            "manipulation_risk",
            "surveillance_score",
        ],
    }


def _gdpr_signal_summary(audit_payload: dict[str, Any], legal_payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "declared_topics": sorted(
            key
            for key, value in (legal_payload.get("data_use_claims") or {}).items()
            if isinstance(legal_payload.get("data_use_claims"), dict)
            and (not isinstance(value, dict) or bool(value.get("mentioned", True)))
        ),
        "document_types": sorted(_accepted_document_types(legal_payload)),
        "observed_third_party_domain_count": _third_party_domain_count(audit_payload),
        "observed_known_tracker_count": _known_tracker_count(audit_payload),
        "observed_pre_consent_tracker_count": len(
            _known_tracker_domains_by_phase(audit_payload, "pre_consent")
        ),
        "observed_post_reject_added_tracker_count": len(_post_reject_added_tracker_domains(audit_payload)),
        "risk_layer_signals": _risk_layer_signals(audit_payload, legal_payload),
    }


def _default_llm_client(comparison_input: dict[str, Any]) -> PolicyLlmResult:
    from .llm import call_policy_alignment_llm

    return call_policy_alignment_llm(comparison_input)


def _coerce_llm_result(value: PolicyLlmResult | dict[str, Any]) -> PolicyLlmResult:
    if isinstance(value, PolicyLlmResult):
        return value
    if isinstance(value, dict):
        payload = value.get("payload")
        meta = value.get("meta")
        if isinstance(payload, dict):
            return PolicyLlmResult(
                payload=payload,
                meta=meta if isinstance(meta, dict) else {},
            )
        return PolicyLlmResult(payload=value)
    raise TypeError("llm_client must return PolicyLlmResult or dict")


def _normalize_findings(
    payload: dict[str, Any],
    *,
    audit_payload: dict[str, Any],
    legal_payload: dict[str, Any],
) -> list[PolicyAlignmentFinding]:
    raw_findings = _list_of_dicts(payload.get("findings"))
    out: list[PolicyAlignmentFinding] = []
    for index, item in enumerate(raw_findings, 1):
        topic = _slug(_string_or_none(item.get("topic")) or f"topic_{index}")
        status = _parse_status(item.get("status"))
        severity = _parse_severity(item.get("severity"))
        audit_signal_keys = _limit_list(_string_list(item, "audit_signal_keys"), limit=20)
        if _is_out_of_scope_finding(
            topic,
            audit_signal_keys=audit_signal_keys,
            status=status,
            legal_payload=legal_payload,
        ):
            status = AlignmentStatus.INSUFFICIENT_AUDIT
            severity = AlignmentSeverity.INFO
        elif _finding_depends_on_failed_reject(item, topic=topic, audit_payload=audit_payload):
            if status == AlignmentStatus.MISMATCH:
                status = AlignmentStatus.POTENTIAL_MISMATCH
        confidence = _float_in_range(item.get("confidence"), default=0.75, low=0.0, high=1.0)
        penalty = _penalty_for_item(item, status=status, severity=severity)

        out.append(
            PolicyAlignmentFinding(
                id=f"policy_alignment_{index}_{topic}",
                topic=topic,
                status=status,
                severity=severity,
                confidence=_round(confidence),
                penalty=penalty,
                policy_claim=_truncate(_string_or_none(item.get("policy_claim")) or "", 500),
                observed_behavior=_truncate(_string_or_none(item.get("observed_behavior")) or "", 500),
                rationale=_truncate(_string_or_none(item.get("rationale")) or "", 500),
                legal_finding_ids=_limit_list(_string_list(item, "legal_finding_ids"), limit=20),
                audit_signal_keys=audit_signal_keys,
            )
        )
    return out


def _is_out_of_scope_finding(
    topic: str,
    *,
    audit_signal_keys: list[str],
    status: AlignmentStatus,
    legal_payload: dict[str, Any],
) -> bool:
    if any(keyword in topic for keyword in _OUT_OF_SCOPE_TOPIC_KEYWORDS):
        return True
    if _has_material_legal_gap(legal_payload) and status == AlignmentStatus.INSUFFICIENT_POLICY:
        return False
    if any(keyword in topic for keyword in _POLICY_RELEVANT_TOPIC_KEYWORDS):
        return False
    normalized_keys = {_audit_signal_root(key) for key in audit_signal_keys}
    if normalized_keys & _POLICY_RELEVANT_AUDIT_KEYS:
        return False
    return True


def _finding_depends_on_failed_reject(
    item: dict[str, Any],
    *,
    topic: str,
    audit_payload: dict[str, Any],
) -> bool:
    if _consent_interaction_success(audit_payload, "post_reject"):
        return False
    text = " ".join(
        _lower(value)
        for value in (
            topic,
            item.get("policy_claim"),
            item.get("observed_behavior"),
            item.get("rationale"),
            " ".join(_string_list(item, "audit_signal_keys")),
        )
    )
    return any(token in text for token in ("post_reject", "reject", "opt_out", "opt-out", "withdraw"))


def _penalty_for_item(
    item: dict[str, Any],
    *,
    status: AlignmentStatus,
    severity: AlignmentSeverity,
) -> float:
    cap = _PENALTY_CAP_BY_STATUS[status]
    if cap <= 0:
        return 0.0
    raw = _float_or_none(item.get("penalty"))
    if raw is None:
        raw = _DEFAULT_PENALTY.get(status, {}).get(severity, 0.0)
    return _round(max(0.0, min(cap, raw)))


def _combined_confidence(
    *,
    tracking_score_payload: dict[str, Any],
    legal_payload: dict[str, Any],
    llm_payload: dict[str, Any],
    findings: list[PolicyAlignmentFinding],
) -> float:
    tracking_conf = _float_in_range(
        tracking_score_payload.get("confidence"),
        default=0.6,
        low=0.0,
        high=1.0,
    )
    legal_conf = _legal_confidence(legal_payload)
    llm_conf = _float_in_range(llm_payload.get("confidence"), default=0.7, low=0.0, high=1.0)
    combined = 0.35 * tracking_conf + 0.25 * legal_conf + 0.40 * llm_conf
    if any(f.status == AlignmentStatus.INSUFFICIENT_AUDIT for f in findings):
        combined -= 0.08
    if any(f.status == AlignmentStatus.INSUFFICIENT_POLICY for f in findings):
        combined -= 0.04
    return _round(max(0.0, min(1.0, combined)))


def _legal_confidence(payload: dict[str, Any]) -> float:
    score = 1.0
    if _lower(payload.get("status")) not in {"ok", ""}:
        score -= 0.15
    if _lower(payload.get("scan_completeness")) not in {"complete", ""}:
        score -= 0.20
    if not _list_of_dicts(payload.get("accepted_documents")):
        score -= 0.20
    if not isinstance(payload.get("data_use_claims"), dict) or not payload.get("data_use_claims"):
        score -= 0.15

    coverage = payload.get("coverage_summary")
    if isinstance(coverage, dict):
        missing = " ".join(str(item).lower() for item in _list(coverage.get("document_types_missing_or_blocked")))
        if "privacy policy" in missing or "cookie policy" in missing:
            score -= 0.10
    return max(0.0, min(1.0, score))


def _gdpr_components(
    *,
    audit_payload: dict[str, Any],
    legal_payload: dict[str, Any],
    tracking_score_payload: dict[str, Any],
    findings: list[PolicyAlignmentFinding],
    policy_alignment_score: int,
) -> list[PolicyScoreComponent]:
    scores = {
        "transparency": _gdpr_transparency_score(
            legal_payload,
            audit_payload,
            findings,
            policy_alignment_score=policy_alignment_score,
        ),
        "consent_compliance": _gdpr_consent_score(
            legal_payload,
            audit_payload,
            tracking_score_payload,
        ),
        "data_minimization": _gdpr_data_minimization_score(audit_payload),
        "profiling_risk": _gdpr_profiling_score(legal_payload, audit_payload),
        "third_party_sharing": _gdpr_third_party_score(legal_payload, audit_payload),
        "user_rights": _gdpr_user_rights_score(legal_payload),
    }
    return [
        PolicyScoreComponent(
            id=component_id,
            label=label,
            score=scores[component_id],
            weight=weight,
            weighted_score=_round(scores[component_id] * weight),
        )
        for component_id, label, weight in GDPR_COMPONENTS
    ]


def _weighted_final_score_from_components(components: list[PolicyScoreComponent]) -> int:
    return max(0, min(100, int(round(sum(component.weighted_score for component in components)))))


def _risk_layer_signals(audit_payload: dict[str, Any], legal_payload: dict[str, Any]) -> dict[str, Any]:
    profiling = _profiling_risk_score(audit_payload)
    surveillance = _surveillance_score(audit_payload)
    manipulation = _manipulation_risk_score(audit_payload)
    return {
        "profiling_risk": _risk_level(profiling),
        "profiling_risk_score": profiling,
        "manipulation_risk_score": manipulation,
        "surveillance_score": surveillance,
        "surveillance_level": _surveillance_level(surveillance),
        "declares_profiling": _claim_present(legal_payload, "profiling"),
        "declares_third_party_sharing": _claim_present(legal_payload, "third_party_sharing"),
        "declares_user_rights": _claim_present(legal_payload, "consent_and_rights"),
    }


def _gdpr_transparency_score(
    legal_payload: dict[str, Any],
    audit_payload: dict[str, Any],
    findings: list[PolicyAlignmentFinding],
    *,
    policy_alignment_score: int,
) -> int:
    if not _list_of_dicts(legal_payload.get("accepted_documents")):
        return 0

    score = float(policy_alignment_score)
    document_types = _accepted_document_types(legal_payload)
    if "privacy_policy" not in document_types:
        score = min(score, 55.0)
    if "cookie_policy" not in document_types and _observes_policy_relevant_tracking(audit_payload):
        score = min(score, 75.0)
    if not isinstance(legal_payload.get("data_use_claims"), dict) or not legal_payload.get("data_use_claims"):
        score = min(score, 65.0)
    if not _claim_present(legal_payload, "data_retention"):
        score -= 8.0
    if _third_party_domain_count(audit_payload) and not _claim_present(legal_payload, "third_party_sharing"):
        score -= 10.0
    if _known_tracker_count(audit_payload) and not _claim_present(legal_payload, "tracking_and_off_platform"):
        score -= 10.0

    for finding in findings:
        if finding.status not in {
            AlignmentStatus.MISMATCH,
            AlignmentStatus.POTENTIAL_MISMATCH,
            AlignmentStatus.INSUFFICIENT_POLICY,
        }:
            continue
        if any(
            token in finding.topic
            for token in ("transparency", "cookie", "tracking", "sharing", "retention", "purpose")
        ):
            score -= min(12.0, finding.penalty)
    return _score_from_value(score)


def _gdpr_consent_score(
    legal_payload: dict[str, Any],
    audit_payload: dict[str, Any],
    tracking_score_payload: dict[str, Any],
) -> int:
    score = 100.0
    pre_consent_trackers = _known_tracker_domains_by_phase(audit_payload, "pre_consent")
    if pre_consent_trackers:
        score -= min(40.0, 18.0 + 4.0 * len(pre_consent_trackers))

    post_reject_trackers = _post_reject_added_tracker_domains(audit_payload)
    if post_reject_trackers:
        if _consent_interaction_success(audit_payload, "post_reject"):
            score -= min(35.0, 18.0 + 4.0 * len(post_reject_trackers))
        else:
            score -= 10.0

    consent_penalty = _tracking_component_penalty(tracking_score_payload, "consent_phase_behavior")
    score -= min(25.0, consent_penalty)

    if _observes_policy_relevant_tracking(audit_payload) and not (
        _claim_present(legal_payload, "consent_and_rights")
        or _claim_present(legal_payload, "legal_basis")
    ):
        score -= 15.0
    if _records(audit_payload, "cookies") and "cookie_policy" not in _accepted_document_types(legal_payload):
        score -= 10.0
    return _score_from_value(score)


def _gdpr_data_minimization_score(audit_payload: dict[str, Any]) -> int:
    return _score_from_value(100.0 - _surveillance_score(audit_payload))


def _gdpr_profiling_score(legal_payload: dict[str, Any], audit_payload: dict[str, Any]) -> int:
    profiling_risk = _profiling_risk_score(audit_payload)
    score = 100.0 - profiling_risk
    if profiling_risk >= 35 and not _claim_present(legal_payload, "profiling"):
        score -= 12.0
    if profiling_risk >= 55 and not _claim_present(legal_payload, "consent_and_rights"):
        score -= 8.0
    if _claim_present(legal_payload, "ai_and_automation") and profiling_risk >= 35:
        score -= 5.0
    return _score_from_value(score)


def _gdpr_third_party_score(legal_payload: dict[str, Any], audit_payload: dict[str, Any]) -> int:
    third_party_count = _third_party_domain_count(audit_payload)
    tracker_count = _known_tracker_count(audit_payload)
    score = 100.0
    score -= min(35.0, third_party_count * 3.0)
    score -= min(25.0, tracker_count * 4.0)
    if third_party_count and not _claim_present(legal_payload, "third_party_sharing"):
        score -= 20.0
    if _third_country_transfer_signal(audit_payload) and not _legal_text_has_any(
        legal_payload,
        ("international transfer", "third country", "standard contractual", "scc", "adequacy"),
    ):
        score -= 10.0
    if "privacy_policy" not in _accepted_document_types(legal_payload):
        score = min(score, 50.0)
    return _score_from_value(score)


def _gdpr_user_rights_score(legal_payload: dict[str, Any]) -> int:
    if "privacy_policy" not in _accepted_document_types(legal_payload):
        return 0
    if _claim_present(legal_payload, "consent_and_rights"):
        base = 85.0
    else:
        base = 45.0
    if _legal_text_has_any(
        legal_payload,
        ("access", "rectification", "erasure", "portability", "objection", "withdraw consent"),
    ):
        base += 10.0
    if _lower(legal_payload.get("status")) not in {"ok", ""}:
        base = min(base, 70.0)
    return _score_from_value(base)


def _legal_coverage_score(legal_payload: dict[str, Any], audit_payload: dict[str, Any]) -> float:
    accepted = _list_of_dicts(legal_payload.get("accepted_documents"))
    if not accepted:
        return 0.0

    document_types = _accepted_document_types(legal_payload)
    score = 1.0
    if "privacy_policy" not in document_types:
        score -= 0.30
    if "cookie_policy" not in document_types and _observes_policy_relevant_tracking(audit_payload):
        score -= 0.20
    if _lower(legal_payload.get("status")) not in {"ok", ""}:
        score -= 0.15
    if _lower(legal_payload.get("scan_completeness")) not in {"complete", ""}:
        score -= 0.15
    if not isinstance(legal_payload.get("data_use_claims"), dict) or not legal_payload.get("data_use_claims"):
        score -= 0.10
    return _round(max(0.0, min(1.0, score)))


def _audit_coverage_score(audit_payload: dict[str, Any]) -> float:
    score = 1.0
    phases = _phase_values(audit_payload)
    for required in ("pre_consent", "post_accept", "post_reject"):
        if required not in phases:
            score -= 0.10
    if not _records(audit_payload, "network_requests"):
        score -= 0.25
    if (
        _post_reject_added_tracker_domains(audit_payload)
        and not _consent_interaction_success(audit_payload, "post_reject")
    ):
        score -= 0.20
    if _records(audit_payload, "errors"):
        score -= 0.05
    return _round(max(0.0, min(1.0, score)))


def _score_modifiers(
    *,
    legal_payload: dict[str, Any],
    audit_payload: dict[str, Any],
) -> list[dict[str, Any]]:
    modifiers: list[dict[str, Any]] = [_SEVERITY_CALIBRATION_MODIFIER]
    modifiers.extend(_legal_coverage_modifiers(legal_payload, audit_payload))
    modifiers.extend(_audit_coverage_modifiers(audit_payload))
    return modifiers


def _confidence_score_modifier(confidence: float) -> dict[str, Any] | None:
    if confidence <= 0.50:
        return {
            "id": "confidence_very_low",
            "label": "Very low confidence caps final score and band.",
            "cap_final_score": 74,
        }
    if confidence < 0.70:
        return {
            "id": "confidence_low",
            "label": "Low confidence prevents a strong final score.",
            "cap_final_score": 84,
        }
    if confidence < 0.85:
        return {
            "id": "confidence_moderate",
            "label": "Moderate confidence prevents an excellent band.",
            "cap_final_score": 89,
        }
    return None


def _legal_coverage_modifiers(
    legal_payload: dict[str, Any],
    audit_payload: dict[str, Any],
) -> list[dict[str, Any]]:
    accepted = _list_of_dicts(legal_payload.get("accepted_documents"))
    if not accepted:
        return [
            {
                "id": "legal_coverage_no_accepted_documents",
                "label": "No accepted legal documents were available for policy comparison.",
                "cap_policy_alignment_score": 65,
                "cap_final_score": 74,
                "cap_confidence": 0.50,
            }
        ]

    modifiers: list[dict[str, Any]] = []
    document_types = _accepted_document_types(legal_payload)
    if "privacy_policy" not in document_types:
        modifiers.append(
            {
                "id": "legal_coverage_missing_privacy_policy",
                "label": "Privacy policy coverage is missing or unusable.",
                "cap_policy_alignment_score": 70,
                "cap_final_score": 75,
                "cap_confidence": 0.65,
            }
        )
    if "cookie_policy" not in document_types and _observes_policy_relevant_tracking(audit_payload):
        modifiers.append(
            {
                "id": "legal_coverage_missing_cookie_policy",
                "label": "Cookie policy coverage is missing while tracking or storage signals were observed.",
                "cap_policy_alignment_score": 85,
                "cap_final_score": 89,
                "cap_confidence": 0.85,
            }
        )
    if _lower(legal_payload.get("status")) in {"ambiguous", "incomplete", "failed"}:
        modifiers.append(
            {
                "id": "legal_scan_not_ok",
                "label": "Legal scan status reduces confidence in policy alignment.",
                "cap_final_score": 89,
                "cap_confidence": 0.85,
            }
        )
    return modifiers


def _audit_coverage_modifiers(audit_payload: dict[str, Any]) -> list[dict[str, Any]]:
    if (
        _post_reject_added_tracker_domains(audit_payload)
        and not _consent_interaction_success(audit_payload, "post_reject")
    ):
        return [
            {
                "id": "audit_reject_interaction_not_exercised",
                "label": "Post-reject tracking signals were observed without a successful reject interaction.",
                "cap_confidence": 0.75,
            }
        ]
    return []


def _apply_score_modifier(
    modifier: dict[str, Any],
    *,
    policy_alignment_score: int,
    final_score: int,
    confidence: float,
) -> tuple[int, int, float]:
    amplify_policy_gap = _float_or_none(modifier.get("amplify_policy_alignment_gap"))
    if amplify_policy_gap is not None:
        policy_alignment_score = _amplify_score_gap(
            policy_alignment_score,
            multiplier=amplify_policy_gap,
        )

    amplify_final_gap = _float_or_none(modifier.get("amplify_final_score_gap"))
    if amplify_final_gap is not None:
        final_score = _amplify_score_gap(
            final_score,
            multiplier=amplify_final_gap,
        )

    cap_policy = _int_or_none(modifier.get("cap_policy_alignment_score"))
    if cap_policy is not None:
        policy_alignment_score = min(policy_alignment_score, cap_policy)

    cap_final = _int_or_none(modifier.get("cap_final_score"))
    if cap_final is not None:
        final_score = min(final_score, cap_final)

    cap_confidence = _float_or_none(modifier.get("cap_confidence"))
    if cap_confidence is not None:
        confidence = min(confidence, max(0.0, min(1.0, cap_confidence)))

    return (
        max(0, min(100, int(policy_alignment_score))),
        max(0, min(100, int(final_score))),
        _round(max(0.0, min(1.0, confidence))),
    )


def _tracking_score_payload(
    audit_payload: dict[str, Any],
    tracking_score: PrivacyScoreReport | dict[str, Any] | None,
) -> dict[str, Any]:
    if tracking_score is None:
        return score_tracking_report(audit_payload).to_dict()
    payload = _payload_from_report(tracking_score, label="tracking_score")
    schema = _string_or_none(payload.get("schema_version"))
    if schema != SUPPORTED_TRACKING_SCORE_SCHEMA:
        raise ValueError(
            f"unsupported tracking_score schema version: {schema}; expected {SUPPORTED_TRACKING_SCORE_SCHEMA}"
        )
    return payload


def _compact_tracking_score(payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": _string_or_none(payload.get("schema_version")),
        "privacy_score": _int_in_range(payload.get("privacy_score"), default=0, low=0, high=100),
        "band": _string_or_none(payload.get("band")),
        "confidence": _float_in_range(payload.get("confidence"), default=0.6, low=0.0, high=1.0),
        "findings": _limit_list(_list_of_dicts(payload.get("findings")), limit=25),
    }


def _validate_audit_schema(payload: dict[str, Any]) -> None:
    schema = _string_or_none(payload.get("schema_version"))
    if schema != SUPPORTED_AUDIT_SCHEMA:
        raise ValueError(
            f"unsupported tracking_audit schema version: {schema}; expected {SUPPORTED_AUDIT_SCHEMA}"
        )


def _payload_from_report(report: dict[str, Any] | Any, *, label: str) -> dict[str, Any]:
    if hasattr(report, "to_dict") and callable(report.to_dict):
        payload = report.to_dict()
    elif isinstance(report, dict):
        payload = report
    else:
        raise TypeError(f"{label} must be a dict or expose to_dict()")
    plain = _plain(payload)
    if not isinstance(plain, dict):
        raise TypeError(f"{label} payload must serialize to a dict")
    return plain


def _plain(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if is_dataclass(value):
        return {item.name: _plain(getattr(value, item.name)) for item in fields(value)}
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_plain(item) for item in value]
    return value


def _known_tracker_records(payload: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in _records(payload, "tracker_classifications"):
        if not bool(item.get("is_known_tracker")):
            continue
        domain = _string_or_none(item.get("domain"))
        if not domain:
            continue
        row = dict(item)
        row["domain"] = domain
        out.append(row)
    return out


def _summarize_consent(payload: dict[str, Any]) -> dict[str, Any]:
    phases: list[dict[str, Any]] = []
    for item in _records(payload, "phases"):
        row: dict[str, Any] = {"phase": _string_or_none(item.get("phase"))}
        interaction = item.get("consent_interaction")
        if isinstance(interaction, dict):
            row["interaction"] = {
                "success": bool(interaction.get("success")),
                "status": _string_or_none(interaction.get("status")),
            }
        phases.append(row)

    diffs: list[dict[str, Any]] = []
    for diff in _records(payload, "phase_diffs"):
        diffs.append(
            {
                "compare_phase": _string_or_none(diff.get("compare_phase")),
                "added_cookie_names": _limit_list(_string_list(diff, "added_cookie_names"), limit=20),
                "added_cookie_domains": _limit_list(_string_list(diff, "added_cookie_domains"), limit=20),
                "added_tracker_domains": _limit_list(_string_list(diff, "added_tracker_domains"), limit=20),
            }
        )
    return {"phases": phases, "phase_diffs": diffs}


def _summarize_security_headers(payload: dict[str, Any]) -> dict[str, Any]:
    headers = payload.get("security_headers")
    if not isinstance(headers, dict):
        return {}
    return {
        "status": headers.get("status"),
        "content_security_policy_present": bool(_string_or_none(headers.get("content_security_policy"))),
        "referrer_policy": _string_or_none(headers.get("referrer_policy")),
    }


def _accepted_document_types(payload: dict[str, Any]) -> set[str]:
    document_types = {
        canonical
        for item in _list_of_dicts(payload.get("accepted_documents"))
        if (canonical := _canonical_document_type(item.get("document_type")))
    }
    coverage = payload.get("coverage_summary")
    if isinstance(coverage, dict):
        for value in _list(coverage.get("document_types_found")):
            if canonical := _canonical_document_type(value):
                document_types.add(canonical)
    return document_types


def _has_material_legal_gap(payload: dict[str, Any]) -> bool:
    document_types = _accepted_document_types(payload)
    if not _list_of_dicts(payload.get("accepted_documents")):
        return True
    return "privacy_policy" not in document_types


def _canonical_document_type(value: Any) -> str | None:
    text = _lower(value).replace("-", "_").replace(" ", "_")
    if "privacy" in text:
        return "privacy_policy"
    if "cookie" in text:
        return "cookie_policy"
    if "terms" in text or "tos" in text:
        return "terms_of_service"
    return None


def _observes_policy_relevant_tracking(payload: dict[str, Any]) -> bool:
    return any(
        (
            bool(_records(payload, "cookies")),
            bool(_records(payload, "tracker_classifications")),
            bool(_records(payload, "fingerprint_events")),
            bool(_records(payload, "session_replay")),
            bool(_records(payload, "pii_findings")),
            bool(_records(payload, "background_tracking")),
            bool(_post_reject_added_tracker_domains(payload)),
        )
    )


def _post_reject_added_tracker_domains(payload: dict[str, Any]) -> list[str]:
    return sorted(
        {
            domain
            for diff in _records(payload, "phase_diffs")
            if _string_or_none(diff.get("compare_phase")) == "post_reject"
            for domain in _string_list(diff, "added_tracker_domains")
        }
    )


def _consent_interaction_success(payload: dict[str, Any], phase: str) -> bool:
    for item in _records(payload, "phases"):
        if _string_or_none(item.get("phase")) != phase:
            continue
        interaction = item.get("consent_interaction")
        return isinstance(interaction, dict) and bool(interaction.get("success"))
    return False


def _audit_signal_root(value: str) -> str:
    return _slug(value.split(".", 1)[0])


def _claim_present(payload: dict[str, Any], claim_id: str) -> bool:
    claims = payload.get("data_use_claims")
    if not isinstance(claims, dict):
        return False
    item = claims.get(claim_id)
    if isinstance(item, dict):
        return bool(item.get("mentioned", True))
    return bool(item)


def _tracking_component_penalty(payload: dict[str, Any], component_id: str) -> float:
    for component in _list_of_dicts(payload.get("components")):
        if _string_or_none(component.get("id")) == component_id:
            return _float_in_range(component.get("penalty"), default=0.0, low=0.0, high=100.0)
    return 0.0


def _known_tracker_count(payload: dict[str, Any]) -> int:
    return len({item["domain"] for item in _known_tracker_records(payload)})


def _known_tracker_domains_by_phase(payload: dict[str, Any], phase: str) -> set[str]:
    tracker_domains = {item["domain"] for item in _known_tracker_records(payload)}
    return {
        domain
        for request in _records(payload, "network_requests")
        if _string_or_none(request.get("domain")) in tracker_domains
        if _string_or_none(request.get("phase")) == phase
        for domain in [_string_or_none(request.get("domain"))]
        if domain
    }


def _third_party_domain_count(payload: dict[str, Any]) -> int:
    return len(
        {
            domain
            for request in _records(payload, "network_requests")
            if _lower(request.get("party")) == "third_party"
            if (domain := _string_or_none(request.get("domain")))
        }
    )


def _third_country_transfer_signal(payload: dict[str, Any]) -> bool:
    vendor_tokens = (
        "adnxs",
        "amazon-adsystem",
        "bing",
        "doubleclick",
        "facebook",
        "google",
        "googletagmanager",
        "hotjar",
        "linkedin",
        "meta",
        "microsoft",
        "openx",
        "pubmatic",
        "rubicon",
        "tiktok",
        "youtube",
    )
    domains = [
        _lower(request.get("domain"))
        for request in _records(payload, "network_requests")
        if _lower(request.get("party")) == "third_party"
    ]
    return any(any(token in domain for token in vendor_tokens) for domain in domains)


def _surveillance_score(payload: dict[str, Any]) -> int:
    known_trackers = _known_tracker_count(payload)
    third_party_domains = _third_party_domain_count(payload)
    cookies = _records(payload, "cookies")
    persistent_third_party = [
        item
        for item in cookies
        if _lower(item.get("party")) == "third_party"
        and _lower(item.get("lifetime")) == "persistent"
    ]
    fingerprint_events = sum(_record_count(item) for item in _records(payload, "fingerprint_events"))
    session_replay_count = len(_records(payload, "session_replay"))
    pii_count = len(_records(payload, "pii_findings"))
    background_count = sum(_record_count(item) for item in _records(payload, "background_tracking"))

    score = 0.0
    score += min(30.0, known_trackers * 8.0)
    score += min(20.0, third_party_domains * 3.0)
    score += min(15.0, len(cookies) * 0.8)
    score += min(15.0, len(persistent_third_party) * 4.0)
    score += min(20.0, fingerprint_events * 4.0)
    score += min(20.0, session_replay_count * 20.0)
    score += min(20.0, pii_count * 4.0)
    score += min(10.0, background_count * 2.0)
    return _score_from_value(score)


def _profiling_risk_score(payload: dict[str, Any]) -> int:
    categories = {
        _lower(item.get("category"))
        for item in _known_tracker_records(payload)
        if _lower(item.get("category"))
    }
    domains = {
        _lower(item["domain"])
        for item in _known_tracker_records(payload)
        if _lower(item.get("domain"))
    }
    score = 0.0
    if categories & {"advertising", "marketing", "social", "tag_manager"}:
        score += 35.0
    if categories & {"analytics"}:
        score += 18.0
    if any(token in domain for domain in domains for token in ("doubleclick", "facebook", "meta", "tiktok", "adnxs")):
        score += 20.0
    if _records(payload, "session_replay"):
        score += 25.0
    if _records(payload, "fingerprint_events"):
        score += min(25.0, sum(_record_count(item) for item in _records(payload, "fingerprint_events")) * 5.0)
    if _records(payload, "pii_findings"):
        score += min(20.0, len(_records(payload, "pii_findings")) * 4.0)
    return _score_from_value(score)


def _manipulation_risk_score(payload: dict[str, Any]) -> int:
    profiling = _profiling_risk_score(payload)
    advertising_trackers = sum(
        1
        for item in _known_tracker_records(payload)
        if _lower(item.get("category")) in {"advertising", "marketing", "social", "tag_manager"}
    )
    pre_consent_trackers = len(_known_tracker_domains_by_phase(payload, "pre_consent"))
    score = profiling * 0.55
    score += min(25.0, advertising_trackers * 7.0)
    score += min(20.0, pre_consent_trackers * 5.0)
    return _score_from_value(score)


def _risk_level(score: int) -> str:
    if score >= 75:
        return "VERY_HIGH"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


def _surveillance_level(score: int) -> str:
    if score >= 80:
        return "surveillance_oriented_architecture"
    if score >= 60:
        return "aggressive_tracking"
    if score >= 40:
        return "extensive_tracking"
    if score >= 20:
        return "moderate_tracking"
    return "minimal_tracking"


def _legal_text_has_any(payload: dict[str, Any], tokens: tuple[str, ...]) -> bool:
    haystack = _legal_text_blob(payload)
    return any(token in haystack for token in tokens)


def _legal_text_blob(payload: dict[str, Any]) -> str:
    parts: list[str] = []
    claims = payload.get("data_use_claims")
    if isinstance(claims, dict):
        parts.extend(str(key) for key in claims)
        for value in claims.values():
            if isinstance(value, dict):
                parts.extend(str(item) for item in value.values() if isinstance(item, (str, bool, int, float)))
    for key in ("findings_concerning", "findings_protective", "findings", "findings_primary"):
        for finding in _list_of_dicts(payload.get(key)):
            parts.extend(
                _string_or_none(finding.get(field)) or ""
                for field in ("id", "category_id", "fairness", "label", "rationale", "text")
            )
    return " ".join(parts).lower()


def _score_from_value(value: float) -> int:
    return max(0, min(100, int(round(value))))


def _amplify_score_gap(score: int, *, multiplier: float) -> int:
    if multiplier <= 1.0:
        return _score_from_value(score)
    gap = max(0, 100 - score)
    return _score_from_value(100.0 - gap * multiplier)


def _summarize_counted_events(
    records: list[dict[str, Any]],
    *,
    keys: tuple[str, ...],
) -> list[dict[str, Any]]:
    counts: Counter[tuple[str, ...]] = Counter()
    for item in records:
        key = tuple(_lower(item.get(part)) or "unknown" for part in keys)
        counts[key] += _record_count(item)
    rows = [
        {
            **{part: key[index] for index, part in enumerate(keys)},
            "count": count,
        }
        for key, count in counts.items()
    ]
    rows.sort(key=lambda row: tuple(str(row.get(part, "")) for part in keys))
    return _limit_list(rows)


def _limit_legal_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for item in findings[:_MAX_FINDINGS_FOR_LLM]:
        rows.append(
            {
                "id": _string_or_none(item.get("id")),
                "category_id": _string_or_none(item.get("category_id")),
                "severity": _string_or_none(item.get("severity")),
                "confidence": item.get("confidence"),
                "fairness": _string_or_none(item.get("fairness")),
                "user_impact": _string_or_none(item.get("user_impact")),
                "label": _truncate(_string_or_none(item.get("label")) or "", 120),
                "rationale": _truncate(_string_or_none(item.get("rationale")) or "", 240),
                "url": _string_or_none(item.get("url")),
                "text": _truncate(_string_or_none(item.get("text")) or "", 500),
            }
        )
    return rows


def _phase_values(payload: dict[str, Any]) -> set[str]:
    phases: set[str] = set()
    for phase in _records(payload, "phases"):
        value = _string_or_none(phase.get("phase"))
        if value:
            phases.add(value)
    top_phase = _string_or_none(payload.get("phase"))
    if top_phase:
        phases.add(top_phase)
    return phases


def _records(container: dict[str, Any], key: str) -> list[dict[str, Any]]:
    return _list_of_dicts(container.get(key))


def _list_of_dicts(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def _string_list(container: dict[str, Any], key: str) -> list[str]:
    return [
        item
        for item in (_string_or_none(value) for value in _list(container.get(key)))
        if item
    ]


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _limit_sorted(values: set[str] | list[str] | tuple[str, ...], *, limit: int = _MAX_LIST_ITEMS) -> list[str]:
    return _limit_list(sorted(values), limit=limit)


def _limit_list(values: list[Any], *, limit: int = _MAX_LIST_ITEMS) -> list[Any]:
    return values[:limit]


def _record_count(event: dict[str, Any]) -> int:
    try:
        return max(1, int(event.get("count") or 1))
    except (TypeError, ValueError):
        return 1


def _parse_status(value: Any) -> AlignmentStatus:
    normalized = _lower(value)
    for status in AlignmentStatus:
        if normalized == status.value:
            return status
    return AlignmentStatus.POTENTIAL_MISMATCH


def _parse_severity(value: Any) -> AlignmentSeverity:
    normalized = _lower(value)
    for severity in AlignmentSeverity:
        if normalized == severity.value:
            return severity
    return AlignmentSeverity.MEDIUM


def _overall_alignment(
    payload: dict[str, Any],
    policy_alignment_score: int,
    *,
    legal_payload: dict[str, Any],
) -> str:
    if _has_material_legal_gap(legal_payload):
        return "unknown"
    raw = _lower(payload.get("overall_alignment"))
    if raw in {"aligned", "mostly_aligned", "partially_aligned", "misaligned", "unknown"}:
        return raw
    if policy_alignment_score >= 90:
        return "aligned"
    if policy_alignment_score >= 75:
        return "mostly_aligned"
    if policy_alignment_score >= 55:
        return "partially_aligned"
    return "misaligned"


def _summary(payload: dict[str, Any], findings: list[PolicyAlignmentFinding]) -> str:
    raw = _string_or_none(payload.get("summary"))
    if raw:
        return _truncate(raw, 500)
    if not findings:
        return "No material divergence between policy claims and observed tracking behaviour was identified."
    mismatch_count = sum(1 for item in findings if item.status == AlignmentStatus.MISMATCH)
    gap_count = sum(1 for item in findings if item.status == AlignmentStatus.INSUFFICIENT_POLICY)
    return f"Detected {mismatch_count} policy mismatches and {gap_count} policy transparency gaps."


def _legal_schema_version(payload: dict[str, Any]) -> str | None:
    return _string_or_none(payload.get("schema")) or _string_or_none(payload.get("schema_version"))


def _band_for_score(score: int) -> ScoreBand:
    if score >= 90:
        return ScoreBand.EXCELLENT
    if score >= 75:
        return ScoreBand.GOOD
    if score >= 60:
        return ScoreBand.FAIR
    if score >= 40:
        return ScoreBand.POOR
    return ScoreBand.CRITICAL


def _int_in_range(value: Any, *, default: int, low: int, high: int) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, parsed))


def _int_or_none(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _float_in_range(value: Any, *, default: float, low: float, high: float) -> float:
    parsed = _float_or_none(value)
    if parsed is None:
        return default
    return max(low, min(high, parsed))


def _float_or_none(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _string_or_none(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, Enum):
        return str(value.value)
    return str(value)


def _lower(value: Any) -> str:
    text = _string_or_none(value)
    return text.lower() if text else ""


def _slug(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_")
    return slug or "topic"


def _truncate(value: str, limit: int) -> str:
    if len(value) <= limit:
        return value
    return value[: limit - 3].rstrip() + "..."


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )


def _round(value: float) -> float:
    return round(float(value) + 1e-9, 2)
