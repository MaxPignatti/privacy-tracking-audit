from __future__ import annotations

import json
from pathlib import Path

from backend.policy_compliance_score import (
    PolicyLlmResult,
    build_policy_comparison_input,
    score_policy_compliance,
)
from backend.policy_compliance_score.models import AlignmentStatus


def _audit_report() -> dict:
    return {
        "schema_version": "tracking_audit.v4",
        "target_url": "https://example.com",
        "final_url": "https://example.com",
        "started_at": "2026-01-01T00:00:00Z",
        "finished_at": "2026-01-01T00:00:01Z",
        "duration_ms": 1000,
        "phase": "pre_consent",
        "network_requests": [
            {
                "domain": "example.com",
                "party": "first_party",
                "phase": "pre_consent",
            },
            {
                "domain": "ads.example.net",
                "party": "third_party",
                "phase": "pre_consent",
            },
            {
                "domain": "analytics.example.net",
                "party": "third_party",
                "phase": "post_reject",
            },
        ],
        "tracker_classifications": [
            {
                "domain": "ads.example.net",
                "category": "advertising",
                "is_known_tracker": True,
            },
            {
                "domain": "analytics.example.net",
                "category": "analytics",
                "is_known_tracker": True,
            },
        ],
        "phases": [
            {"phase": "pre_consent"},
            {"phase": "post_accept"},
            {"phase": "post_reject"},
        ],
        "phase_diffs": [
            {
                "compare_phase": "post_reject",
                "added_cookie_names": ["analytics_id"],
                "added_cookie_domains": ["analytics.example.net"],
                "added_tracker_domains": ["analytics.example.net"],
            }
        ],
        "cookies": [
            {
                "name": "ad_id",
                "domain": "ads.example.net",
                "secure": False,
                "same_site": "None",
                "party": "third_party",
                "lifetime": "persistent",
                "phase": "pre_consent",
            }
        ],
        "security_headers": {
            "status": 200,
            "content_security_policy": "default-src 'self'",
            "referrer_policy": "no-referrer",
        },
    }


def _clean_audit_report() -> dict:
    report = _audit_report()
    report["network_requests"] = [
        {
            "domain": "example.com",
            "party": "first_party",
            "phase": "pre_consent",
        }
    ]
    report["tracker_classifications"] = []
    report["phase_diffs"] = [
        {
            "compare_phase": "post_reject",
            "added_cookie_names": [],
            "added_cookie_domains": [],
            "added_tracker_domains": [],
        }
    ]
    report["cookies"] = []
    return report


def _legal_compact() -> dict:
    return {
        "schema": "legal.compact.v1",
        "site": "https://example.com",
        "status": "ok",
        "scan_completeness": "complete",
        "scan_mode": "deep",
        "accepted_documents": [
            {
                "url": "https://example.com/privacy",
                "document_type": "privacy_policy",
                "language": "en",
                "title": "Privacy Policy",
                "word_count": 1200,
                "quality": "high",
            }
        ],
        "coverage_summary": {
            "document_types_found": ["privacy policy", "cookie policy"],
            "document_types_missing_or_blocked": [],
            "risks_unassessed_due_to_coverage": [],
            "coverage_warnings": [],
        },
        "fairness_verdict": {
            "fairness_verdict_available": True,
            "scan_incomplete_for_fairness": False,
            "fairness_verdict_reason": None,
        },
        "fairness_summary": {"concern_count": 1, "protective_count": 1},
        "data_use_claims": {
            "profiling": {
                "mentioned": True,
                "has_concerning_clauses": False,
                "has_protective_clauses": True,
                "strongest_severity": "info",
                "finding_ids": ["protective_profile_consent"],
                "audit_signal_keys": ["fingerprint_events", "tracker_classifications", "phase_diffs"],
                "requires_explicit_consent_claim": True,
            }
        },
        "findings_protective": [
            {
                "id": "protective_profile_consent",
                "category_id": "cat_behavioral_profiling",
                "severity": "info",
                "confidence": 0.84,
                "fairness": "protective_profiling_consent",
                "label": "Profiling requires consent",
                "rationale": "Policy says profiling needs explicit consent.",
                "url": "https://example.com/privacy",
                "text": "We use profiling only with your explicit consent.",
            }
        ],
        "findings_concerning": [],
    }


def _tracking_score(score: int) -> dict:
    return {
        "schema_version": "tracking_score.v2",
        "source_schema_version": "tracking_audit.v4",
        "target_url": "https://example.com",
        "final_url": "https://example.com",
        "generated_at": "2026-01-01T00:00:02Z",
        "privacy_score": score,
        "band": "fair",
        "confidence": 0.9,
        "components": [],
        "findings": [
            {
                "id": "consent_pre_consent_known_trackers",
                "component": "consent_phase_behavior",
                "severity": "high",
                "penalty": 4.0,
                "label": "Known trackers loaded before consent",
            }
        ],
    }


def test_score_combines_llm_alignment_with_existing_tracking_score() -> None:
    captured: dict = {}

    def fake_llm(input_payload: dict) -> PolicyLlmResult:
        captured.update(input_payload)
        return PolicyLlmResult(
            payload={
                "overall_alignment": "partially_aligned",
                "confidence": 0.82,
                "summary": "Policy requires consent, but trackers were observed before consent.",
                "findings": [
                    {
                        "topic": "profiling",
                        "status": "mismatch",
                        "severity": "high",
                        "confidence": 0.9,
                        "penalty": 18,
                        "policy_claim": "Profiling requires explicit consent.",
                        "observed_behavior": "Advertising tracker loaded pre-consent.",
                        "rationale": "Observed pre-consent tracking contradicts the consent claim.",
                        "legal_finding_ids": ["protective_profile_consent"],
                        "audit_signal_keys": ["tracker_classifications", "phase_diffs"],
                    }
                ],
            },
            meta={"used_model": "fake-model", "api_outcome": "ok"},
        )

    result = score_policy_compliance(
        _audit_report(),
        _legal_compact(),
        tracking_score=_tracking_score(70),
        llm_client=fake_llm,
    )

    assert captured["schema"] == "policy_compliance_input.v1"
    assert captured["tracking_audit_summary"]["known_trackers"]["pre_consent_domains"] == [
        "ads.example.net"
    ]
    assert result.raw_policy_alignment_score == 82
    assert result.policy_alignment_score == 78
    assert result.tracking_privacy_score == 70
    assert result.raw_final_score == 57
    assert result.final_score == 46
    assert {component.id for component in result.components} == {
        "transparency",
        "consent_compliance",
        "data_minimization",
        "profiling_risk",
        "third_party_sharing",
        "user_rights",
    }
    assert result.findings[0].status == AlignmentStatus.MISMATCH
    assert result.findings[0].penalty == 18

    payload = result.to_dict()
    assert payload["schema_version"] == "policy_compliance_score.v1"
    assert "gdpr_score" not in payload
    assert "gdpr_risk_scores" not in payload
    assert payload["findings"][0]["legal_finding_ids"] == ["protective_profile_consent"]
    assert payload["llm_meta"]["used_model"] == "fake-model"
    json.dumps(payload)


def test_llm_penalties_are_capped_and_aligned_findings_do_not_penalize() -> None:
    def fake_llm(_input_payload: dict) -> dict:
        return {
            "overall_alignment": "misaligned",
            "confidence": 0.9,
            "summary": "Some findings require penalties.",
            "findings": [
                {
                    "topic": "tracking_and_off_platform",
                    "status": "aligned",
                    "severity": "info",
                    "confidence": 0.95,
                    "penalty": 20,
                    "policy_claim": "Tracking is disclosed.",
                    "observed_behavior": "Tracking is observed.",
                    "rationale": "No contradiction.",
                    "legal_finding_ids": [],
                    "audit_signal_keys": ["tracker_classifications"],
                },
                {
                    "topic": "profiling",
                    "status": "mismatch",
                    "severity": "high",
                    "confidence": 0.9,
                    "penalty": 99,
                    "policy_claim": "No profiling before consent.",
                    "observed_behavior": "Tracker loaded pre-consent.",
                    "rationale": "Penalty must be capped.",
                    "legal_finding_ids": ["f1"],
                    "audit_signal_keys": ["phase_diffs"],
                },
                {
                    "topic": "third_party_sharing",
                    "status": "insufficient_policy",
                    "severity": "high",
                    "confidence": 0.8,
                    "penalty": 99,
                    "policy_claim": "No clear third-party disclosure.",
                    "observed_behavior": "Third-party tracker observed.",
                    "rationale": "Transparency gap penalty must be capped lower.",
                    "legal_finding_ids": [],
                    "audit_signal_keys": ["network_requests"],
                },
            ],
        }

    result = score_policy_compliance(
        _audit_report(),
        _legal_compact(),
        tracking_score=_tracking_score(90),
        llm_client=fake_llm,
    )

    assert [finding.penalty for finding in result.findings] == [0.0, 20.0, 10.0]
    assert result.raw_policy_alignment_score == 70
    assert result.policy_alignment_score == 62


def test_computes_tracking_score_when_not_provided() -> None:
    def fake_llm(_input_payload: dict) -> PolicyLlmResult:
        return PolicyLlmResult(
            payload={
                "overall_alignment": "aligned",
                "confidence": 0.9,
                "summary": "No mismatch.",
                "findings": [],
            }
        )

    result = score_policy_compliance(
        _clean_audit_report(),
        _legal_compact(),
        llm_client=fake_llm,
    )

    assert result.tracking_privacy_score == 100
    assert result.raw_policy_alignment_score == 100
    assert result.policy_alignment_score == 100
    assert result.raw_final_score == 94
    assert result.final_score == 92


def test_build_policy_comparison_input_is_compact_and_structured() -> None:
    comparison = build_policy_comparison_input(
        _audit_report(),
        _legal_compact(),
        _tracking_score(75),
    )

    assert comparison["schema"] == "policy_compliance_input.v1"
    assert "tracking_audit_summary" in comparison
    assert "legal_policy_summary" in comparison
    assert comparison["gdpr_evaluation_framework"]["final_score_weights"]["transparency"] == 0.40
    assert comparison["gdpr_signal_summary"]["observed_known_tracker_count"] == 2
    assert comparison["tracking_score"]["privacy_score"] == 75
    assert comparison["legal_policy_summary"]["data_use_claims"]["profiling"]["mentioned"] is True


def test_missing_legal_documents_cap_policy_final_and_confidence() -> None:
    legal = _legal_compact()
    legal["status"] = "incomplete"
    legal["scan_completeness"] = "incomplete"
    legal["accepted_documents"] = []
    legal["coverage_summary"] = {
        "document_types_found": [],
        "document_types_missing_or_blocked": ["privacy policy", "cookie policy"],
    }
    legal["data_use_claims"] = {}

    def fake_llm(_input_payload: dict) -> PolicyLlmResult:
        return PolicyLlmResult(
            payload={
                "overall_alignment": "aligned",
                "confidence": 1.0,
                "summary": "No mismatch.",
                "findings": [],
            }
        )

    result = score_policy_compliance(
        _audit_report(),
        legal,
        tracking_score=_tracking_score(100),
        llm_client=fake_llm,
    )

    assert result.raw_policy_alignment_score == 100
    assert result.policy_alignment_score == 65
    assert result.final_score <= 74
    assert result.confidence <= 0.50
    assert result.overall_alignment == "unknown"
    assert "legal_coverage_no_accepted_documents" in {
        modifier["id"] for modifier in result.score_modifiers
    }


def test_confidence_gate_caps_final_score_and_band() -> None:
    def fake_llm(_input_payload: dict) -> PolicyLlmResult:
        return PolicyLlmResult(
            payload={
                "overall_alignment": "aligned",
                "confidence": 0.1,
                "summary": "No mismatch.",
                "findings": [],
            }
        )

    tracking_score = _tracking_score(100)
    tracking_score["confidence"] = 0.1

    result = score_policy_compliance(
        _clean_audit_report(),
        _legal_compact(),
        tracking_score=tracking_score,
        llm_client=fake_llm,
    )

    assert result.raw_final_score >= 90
    assert result.final_score == 74
    assert result.band.value == "fair"
    assert "confidence_very_low" in {modifier["id"] for modifier in result.score_modifiers}


def test_failed_reject_interaction_downgrades_post_reject_mismatch() -> None:
    def fake_llm(_input_payload: dict) -> PolicyLlmResult:
        return PolicyLlmResult(
            payload={
                "overall_alignment": "misaligned",
                "confidence": 0.95,
                "summary": "Reject behaviour could not be confirmed.",
                "findings": [
                    {
                        "topic": "post_reject_tracking",
                        "status": "mismatch",
                        "severity": "high",
                        "confidence": 0.9,
                        "penalty": 20,
                        "policy_claim": "Tracking stops after opt-out.",
                        "observed_behavior": "Trackers were listed in post_reject phase.",
                        "rationale": "The reject state appears to include tracker activity.",
                        "legal_finding_ids": [],
                        "audit_signal_keys": ["consent.phase_diffs"],
                    }
                ],
            }
        )

    result = score_policy_compliance(
        _audit_report(),
        _legal_compact(),
        tracking_score=_tracking_score(90),
        llm_client=fake_llm,
    )

    assert result.findings[0].status == AlignmentStatus.POTENTIAL_MISMATCH
    assert result.findings[0].penalty == 12.0
    assert "audit_reject_interaction_not_exercised" in {
        modifier["id"] for modifier in result.score_modifiers
    }


def test_out_of_scope_findings_are_unscored() -> None:
    def fake_llm(_input_payload: dict) -> PolicyLlmResult:
        return PolicyLlmResult(
            payload={
                "overall_alignment": "partially_aligned",
                "confidence": 0.9,
                "summary": "Security header policy was not disclosed.",
                "findings": [
                    {
                        "topic": "security_headers",
                        "status": "insufficient_policy",
                        "severity": "medium",
                        "confidence": 0.8,
                        "penalty": 10,
                        "policy_claim": "Security headers are not described.",
                        "observed_behavior": "CSP header is missing.",
                        "rationale": "This is a technical safeguard, not policy alignment.",
                        "legal_finding_ids": [],
                        "audit_signal_keys": ["security_headers"],
                    }
                ],
            }
        )

    result = score_policy_compliance(
        _clean_audit_report(),
        _legal_compact(),
        tracking_score=_tracking_score(100),
        llm_client=fake_llm,
    )

    assert result.findings[0].status == AlignmentStatus.INSUFFICIENT_AUDIT
    assert result.findings[0].penalty == 0.0
    assert result.raw_policy_alignment_score == 100
    assert result.policy_alignment_score == 100


def test_tripadvisor_regression_missing_policy_cannot_score_good() -> None:
    result = _score_site_from_saved_policy_llm("tripadvisor")

    assert result.policy_alignment_score <= 65
    assert result.final_score <= 74
    assert result.confidence <= 0.50
    assert result.band.value in {"critical", "poor", "fair"}
    assert result.components[0].id == "transparency"
    assert result.components[0].score == 0


def test_booking_regression_missing_policy_cannot_score_good() -> None:
    result = _score_site_from_saved_policy_llm("booking")

    assert result.policy_alignment_score <= 65
    assert result.final_score <= 74
    assert result.confidence <= 0.50
    assert result.band.value in {"critical", "poor", "fair"}
    assert result.components[0].id == "transparency"
    assert result.components[0].score == 0


def _score_site_from_saved_policy_llm(site: str):
    root = Path(__file__).resolve().parents[3]
    site_dir = root / "data" / site
    audit = json.loads((site_dir / "tracking_audit.json").read_text(encoding="utf-8"))
    legal = json.loads((site_dir / "legal_compact.json").read_text(encoding="utf-8"))
    tracking = json.loads((site_dir / "tracking_score.json").read_text(encoding="utf-8"))
    saved_policy = json.loads(
        (site_dir / "policy_compliance_score.json").read_text(encoding="utf-8")
    )

    def fake_llm(_input_payload: dict) -> PolicyLlmResult:
        return PolicyLlmResult(
            payload={
                "overall_alignment": saved_policy["overall_alignment"],
                "confidence": saved_policy["confidence"],
                "summary": saved_policy["summary"],
                "findings": saved_policy["findings"],
            },
            meta={"generation_mode": "saved-regression"},
        )

    return score_policy_compliance(
        audit,
        legal,
        tracking_score=tracking,
        llm_client=fake_llm,
    )
