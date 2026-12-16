"""Tests for CLI-oriented scan reporting helpers."""

from __future__ import annotations

from datetime import datetime, timezone

from legal.scan_output import (
    build_compact_payload,
    build_coverage_summary,
    build_data_use_claims,
    DATA_USE_TOPIC_MAP,
    fairness_verdict_block,
    split_findings_by_confidence,
    user_relevance_explanation,
)
from legal.schema import (
    AnalysisResult,
    Coverage,
    DiscoveredDocument,
    DocumentQuality,
    DocumentType,
    Evidence,
    ExtractionStatus,
    Finding,
    Severity,
)


def _result(*, tos: ExtractionStatus, privacy: ExtractionStatus = ExtractionStatus.NOT_FOUND) -> AnalysisResult:
    now = datetime.now(timezone.utc)
    doc = DiscoveredDocument(
        url="https://example.com/privacy",
        document_type=DocumentType.PRIVACY_POLICY,
        document_type_confidence=0.9,
        language="it",
        title="Privacy",
        status=ExtractionStatus.FOUND,
        quality=DocumentQuality.HIGH,
        word_count=800,
        last_updated=None,
        content_hash="x",
        extracted_at=now,
        extraction_confidence=0.9,
    )
    cov = Coverage(
        tos_status=tos,
        privacy_policy_status=privacy,
        cookie_policy_status=ExtractionStatus.NOT_FOUND,
        attempted_urls=3,
        successful_documents=1,
        warnings=("No terms-of-service document was identified in the accepted set.",),
    )
    return AnalysisResult(
        input_url="https://example.com",
        normalized_origin="https://example.com",
        documents=(doc,),
        findings=tuple(),
        coverage=cov,
        discovery_confidence=0.5,
        extraction_confidence=0.5,
        classification_confidence=0.5,
        scan_started_at=now,
        scan_finished_at=now,
    )


def test_fairness_verdict_incomplete_without_tos() -> None:
    r = _result(tos=ExtractionStatus.NOT_FOUND, privacy=ExtractionStatus.FOUND)
    vb = fairness_verdict_block(r)
    assert vb["fairness_verdict_available"] is False
    assert vb["scan_incomplete_for_fairness"] is True


def test_fairness_verdict_available_with_tos() -> None:
    r = _result(tos=ExtractionStatus.FOUND, privacy=ExtractionStatus.FOUND)
    vb = fairness_verdict_block(r)
    assert vb["fairness_verdict_available"] is True
    assert vb["scan_incomplete_for_fairness"] is False


def test_coverage_summary_lists_gaps() -> None:
    r = _result(tos=ExtractionStatus.NOT_FOUND, privacy=ExtractionStatus.FOUND)
    s = build_coverage_summary(r)
    assert "privacy policy" in " ".join(s["document_types_found"]).lower()
    assert any("terms of service" in x.lower() for x in s["document_types_missing_or_blocked"])
    assert s["risks_unassessed_due_to_coverage"]


def test_user_relevance_explanation_non_empty() -> None:
    f = Finding(
        id="x",
        category_id="cat_consent_withdrawal",
        category="consent_withdrawal",
        risk_category="consent_withdrawal",
        severity=Severity.LOW,
        confidence=0.72,
        label="Withdraw consent",
        rationale="Describes withdrawal.",
        score_trace={},
        evidence=Evidence(
            url="https://example.com/p",
            section="Rights",
            paragraph_index=0,
            sentence_index=0,
            text="You may withdraw consent.",
        ),
    )
    text = user_relevance_explanation(f)
    assert "Withdraw consent" in text
    assert "https://example.com/p" not in text
    assert "Rights" not in text


def test_split_findings_by_confidence() -> None:
    hi = Finding(
        id="a",
        category_id="cat_x",
        category="x",
        risk_category="x",
        severity=Severity.MEDIUM,
        confidence=0.85,
        label="L",
        rationale="R",
        score_trace={},
        evidence=Evidence(
            url="https://u",
            section=None,
            paragraph_index=0,
            sentence_index=0,
            text="t",
        ),
    )
    lo = Finding(
        id="b",
        category_id="cat_x",
        category="x",
        risk_category="x",
        severity=Severity.MEDIUM,
        confidence=0.65,
        label="L",
        rationale="R",
        score_trace={},
        evidence=Evidence(
            url="https://u",
            section=None,
            paragraph_index=0,
            sentence_index=1,
            text="t2",
        ),
    )
    p, l = split_findings_by_confidence((hi, lo))
    assert len(p) == 1 and len(l) == 1


def test_split_routes_low_when_final_confidence_below_threshold_despite_stale_confidence_field() -> None:
    """Primary vs low split must follow post-shim final_confidence, not a stale Finding.confidence."""
    f = Finding(
        id="e_behavioral_profiling",
        category_id="cat_behavioral_profiling",
        category="behavioral_profiling",
        risk_category="behavioral_profiling",
        severity=Severity.MEDIUM,
        confidence=0.71,
        label="L",
        rationale="R",
        score_trace={
            "base_confidence": 0.71,
            "final_confidence": 0.65,
            "confidence_shim_delta": -0.06,
        },
        evidence=Evidence(
            url="https://example.com/cookies.htm",
            section=None,
            paragraph_index=28,
            sentence_index=0,
            text="ii di profilazione",
        ),
    )
    p, l = split_findings_by_confidence((f,), threshold=0.70)
    assert p == [] and l == [f]


# ---------------------------------------------------------------------------
# Helpers shared by compact / data_use_claims tests
# ---------------------------------------------------------------------------

def _finding(
    *,
    id: str = "f1",
    category_id: str = "cat_behavioral_profiling",
    severity: Severity = Severity.MEDIUM,
    confidence: float = 0.80,
    fairness: str = "potentially_unfair",
    text: str = "We profile you.",
    section: str | None = "Profiling",
) -> tuple[Finding, str]:
    f = Finding(
        id=id,
        category_id=category_id,
        category=category_id.replace("cat_", ""),
        risk_category=category_id.replace("cat_", ""),
        severity=severity,
        confidence=confidence,
        label="Behavioral profiling",
        rationale="Policy mentions profiling.",
        score_trace={"base_confidence": confidence, "final_confidence": confidence},
        evidence=Evidence(
            url="https://example.com/privacy",
            section=section,
            paragraph_index=0,
            sentence_index=0,
            text=text,
        ),
    )
    return f, fairness


def _minimal_full_payload() -> dict:
    """Minimal dict that looks like the full CLI payload."""
    return {
        "site": "https://example.com",
        "input_url": "https://example.com",
        "normalized_origin": "https://example.com",
        "status": "ok",
        "scan_completeness": "complete",
        "scan_mode": "fast",
        "llm_model": None,
        "scan_started_at": "2026-01-01T00:00:00+00:00",
        "scan_finished_at": "2026-01-01T00:01:00+00:00",
        "total_findings": 2,
        "low_confidence_threshold": 0.70,
        "accepted_documents": [
            {"url": "https://example.com/privacy", "document_type": "privacy_policy",
             "language": "en", "title": "Privacy", "word_count": 800, "quality": "high"},
        ],
        "coverage_summary": {
            "document_types_found": ["privacy policy"],
            "document_types_missing_or_blocked": ["terms of service"],
            "risks_unassessed_due_to_coverage": [],
            "coverage_warnings": [],
        },
        "fairness_verdict": {
            "fairness_verdict_available": False,
            "scan_incomplete_for_fairness": True,
            "fairness_verdict_reason": "Terms of Service were not found.",
        },
        "fairness_summary": {"counts": {}, "concern_count": 1, "protective_count": 0},
        # keys that compact mode must DROP
        "documents": [{"url": "https://example.com/privacy"}],
        "findings": [],
        "findings_detail": [],
        "findings_primary": [],
        "fairness_summary_all_findings": {},
        "coverage": {"attempted_url_log": [{"url": "x", "status_code": 200, "outcome": "ok"}]},
    }


# ---------------------------------------------------------------------------
# build_data_use_claims
# ---------------------------------------------------------------------------

def test_data_use_claims_profiling_detected() -> None:
    f, lbl = _finding(category_id="cat_behavioral_profiling", fairness="potentially_unfair")
    claims = build_data_use_claims([(f, lbl)])
    assert "profiling" in claims
    p = claims["profiling"]
    assert p["mentioned"] is True
    assert p["has_concerning_clauses"] is True
    assert p["has_protective_clauses"] is False
    assert p["strongest_severity"] == "medium"
    assert f.id in p["finding_ids"]
    assert "fingerprint_events" in p["audit_signal_keys"]


def test_data_use_claims_protective_profiling_consent_flag() -> None:
    f, _ = _finding(category_id="cat_behavioral_profiling")
    claims = build_data_use_claims([(f, "protective_profiling_consent")])
    p = claims["profiling"]
    assert p["has_protective_clauses"] is True
    assert p["requires_explicit_consent_claim"] is True


def test_data_use_claims_no_profiling_consent_flag_on_other_topics() -> None:
    f, lbl = _finding(category_id="cat_international_transfer", fairness="user_protective_clause")
    claims = build_data_use_claims([(f, lbl)])
    assert "international_transfers" in claims
    assert "requires_explicit_consent_claim" not in claims["international_transfers"]


def test_data_use_claims_omits_topics_with_no_findings() -> None:
    f, lbl = _finding(category_id="cat_behavioral_profiling", fairness="potentially_unfair")
    claims = build_data_use_claims([(f, lbl)])
    assert "data_retention" not in claims
    assert "sensitive_data" not in claims


def test_data_use_claims_strongest_severity_is_highest() -> None:
    f_med, lbl_med = _finding(id="a", category_id="cat_behavioral_profiling", severity=Severity.MEDIUM)
    f_high, lbl_high = _finding(id="b", category_id="cat_automated_decisions", severity=Severity.HIGH)
    claims = build_data_use_claims([(f_med, lbl_med), (f_high, lbl_high)])
    assert claims["profiling"]["strongest_severity"] == "high"


def test_data_use_claims_multiple_findings_ids_all_listed() -> None:
    fa, la = _finding(id="x1", category_id="cat_behavioral_profiling")
    fb, lb = _finding(id="x2", category_id="cat_data_use_for_ads")
    claims = build_data_use_claims([(fa, la), (fb, lb)])
    ids = claims["profiling"]["finding_ids"]
    assert "x1" in ids and "x2" in ids


def test_data_use_claims_mixed_protective_and_concerning() -> None:
    fc, lc = _finding(id="c1", category_id="cat_consent_withdrawal", fairness="positive_disclosure")
    fu, lu = _finding(id="c2", category_id="cat_right_to_object", fairness="potentially_unfair")
    claims = build_data_use_claims([(fc, lc), (fu, lu)])
    cr = claims["consent_and_rights"]
    assert cr["has_protective_clauses"] is True
    assert cr["has_concerning_clauses"] is True


def test_data_use_claims_all_topics_covered_by_topic_map() -> None:
    """Every topic in DATA_USE_TOPIC_MAP must have a mapping in _AUDIT_SIGNAL_KEYS."""
    from legal.scan_output import _AUDIT_SIGNAL_KEYS
    for topic in DATA_USE_TOPIC_MAP:
        assert topic in _AUDIT_SIGNAL_KEYS, f"Missing audit signal keys for topic '{topic}'"


# ---------------------------------------------------------------------------
# build_compact_payload
# ---------------------------------------------------------------------------

def test_compact_payload_schema_marker() -> None:
    compact = build_compact_payload(
        _minimal_full_payload(),
        concerning_with_labels=[],
        protective_with_labels=[],
        low_conf_with_labels=[],
    )
    assert compact["schema"] == "legal.compact.v1"


def test_compact_payload_drops_verbose_keys() -> None:
    compact = build_compact_payload(
        _minimal_full_payload(),
        concerning_with_labels=[],
        protective_with_labels=[],
        low_conf_with_labels=[],
    )
    assert "documents" not in compact
    assert "findings_detail" not in compact
    assert "findings_primary" not in compact
    assert "fairness_summary_all_findings" not in compact
    assert "findings" not in compact


def test_compact_payload_keeps_required_keys() -> None:
    compact = build_compact_payload(
        _minimal_full_payload(),
        concerning_with_labels=[],
        protective_with_labels=[],
        low_conf_with_labels=[],
    )
    for key in ("site", "status", "scan_completeness", "scan_mode",
                "accepted_documents", "coverage_summary", "fairness_verdict",
                "fairness_summary", "data_use_claims"):
        assert key in compact, f"Missing required key: {key}"


def test_compact_payload_finding_strips_score_trace() -> None:
    f, lbl = _finding(category_id="cat_behavioral_profiling", fairness="potentially_unfair")
    compact = build_compact_payload(
        _minimal_full_payload(),
        concerning_with_labels=[(f, lbl)],
        protective_with_labels=[],
        low_conf_with_labels=[],
    )
    row = compact["findings_concerning"][0]
    assert "score_trace" not in row
    assert "paragraph_index" not in row
    assert "char_offset" not in row
    assert row["text"] == f.evidence.text
    assert row["category_id"] == "cat_behavioral_profiling"


def test_compact_payload_low_confidence_omitted_by_default() -> None:
    f, lbl = _finding(id="lc", confidence=0.60, fairness="worth_review")
    compact = build_compact_payload(
        _minimal_full_payload(),
        concerning_with_labels=[],
        protective_with_labels=[],
        low_conf_with_labels=[(f, lbl)],
        include_low_confidence=False,
    )
    assert "findings_low_confidence" not in compact


def test_compact_payload_low_confidence_included_when_requested() -> None:
    f, lbl = _finding(id="lc", confidence=0.60, fairness="worth_review")
    compact = build_compact_payload(
        _minimal_full_payload(),
        concerning_with_labels=[],
        protective_with_labels=[],
        low_conf_with_labels=[(f, lbl)],
        include_low_confidence=True,
    )
    assert "findings_low_confidence" in compact
    assert compact["findings_low_confidence"][0]["id"] == "lc"


def test_compact_payload_data_use_claims_populated_from_findings() -> None:
    f, lbl = _finding(category_id="cat_behavioral_profiling", fairness="potentially_unfair")
    compact = build_compact_payload(
        _minimal_full_payload(),
        concerning_with_labels=[(f, lbl)],
        protective_with_labels=[],
        low_conf_with_labels=[],
    )
    assert "profiling" in compact["data_use_claims"]
    assert compact["data_use_claims"]["profiling"]["has_concerning_clauses"] is True


def test_compact_payload_llm_model_none_omitted() -> None:
    """llm_model: null should not appear in compact output (None values are skipped)."""
    compact = build_compact_payload(
        _minimal_full_payload(),
        concerning_with_labels=[],
        protective_with_labels=[],
        low_conf_with_labels=[],
    )
    assert "llm_model" not in compact
