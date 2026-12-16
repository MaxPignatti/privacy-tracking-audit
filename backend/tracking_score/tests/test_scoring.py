from __future__ import annotations

import json

from backend.tracking_audit.models import (
    NetworkRequestRecord,
    ScanPhase,
    ScanReport,
    SecurityHeadersReport,
    TrackerCategory,
    TrackerClassification,
)
from backend.tracking_score import ScoreBand, score_tracking_report


def _clean_report() -> dict:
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
            }
        ],
        "phases": [
            {"phase": "pre_consent"},
            {"phase": "post_accept"},
            {"phase": "post_reject"},
        ],
        "phase_diffs": [
            {
                "compare_phase": "post_reject",
                "added_cookie_names": [],
                "added_cookie_domains": [],
                "added_tracker_domains": [],
            }
        ],
        "security_headers": {
            "status": 200,
            "content_security_policy": "default-src 'self'; script-src 'self'",
            "referrer_policy": "no-referrer",
        },
    }


def _risky_report() -> dict:
    report = _clean_report()
    report["network_requests"] = [
        {
            "domain": "example.com",
            "party": "first_party",
            "phase": "pre_consent",
        },
        {
            "domain": "stats.doubleclick.net",
            "party": "third_party",
            "phase": "pre_consent",
        },
        {
            "domain": "static.hotjar.com",
            "party": "third_party",
            "phase": "post_reject",
        },
    ]
    report["tracker_classifications"] = [
        {
            "domain": "stats.doubleclick.net",
            "category": "advertising",
            "is_known_tracker": True,
        },
        {
            "domain": "static.hotjar.com",
            "category": "session_replay",
            "is_known_tracker": True,
        },
    ]
    report["phase_diffs"] = [
        {
            "compare_phase": "post_reject",
            "added_cookie_names": ["hjSession"],
            "added_cookie_domains": ["static.hotjar.com"],
            "added_tracker_domains": ["static.hotjar.com"],
        }
    ]
    report["cookies"] = [
        {
            "name": "ad_id",
            "domain": "doubleclick.net",
            "secure": False,
            "same_site": "None",
            "party": "third_party",
            "lifetime": "persistent",
            "phase": "pre_consent",
        }
    ]
    report["pii_findings"] = [
        {
            "pattern_type": "email",
            "source": "query_param",
            "field": "email",
            "sample_sha256": "abc",
            "phase": "pre_consent",
        },
        {
            "pattern_type": "token",
            "source": "query_param",
            "field": "token",
            "sample_sha256": "def",
            "phase": "pre_consent",
        },
    ]
    report["fingerprint_events"] = [
        {"api": "canvas.toDataURL", "phase": "pre_consent"},
        {"api": "webgl.getParameter", "phase": "pre_consent"},
        {"api": "audio.OfflineAudioContext", "phase": "pre_consent"},
    ]
    report["session_replay"] = [
        {
            "technology": "Hotjar",
            "phase": "post_reject",
        }
    ]
    report["permission_events"] = [
        {"permission_type": "geolocation", "count": 1, "phase": "pre_consent"}
    ]
    report["background_tracking"] = [
        {"kind": "sendBeacon", "party": "first_party", "count": 5, "phase": "pre_consent"},
        {"kind": "tracking_pixel", "party": "third_party", "count": 1, "phase": "pre_consent"},
    ]
    report["script_analysis"] = [
        {
            "has_eval": True,
            "has_function_constructor": True,
            "has_document_write": False,
            "phase": "post_reject",
        }
    ]
    report["security_headers"] = {
        "status": 200,
        "content_security_policy": "default-src * 'unsafe-inline' 'unsafe-eval'",
        "referrer_policy": "unsafe-url",
    }
    return report


def test_clean_report_gets_high_privacy_score() -> None:
    result = score_tracking_report(_clean_report())
    payload = result.to_dict()

    assert payload["schema_version"] == "tracking_score.v2"
    assert result.privacy_score == 100
    assert result.band == ScoreBand.EXCELLENT
    assert result.confidence == 1.0
    assert result.findings == []
    assert "trace" not in payload
    assert "compliance_indicators" not in payload
    json.dumps(payload)


def test_risky_report_lowers_score_and_emits_compact_findings() -> None:
    result = score_tracking_report(_risky_report())
    finding_ids = {finding.id for finding in result.findings}
    payload = result.to_dict()

    assert result.privacy_score <= 75
    assert result.band in {ScoreBand.GOOD, ScoreBand.FAIR, ScoreBand.POOR, ScoreBand.CRITICAL}
    assert "consent_pre_consent_known_trackers" in finding_ids
    assert "consent_reject_added_trackers" in finding_ids
    assert "identifiability_pii_patterns" in finding_ids
    assert "identifiability_fingerprinting_apis" in finding_ids
    assert "background_tracking_mechanisms" in finding_ids
    assert "trace" not in payload["findings"][0]
    assert "evidence" not in payload["findings"][0]


def test_accepts_tracking_audit_scan_report_instances() -> None:
    report = ScanReport(
        schema_version="tracking_audit.v4",
        target_url="https://example.com",
        final_url="https://example.com",
        started_at="2026-01-01T00:00:00Z",
        finished_at="2026-01-01T00:00:01Z",
        duration_ms=1000,
        phase=ScanPhase.PRE_CONSENT,
        network_requests=[
            NetworkRequestRecord(
                url="https://analytics.google.com/g/collect",
                domain="analytics.google.com",
                party="third_party",
                phase=ScanPhase.PRE_CONSENT,
            )
        ],
        tracker_classifications=[
            TrackerClassification(
                domain="analytics.google.com",
                category=TrackerCategory.ANALYTICS,
                name="Google Analytics",
                matched_rule="analytics.google.com",
                is_known_tracker=True,
            )
        ],
        security_headers=SecurityHeadersReport(
            status=200,
            content_security_policy="default-src 'self'",
            referrer_policy="no-referrer",
        ),
    )

    result = score_tracking_report(report)

    assert result.source_schema_version == "tracking_audit.v4"
    assert result.target_url == "https://example.com"
    assert result.privacy_score < 100


def test_rejects_legacy_tracking_audit_schema() -> None:
    report = _clean_report()
    report["schema_version"] = "tracking_audit.v3"

    try:
        score_tracking_report(report)
    except ValueError as exc:
        assert "tracking_audit.v4" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("expected ValueError for unsupported tracking_audit schema")


def test_single_phase_report_lowers_confidence_without_automatic_penalty() -> None:
    report = _clean_report()
    report["phase"] = "initial_visit"
    report["phases"] = [{"phase": "initial_visit"}]
    report["network_requests"][0]["phase"] = "initial_visit"
    report["phase_diffs"] = []

    result = score_tracking_report(report)

    assert result.privacy_score == 100
    assert result.confidence < 1.0


def test_no_banner_consent_interactions_are_confidence_neutral() -> None:
    report = _clean_report()
    report["phases"] = [
        {"phase": "pre_consent"},
        {"phase": "post_accept", "consent_interaction": {"success": False, "status": "not_found"}},
        {"phase": "post_reject", "consent_interaction": {"success": False, "status": "not_found"}},
    ]
    report["phase_diffs"] = [
        {
            "compare_phase": "post_reject",
            "added_cookie_names": ["analytics_id"],
            "added_cookie_domains": ["analytics.example"],
            "added_tracker_domains": ["analytics.example"],
        }
    ]

    result = score_tracking_report(report)

    assert result.confidence == 1.0
    assert "consent_reject_added_trackers" not in {finding.id for finding in result.findings}


def test_errors_and_missing_headers_lower_confidence() -> None:
    report = _clean_report()
    report["security_headers"] = {}
    report["errors"] = [
        {
            "stage": "pre_consent:navigation",
            "message": "timeout",
            "timestamp": "2026-01-01T00:00:00Z",
        }
    ]

    result = score_tracking_report(report)

    assert result.confidence < 1.0
    assert "security_missing_headers" not in {finding.id for finding in result.findings}


def test_reachable_page_missing_headers_is_scored() -> None:
    report = _clean_report()
    report["security_headers"] = {
        "status": 200,
        "content_security_policy": None,
        "referrer_policy": None,
    }

    result = score_tracking_report(report)

    assert "security_missing_headers" in {finding.id for finding in result.findings}


def test_score_ignores_browser_header_pii_noise() -> None:
    report = _clean_report()
    report["pii_findings"] = [
        {
            "pattern_type": "phone",
            "source": "request_header",
            "field": "user-agent",
            "sample_sha256": "ua-version",
            "phase": "pre_consent",
        },
        {
            "pattern_type": "user_identifier",
            "source": "request_header",
            "field": "user-agent",
            "sample_sha256": "ua",
            "phase": "pre_consent",
        },
    ]

    result = score_tracking_report(report)

    assert "identifiability_pii_patterns" not in {finding.id for finding in result.findings}


def test_challenge_pages_lower_confidence_and_cap_score() -> None:
    report = _clean_report()
    report["final_url"] = "https://www.example.com/?js_challenge=1&token=abcdef"
    report["network_requests"] = [
        {"domain": "www.example.com", "party": "first_party", "phase": "pre_consent"},
        {"domain": "static.captcha-delivery.com", "party": "third_party", "phase": "pre_consent"},
        {"domain": "www.example.com", "party": "first_party", "phase": "post_accept"},
        {"domain": "static.captcha-delivery.com", "party": "third_party", "phase": "post_accept"},
        {"domain": "www.example.com", "party": "first_party", "phase": "post_reject"},
        {"domain": "static.captcha-delivery.com", "party": "third_party", "phase": "post_reject"},
    ]
    report["cookies"] = [
        {
            "name": "datadome",
            "domain": "example.com",
            "secure": True,
            "same_site": "Lax",
            "party": "first_party",
            "lifetime": "persistent",
            "phase": "pre_consent",
        }
    ]

    result = score_tracking_report(report)

    assert result.confidence < 0.8
    assert result.privacy_score <= 72


def test_cmp_present_without_interaction_lowers_score_and_confidence() -> None:
    report = _clean_report()
    report["network_requests"] = [
        {"domain": "example.com", "party": "first_party", "phase": "pre_consent"},
        {"domain": "cdn.cookielaw.org", "party": "third_party", "phase": "pre_consent"},
    ]
    report["cookies"] = [
        {
            "name": "OptanonConsent",
            "domain": "example.com",
            "secure": True,
            "same_site": "Lax",
            "party": "first_party",
            "lifetime": "persistent",
            "phase": "pre_consent",
        }
    ]
    report["phases"] = [
        {"phase": "pre_consent"},
        {"phase": "post_accept", "consent_interaction": {"success": False, "status": "not_found"}},
        {"phase": "post_reject", "consent_interaction": {"success": False, "status": "not_found"}},
    ]

    result = score_tracking_report(report)
    finding_ids = {finding.id for finding in result.findings}

    assert "consent_cmp_present_not_interacted" in finding_ids
    assert result.confidence < 1.0
    assert result.privacy_score <= 85


def test_heuristic_telemetry_domains_contribute_to_tracker_exposure() -> None:
    report = _clean_report()
    report["network_requests"] = [
        {"domain": "example.com", "party": "first_party", "phase": "pre_consent"},
        {"domain": "events.example.com", "party": "first_party", "phase": "pre_consent"},
        {"domain": "rover.partner.net", "party": "third_party", "phase": "pre_consent"},
    ]

    result = score_tracking_report(report)
    finding_ids = {finding.id for finding in result.findings}

    assert "trackers_heuristic_telemetry_domains" in finding_ids
    assert next(component for component in result.components if component.id == "tracker_exposure").penalty > 0


def test_security_and_session_tokens_are_weighted_conservatively() -> None:
    report = _clean_report()
    report["pii_findings"] = [
        {
            "pattern_type": "token",
            "source": "request_header",
            "field": "x-booking-csrf-token",
            "sample_sha256": "csrf",
            "phase": "pre_consent",
        },
        {
            "pattern_type": "token",
            "source": "request_header",
            "field": "x-booking-session-id",
            "sample_sha256": "session",
            "phase": "pre_consent",
        },
        {
            "pattern_type": "persistent_uuid",
            "source": "post_data",
            "field": None,
            "sample_sha256": "uuid",
            "phase": "pre_consent",
        },
    ]

    result = score_tracking_report(report)
    identifiability = next(component for component in result.components if component.id == "identifiability")

    assert identifiability.penalty == 1.0
