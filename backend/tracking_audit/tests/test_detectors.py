from __future__ import annotations

from backend.tracking_audit.detectors import PiiDetector, SessionReplayDetector
from backend.tracking_audit.models import NetworkRequestRecord, ScanPhase, ScriptAnalysisRecord


def test_pii_detector_reports_descriptive_patterns_without_severity() -> None:
    request = NetworkRequestRecord(
        url="https://example.com/collect?email=user@example.com&token=abcdefghijklmnopqrstuvwxyz123456",
        domain="example.com",
        query_params={
            "email": ["user@example.com"],
            "token": ["abcdefghijklmnopqrstuvwxyz123456"],
        },
        request_headers={"x-user-id": "customer-12345"},
        post_data="phone=+1 555 123 4567",
        phase=ScanPhase.PRE_CONSENT,
    )

    findings = PiiDetector().detect([request], phase=ScanPhase.PRE_CONSENT)
    pattern_types = {finding.pattern_type for finding in findings}

    assert {"email", "token", "user_identifier", "phone"}.issubset(pattern_types)
    assert all(not hasattr(finding, "severity") for finding in findings)


def test_pii_detector_ignores_browser_header_and_url_version_noise() -> None:
    request = NetworkRequestRecord(
        url="https://example.com/assets/app-147.0.7727.15.js?cb=121509378",
        domain="example.com",
        query_params={"cb": ["121509378"]},
        request_headers={
            "user-agent": (
                "Mozilla/5.0 HeadlessChrome/147.0.7727.15 Safari/537.36"
            ),
            "sec-ch-ua-full-version-list": "147.0.7727.15",
        },
        phase=ScanPhase.PRE_CONSENT,
    )

    findings = PiiDetector().detect([request], phase=ScanPhase.PRE_CONSENT)

    assert findings == []


def test_session_replay_detector_uses_domains_and_script_urls() -> None:
    records = SessionReplayDetector().detect(
        network_requests=[
            NetworkRequestRecord(
                url="https://static.hotjar.com/c/hotjar.js",
                domain="static.hotjar.com",
                query_params={},
                phase=ScanPhase.PRE_CONSENT,
            )
        ],
        scripts=[
            ScriptAnalysisRecord(
                url="https://clarity.ms/tag/example.js",
                phase=ScanPhase.PRE_CONSENT,
            )
        ],
        phase=ScanPhase.PRE_CONSENT,
    )

    technologies = {record.technology for record in records}
    evidence_types = {record.evidence_type for record in records}

    assert {"Hotjar", "Microsoft Clarity"}.issubset(technologies)
    assert {"network_domain", "script_url"}.issubset(evidence_types)
