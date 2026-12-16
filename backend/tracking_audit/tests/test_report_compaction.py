from __future__ import annotations

import json

from backend.tracking_audit.models import (
    BackgroundTrackingEvent,
    FingerprintEventRecord,
    NetworkRequestRecord,
    PiiFinding,
    ScanPhase,
    ScanReport,
    ScriptAnalysisRecord,
    SessionReplayDetection,
    StorageReport,
)
from backend.tracking_audit.orchestrator import _compact_report


def test_compact_report_drops_sensitive_details_and_aggregates_events() -> None:
    report = ScanReport(
        schema_version="tracking_audit.v4",
        target_url="https://example.com",
        final_url="https://www.example.com/",
        started_at="2026-01-01T00:00:00Z",
        finished_at="2026-01-01T00:00:01Z",
        duration_ms=1000,
        phase=ScanPhase.PRE_CONSENT,
        network_requests=[
            NetworkRequestRecord(
                url="https://tracker.test/pixel?uid=user-123&email=user@example.com",
                domain="tracker.test",
                query_params={"uid": ["user-123"], "email": ["user@example.com"]},
                request_headers={"x-user-id": "user-123"},
                post_data="token=secret-token",
                phase=ScanPhase.PRE_CONSENT,
            )
        ],
        storage=StorageReport(local_storage_count=2, session_storage_count=1, mutation_count=3),
        fingerprint_events=[
            FingerprintEventRecord(api="canvas.toDataURL", phase=ScanPhase.PRE_CONSENT),
            FingerprintEventRecord(api="canvas.toDataURL", phase=ScanPhase.PRE_CONSENT),
        ],
        script_analysis=[
            ScriptAnalysisRecord(url="https://example.com/safe.js"),
            ScriptAnalysisRecord(
                url="https://example.com/risky.js?token=secret-token",
                has_eval=True,
            ),
        ],
        background_tracking=[
            BackgroundTrackingEvent(
                kind="sendBeacon",
                party="first_party",
                phase=ScanPhase.PRE_CONSENT,
            ),
            BackgroundTrackingEvent(
                kind="sendBeacon",
                party="first_party",
                phase=ScanPhase.PRE_CONSENT,
            ),
        ],
        pii_findings=[
            PiiFinding(
                pattern_type="email",
                source="query_param",
                field="email",
                sample_sha256="email-hash",
                phase=ScanPhase.PRE_CONSENT,
            )
        ],
        session_replay=[
            SessionReplayDetection(
                technology="Hotjar",
                evidence_type="network_domain",
                value="static.hotjar.com",
                phase=ScanPhase.PRE_CONSENT,
            ),
            SessionReplayDetection(
                technology="Hotjar",
                evidence_type="script_url",
                value="https://static.hotjar.com/c/hotjar.js",
                phase=ScanPhase.PRE_CONSENT,
            ),
        ],
    )

    _compact_report(report)
    payload = report.to_dict()
    serialized = json.dumps(payload)

    assert "user@example.com" not in serialized
    assert "secret-token" not in serialized
    assert payload["network_requests"][0] == {
        "domain": "tracker.test",
        "party": "third_party",
        "phase": "pre_consent",
    }
    assert report.fingerprint_events[0].count == 2
    assert report.background_tracking[0].count == 2
    assert report.background_tracking[0].party == "first_party"
    assert len(report.script_analysis) == 1
    assert report.script_analysis[0].has_eval is True
    assert payload["storage"]["local_storage_count"] == 2
    assert payload["session_replay"] == [{"technology": "Hotjar", "phase": "pre_consent"}]
