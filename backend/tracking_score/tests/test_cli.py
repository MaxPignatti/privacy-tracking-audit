from __future__ import annotations

import json

from backend.tracking_score.cli import main


def test_cli_reads_tracking_audit_json_and_writes_score(tmp_path) -> None:
    report_path = tmp_path / "tracking.json"
    output_path = tmp_path / "score.json"
    report_path.write_text(
        json.dumps(
            {
                "schema_version": "tracking_audit.v4",
                "target_url": "https://example.com",
                "final_url": "https://example.com",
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
                "security_headers": {
                    "status": 200,
                    "content_security_policy": "default-src 'self'",
                    "referrer_policy": "no-referrer",
                },
            }
        ),
        encoding="utf-8",
    )

    assert main([str(report_path), "-o", str(output_path), "--pretty"]) == 0
    payload = json.loads(output_path.read_text(encoding="utf-8"))

    assert payload["schema_version"] == "tracking_score.v2"
    assert payload["source_schema_version"] == "tracking_audit.v4"
    assert payload["privacy_score"] == 100
    assert payload["band"] == "excellent"
