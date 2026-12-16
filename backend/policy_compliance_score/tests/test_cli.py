from __future__ import annotations

import json

from backend.policy_compliance_score import PolicyLlmResult
from backend.policy_compliance_score import cli, scorer
from backend.policy_compliance_score.tests.test_scoring import (
    _audit_report,
    _legal_compact,
    _tracking_score,
)


def test_cli_writes_policy_score_with_mocked_llm(tmp_path, monkeypatch) -> None:
    def fake_default_llm(_input_payload: dict) -> PolicyLlmResult:
        return PolicyLlmResult(
            payload={
                "overall_alignment": "mostly_aligned",
                "confidence": 0.88,
                "summary": "One transparency gap was identified.",
                "findings": [
                    {
                        "topic": "third_party_sharing",
                        "status": "insufficient_policy",
                        "severity": "medium",
                        "confidence": 0.8,
                        "penalty": 6,
                        "policy_claim": "The policy is not specific about this third party.",
                        "observed_behavior": "A third-party tracker was observed.",
                        "rationale": "Observed sharing lacks a matching disclosure.",
                        "legal_finding_ids": [],
                        "audit_signal_keys": ["tracker_classifications"],
                    }
                ],
            },
            meta={"used_model": "fake-model"},
        )

    monkeypatch.setattr(scorer, "_default_llm_client", fake_default_llm)

    tracking_path = tmp_path / "tracking.json"
    legal_path = tmp_path / "legal.json"
    tracking_score_path = tmp_path / "tracking_score.json"
    output_path = tmp_path / "policy_score.json"
    tracking_path.write_text(json.dumps(_audit_report()), encoding="utf-8")
    legal_path.write_text(json.dumps(_legal_compact()), encoding="utf-8")
    tracking_score_path.write_text(json.dumps(_tracking_score(80)), encoding="utf-8")

    exit_code = cli.main(
        [
            str(tracking_path),
            str(legal_path),
            "--tracking-score",
            str(tracking_score_path),
            "-o",
            str(output_path),
            "--pretty",
        ]
    )

    payload = json.loads(output_path.read_text(encoding="utf-8"))
    assert exit_code == 0
    assert payload["schema_version"] == "policy_compliance_score.v1"
    assert payload["tracking_privacy_score"] == 80
    assert payload["raw_policy_alignment_score"] == 94
    assert payload["policy_alignment_score"] == 92
    assert payload["llm_meta"]["used_model"] == "fake-model"


def test_cli_accepts_json_wrapped_in_markdown_fence(tmp_path, monkeypatch) -> None:
    def fake_default_llm(_input_payload: dict) -> PolicyLlmResult:
        return PolicyLlmResult(
            payload={
                "overall_alignment": "aligned",
                "confidence": 0.92,
                "summary": "No major mismatches.",
                "findings": [],
            },
            meta={"used_model": "fake-model"},
        )

    monkeypatch.setattr(scorer, "_default_llm_client", fake_default_llm)

    tracking_path = tmp_path / "tracking.json"
    legal_path = tmp_path / "legal.json"
    tracking_score_path = tmp_path / "tracking_score.json"
    output_path = tmp_path / "policy_score.json"
    tracking_path.write_text("```json\n" + json.dumps(_audit_report()) + "\n```", encoding="utf-8")
    legal_path.write_text("preface\n" + json.dumps(_legal_compact()) + "\npostface", encoding="utf-8")
    tracking_score_path.write_text(json.dumps(_tracking_score(80)), encoding="utf-8")

    exit_code = cli.main(
        [
            str(tracking_path),
            str(legal_path),
            "--tracking-score",
            str(tracking_score_path),
            "-o",
            str(output_path),
        ]
    )

    payload = json.loads(output_path.read_text(encoding="utf-8"))
    assert exit_code == 0
    assert payload["schema_version"] == "policy_compliance_score.v1"
