from __future__ import annotations

from backend.policy_compliance_score.llm import parse_policy_alignment_response


def test_parse_policy_alignment_response_accepts_json_fence() -> None:
    payload = parse_policy_alignment_response(
        """```json
        {
          "overall_alignment": "aligned",
          "confidence": 0.9,
          "summary": "No mismatch.",
          "findings": []
        }
        ```"""
    )

    assert payload["overall_alignment"] == "aligned"
    assert payload["findings"] == []
