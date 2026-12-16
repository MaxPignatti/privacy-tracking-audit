"""Tests for the fairness-label layer over rule findings."""

from __future__ import annotations

from legal.fairness import (
    FAIRNESS_FAIR_EXCEPTION,
    FAIRNESS_POSITIVE_DISCLOSURE,
    FAIRNESS_POTENTIALLY_UNFAIR,
    FAIRNESS_POTENTIALLY_UNFAIR_HIGH,
    FAIRNESS_PROTECTIVE_PROFILING_CONSENT,
    FAIRNESS_USER_PROTECTIVE,
    FAIRNESS_WORTH_REVIEW,
    fairness_label,
    is_protective_finding,
    summarize_fairness,
)
from legal.schema import Evidence, Finding, Severity


def _finding(
    *,
    category_id: str,
    category: str = "demo",
    severity: Severity = Severity.MEDIUM,
    confidence: float = 0.8,
    score_trace: dict | None = None,
    text: str = "sample sentence",
) -> Finding:
    return Finding(
        id="rule_" + category_id,
        category_id=category_id,
        category=category,
        risk_category=category,
        severity=severity,
        confidence=confidence,
        label=category,
        rationale="rule matched",
        score_trace=score_trace or {},
        evidence=Evidence(
            url="https://example.com/doc",
            section=None,
            paragraph_index=0,
            sentence_index=0,
            text=text,
        ),
    )


def test_info_severity_maps_to_positive_disclosure() -> None:
    finding = _finding(category_id="cat_other", severity=Severity.INFO)
    assert fairness_label(finding) == FAIRNESS_POSITIVE_DISCLOSURE


def test_positive_disclosure_label_for_gdpr_topics() -> None:
    finding = _finding(category_id="cat_consent_withdrawal", severity=Severity.LOW)
    assert fairness_label(finding) == FAIRNESS_POSITIVE_DISCLOSURE
    for category_id in (
        "cat_right_of_access",
        "cat_right_to_rectification",
        "cat_right_to_complaint",
    ):
        assert fairness_label(_finding(category_id=category_id, severity=Severity.LOW)) == (
            FAIRNESS_POSITIVE_DISCLOSURE
        )


def test_high_severity_without_exception_is_high_concern() -> None:
    finding = _finding(category_id="cat_limitation_of_liability", severity=Severity.HIGH)
    assert fairness_label(finding) == FAIRNESS_POTENTIALLY_UNFAIR_HIGH


def test_medium_severity_without_exception_is_potentially_unfair() -> None:
    finding = _finding(category_id="cat_arbitration", severity=Severity.MEDIUM)
    assert fairness_label(finding) == FAIRNESS_POTENTIALLY_UNFAIR


def test_low_severity_without_exception_is_worth_review() -> None:
    finding = _finding(category_id="cat_assignment", severity=Severity.LOW)
    assert fairness_label(finding) == FAIRNESS_WORTH_REVIEW


def test_exception_match_downgrades_label() -> None:
    finding = _finding(
        category_id="cat_arbitration",
        severity=Severity.MEDIUM,
        score_trace={"exception_patterns": ["except where prohibited"]},
    )
    assert fairness_label(finding) == FAIRNESS_FAIR_EXCEPTION


def test_positive_disclosure_wins_over_exception() -> None:
    finding = _finding(
        category_id="cat_consent_withdrawal",
        severity=Severity.LOW,
        score_trace={"exception_patterns": ["something"]},
    )
    assert fairness_label(finding) == FAIRNESS_POSITIVE_DISCLOSURE


def test_summary_counts_and_top_concerns() -> None:
    findings = (
        _finding(category_id="cat_arbitration", severity=Severity.MEDIUM, confidence=0.82),
        _finding(
            category_id="cat_limitation_of_liability",
            severity=Severity.HIGH,
            confidence=0.86,
            text="we are not liable for any data loss",
        ),
        _finding(
            category_id="cat_consent_withdrawal",
            severity=Severity.LOW,
            confidence=0.72,
            text="you can withdraw consent",
        ),
        _finding(
            category_id="cat_arbitration",
            severity=Severity.MEDIUM,
            confidence=0.5,
            score_trace={"exception_patterns": ["except where prohibited"]},
            text="binding arbitration except where prohibited",
        ),
        _finding(category_id="cat_assignment", severity=Severity.LOW, confidence=0.74),
    )
    summary = summarize_fairness(findings)
    counts = summary["counts"]
    assert counts[FAIRNESS_POSITIVE_DISCLOSURE] == 1
    assert counts[FAIRNESS_FAIR_EXCEPTION] == 1
    assert counts[FAIRNESS_POTENTIALLY_UNFAIR_HIGH] == 1
    assert counts[FAIRNESS_POTENTIALLY_UNFAIR] == 1
    assert counts[FAIRNESS_WORTH_REVIEW] == 1
    assert summary["concern_count"] == 3
    assert summary["positive_count"] == 1
    assert summary["softened_count"] == 1
    assert summary["by_severity"] == {"high": 1, "medium": 2, "low": 2, "info": 0}

    top = summary["top_concerns"]
    assert top, "expected at least one top concern"
    assert top[0]["severity"] == "high"
    assert top[0]["category_id"] == "cat_limitation_of_liability"
    assert all(item["fairness"] != FAIRNESS_POSITIVE_DISCLOSURE for item in top)
    assert all(item["fairness"] != FAIRNESS_FAIR_EXCEPTION for item in top)


def test_fairness_labels_no_extra_eu_transfer_as_user_protective() -> None:
    finding = _finding(
        category_id="cat_international_transfer",
        severity=Severity.MEDIUM,
        text="I dati personali non saranno oggetto di trasferimento al di fuori dell'Unione Europea.",
    )
    assert fairness_label(finding) == FAIRNESS_USER_PROTECTIVE


def test_fairness_explicit_consent_profiling_is_protective_bucket() -> None:
    finding = _finding(
        category_id="cat_behavioral_profiling",
        severity=Severity.MEDIUM,
        text="La profilazione per il marketing è ammessa solo previo consenso espresso dell'utente.",
    )
    assert fairness_label(finding) == FAIRNESS_PROTECTIVE_PROFILING_CONSENT


def test_fairness_con_il_consenso_across_sentence_split_is_protective() -> None:
    from legal.rules.engine import apply_rules
    from legal.rules.extended_rules import EXTENDED_RULES

    paragraph = (
        "Con il consenso degli interessati sono effettuate attività di analisi. "
        "Successivamente può essere effettuata la (profilazione)."
    )
    findings = apply_rules((paragraph,), url="https://example.com/privacy", rules=EXTENDED_RULES)
    prof = [f for f in findings if f.category_id == "cat_behavioral_profiling"]
    assert prof, "expected profiling hit on second sentence"
    assert fairness_label(prof[0]) == FAIRNESS_PROTECTIVE_PROFILING_CONSENT


def test_fairness_profiling_without_fairness_context_misses_prior_sentence_consent() -> None:
    finding = _finding(
        category_id="cat_behavioral_profiling",
        severity=Severity.MEDIUM,
        text="Successivamente può essere effettuata la (profilazione).",
        score_trace={},
    )
    assert fairness_label(finding) == FAIRNESS_POTENTIALLY_UNFAIR


def test_summarize_respects_min_concern_confidence() -> None:
    findings = (
        _finding(category_id="cat_arbitration", severity=Severity.MEDIUM, confidence=0.82),
        _finding(category_id="cat_arbitration", severity=Severity.MEDIUM, confidence=0.65),
    )
    s = summarize_fairness(findings, min_concern_confidence=0.7)
    assert s["concern_count"] == 1
    assert len(s["top_concerns"]) <= 1


def test_llm_user_impact_protective_overrides_concerning_severity() -> None:
    finding = _finding(
        category_id="cat_arbitration",
        severity=Severity.MEDIUM,
        score_trace={"user_impact": "protective"},
        text="You may opt out of binding arbitration within 30 days of account creation.",
    )
    assert fairness_label(finding) == FAIRNESS_USER_PROTECTIVE


def test_llm_user_impact_informational_maps_to_positive_disclosure() -> None:
    finding = _finding(
        category_id="cat_positive_disclosure",
        severity=Severity.MEDIUM,
        score_trace={"user_impact": "informational"},
        text="You have the right to access your personal data.",
    )
    assert fairness_label(finding) == FAIRNESS_POSITIVE_DISCLOSURE


def test_summary_top_protective_lists_fair_quotes() -> None:
    findings = (
        _finding(
            category_id="cat_user_protective_disclosures",
            severity=Severity.INFO,
            confidence=0.91,
            text="We do not sell your personal data.",
        ),
        _finding(category_id="cat_arbitration", severity=Severity.MEDIUM, confidence=0.88),
    )
    summary = summarize_fairness(findings)
    assert summary["protective_count"] == 1
    assert len(summary["top_protective"]) == 1
    assert summary["top_protective"][0]["fairness"] == FAIRNESS_USER_PROTECTIVE


def test_informational_llm_impact_not_protective_export() -> None:
    finding = _finding(
        category_id="cat_positive_disclosure",
        severity=Severity.INFO,
        score_trace={"user_impact": "informational"},
        text="If any provision is severable, the remainder stays in effect.",
    )
    assert fairness_label(finding) == FAIRNESS_POSITIVE_DISCLOSURE
    assert not is_protective_finding(finding)
    summary = summarize_fairness((finding,))
    assert summary["protective_count"] == 0
    assert summary["top_protective"] == []


def test_llm_protective_on_rights_category_counts_as_protective() -> None:
    finding = _finding(
        category_id="cat_positive_disclosure",
        severity=Severity.INFO,
        score_trace={"user_impact": "protective"},
        text="You can delete your account and all associated data at any time.",
    )
    assert fairness_label(finding) == FAIRNESS_USER_PROTECTIVE
    assert is_protective_finding(finding)
    summary = summarize_fairness((finding,))
    assert summary["protective_count"] == 1
