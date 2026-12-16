"""Multilingual (EN+IT) fixture coverage for analysis pipeline."""

from legal.analysis import analyze_legal
from legal.http_fetcher import StubFetcher
from legal.schema import ExtractionStatus
from legal.tests.fixtures import HOME_FOOTER_TERMS_AND_PRIVACY, html_valid_privacy_it, html_valid_terms_it


def test_analyze_legal_italian_policy_pages_emit_findings() -> None:
    homepage = (
        HOME_FOOTER_TERMS_AND_PRIVACY.replace("Terms of Service", "Termini di Servizio")
        .replace("Privacy Policy", "Informativa privacy")
    )
    fetcher = StubFetcher(
        {
            "https://example.com": (200, homepage),
            "https://example.com/terms": (200, html_valid_terms_it(extra="it-terms")),
            "https://example.com/privacy": (200, html_valid_privacy_it(extra="it-privacy")),
        }
    )
    result = analyze_legal("https://example.com", fetcher=fetcher, max_probe_urls=20)

    assert result.coverage.tos_status == ExtractionStatus.FOUND
    assert result.coverage.privacy_policy_status == ExtractionStatus.FOUND
    assert result.findings
    category_ids = {f.category_id for f in result.findings}
    assert "cat_arbitration" in category_ids
    assert "cat_unilateral_change" in category_ids
    assert "cat_consent_withdrawal" in category_ids
    assert "cat_right_to_object" in category_ids
    assert all("final_confidence" in f.score_trace for f in result.findings)
