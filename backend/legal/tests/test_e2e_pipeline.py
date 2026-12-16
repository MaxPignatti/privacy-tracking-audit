"""End-to-end scan over a stubbed site (discovery, validation, rules, coverage)."""

from legal.analysis import analyze_legal
from legal.http_fetcher import StubFetcher
from legal.schema import DocumentType, ExtractionStatus
from legal.tests.fixtures import (
    HOME_FOOTER_TERMS_AND_PRIVACY,
    HTML_SHORT_INVALID,
    html_valid_privacy,
    html_valid_terms,
)


def test_e2e_analyze_legal_stubbed_site() -> None:
    homepage = (
        HOME_FOOTER_TERMS_AND_PRIVACY.replace(
            "</footer>",
            '<a href="/splash">Cookie preferences</a></footer>',
        )
    )
    fetcher = StubFetcher(
        {
            "https://example.com": (200, homepage),
            "https://example.com/terms": (200, html_valid_terms(extra="e2e-terms")),
            "https://example.com/privacy": (200, html_valid_privacy(extra="e2e-privacy")),
            "https://example.com/splash": (200, HTML_SHORT_INVALID),
        }
    )
    result = analyze_legal("https://example.com", fetcher=fetcher, max_probe_urls=20)

    assert result.coverage.tos_status == ExtractionStatus.FOUND
    assert result.coverage.privacy_policy_status == ExtractionStatus.FOUND
    assert {d.document_type for d in result.documents} >= {
        DocumentType.TERMS_OF_SERVICE,
        DocumentType.PRIVACY_POLICY,
    }
    assert result.findings, "rule engine should match arbitration / change-terms wording in fixture"
    categories = {f.category for f in result.findings}
    assert categories & {"arbitration", "unilateral_change"}
    assert any(f.category_id.startswith("cat_") for f in result.findings)
    assert any(f.evidence.char_offset is not None for f in result.findings)

    outcomes = [e.outcome for e in result.coverage.attempted_url_log]
    assert "rejected_validation" in outcomes
    assert result.discovery_confidence > 0
    assert result.extraction_confidence > 0
    assert result.classification_confidence > 0
    assert result.scan_started_at <= result.scan_finished_at
