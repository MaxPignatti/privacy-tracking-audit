"""Italian URL path fixture reaches acceptance (candidate or nav link)."""

from legal.analysis import analyze_legal
from legal.http_fetcher import StubFetcher
from legal.schema import DocumentType, ExtractionStatus
from legal.tests.fixtures import HOME_ITALIAN_TERMS_LINK, html_terms_italian_path


def test_analyze_legal_italian_terms_path_fixture() -> None:
    fetcher = StubFetcher(
        {
            "https://example.com": (200, HOME_ITALIAN_TERMS_LINK),
            "https://example.com/it/termini": (200, html_terms_italian_path(extra="it-1")),
        }
    )
    result = analyze_legal("https://example.com", fetcher=fetcher, max_probe_urls=25)
    assert result.coverage.tos_status == ExtractionStatus.FOUND
    assert any(d.document_type == DocumentType.TERMS_OF_SERVICE for d in result.documents)
    assert any(d.url.endswith("/it/termini") for d in result.documents)
