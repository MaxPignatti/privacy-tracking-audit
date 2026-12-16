"""Tests for the analyze_legal scan API."""

from unittest.mock import patch

from legal.analysis import analyze_legal
from legal.http_fetcher import StubFetcher
from legal.llm_classifier import DEFAULT_LLM_MODEL
from legal.llm_pipeline import LlmPipelineConfig, LlmPipelineResult
from legal.schema import DocumentType, ExtractionStatus
from legal.tests.fixtures import (
    HOME_FOOTER_TERMS,
    HOME_PRIVACY_ONLY,
    HOME_TWO_TERMS_LINKS,
    html_valid_privacy,
    html_valid_terms,
)


def test_analyze_legal_blocked_homepage_finds_policies_via_info_host() -> None:
    terms = html_valid_terms(extra="info-market-terms")
    privacy = html_valid_privacy(extra="info-market-privacy")
    hub = """
<html><head><title>Privacy e cookie</title></head><body>
<ul>
  <li><a href="https://info.example-market.it/policies/privacy-privati.htm">Informativa privacy per gli utenti</a></li>
</ul>
</body></html>
"""
    fetcher = StubFetcher(
        {
            "https://www.example-market.it": (403, b"blocked"),
            "https://www.example-market.it/": (403, b"blocked"),
            "https://info.example-market.it/policies/privacy": (200, hub),
            "https://info.example-market.it/policies/privacy-privati.htm": (200, privacy),
            "https://info.example-market.it/policies/terms": (200, terms),
        }
    )
    result = analyze_legal("https://www.example-market.it", fetcher=fetcher, max_probe_urls=25)
    assert result.coverage.tos_status == ExtractionStatus.FOUND
    assert result.coverage.privacy_policy_status == ExtractionStatus.FOUND
    assert result.discovery_confidence > 0
    assert any("info.example-market.it" in d.url for d in result.documents)
    assert result.coverage.warnings
    assert "alternate" in result.coverage.warnings[0].lower() or "info" in result.coverage.warnings[0].lower()


def test_analyze_legal_blocked_homepage() -> None:
    fetcher = StubFetcher({"https://example.com": (403, b"<html>forbidden</html>")})
    result = analyze_legal("https://example.com", fetcher=fetcher, max_probe_urls=5)
    assert result.coverage.tos_status == ExtractionStatus.FAILED
    assert result.coverage.privacy_policy_status == ExtractionStatus.FAILED
    assert result.coverage.cookie_policy_status == ExtractionStatus.FAILED
    assert "homepage_http_403_no_accepted_policies" in result.coverage.limitation_codes
    assert result.discovery_confidence == 0.0
    assert result.extraction_confidence == 0.0
    assert result.classification_confidence == 0.0


def test_analyze_legal_blocked_homepage_dns_errors_on_info_probes_emit_codes() -> None:
    """Pexels-style: homepage 403, info.* side channel does not resolve (DNS)."""
    from legal.url_candidates import info_subdomain_policy_probe_urls

    dns_msg = "NameResolutionError: Failed to resolve 'info.example.com' ([Errno 8] nodename nor servname provided)"
    mapping: dict[str, tuple[int, str | bytes] | tuple[int, str | bytes, str | None]] = {
        "https://example.com": (403, b"blocked"),
        "https://example.com/": (403, b"blocked"),
    }
    for u in info_subdomain_policy_probe_urls("https://example.com"):
        mapping[u] = (0, b"", dns_msg)
    fetcher = StubFetcher(mapping)
    result = analyze_legal("https://example.com", fetcher=fetcher, max_probe_urls=12)
    assert result.coverage.tos_status == ExtractionStatus.FAILED
    assert "homepage_http_403_no_accepted_policies" in result.coverage.limitation_codes
    assert "dns_resolution_error_on_policy_probe" in result.coverage.limitation_codes
    assert any(
        e.status_code == 0 and e.outcome == "http_error" and "info.example.com" in e.url
        for e in result.coverage.attempted_url_log
    )


def test_analyze_legal_homepage_not_found() -> None:
    fetcher = StubFetcher({"https://example.com": (404, b"")})
    result = analyze_legal("https://example.com", fetcher=fetcher, max_probe_urls=5)
    assert result.coverage.tos_status == ExtractionStatus.NOT_FOUND
    assert result.coverage.successful_documents == 0


def test_analyze_legal_homepage_network_failed() -> None:
    fetcher = StubFetcher({"https://example.com": (0, b"")})
    result = analyze_legal("https://example.com", fetcher=fetcher, max_probe_urls=5)
    assert result.coverage.tos_status == ExtractionStatus.FAILED


def test_analyze_legal_invalid_url() -> None:
    fetcher = StubFetcher({})
    result = analyze_legal("https://", fetcher=fetcher)
    assert result.normalized_origin == ""
    assert result.coverage.tos_status == ExtractionStatus.FAILED


def test_analyze_legal_auto_retries_with_browser_ua_after_homepage_403(monkeypatch) -> None:
    from legal.discovery import DiscoveryResult
    from legal.http_fetcher import BROWSER_LIKE_USER_AGENT, RequestsFetcher
    from legal.schema import AttemptedUrlLogEntry

    empty_403 = DiscoveryResult(
        accepted_pages=tuple(),
        attempted_url_log=(
            AttemptedUrlLogEntry(
                url="https://example.com/",
                status_code=403,
                outcome="http_error",
                detail=None,
            ),
        ),
        homepage_url="https://example.com/",
    )
    fetchers_seen: list[object] = []

    def fake_run_discovery(u, *, fetcher, max_probe_urls=30):
        fetchers_seen.append(fetcher)
        return empty_403

    monkeypatch.setattr("legal.analysis.run_discovery", fake_run_discovery)
    result = analyze_legal(
        "https://example.com",
        fetcher=RequestsFetcher(),
        max_probe_urls=5,
        playwright_fallback_on_homepage_block=False,
    )
    assert len(fetchers_seen) == 2
    assert fetchers_seen[1].user_agent.strip() == BROWSER_LIKE_USER_AGENT.strip()
    assert any("automatically retried" in w.lower() for w in result.coverage.warnings)


def test_analyze_legal_auto_browser_retry_skipped_when_disabled(monkeypatch) -> None:
    from legal.discovery import DiscoveryResult
    from legal.http_fetcher import RequestsFetcher
    from legal.schema import AttemptedUrlLogEntry

    empty_403 = DiscoveryResult(
        accepted_pages=tuple(),
        attempted_url_log=(
            AttemptedUrlLogEntry(
                url="https://example.com/",
                status_code=403,
                outcome="http_error",
                detail=None,
            ),
        ),
        homepage_url="https://example.com/",
    )
    n = {"c": 0}

    def fake_run_discovery(u, *, fetcher, max_probe_urls=30):
        n["c"] += 1
        return empty_403

    monkeypatch.setattr("legal.analysis.run_discovery", fake_run_discovery)
    analyze_legal(
        "https://example.com",
        fetcher=RequestsFetcher(),
        max_probe_urls=5,
        auto_browser_ua_on_homepage_block=False,
        playwright_fallback_on_homepage_block=False,
    )
    assert n["c"] == 1


def test_analyze_legal_playwright_third_pass_after_requests_403(monkeypatch) -> None:
    """After default + browser-UA Requests attempts, analysis escalates to Playwright (stubbed)."""
    from legal.discovery import DiscoveryResult
    from legal.http_fetcher import RequestsFetcher
    from legal.schema import AttemptedUrlLogEntry

    empty_403 = DiscoveryResult(
        accepted_pages=tuple(),
        attempted_url_log=(
            AttemptedUrlLogEntry(
                url="https://example.com/",
                status_code=403,
                outcome="http_error",
                detail=None,
            ),
        ),
        homepage_url="https://example.com/",
    )

    fetcher_types: list[str] = []

    def fake_run_discovery(u, *, fetcher, max_probe_urls=30):
        fetcher_types.append(type(fetcher).__name__)
        return empty_403

    monkeypatch.setattr("legal.analysis.run_discovery", fake_run_discovery)
    monkeypatch.setattr("legal.analysis.playwright_available", lambda: True)

    class FakePlaywrightFetcher:
        def __init__(self, **kwargs):
            pass

        def get(self, url):
            from legal.http_fetcher import FetchResponse

            return FetchResponse(url=url, status_code=404, content=b"")

        def close(self):
            pass

    monkeypatch.setattr("legal.analysis.PlaywrightFetcher", FakePlaywrightFetcher)
    analyze_legal("https://example.com", fetcher=RequestsFetcher(), max_probe_urls=3)
    assert fetcher_types == ["RequestsFetcher", "RequestsFetcher", "FakePlaywrightFetcher"]


def test_analyze_legal_finds_terms_and_confidences() -> None:
    fetcher = StubFetcher(
        {
            "https://example.com": (200, HOME_FOOTER_TERMS),
            "https://example.com/terms": (200, html_valid_terms(extra="unique-a")),
        }
    )
    result = analyze_legal("https://example.com", fetcher=fetcher, max_probe_urls=10)
    assert result.coverage.tos_status == ExtractionStatus.FOUND
    assert any(d.document_type == DocumentType.TERMS_OF_SERVICE for d in result.documents)
    assert result.discovery_confidence > 0
    assert result.extraction_confidence > 0
    assert result.classification_confidence > 0


def test_analyze_legal_fast_skips_llm_pipeline() -> None:
    fetcher = StubFetcher(
        {
            "https://example.com": (200, HOME_FOOTER_TERMS),
            "https://example.com/terms": (200, html_valid_terms(extra="fast-contract")),
        }
    )
    result = analyze_legal(
        "https://example.com", fetcher=fetcher, scan_mode="fast", max_probe_urls=10
    )
    assert result.llm_pipeline_meta is None


@patch("legal.analysis.llm_classifier_available", return_value=True)
@patch("legal.analysis.run_llm_hybrid_pipeline")
def test_analyze_legal_deep_uses_fixed_preset(mock_run, _mock_available) -> None:
    fetcher = StubFetcher(
        {
            "https://example.com": (200, HOME_FOOTER_TERMS),
            "https://example.com/terms": (200, html_valid_terms(extra="deep-contract")),
        }
    )
    mock_run.return_value = LlmPipelineResult(
        findings=tuple(),
        meta={"scope": "per_document", "verify": "auto", "llm_api_calls": 0},
    )
    result = analyze_legal(
        "https://example.com", fetcher=fetcher, scan_mode="deep", max_probe_urls=10
    )
    mock_run.assert_called_once()
    _, kwargs = mock_run.call_args
    assert kwargs["config"] == LlmPipelineConfig.deep_accurate()
    assert kwargs["model_id"] == DEFAULT_LLM_MODEL
    assert result.llm_pipeline_meta is not None


def test_analyze_legal_no_tos_warning_when_privacy_only() -> None:
    fetcher = StubFetcher(
        {
            "https://example.com": (200, HOME_PRIVACY_ONLY),
            "https://example.com/privacy": (200, html_valid_privacy(extra="unique-b")),
        }
    )
    result = analyze_legal("https://example.com", fetcher=fetcher, max_probe_urls=10)
    assert result.coverage.tos_status == ExtractionStatus.NOT_FOUND
    assert result.coverage.privacy_policy_status == ExtractionStatus.FOUND
    assert result.coverage.warnings
    assert "terms" in result.coverage.warnings[0].lower()


def test_analyze_legal_ambiguous_two_terms_documents() -> None:
    fetcher = StubFetcher(
        {
            "https://example.com": (200, HOME_TWO_TERMS_LINKS),
            "https://example.com/terms": (200, html_valid_terms(extra="alpha-content-marker")),
            "https://example.com/legal/terms": (200, html_valid_terms(extra="beta-content-marker")),
        }
    )
    result = analyze_legal("https://example.com", fetcher=fetcher, max_probe_urls=15)
    assert result.coverage.tos_status == ExtractionStatus.FOUND


def test_analyze_legal_privacy_translation_dupes_resolve_to_found() -> None:
    """G5: multiple locale privacy URLs with distinct bodies should not leave privacy_policy ambiguous."""
    home = """
<html><body><footer>
  <a href="/en/privacy">Privacy EN</a>
  <a href="/fr/privacy">Privacy FR</a>
  <a href="/de/privacy">Privacy DE</a>
</footer></body></html>
"""
    fetcher = StubFetcher(
        {
            "https://example.com/en/app": (200, home),
            "https://example.com/en/privacy": (200, html_valid_privacy(extra="locale-en")),
            "https://example.com/fr/privacy": (200, html_valid_privacy(extra="locale-fr")),
            "https://example.com/de/privacy": (200, html_valid_privacy(extra="locale-de")),
        }
    )
    result = analyze_legal("https://example.com/en/app", fetcher=fetcher, max_probe_urls=35)
    assert result.coverage.privacy_policy_status == ExtractionStatus.FOUND


def test_build_coverage_cookie_satisfied_by_privacy_notice() -> None:
    from datetime import datetime, timezone

    from legal.analysis import _build_coverage
    from legal.schema import AttemptedUrlLogEntry, DiscoveredDocument, DocumentQuality, DocumentType, ExtractionStatus
    from legal.tests.fixtures import html_valid_privacy

    body = html_valid_privacy(extra="combo-cookie") + " " + (
        "Strictly necessary cookies and third-party cookies. Cookie consent and analytics cookies. "
        "Manage cookie preferences. Browser storage and tracking technologies. Cookie policy."
    ) * 10
    now = datetime.now(timezone.utc)
    doc = DiscoveredDocument(
        url="https://example.com/privacy",
        document_type=DocumentType.PRIVACY_POLICY,
        document_type_confidence=0.9,
        language="en",
        title="Privacy Policy",
        status=ExtractionStatus.FOUND,
        quality=DocumentQuality.HIGH,
        word_count=900,
        last_updated=None,
        content_hash="combo-cookie",
        extracted_at=now,
        extraction_confidence=0.9,
    )
    coverage = _build_coverage(
        (doc,),
        (
            AttemptedUrlLogEntry(
                url="https://example.com/",
                status_code=200,
                outcome="ok",
                detail=None,
            ),
        ),
        "https://example.com/",
        input_url="https://example.com/",
        normalized_origin="https://example.com",
        document_bodies={doc.url: body},
    )
    assert coverage.privacy_policy_status == ExtractionStatus.FOUND
    assert coverage.cookie_policy_status == ExtractionStatus.FOUND
    assert any("bundled" in warning.lower() for warning in coverage.warnings)


def test_analyze_legal_outlook_host_emits_limitation_code_when_empty() -> None:
    """O4: document inability to reach Microsoft legal hub from SPA-only same-origin scan."""
    shell = "<html><body><h1>Outlook</h1><p>No static legal links.</p></body></html>"
    fetcher = StubFetcher(
        {
            "https://outlook.cloud.microsoft/mail/": (200, shell),
        }
    )
    result = analyze_legal("https://outlook.cloud.microsoft/mail/", fetcher=fetcher, max_probe_urls=12)
    assert result.documents == ()
    assert "microsoft365_same_origin_discovery_requires_registry_or_browser_context" in result.coverage.limitation_codes
