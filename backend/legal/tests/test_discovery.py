from legal.discovery import homepage_soup_legal_probe_rows, run_discovery
from legal.http_fetcher import StubFetcher
from legal.schema import DiscoveredDocument, DocumentQuality, DocumentType, ExtractionStatus
from legal.tests.fixtures import (
    HOME_FOOTER_TERMS,
    HTML_PRIVACY_TOO_SHORT,
    HTML_SHORT_INVALID,
    html_valid_privacy,
    html_valid_terms,
)


def test_homepage_soup_legal_probe_rows_footer_links_first() -> None:
    """Footer anchors are emitted before body anchors and tagged ``homepage_legal_anchor_footer``."""
    html = """
<html><body>
  <a href="/blog/privacy-policy-update">Latest privacy news</a>
  <footer>
    <a href="/legal/terms">Terms of Service</a>
    <a href="/privacy">Privacy</a>
  </footer>
</body></html>
"""
    rows = homepage_soup_legal_probe_rows(html, "https://corp.example/")
    assert rows[0][0].rstrip("/").endswith("/legal/terms")
    assert rows[0][1] == "homepage_legal_anchor_footer"
    assert any(r[1] == "homepage_legal_anchor_footer" for r in rows[:2])
    assert any("privacy" in r[0].lower() for r in rows)


def test_discovery_blocked_homepage_still_probes_info_policy_host() -> None:
    terms = html_valid_terms(extra="info-host-terms")
    privacy = html_valid_privacy(extra="info-host-privacy")
    hub = """
<html><head><title>Privacy e cookie</title></head><body>
<ul>
  <li><a href="https://info.example-market.it/policies/privacy-privati.htm">Informativa privacy per gli utenti</a></li>
  <li><a href="https://info.example-market.it/policies/cookies.htm">Cookie e tecnologie similari</a></li>
</ul>
</body></html>
"""
    fetcher = StubFetcher(
        {
            "https://www.example-market.it": (403, b"blocked"),
            "https://www.example-market.it/": (403, b"blocked"),
            "https://info.example-market.it/policies/privacy": (200, hub),
            "https://info.example-market.it/policies/privacy-privati.htm": (200, privacy),
            "https://info.example-market.it/policies/cookies.htm": (200, terms),
            "https://info.example-market.it/policies/terms": (200, terms),
        }
    )
    result = run_discovery("https://www.example-market.it", fetcher=fetcher, max_probe_urls=25)
    assert result.accepted_pages
    urls = {p.url for p in result.accepted_pages}
    assert any("info.example-market.it" in u for u in urls)
    assert any("privacy-privati" in u for u in urls)


def test_discovery_403_homepage_probes_www_mirror_before_low_score_candidates() -> None:
    """Apex host blocked but ``www`` sibling serves ``/terms`` (downdetector/pexels-style split)."""
    terms = html_valid_terms(extra="www-mirror-terms")
    fetcher = StubFetcher(
        {
            "https://example.com": (403, b"blocked"),
            "https://example.com/": (403, b"blocked"),
            "https://www.example.com/terms": (200, terms),
        }
    )
    result = run_discovery("https://example.com", fetcher=fetcher, max_probe_urls=40)
    assert result.accepted_pages
    assert any("www.example.com/terms" in p.url for p in result.accepted_pages)
    assert any(e.detail == "apex_www_mirror_host" and e.outcome == "accepted" for e in result.attempted_url_log)


def test_discovery_combines_links_and_candidates() -> None:
    fetcher = StubFetcher(
        {
            "https://example.com/": (200, HOME_FOOTER_TERMS),
            "https://example.com/terms": (200, html_valid_terms(extra="discovery-footer")),
        }
    )
    result = run_discovery("https://example.com", fetcher=fetcher, max_probe_urls=10)
    assert result.accepted_pages
    assert any(p.document.document_type == DocumentType.TERMS_OF_SERVICE for p in result.accepted_pages)
    assert any(item.outcome == "accepted" for item in result.attempted_url_log)


def test_discovery_rejects_short_invalid_linked_page() -> None:
    homepage = (
        """
<html><body><footer>
  <a href="/terms">Terms</a>
  <a href="/oops">Oops</a>
</footer></body></html>
"""
    )
    fetcher = StubFetcher(
        {
            "https://example.com/": (200, homepage),
            "https://example.com/terms": (200, html_valid_terms(extra="dedup-main")),
            "https://example.com/oops": (200, HTML_SHORT_INVALID),
        }
    )
    result = run_discovery("https://example.com", fetcher=fetcher, max_probe_urls=15)
    assert not any(e.url.endswith("/oops") and e.outcome == "accepted" for e in result.attempted_url_log)


def test_discovery_uses_sitemap_fallback_when_homepage_lacks_links() -> None:
    homepage = "<html><body><h1>Welcome</h1><p>Nothing legal here.</p></body></html>"
    sitemap = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://example.com/about</loc></url>
  <url><loc>https://example.com/our-legal/terms-and-conditions</loc></url>
</urlset>
"""
    fetcher = StubFetcher(
        {
            "https://example.com/": (200, homepage),
            "https://example.com/sitemap.xml": (200, sitemap),
            "https://example.com/our-legal/terms-and-conditions": (
                200,
                html_valid_terms(extra="sitemap-route"),
            ),
        }
    )
    result = run_discovery("https://example.com", fetcher=fetcher, max_probe_urls=20)
    assert any(p.url.endswith("/our-legal/terms-and-conditions") for p in result.accepted_pages)
    accepted_outcomes = [e for e in result.attempted_url_log if e.outcome == "accepted"]
    assert any(e.detail == "sitemap" for e in accepted_outcomes)


def test_discovery_attaches_metadata_to_accepted_documents() -> None:
    homepage = """
<html><body><footer>
  <a href="/terms">Terms</a>
</footer></body></html>
"""
    filler = (
        "<p>These terms of service and privacy policy describe data processing, your rights, "
        "consent, cookie settings, information retention, liability, governing law, and this agreement.</p>\n"
    )
    page = """
<html><head><title>Terms of Service</title></head><body>
  <p>Welcome to our service. By using this service you agree to these terms and conditions.</p>
  <p>Last updated: 2025-03-10. Effective date: 2025-04-01.</p>
  <p>These Terms shall be governed by the laws of the State of California.</p>
  <p>Limitation of liability and arbitration provisions are described herein.</p>
""" + (filler * 14) + """
</body></html>
"""
    fetcher = StubFetcher(
        {
            "https://example.com/": (200, homepage),
            "https://example.com/terms": (200, page),
        }
    )
    result = run_discovery("https://example.com", fetcher=fetcher, max_probe_urls=10)
    assert result.accepted_pages
    doc = result.accepted_pages[0].document
    assert doc.last_updated == "2025-03-10"
    assert doc.effective_date == "2025-04-01"
    assert doc.jurisdiction is not None and "California" in doc.jurisdiction
    assert doc.region == "US"


def test_discovery_deduplicates_same_content_hash() -> None:
    homepage = """
    <html><body><footer>
      <a href="/terms">Terms</a>
      <a href="/legal/terms">Legal Terms</a>
    </footer></body></html>
    """
    filler = (
        "<p>These terms of service and privacy policy describe data processing, your rights, "
        "consent, cookie settings, information retention, liability, governing law, and this agreement.</p>\n"
    )
    page = """
    <html><head><title>Terms</title></head><body>
      <p>By using this service you agree to these terms and conditions.</p>
""" + (filler * 14) + """
    </body></html>
    """
    fetcher = StubFetcher(
        {
            "https://example.com/": (200, homepage),
            "https://example.com/terms": (200, page),
            "https://example.com/legal/terms": (200, page),
        }
    )
    result = run_discovery("https://example.com", fetcher=fetcher, max_probe_urls=10)
    assert len(result.accepted_pages) == 1
    assert any(item.outcome == "duplicate_content" for item in result.attempted_url_log)


def test_discovery_rejects_unknown_activity_page_without_legal_hints() -> None:
    homepage = """
<html><body><nav>
  <a href="/ski-weekend">Ski weekend</a>
</nav></body></html>
"""
    body = "<p>Join us for skiing and fun on the slopes. Equipment rental is available.</p>\n" * 35
    ski_page = f"""
<html><head><title>Ski club weekend</title></head><body>
{body}
</body></html>
"""
    fetcher = StubFetcher(
        {
            "https://example.com/": (200, homepage),
            "https://example.com/ski-weekend": (200, ski_page),
        }
    )
    result = run_discovery("https://example.com", fetcher=fetcher, max_probe_urls=10)
    assert not any("ski-weekend" in p.url for p in result.accepted_pages)
    assert any(
        "ski-weekend" in e.url
        and e.outcome == "rejected_validation"
        and e.detail in ("low_legal_density", "not_identified_as_legal_page")
        for e in result.attempted_url_log
    )


def test_discovery_prefers_footer_links_when_available() -> None:
    homepage = """
    <html><body><footer>
      <a href="/legal/terms">Terms</a>
      <a href="/privacy">Privacy</a>
    </footer></body></html>
    """
    fetcher = StubFetcher(
        {
            "https://example.com/": (200, homepage),
            "https://example.com/legal/terms": (200, html_valid_terms(extra="footer-first")),
            "https://example.com/privacy": (200, html_valid_terms(extra="privacy-doc")),
        }
    )
    result = run_discovery("https://example.com", fetcher=fetcher, max_probe_urls=2)
    attempted_urls = [e.url for e in result.attempted_url_log]
    assert "https://example.com/legal/terms" in attempted_urls


def test_discovery_rejects_short_terms_without_minimum_content() -> None:
    homepage = "<html><body><footer><a href='/terms'>Terms</a></footer></body></html>"
    short_terms = """
    <html><head><title>Terms of Service</title></head><body>
      <p>Terms of service text for legal notice and policy.</p>
      <p>User agreement and conditions apply.</p>
    </body></html>
    """
    fetcher = StubFetcher(
        {
            "https://example.com/": (200, homepage),
            "https://example.com/terms": (200, short_terms),
        }
    )
    result = run_discovery("https://example.com", fetcher=fetcher, max_probe_urls=10)
    assert not result.accepted_pages
    assert any(
        e.url.endswith("/terms") and e.outcome == "rejected_validation" and e.detail == "too_short"
        for e in result.attempted_url_log
    )


def test_discovery_uses_multilingual_footer_hints_for_candidate_guess() -> None:
    homepage = """
    <html><body>
      <footer>
        <span>Termini</span>
        <span>Privacy</span>
        <span>Impostazioni cookie</span>
      </footer>
    </body></html>
    """
    terms_page = html_valid_terms(extra="termini-footer-hint")
    fetcher = StubFetcher(
        {
            "https://example.com/": (200, homepage),
            "https://example.com/it/termini": (200, terms_page),
        }
    )
    result = run_discovery("https://example.com", fetcher=fetcher, max_probe_urls=40)
    attempted_urls = [e.url for e in result.attempted_url_log]
    assert "https://example.com/it/termini" in attempted_urls
    assert any(e.url.endswith("/it/termini") and e.outcome == "accepted" for e in result.attempted_url_log)


def test_discovery_uses_rendered_fallback_for_zero_word_legal_page() -> None:
    homepage = "<html><body><footer><a href='/legal/terms'>Terms</a></footer></body></html>"
    shell_page = "<html><head><title>Help Center</title></head><body><div id='app'></div></body></html>"
    filler = (
        "<p>These terms of service and privacy policy describe data processing, your rights, "
        "consent, cookie settings, information retention, liability, governing law, and this agreement.</p>\n"
    )
    rendered_terms = f"""
    <html><head><title>Terms of Use</title></head><body>
      <h1>Terms of Use</h1>
      <p>Welcome to the service. These terms govern access and use.</p>
      {filler * 14}
    </body></html>
    """
    fetcher = StubFetcher(
        {
            "https://example.com/": (200, homepage),
            "https://example.com/legal/terms": (200, shell_page),
        }
    )
    result = run_discovery(
        "https://example.com",
        fetcher=fetcher,
        max_probe_urls=10,
        rendered_html_getter=lambda _: rendered_terms,
    )
    assert result.accepted_pages
    terms_doc = next((p.document for p in result.accepted_pages if p.document.document_type == DocumentType.TERMS_OF_SERVICE), None)
    assert terms_doc is not None
    assert terms_doc.word_count > 0


def test_discovery_rejects_privacy_policy_below_word_floor() -> None:
    homepage = "<html><body><footer><a href='/privacy'>Privacy</a></footer></body></html>"
    fetcher = StubFetcher(
        {
            "https://example.com/": (200, homepage),
            "https://example.com/privacy": (200, HTML_PRIVACY_TOO_SHORT),
        }
    )
    result = run_discovery("https://example.com", fetcher=fetcher, max_probe_urls=15)
    assert not any(p.document.document_type == DocumentType.PRIVACY_POLICY for p in result.accepted_pages)
    assert any(e.detail == "privacy_policy_too_short" for e in result.attempted_url_log)


def test_discovery_triggers_static_probe() -> None:
    links: list[str] = []
    for i in range(20):
        links.append(f'<a href="/track/{i}">Recording {i}</a>')
        links.append(f'<a href="/creator/{i}">Creator {i}</a>')
    homepage = f"<html><body><nav>{''.join(links)}</nav></body></html>"
    fetcher = StubFetcher({"https://example.com/": (200, homepage)})
    result = run_discovery("https://example.com", fetcher=fetcher, max_probe_urls=5)
    assert any(
        (e.detail or "") == "static_probe" or (e.detail or "").startswith("static_probe:")
        for e in result.attempted_url_log
    )


def test_discovery_skips_static_probe_when_enough_found() -> None:
    homepage = """
<html><body><footer>
  <a href="/terms">Terms</a>
  <a href="/privacy">Privacy</a>
  <a href="/legal/terms">Legal Terms</a>
</footer></body></html>
"""
    fetcher = StubFetcher(
        {
            "https://example.com/": (200, homepage),
            "https://example.com/terms": (200, html_valid_terms(extra="skip-probe-a")),
            "https://example.com/privacy": (200, html_valid_terms(extra="skip-probe-b")),
            "https://example.com/legal/terms": (200, html_valid_terms(extra="skip-probe-c")),
        }
    )
    result = run_discovery("https://example.com", fetcher=fetcher, max_probe_urls=25)
    assert not any(
        (e.detail or "") == "static_probe" or (e.detail or "").startswith("static_probe:")
        for e in result.attempted_url_log
    )


def test_discovery_dns_homepage_includes_regional_variant_in_attempts() -> None:
    """Homepage transport failure (status 0) still enqueues regional host variants (probed after higher-priority rows)."""
    fetcher = StubFetcher({"https://apex.example": (0, b"", "NameResolutionError")})
    result = run_discovery("https://apex.example", fetcher=fetcher, max_probe_urls=100)
    assert any("apex.it" in e.url for e in result.attempted_url_log)


def test_discovery_http_error_log_includes_http_status_token() -> None:
    """O3: failed probes carry machine-readable HTTP class in ``detail``."""
    homepage = "<html><body><footer><a href='/gone'>Terms</a><a href='/boom'>Legal</a></footer></body></html>"
    fetcher = StubFetcher(
        {
            "https://example.com/": (200, homepage),
            "https://example.com/gone": (404, b"nope"),
            "https://example.com/boom": (500, b"err"),
        }
    )
    result = run_discovery("https://example.com", fetcher=fetcher, max_probe_urls=30)
    details = [e.detail for e in result.attempted_url_log if e.outcome == "http_error"]
    assert "http_404_not_found" in details
    assert any(d and "http_500" in d for d in details)


def test_discovery_non_root_homepage_used_for_first_fetch() -> None:
    """O2: deep input paths are used as the discovery entry URL (not only origin root)."""
    html = "<html><body><footer><a href='/terms'>Terms</a></footer></body></html>"
    fetcher = StubFetcher(
        {
            "https://example.com/app/deep": (200, html),
            "https://example.com/terms": (200, html_valid_terms(extra="deep-home")),
        }
    )
    result = run_discovery("https://example.com/app/deep", fetcher=fetcher, max_probe_urls=15)
    assert result.homepage_url == "https://example.com/app/deep"
    assert result.attempted_url_log[0].url == "https://example.com/app/deep"


def test_discovery_unibo_style_accepts_html_cookie_rejects_complianz_js() -> None:
    """V1/A1: HTML cookie policy is accepted; Complianz ``.min.js`` is not a parallel policy document."""
    home = """
<html><body><footer>
  <a href="/mod/page/view.php?id=123">Cookie e tracciamento</a>
  <a href="/wp-content/plugins/complianz-gdpr-premium/assets/js/complianz.min.js">Cookie policy</a>
  <a href="/note-legali">Note legali</a>
</footer></body></html>
"""
    cookie_text = (
        "Cookie e tracciamento. Politica cookie e tecnologie di tracciamento. "
        "Strictly necessary cookies and third-party cookies. Browser storage and opt-out of cookies."
    ) * 12
    cookie_html = f"<html><head><title>Cookie e tracciamento</title></head><body><p>{cookie_text}</p></body></html>"
    note_legali = (
        "<html><head><title>Note legali</title></head><body><p>"
        + (
            "Note legali. Informazioni legali. Policy e data processing. "
            "Governing law, liability, consent, terms e privacy policy references. "
        )
        * 30
        + "</p></body></html>"
    )
    js_body = "/* complianz */ console.log('cookies'); " * 200
    fetcher = StubFetcher(
        {
            "https://virtuale.unibo.it": (200, home),
            "https://virtuale.unibo.it/mod/page/view.php?id=123": (200, cookie_html),
            "https://virtuale.unibo.it/wp-content/plugins/complianz-gdpr-premium/assets/js/complianz.min.js": (
                200,
                js_body,
            ),
            "https://virtuale.unibo.it/note-legali": (200, note_legali),
        }
    )
    result = run_discovery("https://virtuale.unibo.it", fetcher=fetcher, max_probe_urls=25)
    types = {p.document.document_type for p in result.accepted_pages}
    assert DocumentType.COOKIE_POLICY in types
    assert DocumentType.UNKNOWN_LEGAL in types
    assert not any("complianz.min.js" in p.url for p in result.accepted_pages)


def test_discovery_rejects_script_bundle_urls() -> None:
    homepage = """
<html><body><footer>
  <a href="/static/plugin-cookies.min.js">Cookie Policy</a>
</footer></body></html>
"""
    js_body = "/* cookie policy */ console.log('cookie'); " * 200
    fetcher = StubFetcher(
        {
            "https://example.com/": (200, homepage),
            "https://example.com/static/plugin-cookies.min.js": (200, js_body),
        }
    )
    result = run_discovery("https://example.com", fetcher=fetcher, max_probe_urls=15)
    assert not any(p.url.endswith(".js") for p in result.accepted_pages)
    assert any(
        e.url.endswith(".js")
        and e.outcome == "rejected_validation"
        and e.detail == "implementation_asset"
        for e in result.attempted_url_log
    )


def test_discovery_drops_stub_terms_when_full_terms_exists() -> None:
    """Facebook-style stub ``/about/legal/terms`` is dropped when ``/legal/terms`` is much longer."""
    homepage = """
<html><body><footer>
  <a href="/legal/terms">Terms of Service</a>
  <a href="/about/legal/terms">About Terms</a>
</footer></body></html>
"""
    filler = (
        "<p>These terms of service and privacy policy describe data processing, your rights, "
        "consent, cookie settings, information retention, liability, governing law, and this agreement.</p>\n"
    )
    full_terms = f"<html><head><title>Terms of Service</title></head><body>{filler * 45}</body></html>"
    stub_body = (
        "<p>Short terms summary with privacy policy reference, cookie notice, liability, "
        "governing law, consent, data processing, and agreement language for validation.</p>\n"
    )
    stub_terms = f"<html><head><title>Terms</title></head><body>{stub_body * 14}</body></html>"
    fetcher = StubFetcher(
        {
            "https://example.com/": (200, homepage),
            "https://example.com/legal/terms": (200, full_terms),
            "https://example.com/about/legal/terms": (200, stub_terms),
        }
    )
    result = run_discovery("https://example.com", fetcher=fetcher, max_probe_urls=20)
    urls = {p.url for p in result.accepted_pages}
    assert any("/legal/terms" in u for u in urls)
    assert not any("/about/legal/terms" in u for u in urls)
    assert any(e.detail == "stub_superseded_by_fuller_document" for e in result.attempted_url_log)


def test_discovery_renders_thin_cookie_policy_page() -> None:
    homepage = "<html><body><footer><a href='/policies/cookies'>Cookie Policy</a></footer></body></html>"
    shell = "<html><head><title>Cookie Policy</title></head><body><div id='root'></div></body></html>"
    cookie_text = (
        "Cookie policy. Strictly necessary cookies, analytics cookies, and third-party cookies. "
        "Browser storage, consent, opt-out, and tracking technologies."
    )
    rendered = f"<html><head><title>Cookie Policy</title></head><body><p>{cookie_text * 20}</p></body></html>"
    fetcher = StubFetcher(
        {
            "https://example.com/": (200, homepage),
            "https://example.com/policies/cookies": (200, shell),
        }
    )
    result = run_discovery(
        "https://example.com",
        fetcher=fetcher,
        max_probe_urls=10,
        rendered_html_getter=lambda _: rendered,
    )
    cookie_pages = [p for p in result.accepted_pages if p.document.document_type == DocumentType.COOKIE_POLICY]
    assert cookie_pages
    assert cookie_pages[0].document.word_count >= 250


def test_discovery_rejects_cookie_policy_below_word_floor() -> None:
    homepage = "<html><body><footer><a href='/cookie-policy'>Cookies</a></footer></body></html>"
    cookie_line = (
        "Cookie policy. Strictly necessary cookies, analytics cookies, third-party cookies, "
        "browser storage, consent, opt-out, tracking technologies, and privacy policy references."
    )
    thin = f"<html><head><title>Cookie Policy</title></head><body><p>{cookie_line * 12}</p></body></html>"
    fetcher = StubFetcher(
        {
            "https://example.com/": (200, homepage),
            "https://example.com/cookie-policy": (200, thin),
        }
    )
    result = run_discovery("https://example.com", fetcher=fetcher, max_probe_urls=10)
    assert not any(p.document.document_type == DocumentType.COOKIE_POLICY for p in result.accepted_pages)
    assert any(e.detail == "cookie_policy_too_short" for e in result.attempted_url_log)
