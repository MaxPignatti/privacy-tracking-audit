from legal.link_discovery import discover_links


def test_discover_links_prefers_footer_legal_link() -> None:
    html = """
    <html>
      <body>
        <header>
          <a href="/pricing">Pricing</a>
        </header>
        <main>
          <a href="/about">About</a>
        </main>
        <footer id="site-footer">
          <a href="/terms">Terms of Service</a>
          <a href="/privacy-policy">Privacy Policy</a>
        </footer>
      </body>
    </html>
    """
    links = discover_links(html, "https://example.com")
    assert links
    assert links[0].url in ("https://example.com/terms", "https://example.com/privacy-policy")
    assert links[0].region == "footer"


def test_discover_links_keeps_footer_legal_external_links() -> None:
    html = """
    <html>
      <body>
        <footer>
          <a href="https://example.com/terms">Terms</a>
          <a href="https://policies.external.site/privacy-policy">Privacy Policy</a>
          <a href="https://random.site/about">About us</a>
        </footer>
      </body>
    </html>
    """
    links = discover_links(html, "https://example.com")
    urls = [x.url for x in links]
    assert "https://example.com/terms" in urls
    assert "https://policies.external.site/privacy-policy" in urls
    assert "https://random.site/about" not in urls


def test_discover_links_keeps_sibling_subdomain_legal_links() -> None:
    html = """
    <html>
      <body>
        <footer>
          <a href="https://help.instagram.com/581066165581870/">Terms</a>
        </footer>
      </body>
    </html>
    """
    links = discover_links(html, "https://www.instagram.com")
    urls = [x.url for x in links]
    assert "https://help.instagram.com/581066165581870/" in urls


def test_discover_links_normalizes_relative_links() -> None:
    html = """
    <html>
      <body>
        <footer>
          <a href="/legal/terms">Legal Terms</a>
          <a href="privacy">Privacy</a>
        </footer>
      </body>
    </html>
    """
    links = discover_links(html, "https://example.com/base/")
    urls = {x.url for x in links}
    assert "https://example.com/legal/terms" in urls
    assert "https://example.com/base/privacy" in urls


def test_discover_links_extracts_embedded_legal_urls_when_no_anchors() -> None:
    html = """
    <html><body>
      <script>
        window.__data = {"footer":"\\/legal\\/terms\\/", "privacy":"https://example.com/privacy-policy"};
      </script>
    </body></html>
    """
    links = discover_links(html, "https://example.com")
    urls = {x.url for x in links}
    assert "https://example.com/legal/terms" in urls
    assert "https://example.com/privacy-policy" in urls


def test_discover_links_normalizes_trailing_backslash_in_href() -> None:
    """G3: broken escapes in ``href`` must not produce unusable URLs with trailing ``\\``."""
    html = '<html><body><footer><a href="/terms-of-service\\">Terms</a></footer></body></html>'
    links = discover_links(html, "https://cursor.com/")
    urls = {x.url for x in links}
    assert "https://cursor.com/terms-of-service" in urls
