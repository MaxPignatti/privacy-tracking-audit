"""Tests for robots.txt + sitemap.xml fallback discovery."""

from legal.fallback_sources import (
    discover_fallback_urls,
    looks_legal_url,
    parse_robots_sitemaps,
    parse_sitemap_urls,
)
from legal.http_fetcher import StubFetcher


def test_parse_robots_sitemaps_absolute_and_relative() -> None:
    body = """
User-agent: *
Disallow: /admin

# Comment line
Sitemap: https://example.com/sitemap.xml
sitemap: /sitemap_index.xml
"""
    out = parse_robots_sitemaps(body, "https://example.com/")
    assert "https://example.com/sitemap.xml" in out
    assert "https://example.com/sitemap_index.xml" in out


def test_parse_sitemap_urls_extracts_locs() -> None:
    xml = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://example.com/about</loc></url>
  <url><loc>https://example.com/legal/terms</loc></url>
  <url><loc>https://example.com/privacy-policy</loc></url>
</urlset>
"""
    pages, sub = parse_sitemap_urls(xml)
    assert sub == []
    assert "https://example.com/legal/terms" in pages
    assert "https://example.com/privacy-policy" in pages


def test_parse_sitemap_index_returns_sub_sitemaps() -> None:
    xml = """<?xml version="1.0" encoding="UTF-8"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <sitemap><loc>https://example.com/sitemap-1.xml</loc></sitemap>
  <sitemap><loc>https://example.com/sitemap-2.xml</loc></sitemap>
</sitemapindex>
"""
    pages, sub = parse_sitemap_urls(xml)
    assert pages == []
    assert sub == ["https://example.com/sitemap-1.xml", "https://example.com/sitemap-2.xml"]


def test_parse_sitemap_handles_malformed_xml() -> None:
    pages, sub = parse_sitemap_urls("<not really xml")
    assert pages == []
    assert sub == []


def test_looks_legal_url_keyword_match() -> None:
    assert looks_legal_url("https://example.com/legal/terms")
    assert looks_legal_url("https://example.com/privacy-policy")
    assert looks_legal_url("https://example.com/it/termini")
    assert not looks_legal_url("https://example.com/about")
    assert not looks_legal_url("https://example.com/blog/post-1")


def test_discover_fallback_urls_uses_robots_and_filters_legal() -> None:
    robots_body = "Sitemap: https://example.com/sitemap.xml\n"
    sitemap_body = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://example.com/about</loc></url>
  <url><loc>https://example.com/blog/intro</loc></url>
  <url><loc>https://example.com/legal/terms-of-service</loc></url>
  <url><loc>https://example.com/privacy</loc></url>
</urlset>
"""
    fetcher = StubFetcher(
        {
            "https://example.com/robots.txt": (200, robots_body),
            "https://example.com/sitemap.xml": (200, sitemap_body),
        }
    )
    out = discover_fallback_urls("https://example.com", fetcher=fetcher)
    urls = {f.url for f in out}
    assert "https://example.com/legal/terms-of-service" in urls
    assert "https://example.com/privacy" in urls
    assert "https://example.com/about" not in urls
    assert all(f.score > 0 for f in out)


def test_discover_fallback_urls_respects_max_urls_budget() -> None:
    locs = "\n".join(
        f"<url><loc>https://example.com/legal/terms-{i}</loc></url>" for i in range(20)
    )
    sitemap_body = f"""<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
{locs}
</urlset>
"""
    fetcher = StubFetcher(
        {
            "https://example.com/sitemap.xml": (200, sitemap_body),
        }
    )
    out = discover_fallback_urls("https://example.com", fetcher=fetcher, max_urls=5)
    assert len(out) == 5


def test_discover_fallback_urls_respects_sitemap_budget() -> None:
    index_body = """<?xml version="1.0" encoding="UTF-8"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <sitemap><loc>https://example.com/sm-1.xml</loc></sitemap>
  <sitemap><loc>https://example.com/sm-2.xml</loc></sitemap>
  <sitemap><loc>https://example.com/sm-3.xml</loc></sitemap>
  <sitemap><loc>https://example.com/sm-4.xml</loc></sitemap>
</sitemapindex>
"""
    leaf_body = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://example.com/legal/terms</loc></url>
</urlset>
"""
    fetcher = StubFetcher(
        {
            "https://example.com/sitemap.xml": (200, index_body),
            "https://example.com/sm-1.xml": (200, leaf_body),
            "https://example.com/sm-2.xml": (200, leaf_body),
            "https://example.com/sm-3.xml": (200, leaf_body),
            "https://example.com/sm-4.xml": (200, leaf_body),
        }
    )
    out = discover_fallback_urls(
        "https://example.com",
        fetcher=fetcher,
        max_sitemaps=2,
        max_urls=40,
    )
    # Only the index + one leaf should be fetched (max_sitemaps=2).
    assert len(out) <= 1


def test_discover_fallback_urls_skips_off_origin() -> None:
    sitemap_body = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://other.com/legal/terms</loc></url>
  <url><loc>https://example.com/legal/terms</loc></url>
</urlset>
"""
    fetcher = StubFetcher(
        {"https://example.com/sitemap.xml": (200, sitemap_body)}
    )
    out = discover_fallback_urls("https://example.com", fetcher=fetcher)
    urls = {f.url for f in out}
    assert "https://example.com/legal/terms" in urls
    assert "https://other.com/legal/terms" not in urls
