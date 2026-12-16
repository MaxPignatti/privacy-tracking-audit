import pytest
from urllib.parse import urlparse

from legal.url_candidates import (
    CandidateURL,
    apex_www_mirror_probe_urls,
    extract_locale_hints,
    generate_candidates,
    info_subdomain_policy_probe_urls,
    regional_host_variant_probe_urls,
    looks_like_static_implementation_asset,
    normalize_http_url,
    normalize_origin,
    site_nickname,
    static_legal_probes,
)


def test_normalize_http_url_strips_trailing_backslashes() -> None:
    assert normalize_http_url("https://example.com/terms-of-service\\\\") == "https://example.com/terms-of-service"


def test_looks_like_static_implementation_asset_by_extension() -> None:
    assert looks_like_static_implementation_asset("https://cdn.example/vendor/complianz.min.js")
    assert not looks_like_static_implementation_asset("https://example.com/privacy-policy")


def test_normalize_origin_with_url() -> None:
    assert normalize_origin("https://Example.com/path?a=1") == "https://example.com"


def test_normalize_origin_with_domain_only() -> None:
    assert normalize_origin("example.com") == "https://example.com"


def test_normalize_origin_rejects_invalid() -> None:
    with pytest.raises(ValueError):
        normalize_origin("   ")


def test_site_nickname_cc_tld() -> None:
    assert site_nickname("https://www.amazon.it") == "amazon-it"


def test_site_nickname_generic_tld() -> None:
    assert site_nickname("https://www.netflix.com") == "netflix"


def test_generate_candidates_contains_expected_paths() -> None:
    candidates = generate_candidates("https://example.com")
    by_path = {c.path: c for c in candidates}
    assert "/terms" in by_path
    assert "/privacy-policy" in by_path
    assert "/privacy/cookie_settings" in by_path
    assert "/about/legal/terms" in by_path
    assert "/it/termini" in by_path


def test_generate_candidates_are_unique_and_absolute() -> None:
    candidates = generate_candidates("https://example.com")
    assert all(isinstance(c, CandidateURL) for c in candidates)
    urls = [c.absolute_url.rstrip("/") for c in candidates]
    assert len(urls) == len(set(urls))
    assert all(u.startswith("https://example.com") for u in urls)


def test_static_probes_no_locale() -> None:
    origin = "https://www.example.com"
    probes = static_legal_probes(origin, None)
    assert probes
    assert len(probes) == len(set(probes))
    assert all(p.startswith("https://www.example.com") for p in probes)


def test_static_probes_with_locale() -> None:
    probes = static_legal_probes("https://example.com", ["en", "en-US"])
    assert any("/en/terms" in p for p in probes)
    assert any("en-US" in p and "privacy" in p for p in probes)
    assert any(p.rstrip("/").endswith("/terms") for p in probes if "/en/" not in p and "/en-US/" not in p)

    it_probes = static_legal_probes("https://example.com", ["it"])
    assert any("/it/legal/" in p.replace("//", "/") or "/it/legal" in p for p in it_probes)
    assert any("/it/privacy-policy" in p for p in it_probes)


def test_extract_locale_hints_majority_vote() -> None:
    urls = [
        "https://example.com/en/catalog/a",
        "https://example.com/en/catalog/b",
        "https://example.com/en/catalog/c",
        "https://example.com/de/other",
        "https://example.com/it/once",
    ]
    hints = extract_locale_hints(urls)
    assert "en" in hints
    assert "de" not in hints
    assert "it" not in hints


def test_info_subdomain_policy_probe_urls_strips_www() -> None:
    urls = info_subdomain_policy_probe_urls("https://www.subito.it")
    assert "https://info.subito.it/policies/privacy" in urls
    assert "https://info.subito.it/policies/privacy.htm" in urls
    assert "https://info.subito.it/policies/terms" in urls
    assert "https://info.subito.it/policies/terms.htm" in urls
    assert "https://info.subito.it/policies/cookies" in urls
    assert "https://info.subito.it/policies/cookies.htm" in urls


def test_info_subdomain_policy_probe_urls_without_www() -> None:
    urls = info_subdomain_policy_probe_urls("https://subito.it")
    assert any(u.startswith("https://info.subito.it/") for u in urls)


def test_info_subdomain_policy_probe_urls_empty_for_info_host() -> None:
    assert info_subdomain_policy_probe_urls("https://info.subito.it") == ()


def test_apex_www_mirror_probe_urls_adds_www_sibling() -> None:
    urls = apex_www_mirror_probe_urls("https://pexels.com")
    assert any(u.startswith("https://www.pexels.com/") for u in urls)
    assert any("/terms" in u for u in urls)


def test_apex_www_mirror_probe_urls_strips_www_for_bare_host() -> None:
    urls = apex_www_mirror_probe_urls("https://www.downdetector.com")
    assert any(u.startswith("https://downdetector.com/") for u in urls)


def test_regional_host_variant_probe_urls_common_tlds() -> None:
    urls = regional_host_variant_probe_urls("https://downdetector.com")
    assert any("downdetector.it" in u for u in urls)
    assert any("downdetector.co.uk" in u for u in urls)
    assert any("/en/" in u for u in urls)
    assert all(u.startswith("https://") for u in urls)


def test_regional_host_variant_skips_same_host() -> None:
    urls = regional_host_variant_probe_urls("https://downdetector.it")
    assert urls
    assert not any((urlparse(u).hostname or "") == "downdetector.it" for u in urls)
