from legal.http_fetcher import StubFetcher


def test_requests_fetcher_user_agent_round_trip() -> None:
    from legal.http_fetcher import BROWSER_LIKE_USER_AGENT, RequestsFetcher, requests_fetcher_like

    base = RequestsFetcher(user_agent="LegalFetcher/1.0")
    assert base.user_agent == "LegalFetcher/1.0"
    alt = requests_fetcher_like(base, user_agent=BROWSER_LIKE_USER_AGENT)
    assert alt.user_agent == BROWSER_LIKE_USER_AGENT
    assert alt.timeout_seconds == base.timeout_seconds


def test_stub_fetcher_success() -> None:
    fetcher = StubFetcher({"https://example.com/terms": (200, "<html>ok</html>")})
    resp = fetcher.get("https://example.com/terms")
    assert resp.status_code == 200
    assert resp.content == b"<html>ok</html>"
    assert resp.error is None


def test_stub_fetcher_normalizes_trailing_backslashes() -> None:
    fetcher = StubFetcher({"https://example.com/terms": (200, "ok")})
    resp = fetcher.get("https://example.com/terms\\\\")
    assert resp.status_code == 200
    assert resp.content == b"ok"


def test_stub_fetcher_missing_url() -> None:
    fetcher = StubFetcher({})
    resp = fetcher.get("https://example.com/missing")
    assert resp.status_code == 404
    assert resp.error == "stub_not_found"


def test_stub_fetcher_normalizes_lookup() -> None:
    fetcher = StubFetcher({"https://example.com/terms/": (200, "ok")})
    resp = fetcher.get("https://example.com/terms")
    assert resp.status_code == 200
    assert resp.content == b"ok"
