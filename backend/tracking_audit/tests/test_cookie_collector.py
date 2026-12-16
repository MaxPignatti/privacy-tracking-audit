from __future__ import annotations

from backend.tracking_audit.collectors.cookies import CookieCollector
from backend.tracking_audit.models import CookieLifetime, PartyType


def test_cookie_collector_classifies_party_and_lifetime() -> None:
    collector = CookieCollector()
    records = collector.collect_records(
        [
            {
                "name": "sid",
                "value": "abc",
                "domain": ".example.com",
                "path": "/",
                "expires": -1,
                "secure": True,
                "httpOnly": True,
                "sameSite": "Lax",
            },
            {
                "name": "adid",
                "value": "123",
                "domain": ".doubleclick.net",
                "path": "/",
                "expires": 1_899_345_600,
                "secure": False,
                "httpOnly": False,
                "sameSite": "None",
            },
        ],
        "https://www.example.com/path",
    )

    first_party_cookie = records[0]
    third_party_cookie = records[1]

    assert first_party_cookie.party == PartyType.FIRST_PARTY
    assert first_party_cookie.lifetime == CookieLifetime.SESSION
    assert first_party_cookie.secure is True
    assert first_party_cookie.same_site == "Lax"

    assert third_party_cookie.party == PartyType.THIRD_PARTY
    assert third_party_cookie.lifetime == CookieLifetime.PERSISTENT
    assert third_party_cookie.domain == "doubleclick.net"
