from __future__ import annotations

from typing import Any

from backend.tracking_audit.models import (
    CookieLifetime,
    CookieRecord,
    PartyType,
    ScanPhase,
)
from backend.tracking_audit.utils import (
    hostname_from_url,
    normalize_hostname,
    same_registrable_domain,
)


class CookieCollector:
    async def collect(
        self,
        context: Any,
        target_url: str,
        *,
        phase: ScanPhase = ScanPhase.INITIAL_VISIT,
    ) -> list[CookieRecord]:
        raw_cookies = await context.cookies()
        return self.collect_records(raw_cookies, target_url, phase=phase)

    def collect_records(
        self,
        raw_cookies: list[dict[str, Any]],
        target_url: str,
        *,
        phase: ScanPhase = ScanPhase.INITIAL_VISIT,
    ) -> list[CookieRecord]:
        target_host = hostname_from_url(target_url)
        records: list[CookieRecord] = []

        for cookie in raw_cookies:
            domain = normalize_hostname(str(cookie.get("domain", "")).lstrip("."))
            expires = _normalize_expires(cookie.get("expires"))
            lifetime = (
                CookieLifetime.SESSION
                if expires is None or expires <= 0
                else CookieLifetime.PERSISTENT
            )
            party = (
                PartyType.FIRST_PARTY
                if same_registrable_domain(domain, target_host)
                else PartyType.THIRD_PARTY
            )

            records.append(
                CookieRecord(
                    name=str(cookie.get("name", "")),
                    domain=domain,
                    secure=bool(cookie.get("secure", False)),
                    same_site=cookie.get("sameSite") or cookie.get("same_site"),
                    party=party,
                    lifetime=lifetime,
                    phase=phase,
                )
            )

        return records


def _normalize_expires(value: Any) -> float | None:
    if value is None:
        return None
    try:
        expires = float(value)
    except (TypeError, ValueError):
        return None
    return expires
