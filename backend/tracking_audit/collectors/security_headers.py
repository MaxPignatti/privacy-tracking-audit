from __future__ import annotations

from backend.tracking_audit.collectors.network import NetworkMonitor
from backend.tracking_audit.models import SecurityHeadersReport


class SecurityHeadersCollector:
    def collect(self, network: NetworkMonitor) -> SecurityHeadersReport:
        headers = network.main_document_headers
        return SecurityHeadersReport(
            status=network.main_document_status,
            content_security_policy=_header(headers, "content-security-policy"),
            referrer_policy=_header(headers, "referrer-policy"),
        )


def _header(headers: dict[str, str], name: str) -> str | None:
    return headers.get(name.lower())
