from backend.tracking_audit.models import (
    ScanConfig,
    ScanReport,
)


async def scan_url(url: str, config: ScanConfig | None = None) -> ScanReport:
    from backend.tracking_audit.scanner import scan_url as _scan_url

    return await _scan_url(url, config)


def scan_url_sync(url: str, config: ScanConfig | None = None) -> ScanReport:
    from backend.tracking_audit.scanner import scan_url_sync as _scan_url_sync

    return _scan_url_sync(url, config)

__all__ = ["ScanConfig", "ScanReport", "scan_url", "scan_url_sync"]
