from __future__ import annotations

from backend.tracking_audit.models import (
    NetworkRequestRecord,
    ScanPhase,
    ScriptAnalysisRecord,
    SessionReplayDetection,
)
from backend.tracking_audit.utils import normalize_hostname


SESSION_REPLAY_DOMAINS: dict[str, str] = {
    "hotjar.com": "Hotjar",
    "hotjar.io": "Hotjar",
    "fullstory.com": "FullStory",
    "clarity.ms": "Microsoft Clarity",
    "smartlook.com": "Smartlook",
    "logrocket.com": "LogRocket",
}


class SessionReplayDetector:
    def detect(
        self,
        *,
        network_requests: list[NetworkRequestRecord],
        scripts: list[ScriptAnalysisRecord],
        phase: ScanPhase,
    ) -> list[SessionReplayDetection]:
        records: list[SessionReplayDetection] = []
        for request in network_requests:
            technology = _technology_for_domain(request.domain)
            if technology:
                records.append(
                    SessionReplayDetection(
                        technology=technology,
                        evidence_type="network_domain",
                        value=request.domain,
                        phase=phase,
                    )
                )
            elif any(token in request.url.lower() for token in ("hotjar", "fullstory", "clarity", "smartlook", "logrocket")):
                records.append(
                    SessionReplayDetection(
                        technology=_technology_for_url(request.url),
                        evidence_type="network_pattern",
                        value=request.url,
                        phase=phase,
                    )
                )

        for script in scripts:
            if script.url:
                technology = _technology_for_url(script.url)
                if technology != "Unknown":
                    records.append(
                        SessionReplayDetection(
                            technology=technology,
                            evidence_type="script_url",
                            value=script.url,
                            phase=phase,
                        )
                    )

        return _dedupe(records)


def _technology_for_domain(domain: str) -> str | None:
    normalized = normalize_hostname(domain)
    for suffix, name in SESSION_REPLAY_DOMAINS.items():
        if normalized == suffix or normalized.endswith(f".{suffix}"):
            return name
    return None


def _technology_for_url(url: str) -> str:
    lower = url.lower()
    if "hotjar" in lower:
        return "Hotjar"
    if "fullstory" in lower:
        return "FullStory"
    if "clarity" in lower:
        return "Microsoft Clarity"
    if "smartlook" in lower:
        return "Smartlook"
    if "logrocket" in lower:
        return "LogRocket"
    return "Unknown"


def _dedupe(records: list[SessionReplayDetection]) -> list[SessionReplayDetection]:
    seen: set[tuple[str, str, str, ScanPhase]] = set()
    unique: list[SessionReplayDetection] = []
    for record in records:
        key = (record.technology, record.evidence_type, record.value, record.phase)
        if key in seen:
            continue
        seen.add(key)
        unique.append(record)
    return unique
