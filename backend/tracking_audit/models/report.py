from __future__ import annotations

import json
from dataclasses import dataclass, field, fields, is_dataclass
from enum import Enum
from typing import Any


SERIALIZE = "serialize"


class ScanPhase(str, Enum):
    INITIAL_VISIT = "initial_visit"
    PRE_CONSENT = "pre_consent"
    POST_ACCEPT = "post_accept"
    POST_REJECT = "post_reject"


class PartyType(str, Enum):
    FIRST_PARTY = "first_party"
    THIRD_PARTY = "third_party"


class CookieLifetime(str, Enum):
    SESSION = "session"
    PERSISTENT = "persistent"


class TrackerCategory(str, Enum):
    ANALYTICS = "analytics"
    ADVERTISING = "advertising"
    SOCIAL = "social"
    SESSION_REPLAY = "session_replay"
    CDN = "cdn"
    TAG_MANAGER = "tag_manager"
    TRACKING = "tracking"
    FRAUD_DETECTION = "fraud_detection"


@dataclass
class ScanConfig:
    headless: bool = True
    timeout_ms: int = 30_000
    wait_after_load_ms: int = 1_500
    viewport: dict[str, int] = field(
        default_factory=lambda: {"width": 1365, "height": 768}
    )
    user_agent: str | None = None
    max_value_length: int = 2_048
    scan_phases: bool = True
    capture_script_bodies: bool = True
    max_script_bytes: int = 512_000
    detect_pii: bool = True
    include_security_headers: bool = True
    chromium_args: list[str] | None = None


@dataclass
class ErrorRecord:
    stage: str
    message: str
    timestamp: str


@dataclass
class CookieRecord:
    name: str
    domain: str
    secure: bool
    same_site: str | None
    party: PartyType
    lifetime: CookieLifetime
    phase: ScanPhase = ScanPhase.INITIAL_VISIT


@dataclass
class NetworkRequestRecord:
    url: str = field(default="", metadata={SERIALIZE: False})
    domain: str = ""
    query_params: dict[str, list[str]] = field(
        default_factory=dict,
        metadata={SERIALIZE: False},
    )
    request_headers: dict[str, str] = field(
        default_factory=dict,
        metadata={SERIALIZE: False},
    )
    resource_type: str | None = field(default=None, metadata={SERIALIZE: False})
    party: PartyType = PartyType.THIRD_PARTY
    post_data: str | None = field(default=None, metadata={SERIALIZE: False})
    phase: ScanPhase = ScanPhase.INITIAL_VISIT


@dataclass
class StorageReport:
    local_storage_count: int = 0
    session_storage_count: int = 0
    indexed_db_database_count: int = 0
    cache_storage_count: int = 0
    mutation_count: int = 0


@dataclass
class FingerprintEventRecord:
    api: str
    count: int = 1
    phase: ScanPhase = ScanPhase.INITIAL_VISIT


@dataclass
class TrackerClassification:
    domain: str
    category: TrackerCategory | None = None
    name: str | None = field(default=None, metadata={SERIALIZE: False})
    matched_rule: str | None = field(default=None, metadata={SERIALIZE: False})
    is_known_tracker: bool = False


@dataclass
class ConsentInteraction:
    success: bool
    status: str = "success"
    provider: str | None = field(default=None, metadata={SERIALIZE: False})
    action: str | None = field(default=None, metadata={SERIALIZE: False})
    selector: str | None = field(default=None, metadata={SERIALIZE: False})
    button_text: str | None = field(default=None, metadata={SERIALIZE: False})
    timestamp: str | None = field(default=None, metadata={SERIALIZE: False})
    error: str | None = field(default=None, metadata={SERIALIZE: False})
    phase: ScanPhase = field(
        default=ScanPhase.INITIAL_VISIT,
        metadata={SERIALIZE: False},
    )


@dataclass
class ScriptAnalysisRecord:
    url: str | None = field(default=None, metadata={SERIALIZE: False})
    has_eval: bool = False
    has_function_constructor: bool = False
    has_document_write: bool = False
    phase: ScanPhase = ScanPhase.INITIAL_VISIT


@dataclass
class BackgroundTrackingEvent:
    kind: str
    count: int = 1
    party: PartyType | None = None
    phase: ScanPhase = ScanPhase.INITIAL_VISIT


@dataclass
class PermissionEvent:
    permission_type: str
    count: int = 1
    phase: ScanPhase = ScanPhase.INITIAL_VISIT


@dataclass
class PiiFinding:
    pattern_type: str
    source: str
    field: str | None
    sample_sha256: str
    phase: ScanPhase = ScanPhase.INITIAL_VISIT


@dataclass
class SecurityHeadersReport:
    status: int | None = None
    content_security_policy: str | None = None
    referrer_policy: str | None = None


@dataclass
class SessionReplayDetection:
    technology: str
    evidence_type: str | None = field(default=None, metadata={SERIALIZE: False})
    value: str | None = field(default=None, metadata={SERIALIZE: False})
    phase: ScanPhase = ScanPhase.INITIAL_VISIT


@dataclass
class PhaseReport:
    phase: ScanPhase
    consent_interaction: ConsentInteraction | None = None


@dataclass
class PhaseDiff:
    compare_phase: ScanPhase
    added_cookie_names: list[str] = field(default_factory=list)
    added_cookie_domains: list[str] = field(default_factory=list)
    added_tracker_domains: list[str] = field(default_factory=list)


@dataclass
class ScanReport:
    schema_version: str
    target_url: str
    final_url: str | None
    started_at: str
    finished_at: str
    duration_ms: int
    phase: ScanPhase
    network_requests: list[NetworkRequestRecord] = field(default_factory=list)
    cookies: list[CookieRecord] = field(default_factory=list)
    storage: StorageReport = field(default_factory=StorageReport)
    tracker_classifications: list[TrackerClassification] = field(default_factory=list)
    fingerprint_events: list[FingerprintEventRecord] = field(default_factory=list)
    phases: list[PhaseReport] = field(default_factory=list)
    phase_diffs: list[PhaseDiff] = field(default_factory=list)
    script_analysis: list[ScriptAnalysisRecord] = field(default_factory=list)
    background_tracking: list[BackgroundTrackingEvent] = field(default_factory=list)
    permission_events: list[PermissionEvent] = field(default_factory=list)
    pii_findings: list[PiiFinding] = field(default_factory=list)
    security_headers: SecurityHeadersReport = field(default_factory=SecurityHeadersReport)
    session_replay: list[SessionReplayDetection] = field(default_factory=list)
    errors: list[ErrorRecord] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return _to_plain(self)

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)


def _to_plain(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if is_dataclass(value):
        out: dict[str, Any] = {}
        for item in fields(value):
            if item.metadata.get(SERIALIZE) is False:
                continue
            plain = _to_plain(getattr(value, item.name))
            if plain is None or plain == {} or plain == []:
                continue
            out[item.name] = plain
        return out
    if isinstance(value, dict):
        return {
            str(key): plain
            for key, item in value.items()
            if (plain := _to_plain(item)) is not None and plain != {} and plain != []
        }
    if isinstance(value, (list, tuple)):
        return [
            plain
            for item in value
            if (plain := _to_plain(item)) is not None and plain != {} and plain != []
        ]
    return value
