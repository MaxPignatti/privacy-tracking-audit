from __future__ import annotations

import re
from collections import Counter
from dataclasses import fields, is_dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, TYPE_CHECKING

from backend.tracking_score.models import PrivacyScoreReport, ScoreBand, ScoreComponent, ScoreFinding

if TYPE_CHECKING:
    from backend.tracking_audit.models import ScanReport


SCHEMA_VERSION = "tracking_score.v2"
SUPPORTED_SOURCE_SCHEMA = "tracking_audit.v4"

COMPONENT_WEIGHTS: dict[str, tuple[str, float]] = {
    "consent_phase_behavior": ("Consent & phase behavior", 25.0),
    "tracker_exposure": ("Third-party/tracker exposure", 20.0),
    "identifiability": ("Identifiability & data leakage", 20.0),
    "storage_cookies": ("Storage/cookie practices", 15.0),
    "security_safeguards": ("Security/privacy safeguards", 10.0),
    "background_scripts": ("Background/script behavior", 10.0),
}

SENSITIVE_REQUEST_HEADERS = {
    "authorization",
    "cookie",
    "x-auth-token",
    "x-csrf-token",
    "x-csrftoken",
    "x-session-id",
    "x-user-id",
    "x-customer-id",
    "x-client-id",
    "x-account-id",
}
NOISY_REQUEST_HEADERS = {
    "user-agent",
    "sec-ch-ua",
    "sec-ch-ua-full-version",
    "sec-ch-ua-full-version-list",
    "sec-ch-ua-platform",
    "sec-ch-ua-platform-version",
}
HIGH_SIGNAL_FINGERPRINT_APIS = {
    "canvas.todataurl",
    "canvas.getimagedata",
    "webgl.getparameter",
    "webgl2.getparameter",
}
MEDIUM_SIGNAL_FINGERPRINT_APIS = {
    "audio.audiocontext",
    "audio.webkitaudiocontext",
    "audio.offlineaudiocontext",
    "audio.webkitofflineaudiocontext",
    "webrtc.rtcpeerconnection",
    "webrtc.webkitrtcpeerconnection",
    "hardware.hardwareconcurrency",
    "hardware.devicememory",
}
BLOCKED_STATUS_CODES = {202, 401, 403, 429, 503}
CMP_DOMAIN_SUFFIXES = {
    "cookielaw.org",
    "cookiebot.com",
    "cookiebot.eu",
    "onetrust.com",
    "onetrust.io",
    "consensu.org",
    "didomi.io",
    "trustarc.com",
    "usercentrics.eu",
}
CMP_COOKIE_HINTS = (
    "optanon",
    "euconsent",
    "cookiebot",
    "cookieconsent",
    "cookieyes",
    "didomi",
    "cmplz",
    "usercentrics",
)
CHALLENGE_DOMAIN_SUFFIXES = {
    "captcha-delivery.com",
    "hcaptcha.com",
    "recaptcha.net",
    "recaptcha.com",
    "arkoselabs.com",
    "datadome.co",
}
CHALLENGE_URL_HINTS = {
    "js_challenge",
    "cf_chl",
    "captcha",
    "datadome",
    "arkose",
}
CHALLENGE_COOKIE_HINTS = (
    "datadome",
    "aws-waf",
    "captcha",
    "cf_clearance",
)
TELEMETRY_DOMAIN_HINTS = {
    "analytic",
    "analytics",
    "beacon",
    "collect",
    "collector",
    "event",
    "events",
    "measure",
    "metric",
    "metrics",
    "pixel",
    "rover",
    "sampler",
    "sink",
    "stat",
    "stats",
    "telemetry",
    "track",
    "tracking",
}
INFRASTRUCTURE_DOMAIN_HINTS = {
    "asset",
    "assets",
    "cdn",
    "css",
    "font",
    "fonts",
    "image",
    "images",
    "img",
    "media",
    "static",
    "www",
}


class _ComponentBuilder:
    def __init__(self, component_id: str) -> None:
        label, max_penalty = COMPONENT_WEIGHTS[component_id]
        self.id = component_id
        self.label = label
        self.max_penalty = max_penalty
        self.penalty = 0.0
        self.findings: list[ScoreFinding] = []

    def add(
        self,
        *,
        finding_id: str,
        amount: float,
        severity: str,
        label: str,
    ) -> None:
        if amount <= 0:
            return
        applied = min(amount, self.max_penalty - self.penalty)
        if applied <= 0:
            return
        self.penalty += applied
        self.findings.append(
            ScoreFinding(
                id=finding_id,
                component=self.id,
                severity=severity,
                penalty=_round(applied),
                label=label,
            )
        )

    def component(self) -> ScoreComponent:
        penalty = _round(self.penalty)
        return ScoreComponent(
            id=self.id,
            label=self.label,
            max_penalty=_round(self.max_penalty),
            penalty=penalty,
        )


def score_tracking_report(report: "ScanReport | dict[str, Any]") -> PrivacyScoreReport:
    payload = _payload_from_report(report)
    _validate_source_schema(payload)
    known_tracker_records = _known_tracker_records(payload)
    known_tracker_domains = {item["domain"] for item in known_tracker_records}

    builders = [
        _score_consent_phase_behavior(payload, known_tracker_domains),
        _score_tracker_exposure(payload, known_tracker_records),
        _score_identifiability(payload),
        _score_storage_cookies(payload, known_tracker_domains),
        _score_security_safeguards(payload),
        _score_background_scripts(payload),
    ]
    components = [builder.component() for builder in builders]
    findings = [finding for builder in builders for finding in builder.findings]
    total_penalty = sum(component.penalty for component in components)
    raw_privacy_score = max(0, min(100, int(round(100.0 - total_penalty))))
    confidence = _confidence(payload)
    privacy_score = _apply_reliability_caps(raw_privacy_score, payload, confidence)

    return PrivacyScoreReport(
        schema_version=SCHEMA_VERSION,
        source_schema_version=_string_or_none(payload.get("schema_version")),
        target_url=_string_or_none(payload.get("target_url")),
        final_url=_string_or_none(payload.get("final_url")),
        generated_at=_utc_now_iso(),
        privacy_score=privacy_score,
        band=_band_for_score(privacy_score),
        confidence=confidence,
        components=components,
        findings=findings,
    )


def _score_consent_phase_behavior(
    payload: dict[str, Any],
    known_tracker_domains: set[str],
) -> _ComponentBuilder:
    builder = _ComponentBuilder("consent_phase_behavior")

    pre_consent_trackers = sorted(
        _domains_for_phase(_records(payload, "network_requests"), "pre_consent")
        & known_tracker_domains
    )
    if pre_consent_trackers:
        builder.add(
            finding_id="consent_pre_consent_known_trackers",
            amount=min(8.0, 2.0 * len(pre_consent_trackers)),
            severity="high" if len(pre_consent_trackers) >= 3 else "medium",
            label="Known trackers loaded before consent",
            )

    cmp_gap_phases = _cmp_present_but_not_interacted(payload)
    if cmp_gap_phases:
        builder.add(
            finding_id="consent_cmp_present_not_interacted",
            amount=min(6.0, 3.0 * len(cmp_gap_phases)),
            severity="high" if len(cmp_gap_phases) >= 2 else "medium",
            label="Consent platform detected but accept/reject actions were not exercised",
        )

    reject_diff = _phase_diff(payload, "post_reject")
    if _phase_interaction_success_or_unknown(payload, "post_reject"):
        added_tracker_domains = sorted(_string_list(reject_diff, "added_tracker_domains"))
        if added_tracker_domains:
            builder.add(
                finding_id="consent_reject_added_trackers",
                amount=min(8.0, 4.0 * len(added_tracker_domains)),
                severity="high",
                label="New trackers appeared after reject action",
            )

        risky_names, risky_domains = _risky_reject_cookie_additions(
            payload,
            sorted(_string_list(reject_diff, "added_cookie_names")),
            sorted(_string_list(reject_diff, "added_cookie_domains")),
            known_tracker_domains,
        )
        if risky_names or risky_domains:
            builder.add(
                finding_id="consent_reject_added_cookies",
                amount=min(5.0, 1.5 * max(len(risky_names), len(risky_domains))),
                severity="medium",
                label="New non-consent cookies appeared after reject action",
            )

    return builder


def _score_tracker_exposure(
    payload: dict[str, Any],
    known_tracker_records: list[dict[str, Any]],
) -> _ComponentBuilder:
    builder = _ComponentBuilder("tracker_exposure")

    if known_tracker_records:
        known_tracker_domains = sorted({item["domain"] for item in known_tracker_records})
        builder.add(
            finding_id="trackers_known_domains",
            amount=min(10.0, 2.0 * len(known_tracker_domains)),
            severity="high" if len(known_tracker_domains) >= 5 else "medium",
            label="Known tracker domains observed",
        )

        category_counts = Counter(
            _lower(item.get("category"))
            for item in known_tracker_records
            if _lower(item.get("category"))
        )
        category_penalty = 0.0
        for category, count in category_counts.items():
            if category in {"advertising", "social", "session_replay", "tracking"}:
                category_penalty += 1.5 * count
            elif category == "fraud_detection":
                category_penalty += 0.75 * count
        if category_penalty:
            builder.add(
                finding_id="trackers_sensitive_categories",
                amount=min(5.0, category_penalty),
                severity="medium",
                label="Sensitive tracker categories observed",
            )

    heuristic_telemetry = _heuristic_telemetry_domains(
        payload,
        {item["domain"] for item in known_tracker_records},
    )
    if heuristic_telemetry:
        heuristic_penalty = 0.0
        for item in heuristic_telemetry:
            heuristic_penalty += 1.0 if item["party"] == "third_party" else 0.5
        builder.add(
            finding_id="trackers_heuristic_telemetry_domains",
            amount=min(4.0, heuristic_penalty),
            severity="medium" if heuristic_penalty >= 2.0 else "low",
            label="Telemetry-like collection endpoints observed",
        )

    return builder


def _score_identifiability(payload: dict[str, Any]) -> _ComponentBuilder:
    builder = _ComponentBuilder("identifiability")
    pii_findings = _trusted_pii_findings(_records(payload, "pii_findings"))
    if pii_findings:
        raw = sum(_pii_finding_weight(item) for item in pii_findings)
        builder.add(
            finding_id="identifiability_pii_patterns",
            amount=min(10.0, raw),
            severity="high" if raw >= 6.0 else "medium",
            label="Potential personal-data patterns in network data",
        )

    fingerprint_events = _records(payload, "fingerprint_events")
    fingerprint_apis = {
        _string_or_none(item.get("api"))
        for item in fingerprint_events
        if item.get("api")
    }
    fingerprint_apis.discard(None)
    if fingerprint_apis:
        tier_counts = Counter(_fingerprint_tier(api) for api in fingerprint_apis)
        raw = 1.5 * tier_counts["high"] + 0.5 * tier_counts["medium"]
        if raw:
            builder.add(
                finding_id="identifiability_fingerprinting_apis",
                amount=min(6.0 if tier_counts["high"] else 2.0, raw),
                severity="high" if tier_counts["high"] else "medium",
                label="Fingerprinting-related browser APIs used",
            )

    technologies = sorted(
        {
            _string_or_none(item.get("technology"))
            for item in _records(payload, "session_replay")
            if item.get("technology")
        }
    )
    technologies = [item for item in technologies if item]
    if technologies:
        builder.add(
            finding_id="identifiability_session_replay",
            amount=min(3.0, 1.5 * len(technologies)),
            severity="medium",
            label="Session replay technology detected",
        )

    permission_events = _records(payload, "permission_events")
    permission_weights = {
        "geolocation": 2.0,
        "camera": 2.0,
        "microphone": 2.0,
        "clipboard": 1.5,
        "sensors": 1.5,
        "notifications": 1.0,
        "media": 2.0,
    }
    permission_penalty = 0.0
    for event in permission_events:
        permission_penalty += permission_weights.get(_lower(event.get("permission_type")), 1.0) * _record_count(event)
    if permission_penalty:
        builder.add(
            finding_id="identifiability_permission_access",
            amount=min(4.0, permission_penalty),
            severity="medium",
            label="Sensitive browser permission APIs used",
        )

    return builder


def _score_storage_cookies(
    payload: dict[str, Any],
    known_tracker_domains: set[str],
) -> _ComponentBuilder:
    builder = _ComponentBuilder("storage_cookies")
    cookies = _unique_cookies(_records(payload, "cookies"))

    third_party_cookies = [
        item for item in cookies if _lower(item.get("party")) == "third_party"
    ]
    if third_party_cookies:
        builder.add(
            finding_id="storage_third_party_cookies",
            amount=min(5.0, 1.5 * len(third_party_cookies)),
            severity="medium",
            label="Third-party cookies observed",
        )

    persistent_third_party_cookies = [
        item
        for item in third_party_cookies
        if _lower(item.get("lifetime")) == "persistent"
        and not _is_consent_cookie_name(item.get("name"))
    ]
    if persistent_third_party_cookies:
        builder.add(
            finding_id="storage_persistent_cookies",
            amount=min(4.0, 0.75 * len(persistent_third_party_cookies)),
            severity="low",
            label="Persistent third-party cookies observed",
        )

    weak_attribute_cookies = [
        item
        for item in cookies
        if (_lower(item.get("same_site")) in {"", "none"} and not bool(item.get("secure")))
        or (_string_or_none(item.get("domain")) in known_tracker_domains and not bool(item.get("secure")))
    ]
    if weak_attribute_cookies:
        builder.add(
            finding_id="storage_weak_cookie_attributes",
            amount=min(3.0, 1.0 * len(weak_attribute_cookies)),
            severity="medium",
            label="Cookies missing protective attributes",
        )

    return builder


def _score_security_safeguards(payload: dict[str, Any]) -> _ComponentBuilder:
    builder = _ComponentBuilder("security_safeguards")
    headers = payload.get("security_headers") if isinstance(payload.get("security_headers"), dict) else {}
    csp = _string_or_none(headers.get("content_security_policy"))
    referrer_policy = _string_or_none(headers.get("referrer_policy"))

    if not _security_headers_unavailable(headers):
        missing_penalty = 0.0
        missing_count = 0
        if not csp:
            missing_penalty += 2.0
            missing_count += 1
        if not referrer_policy:
            missing_penalty += 1.5
            missing_count += 1
        if missing_penalty:
            builder.add(
                finding_id="security_missing_headers",
                amount=min(5.0, missing_penalty),
                severity="medium" if missing_count == 2 else "low",
                label="Privacy/security headers missing",
            )

    csp_lower = _lower(csp)
    csp_issues = int("'unsafe-inline'" in csp_lower) + int("'unsafe-eval'" in csp_lower)
    if csp_issues:
        builder.add(
            finding_id="security_csp_weak_directives",
            amount=min(2.0, float(csp_issues)),
            severity="low",
            label="Content-Security-Policy allows unsafe script behavior",
        )

    if _lower(referrer_policy) in {
        "unsafe-url",
        "no-referrer-when-downgrade",
        "origin-when-cross-origin",
    }:
        builder.add(
            finding_id="security_permissive_referrer_policy",
            amount=1.0,
            severity="low",
            label="Permissive Referrer-Policy observed",
        )

    return builder


def _score_background_scripts(payload: dict[str, Any]) -> _ComponentBuilder:
    builder = _ComponentBuilder("background_scripts")

    background_weights = {
        ("sendbeacon", "third_party"): 0.25,
        ("fetch_keepalive", "first_party"): 0.5,
        ("fetch_keepalive", "third_party"): 1.0,
        ("tracking_pixel", "first_party"): 0.5,
        ("tracking_pixel", "third_party"): 1.0,
        ("hidden_iframe", "first_party"): 0.25,
        ("hidden_iframe", "third_party"): 0.5,
    }
    background_penalty = 0.0
    for event in _records(payload, "background_tracking"):
        kind = _lower(event.get("kind"))
        party = _lower(event.get("party")) or "third_party"
        background_penalty += background_weights.get((kind, party), 0.0) * _record_count(event)
    if background_penalty:
        builder.add(
            finding_id="background_tracking_mechanisms",
            amount=min(4.0, background_penalty),
            severity="medium",
            label="Background tracking mechanisms observed",
        )

    script_penalty = 0.0
    unique_script_patterns = _dedupe_dicts(
        _records(payload, "script_analysis"),
        lambda item: (
            bool(item.get("has_eval")),
            bool(item.get("has_function_constructor")),
            bool(item.get("has_document_write")),
            _lower(item.get("phase")),
        ),
    )
    for script in unique_script_patterns:
        script_penalty += 0.75 * bool(script.get("has_eval"))
        script_penalty += 0.5 * bool(script.get("has_function_constructor"))
        script_penalty += 0.5 * bool(script.get("has_document_write"))
    if script_penalty:
        builder.add(
            finding_id="background_script_risk_patterns",
            amount=min(3.0, script_penalty),
            severity="medium",
            label="Risky script patterns observed",
        )

    return builder


def _confidence(payload: dict[str, Any]) -> float:
    score = 1.0

    def reduce(amount: float) -> None:
        nonlocal score
        score -= amount

    required_phases = {"pre_consent", "post_accept", "post_reject"}
    if required_phases - _phase_values(payload):
        reduce(0.15)

    failed_interactions = [
        phase
        for phase in _records(payload, "phases")
        if isinstance(phase.get("consent_interaction"), dict)
        and phase["consent_interaction"].get("success") is False
        and _lower(phase["consent_interaction"].get("status")) != "not_found"
    ]
    if failed_interactions:
        reduce(min(0.15, 0.05 * len(failed_interactions)))

    if not _records(payload, "network_requests"):
        reduce(0.15)

    if _security_headers_unavailable(
        payload.get("security_headers") if isinstance(payload.get("security_headers"), dict) else {}
    ):
        reduce(0.05)

    errors = _records(payload, "errors")
    if errors:
        reduce(min(0.25, 0.05 * len(errors)))

    cmp_gap_phases = _cmp_present_but_not_interacted(payload)
    if cmp_gap_phases:
        reduce(0.05 * len(cmp_gap_phases))

    challenge_strength = _challenge_signal_strength(payload)
    if challenge_strength == "strong":
        reduce(0.35)
    elif challenge_strength == "moderate":
        reduce(0.2)

    try:
        status = int((payload.get("security_headers") or {}).get("status"))
    except (AttributeError, TypeError, ValueError):
        status = None
    if status in BLOCKED_STATUS_CODES:
        reduce(0.15 if _thin_observation(payload) else 0.1)

    return _round(max(0.0, min(1.0, score)))


def _apply_reliability_caps(score: int, payload: dict[str, Any], confidence: float) -> int:
    capped = int(score)
    challenge_strength = _challenge_signal_strength(payload)
    cmp_gap_phases = _cmp_present_but_not_interacted(payload)

    if challenge_strength == "strong":
        capped = min(capped, 72)
    elif challenge_strength == "moderate":
        capped = min(capped, 80)

    if len(cmp_gap_phases) >= 2:
        capped = min(capped, 85)
    elif cmp_gap_phases:
        capped = min(capped, 90)

    if confidence < 0.6:
        capped = min(capped, 75)
    elif confidence < 0.75:
        capped = min(capped, 85)

    return max(0, min(100, int(capped)))


def _payload_from_report(report: "ScanReport | dict[str, Any]") -> dict[str, Any]:
    if hasattr(report, "to_dict") and callable(report.to_dict):  # type: ignore[attr-defined]
        payload = report.to_dict()  # type: ignore[attr-defined]
    elif isinstance(report, dict):
        payload = report
    else:
        raise TypeError("report must be a tracking_audit ScanReport or dict")
    plain = _plain(payload)
    if not isinstance(plain, dict):
        raise TypeError("report payload must serialize to a dict")
    return plain


def _validate_source_schema(payload: dict[str, Any]) -> None:
    schema_version = _string_or_none(payload.get("schema_version"))
    if schema_version == SUPPORTED_SOURCE_SCHEMA:
        return
    if schema_version:
        raise ValueError(
            f"unsupported tracking_audit schema version: {schema_version}; expected {SUPPORTED_SOURCE_SCHEMA}"
        )
    raise ValueError(
        f"tracking_audit report is missing schema_version; expected {SUPPORTED_SOURCE_SCHEMA}"
    )


def _plain(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if is_dataclass(value):
        return {item.name: _plain(getattr(value, item.name)) for item in fields(value)}
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_plain(item) for item in value]
    return value


def _known_tracker_records(payload: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in _records(payload, "tracker_classifications"):
        if not bool(item.get("is_known_tracker")):
            continue
        if _lower(item.get("category")) == "cdn":
            continue
        domain = _string_or_none(item.get("domain"))
        if not domain:
            continue
        row = dict(item)
        row["domain"] = domain
        out.append(row)
    return out


def _trusted_pii_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    trusted = [item for item in findings if _is_trusted_pii_finding(item)]
    return _dedupe_dicts(
        trusted,
        lambda item: (
            _lower(item.get("pattern_type")),
            _lower(item.get("source")),
            _lower(item.get("field")),
            _string_or_none(item.get("sample_sha256")) or "",
        ),
    )


def _is_trusted_pii_finding(item: dict[str, Any]) -> bool:
    pattern = _lower(item.get("pattern_type"))
    source = _lower(item.get("source"))
    field = _string_or_none(item.get("field"))
    if source == "request_header" and not _is_sensitive_request_header(field):
        return False
    return pattern in {"email", "phone", "token", "persistent_uuid", "user_identifier"}


def _pii_finding_weight(item: dict[str, Any]) -> float:
    pattern = _lower(item.get("pattern_type"))
    source = _lower(item.get("source"))
    field = _lower(item.get("field"))

    if pattern == "email":
        return 3.0 if source == "query_param" else 2.5 if source == "post_data" else 1.0
    if pattern == "phone":
        return 2.0 if source != "request_header" else 0.5
    if pattern == "token":
        if source == "request_header":
            if "csrf" in field or "session" in field or field.endswith("-sid"):
                return 0.25
            if "auth" in field or "bearer" in field or "jwt" in field:
                return 0.75
            return 0.5
        if source == "post_data":
            return 1.0
        return 2.0
    if pattern == "persistent_uuid":
        if source == "query_param":
            return 1.5
        if source == "request_header":
            return 0.25
        return 0.5
    if pattern == "user_identifier":
        return 0.5 if source == "request_header" else 1.25
    return 1.0


def _is_sensitive_request_header(field: str | None) -> bool:
    normalized = (field or "").strip().lower()
    if normalized in NOISY_REQUEST_HEADERS:
        return False
    if normalized in SENSITIVE_REQUEST_HEADERS:
        return True
    return normalized.startswith("x-") and (
        "id" in normalized
        or "user" in normalized
        or "customer" in normalized
        or "account" in normalized
        or "token" in normalized
        or "session" in normalized
    )


def _fingerprint_tier(api: str | None) -> str:
    normalized = _lower(api)
    if normalized in HIGH_SIGNAL_FINGERPRINT_APIS:
        return "high"
    if normalized in MEDIUM_SIGNAL_FINGERPRINT_APIS:
        return "medium"
    return "low"


def _unique_cookies(cookies: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return _dedupe_dicts(
        cookies,
        lambda item: (
            _lower(item.get("name")),
            _lower(item.get("domain")),
            _lower(item.get("party")),
        ),
    )


def _is_consent_cookie_name(value: Any) -> bool:
    name = _lower(value)
    return (
        name.startswith("cmplz_")
        or name.startswith("cookieyes")
        or name.startswith("cookieconsent")
        or name.startswith("cookiescript")
        or name.startswith("optanon")
        or name in {"consent", "consent-policy", "cookie_consent", "euconsent-v2", "socs"}
        or "consent" in name
        or "cookie_notice" in name
    )


def _risky_reject_cookie_additions(
    payload: dict[str, Any],
    added_cookie_names: list[str],
    added_cookie_domains: list[str],
    known_tracker_domains: set[str],
) -> tuple[list[str], list[str]]:
    names = {name for name in added_cookie_names if not _is_consent_cookie_name(name)}
    domains = set(added_cookie_domains)
    matched_records = [
        cookie
        for cookie in _records(payload, "cookies")
        if _string_or_none(cookie.get("phase")) == "post_reject"
        and (
            _string_or_none(cookie.get("name")) in added_cookie_names
            or _string_or_none(cookie.get("domain")) in added_cookie_domains
        )
    ]

    risky_names: set[str] = set()
    risky_domains: set[str] = set()
    for cookie in matched_records:
        name = _string_or_none(cookie.get("name"))
        domain = _string_or_none(cookie.get("domain"))
        if _lower(cookie.get("party")) == "third_party" or domain in known_tracker_domains:
            if name:
                risky_names.add(name)
            if domain:
                risky_domains.add(domain)
        elif name in names:
            risky_names.add(name)

    if not matched_records:
        risky_names.update(names)
        risky_domains.update(domains & known_tracker_domains)

    return sorted(risky_names), sorted(risky_domains)


def _cmp_present_but_not_interacted(payload: dict[str, Any]) -> list[str]:
    if not _cmp_signals_present(payload):
        return []
    phases = []
    for phase in ("post_accept", "post_reject"):
        if _consent_interaction_status(payload, phase) == "not_found":
            phases.append(phase)
    return phases


def _cmp_signals_present(payload: dict[str, Any]) -> bool:
    for record in _records(payload, "network_requests"):
        domain = _lower(record.get("domain"))
        if domain and _domain_matches_suffixes(domain, CMP_DOMAIN_SUFFIXES):
            return True
    for cookie in _records(payload, "cookies"):
        name = _lower(cookie.get("name"))
        if any(hint in name for hint in CMP_COOKIE_HINTS):
            return True
    return False


def _consent_interaction_status(payload: dict[str, Any], phase: str) -> str | None:
    for phase_record in _records(payload, "phases"):
        if _string_or_none(phase_record.get("phase")) != phase:
            continue
        interaction = phase_record.get("consent_interaction")
        if not isinstance(interaction, dict):
            return None
        return _lower(interaction.get("status")) or ("success" if interaction.get("success") else None)
    return None


def _heuristic_telemetry_domains(
    payload: dict[str, Any],
    known_tracker_domains: set[str],
) -> list[dict[str, str]]:
    grouped: dict[str, dict[str, str]] = {}
    for record in _records(payload, "network_requests"):
        domain = _lower(record.get("domain"))
        if not domain or domain in known_tracker_domains:
            continue
        if _domain_matches_suffixes(domain, CMP_DOMAIN_SUFFIXES | CHALLENGE_DOMAIN_SUFFIXES):
            continue
        if not _looks_like_telemetry_domain(domain):
            continue
        grouped.setdefault(
            domain,
            {
                "domain": domain,
                "party": _lower(record.get("party")) or "third_party",
            },
        )
    return sorted(grouped.values(), key=lambda item: item["domain"])


def _looks_like_telemetry_domain(domain: str) -> bool:
    labels = [part for part in re.split(r"[^a-z0-9]+", domain.lower()) if part]
    if not labels:
        return False
    if not any(
        hint == label or hint in label
        for hint in TELEMETRY_DOMAIN_HINTS
        for label in labels
    ):
        return False
    return not all(
        any(hint == label or hint in label for hint in INFRASTRUCTURE_DOMAIN_HINTS)
        for label in labels
    )


def _challenge_signal_strength(payload: dict[str, Any]) -> str | None:
    final_url = _lower(payload.get("final_url"))
    if any(hint in final_url for hint in CHALLENGE_URL_HINTS):
        return "strong"

    status = _main_document_status(payload)
    domains = {
        _lower(item.get("domain"))
        for item in _records(payload, "network_requests")
        if _lower(item.get("domain"))
    }
    if any(_domain_matches_suffixes(domain, CHALLENGE_DOMAIN_SUFFIXES) for domain in domains):
        return "strong"

    cookies = [_lower(item.get("name")) for item in _records(payload, "cookies")]
    if any(any(hint in cookie for hint in CHALLENGE_COOKIE_HINTS) for cookie in cookies) and (
        status in BLOCKED_STATUS_CODES or _thin_observation(payload)
    ):
        return "strong"

    if status in BLOCKED_STATUS_CODES and _thin_observation(payload):
        return "moderate"
    return None


def _main_document_status(payload: dict[str, Any]) -> int | None:
    try:
        return int((payload.get("security_headers") or {}).get("status"))
    except (AttributeError, TypeError, ValueError):
        return None


def _thin_observation(payload: dict[str, Any]) -> bool:
    records = _records(payload, "network_requests")
    domains = {
        _lower(item.get("domain"))
        for item in records
        if _lower(item.get("domain"))
    }
    high_signal_streams = any(
        _records(payload, key)
        for key in (
            "fingerprint_events",
            "background_tracking",
            "session_replay",
            "permission_events",
        )
    )
    return len(records) <= 6 and len(domains) <= 3 and not high_signal_streams


def _domain_matches_suffixes(domain: str, suffixes: set[str]) -> bool:
    normalized = domain.lower().strip(".")
    return any(normalized == suffix or normalized.endswith(f".{suffix}") for suffix in suffixes)


def _security_headers_unavailable(headers: dict[str, Any]) -> bool:
    if not headers:
        return True
    if headers.get("status") is not None:
        return False
    return not _string_or_none(headers.get("content_security_policy")) and not _string_or_none(
        headers.get("referrer_policy")
    )


def _record_count(event: dict[str, Any]) -> int:
    try:
        return max(1, int(event.get("count") or 1))
    except (TypeError, ValueError):
        return 1


def _phase_values(payload: dict[str, Any]) -> set[str]:
    phases: set[str] = set()
    for phase in _records(payload, "phases"):
        value = _string_or_none(phase.get("phase"))
        if value:
            phases.add(value)
    top_phase = _string_or_none(payload.get("phase"))
    if top_phase:
        phases.add(top_phase)
    return phases


def _phase_diff(payload: dict[str, Any], compare_phase: str) -> dict[str, Any]:
    merged = {
        "added_cookie_names": [],
        "added_cookie_domains": [],
        "added_tracker_domains": [],
    }
    for diff in _records(payload, "phase_diffs"):
        if _string_or_none(diff.get("compare_phase")) != compare_phase:
            continue
        for key in merged:
            merged[key].extend(_string_list(diff, key))
    for key, values in merged.items():
        merged[key] = sorted(set(values))
    return merged


def _phase_interaction_success_or_unknown(payload: dict[str, Any], phase: str) -> bool:
    for phase_record in _records(payload, "phases"):
        if _string_or_none(phase_record.get("phase")) != phase:
            continue
        interaction = phase_record.get("consent_interaction")
        if not isinstance(interaction, dict):
            return True
        status = _lower(interaction.get("status"))
        if status == "not_found":
            return False
        if status == "success":
            return True
        return bool(interaction.get("success"))
    return True


def _domains_for_phase(
    records: list[dict[str, Any]],
    phase: str | None,
) -> set[str]:
    domains: set[str] = set()
    for item in records:
        if phase is not None and _string_or_none(item.get("phase")) != phase:
            continue
        domain = _string_or_none(item.get("domain"))
        if domain:
            domains.add(domain)
    return domains


def _records(container: dict[str, Any], key: str) -> list[dict[str, Any]]:
    value = container.get(key)
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def _string_list(container: dict[str, Any], key: str) -> list[str]:
    return [
        item
        for item in (_string_or_none(value) for value in _list(container.get(key)))
        if item
    ]


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _string_or_none(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, Enum):
        return str(value.value)
    return str(value)


def _lower(value: Any) -> str:
    text = _string_or_none(value)
    return text.lower() if text else ""


def _dedupe_dicts(records: list[dict[str, Any]], key_builder) -> list[dict[str, Any]]:
    seen: set[Any] = set()
    unique: list[dict[str, Any]] = []
    for item in records:
        key = key_builder(item)
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    return unique


def _band_for_score(score: int) -> ScoreBand:
    if score >= 90:
        return ScoreBand.EXCELLENT
    if score >= 75:
        return ScoreBand.GOOD
    if score >= 60:
        return ScoreBand.FAIR
    if score >= 40:
        return ScoreBand.POOR
    return ScoreBand.CRITICAL


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )


def _round(value: float) -> float:
    return round(float(value) + 1e-9, 2)
