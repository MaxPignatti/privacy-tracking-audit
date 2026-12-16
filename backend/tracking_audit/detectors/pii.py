from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from urllib.parse import unquote

from backend.tracking_audit.models import NetworkRequestRecord, PiiFinding, ScanPhase


EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)
PHONE_RE = re.compile(r"(?:\+?\d[\d .()/-]{7,}\d)")
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b", re.IGNORECASE)
LONG_TOKEN_RE = re.compile(r"\b[A-Za-z0-9._~+/=-]{24,}\b")
PII_SAFE_REQUEST_HEADERS = {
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
NOISY_REQUEST_HEADER_PREFIXES = ("accept", "sec-")
NOISY_REQUEST_HEADERS = {
    "cache-control",
    "connection",
    "host",
    "origin",
    "pragma",
    "referer",
    "upgrade-insecure-requests",
    "user-agent",
}


class PiiDetector:
    def detect(
        self,
        network_requests: Iterable[NetworkRequestRecord],
        *,
        phase: ScanPhase,
    ) -> list[PiiFinding]:
        findings: list[PiiFinding] = []
        for request in network_requests:
            for key, values in request.query_params.items():
                for value in values:
                    findings.extend(
                        _detect_field_value(
                            key,
                            value,
                            "query_param",
                            phase,
                        )
                    )
            for key, value in request.request_headers.items():
                if not _should_scan_header(key):
                    continue
                findings.extend(
                    _detect_field_value(
                        key,
                        value,
                        "request_header",
                        phase,
                    )
                )
            if request.post_data:
                findings.extend(
                    _detect_text(
                        request.post_data,
                        "post_data",
                        None,
                        phase,
                    )
                )

        return _dedupe(findings)


def _detect_field_value(
    field: str,
    value: str,
    source: str,
    phase: ScanPhase,
) -> list[PiiFinding]:
    decoded_value = unquote(value)
    findings = _detect_text(decoded_value, source, field, phase)
    if _is_token_field(field) and LONG_TOKEN_RE.search(value):
        findings.append(_finding("token", source, field, value, phase))
    if _is_user_identifier_field(field) and len(value) >= 4:
        findings.append(_finding("user_identifier", source, field, value, phase))
    return findings


def _detect_text(
    text: str,
    source: str,
    field: str | None,
    phase: ScanPhase,
) -> list[PiiFinding]:
    findings: list[PiiFinding] = []
    for match in EMAIL_RE.finditer(text):
        findings.append(_finding("email", source, field, match.group(0), phase))
    for match in UUID_RE.finditer(text):
        if field is None or _is_identifier_bearing_field(field):
            findings.append(_finding("persistent_uuid", source, field, match.group(0), phase))
    for match in PHONE_RE.finditer(text):
        value = match.group(0)
        if _looks_like_phone_number(value, field):
            findings.append(_finding("phone", source, field, value, phase))
    return findings


def _should_scan_header(field: str) -> bool:
    normalized = field.strip().lower()
    if normalized in PII_SAFE_REQUEST_HEADERS:
        return True
    if normalized in NOISY_REQUEST_HEADERS:
        return False
    if normalized.startswith(NOISY_REQUEST_HEADER_PREFIXES):
        return False
    return normalized.startswith("x-") and (
        "id" in normalized
        or "user" in normalized
        or "customer" in normalized
        or "account" in normalized
        or "token" in normalized
        or "session" in normalized
    )


def _is_user_identifier_field(field: str) -> bool:
    tokens = [token for token in re.split(r"[^a-z0-9]+", field.lower()) if token]
    if not tokens:
        return False
    compact = "".join(tokens)
    if compact in {"uid", "userid", "useruid"}:
        return True
    identity_terms = {"user", "customer", "client", "account", "visitor", "profile"}
    id_terms = {"id", "uid", "uuid", "identifier"}
    return bool(identity_terms.intersection(tokens) and id_terms.intersection(tokens))


def _is_token_field(field: str) -> bool:
    tokens = [token for token in re.split(r"[^a-z0-9]+", field.lower()) if token]
    compact = "".join(tokens)
    return compact in {"jwt", "auth", "authorization"} or any(
        token in {"auth", "bearer", "token", "session", "sid", "jwt", "secret"}
        for token in tokens
    )


def _is_identifier_bearing_field(field: str) -> bool:
    tokens = [token for token in re.split(r"[^a-z0-9]+", field.lower()) if token]
    compact = "".join(tokens)
    if compact in {"uid", "uuid", "userid", "sessionid", "visitorid", "clientid"}:
        return True
    if compact.endswith("id") or "uuid" in compact:
        return True
    return any(
        token in {"id", "uid", "uuid", "session", "visitor", "client", "user", "account"}
        for token in tokens
    )


def _looks_like_phone_number(value: str, field: str | None) -> bool:
    digits = re.sub(r"\D", "", value)
    if not 8 <= len(digits) <= 15:
        return False
    normalized_field = (field or "").lower()
    if any(token in normalized_field for token in ("phone", "tel", "mobile", "cell")):
        return True
    stripped = value.strip()
    if re.fullmatch(r"\d+(?:\.\d+){2,}", stripped):
        return False
    if stripped.startswith("+"):
        return True
    return field is None and bool(re.search(r"[\s()]", stripped))


def _finding(
    pattern_type: str,
    source: str,
    field: str | None,
    sample: str,
    phase: ScanPhase,
) -> PiiFinding:
    return PiiFinding(
        pattern_type=pattern_type,
        source=source,
        field=field,
        sample_sha256=hashlib.sha256(sample.encode("utf-8", errors="replace")).hexdigest(),
        phase=phase,
    )


def _dedupe(findings: list[PiiFinding]) -> list[PiiFinding]:
    seen: set[tuple[str, str, str | None, str, ScanPhase]] = set()
    unique: list[PiiFinding] = []
    for finding in findings:
        key = (
            finding.pattern_type,
            finding.source,
            finding.field,
            finding.sample_sha256,
            finding.phase,
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique
