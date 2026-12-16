from __future__ import annotations

from typing import Any

from backend.tracking_audit.models import NetworkRequestRecord, PartyType, ScanPhase
from backend.tracking_audit.utils import (
    hostname_from_url,
    query_params_from_url,
    same_registrable_domain,
)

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


class NetworkMonitor:
    def __init__(
        self,
        target_url: str,
        *,
        phase: ScanPhase = ScanPhase.INITIAL_VISIT,
        capture_script_bodies: bool = True,
        max_script_bytes: int = 512_000,
        max_value_length: int = 2_048,
    ) -> None:
        self.target_host = hostname_from_url(target_url)
        self.phase = phase
        self.capture_script_bodies = capture_script_bodies
        self.max_script_bytes = max(1, int(max_script_bytes))
        self.max_value_length = max(1, int(max_value_length))
        self.records_by_request_id: dict[int, NetworkRequestRecord] = {}
        self.response_bodies_by_url: dict[str, bytes] = {}
        self.main_document_url: str | None = None
        self.main_document_status: int | None = None
        self.main_document_headers: dict[str, str] = {}
        self.errors: list[str] = []

    async def handle_route(self, route: Any) -> None:
        request = route.request
        await self.record_request(request)
        await route.continue_()

    async def record_request(self, request: Any) -> NetworkRequestRecord:
        request_id = id(request)
        existing = self.records_by_request_id.get(request_id)
        if existing is not None:
            return existing

        url = request.url
        domain = hostname_from_url(url)
        all_request_headers = await _request_headers(request)
        post_data = _request_post_data(request, max_value_length=self.max_value_length)
        record = NetworkRequestRecord(
            url=url,
            domain=domain,
            query_params=query_params_from_url(url),
            request_headers=_sensitive_request_headers(all_request_headers),
            resource_type=getattr(request, "resource_type", None),
            party=_party_for_domain(domain, self.target_host),
            post_data=post_data,
            phase=self.phase,
        )
        self.records_by_request_id[request_id] = record
        return record

    async def handle_response(self, response: Any) -> None:
        try:
            request = response.request
            record = await self.record_request(request)
            response_headers = await _response_headers(response)
            if _is_main_document_request(request) and _prefer_main_document_response(
                current_status=self.main_document_status,
                next_status=response.status,
            ):
                self.main_document_url = response.url
                self.main_document_status = response.status
                self.main_document_headers = response_headers
            await self._capture_response_body(response, record)
        except Exception as exc:  # pragma: no cover
            self.errors.append(f"response collection failed: {exc}")

    def records(self) -> list[NetworkRequestRecord]:
        return list(self.records_by_request_id.values())

    async def _capture_response_body(
        self,
        response: Any,
        record: NetworkRequestRecord,
    ) -> None:
        if not self.capture_script_bodies or record.resource_type != "script":
            return

        try:
            body = await response.body()
        except Exception as exc:
            self.errors.append(f"script body collection failed for {record.url}: {exc}")
            return

        self.response_bodies_by_url[record.url] = body[: self.max_script_bytes]


async def _request_headers(request: Any) -> dict[str, str]:
    try:
        headers = await request.all_headers()
    except Exception:
        headers = getattr(request, "headers", {}) or {}
    return _string_dict(headers)


async def _response_headers(response: Any) -> dict[str, str]:
    try:
        headers = await response.all_headers()
    except Exception:
        headers = getattr(response, "headers", {}) or {}
    return _string_dict(headers)


def _sensitive_request_headers(headers: dict[str, str]) -> dict[str, str]:
    return {
        key: value
        for key, value in headers.items()
        if key.strip().lower() in SENSITIVE_REQUEST_HEADERS
        or (
            key.strip().lower().startswith("x-")
            and any(
                token in key.strip().lower()
                for token in ("id", "user", "customer", "account", "token", "session")
            )
        )
    }


def _request_post_data(
    request: Any,
    *,
    max_value_length: int,
) -> str | None:
    try:
        post_data = getattr(request, "post_data", None)
        if callable(post_data):
            post_data = post_data()
    except Exception:
        return None

    if post_data is None:
        return None
    if isinstance(post_data, bytes):
        value = post_data.decode("utf-8", errors="replace")
    else:
        value = str(post_data)
    if len(value) > max_value_length:
        return value[:max_value_length]
    return value


def _is_main_document_request(request: Any) -> bool:
    try:
        if request.resource_type != "document":
            return False
    except Exception:
        return False
    try:
        return bool(request.is_navigation_request())
    except Exception:
        return False


def _prefer_main_document_response(
    *,
    current_status: int | None,
    next_status: int | None,
) -> bool:
    if current_status is None:
        return True
    if next_status is None:
        return False
    return _main_document_status_rank(next_status) > _main_document_status_rank(current_status)


def _main_document_status_rank(status: int | None) -> int:
    if status is None:
        return 0
    if status == 200:
        return 5
    if 200 <= status < 300:
        return 4
    if 300 <= status < 400:
        return 3
    if status in {401, 403, 429, 503}:
        return 1
    return 2


def _party_for_domain(domain: str, target_host: str) -> PartyType:
    if same_registrable_domain(domain, target_host):
        return PartyType.FIRST_PARTY
    return PartyType.THIRD_PARTY


def _string_dict(headers: dict[Any, Any]) -> dict[str, str]:
    return {str(key).lower(): str(value) for key, value in headers.items()}
