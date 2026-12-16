from __future__ import annotations

from typing import Any

from backend.tracking_audit.detectors.fingerprinting import _analyze_script_content
from backend.tracking_audit.models import (
    NetworkRequestRecord,
    ScanConfig,
    ScanPhase,
    ScriptAnalysisRecord,
)


class ScriptCollector:
    async def collect(
        self,
        page: Any,
        *,
        network_requests: list[NetworkRequestRecord],
        response_bodies_by_url: dict[str, bytes],
        config: ScanConfig,
        phase: ScanPhase,
    ) -> list[ScriptAnalysisRecord]:
        dom_scripts = await page.evaluate(
            """
            () => Array.from(document.scripts || []).map((script) => ({
              url: script.src || null,
              content: script.src ? null : script.textContent
            }))
            """
        )

        script_requests = _script_requests(network_requests)
        loaded_urls = {request.url for request in script_requests}
        records: list[ScriptAnalysisRecord] = []
        for item in dom_scripts:
            url = item.get("url")
            if url and url in loaded_urls:
                continue
            content = item.get("content") if config.capture_script_bodies else None
            records.append(
                _build_script_record(
                    url=url,
                    content=content,
                    phase=phase,
                )
            )

        for request in script_requests:
            body = response_bodies_by_url.get(request.url)
            content = None
            if body is not None and config.capture_script_bodies:
                content = body.decode("utf-8", errors="replace")
            records.append(
                _build_script_record(
                    url=request.url,
                    content=content,
                    phase=phase,
                )
            )
        return _dedupe(records)


def _build_script_record(
    *,
    url: str | None,
    content: str | None,
    phase: ScanPhase,
) -> ScriptAnalysisRecord:
    analysis = {"has_eval": False, "has_function_constructor": False, "has_document_write": False}
    if content:
        analysis = _analyze_script_content(content)

    return ScriptAnalysisRecord(
        url=url,
        has_eval=analysis["has_eval"],
        has_function_constructor=analysis["has_function_constructor"],
        has_document_write=analysis["has_document_write"],
        phase=phase,
    )


def _script_requests(records: list[NetworkRequestRecord]) -> list[NetworkRequestRecord]:
    out: list[NetworkRequestRecord] = []
    seen: set[str] = set()
    for record in records:
        if record.resource_type != "script" or record.url in seen:
            continue
        seen.add(record.url)
        out.append(record)
    return out


def _dedupe(records: list[ScriptAnalysisRecord]) -> list[ScriptAnalysisRecord]:
    seen: set[tuple[str | None, bool, bool, bool, ScanPhase]] = set()
    unique: list[ScriptAnalysisRecord] = []
    for record in records:
        key = (
            record.url,
            record.has_eval,
            record.has_function_constructor,
            record.has_document_write,
            record.phase,
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(record)
    return unique
