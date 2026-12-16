from __future__ import annotations

import argparse
import asyncio
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from backend.tracking_audit.classifiers import TrackerClassifier
from backend.tracking_audit.collectors import (
    BackgroundTrackingCollector,
    CookieCollector,
    NetworkMonitor,
    ScriptCollector,
    SecurityHeadersCollector,
    StorageCollector,
)
from backend.tracking_audit.detectors import (
    ConsentInteractor,
    PiiDetector,
    SessionReplayDetector,
    build_tracking_audit_init_script,
    collect_hook_events,
)
from backend.tracking_audit.models import (
    BackgroundTrackingEvent,
    CookieRecord,
    ErrorRecord,
    FingerprintEventRecord,
    NetworkRequestRecord,
    PermissionEvent,
    PhaseDiff,
    PhaseReport,
    PiiFinding,
    ScanConfig,
    ScanPhase,
    ScanReport,
    ScriptAnalysisRecord,
    SecurityHeadersReport,
    SessionReplayDetection,
    StorageReport,
    TrackerClassification,
)
from backend.tracking_audit.playwright import chromium_context
from backend.tracking_audit.utils import utc_now_iso


SCHEMA_VERSION = "tracking_audit.v4"


@dataclass
class _PhaseScanResult:
    phase: ScanPhase
    final_url: str | None
    phase_report: PhaseReport
    network_requests: list[NetworkRequestRecord]
    cookies: list[CookieRecord]
    storage: StorageReport
    tracker_classifications: list[TrackerClassification]
    fingerprint_events: list[FingerprintEventRecord]
    script_analysis: list[ScriptAnalysisRecord]
    background_tracking: list[BackgroundTrackingEvent]
    permission_events: list[PermissionEvent]
    pii_findings: list[PiiFinding]
    security_headers: SecurityHeadersReport
    session_replay: list[SessionReplayDetection]
    errors: list[ErrorRecord]


async def scan_url(url: str, config: ScanConfig | None = None) -> ScanReport:
    active_config = config or ScanConfig()
    started_at = utc_now_iso()
    monotonic_started = time.monotonic()

    phases = (
        [
            (ScanPhase.PRE_CONSENT, None),
            (ScanPhase.POST_ACCEPT, "accept"),
            (ScanPhase.POST_REJECT, "reject"),
        ]
        if active_config.scan_phases
        else [(ScanPhase.INITIAL_VISIT, None)]
    )

    results: list[_PhaseScanResult] = []
    for phase, consent_action in phases:
        results.append(
            await _scan_phase(
                url,
                active_config,
                phase=phase,
                consent_action=consent_action,
            )
        )

    network_requests = _flatten(result.network_requests for result in results)
    cookies = _flatten(result.cookies for result in results)
    tracker_classifications = [
        item
        for item in TrackerClassifier().classify_domains(
            {record.domain for record in network_requests if record.domain}
        )
        if item.is_known_tracker
    ]
    fingerprint_events = _flatten(result.fingerprint_events for result in results)
    script_analysis = _flatten(result.script_analysis for result in results)
    background_tracking = _flatten(result.background_tracking for result in results)
    permission_events = _flatten(result.permission_events for result in results)
    pii_findings = _flatten(result.pii_findings for result in results)
    session_replay = _flatten(result.session_replay for result in results)
    errors = _flatten(result.errors for result in results)

    finished_at = utc_now_iso()
    duration_ms = int((time.monotonic() - monotonic_started) * 1000)
    first_result = results[0] if results else None
    report = ScanReport(
        schema_version=SCHEMA_VERSION,
        target_url=url,
        final_url=first_result.final_url if first_result else None,
        started_at=started_at,
        finished_at=finished_at,
        duration_ms=duration_ms,
        phase=first_result.phase if first_result else ScanPhase.INITIAL_VISIT,
        network_requests=network_requests,
        cookies=cookies,
        storage=_merge_storage_reports([result.storage for result in results]),
        tracker_classifications=tracker_classifications,
        fingerprint_events=fingerprint_events,
        phases=[result.phase_report for result in results],
        phase_diffs=_build_phase_diffs(results),
        script_analysis=script_analysis,
        background_tracking=background_tracking,
        permission_events=permission_events,
        pii_findings=pii_findings,
        security_headers=_select_security_headers(results),
        session_replay=session_replay,
        errors=errors,
    )
    _compact_report(report)
    return report


async def _scan_phase(
    url: str,
    config: ScanConfig,
    *,
    phase: ScanPhase,
    consent_action: str | None,
) -> _PhaseScanResult:
    errors: list[ErrorRecord] = []
    final_url: str | None = None
    consent_interaction = None
    network = NetworkMonitor(
        url,
        phase=phase,
        capture_script_bodies=config.capture_script_bodies,
        max_script_bytes=config.max_script_bytes,
        max_value_length=config.max_value_length,
    )
    response_tasks: list[asyncio.Task[None]] = []

    async with chromium_context(config) as context:
        await context.route("**/*", network.handle_route)
        page = await context.new_page()
        page.on(
            "response",
            lambda response: response_tasks.append(
                asyncio.create_task(network.handle_response(response))
            ),
        )
        await page.add_init_script(build_tracking_audit_init_script(config.max_value_length))

        try:
            await page.goto(url, wait_until="load", timeout=config.timeout_ms)
        except Exception as exc:
            errors.append(
                ErrorRecord(
                    stage=f"{phase.value}:navigation",
                    message=_navigation_error_message(exc, config.timeout_ms),
                    timestamp=utc_now_iso(),
                )
            )

        if consent_action:
            await _wait_after_load(page, min(config.wait_after_load_ms, 1_000), errors, phase)
            try:
                consent_interaction = await ConsentInteractor().interact(
                    page,
                    action=consent_action,
                    phase=phase,
                )
            except Exception as exc:
                errors.append(
                    ErrorRecord(
                        stage=f"{phase.value}:consent_interaction",
                        message=str(exc),
                        timestamp=utc_now_iso(),
                    )
                )

        await _wait_after_load(page, config.wait_after_load_ms, errors, phase)
        await _drain_response_tasks(response_tasks)
        final_url = page.url

        hook_events = None
        try:
            hook_events = await collect_hook_events(page, phase=phase)
        except Exception as exc:
            errors.append(
                ErrorRecord(
                    stage=f"{phase.value}:hook_collection",
                    message=str(exc),
                    timestamp=utc_now_iso(),
                )
            )

        storage_report = StorageReport()
        try:
            storage_report = await StorageCollector().collect(
                page,
                mutation_count=hook_events.storage_mutation_count if hook_events else 0,
            )
        except Exception as exc:
            errors.append(
                ErrorRecord(
                    stage=f"{phase.value}:storage_collection",
                    message=str(exc),
                    timestamp=utc_now_iso(),
                )
            )

        cookies: list[CookieRecord] = []
        try:
            cookies = await CookieCollector().collect(context, url, phase=phase)
        except Exception as exc:
            errors.append(
                ErrorRecord(
                    stage=f"{phase.value}:cookie_collection",
                    message=str(exc),
                    timestamp=utc_now_iso(),
                )
            )

        network_records = network.records()
        script_analysis: list[ScriptAnalysisRecord] = []
        try:
            script_analysis = await ScriptCollector().collect(
                page,
                network_requests=network_records,
                response_bodies_by_url=network.response_bodies_by_url,
                config=config,
                phase=phase,
            )
        except Exception as exc:
            errors.append(
                ErrorRecord(
                    stage=f"{phase.value}:script_analysis",
                    message=str(exc),
                    timestamp=utc_now_iso(),
                )
            )

        background_tracking: list[BackgroundTrackingEvent] = []
        try:
            background_tracking = await BackgroundTrackingCollector().collect(
                page,
                hook_events=hook_events.background if hook_events else [],
                network_requests=network_records,
                phase=phase,
            )
        except Exception as exc:
            errors.append(
                ErrorRecord(
                    stage=f"{phase.value}:background_tracking",
                    message=str(exc),
                    timestamp=utc_now_iso(),
                )
            )

        security_headers = (
            SecurityHeadersCollector().collect(network)
            if config.include_security_headers
            else SecurityHeadersReport()
        )

    for network_error in network.errors:
        errors.append(
            ErrorRecord(
                stage=f"{phase.value}:network_collection",
                message=network_error,
                timestamp=utc_now_iso(),
            )
        )

    tracker_classifications = [
        item
        for item in TrackerClassifier().classify_domains(
            {record.domain for record in network_records if record.domain}
        )
        if item.is_known_tracker
    ]
    pii_findings = (
        PiiDetector().detect(network_records, phase=phase) if config.detect_pii else []
    )
    session_replay = SessionReplayDetector().detect(
        network_requests=network_records,
        scripts=script_analysis,
        phase=phase,
    )
    permission_events = hook_events.permissions if hook_events else []
    fingerprint_events = hook_events.fingerprinting if hook_events else []

    phase_report = PhaseReport(phase=phase, consent_interaction=consent_interaction)

    return _PhaseScanResult(
        phase=phase,
        final_url=final_url,
        phase_report=phase_report,
        network_requests=network_records,
        cookies=cookies,
        storage=storage_report,
        tracker_classifications=tracker_classifications,
        fingerprint_events=fingerprint_events,
        script_analysis=script_analysis,
        background_tracking=background_tracking,
        permission_events=permission_events,
        pii_findings=pii_findings,
        security_headers=security_headers,
        session_replay=session_replay,
        errors=errors,
    )


def scan_url_sync(url: str, config: ScanConfig | None = None) -> ScanReport:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(scan_url(url, config))
    raise RuntimeError("scan_url_sync cannot be called from a running event loop; use await scan_url(...).")


def _navigation_error_message(exc: Exception, timeout_ms: int) -> str:
    if exc.__class__.__name__ == "TimeoutError":
        return f"navigation timed out after {timeout_ms} ms"
    return str(exc)


async def _wait_after_load(
    page,
    wait_after_load_ms: int,
    errors: list[ErrorRecord],
    phase: ScanPhase,
) -> None:
    if wait_after_load_ms <= 0:
        return
    try:
        await page.wait_for_timeout(wait_after_load_ms)
    except Exception as exc:
        errors.append(
            ErrorRecord(
                stage=f"{phase.value}:post_load_wait",
                message=str(exc),
                timestamp=utc_now_iso(),
            )
        )


async def _drain_response_tasks(tasks: list[asyncio.Task[None]]) -> None:
    while True:
        pending = [task for task in tasks if not task.done()]
        if not pending:
            return
        await asyncio.gather(*pending, return_exceptions=True)


def _flatten(items):
    flattened = []
    for group in items:
        flattened.extend(group)
    return flattened


def _merge_storage_reports(reports: list[StorageReport]) -> StorageReport:
    if not reports:
        return StorageReport()
    return StorageReport(
        local_storage_count=max(report.local_storage_count for report in reports),
        session_storage_count=max(report.session_storage_count for report in reports),
        indexed_db_database_count=max(
            report.indexed_db_database_count for report in reports
        ),
        cache_storage_count=max(report.cache_storage_count for report in reports),
        mutation_count=sum(report.mutation_count for report in reports),
    )


def _select_security_headers(results: list[_PhaseScanResult]) -> SecurityHeadersReport:
    for result in results:
        headers = result.security_headers
        if headers.status is not None or headers.content_security_policy or headers.referrer_policy:
            return headers
    return SecurityHeadersReport()


def _build_phase_diffs(results: list[_PhaseScanResult]) -> list[PhaseDiff]:
    if len(results) < 2:
        return []
    base = results[0]
    return [_phase_diff(base, result) for result in results[1:]]


def _phase_diff(base: _PhaseScanResult, compare: _PhaseScanResult) -> PhaseDiff:
    base_cookie_names = {cookie.name for cookie in base.cookies}
    base_cookie_domains = {cookie.domain for cookie in base.cookies}
    base_tracker_domains = {item.domain for item in base.tracker_classifications}

    compare_cookie_names = {cookie.name for cookie in compare.cookies}
    compare_cookie_domains = {cookie.domain for cookie in compare.cookies}
    compare_tracker_domains = {item.domain for item in compare.tracker_classifications}

    return PhaseDiff(
        compare_phase=compare.phase,
        added_cookie_names=sorted(compare_cookie_names - base_cookie_names),
        added_cookie_domains=sorted(compare_cookie_domains - base_cookie_domains),
        added_tracker_domains=sorted(compare_tracker_domains - base_tracker_domains),
    )


def _compact_report(report: ScanReport) -> None:
    report.network_requests = _aggregate_network_requests(report.network_requests)
    report.fingerprint_events = _aggregate_fingerprint_events(report.fingerprint_events)
    report.background_tracking = _aggregate_background_events(report.background_tracking)
    report.permission_events = _aggregate_permission_events(report.permission_events)
    report.script_analysis = _compact_script_analysis(report.script_analysis)
    report.session_replay = _aggregate_session_replay(report.session_replay)


def _aggregate_network_requests(
    requests: list[NetworkRequestRecord],
) -> list[NetworkRequestRecord]:
    grouped: dict[tuple[str, object, ScanPhase], NetworkRequestRecord] = {}
    for request in requests:
        key = (request.domain, request.party, request.phase)
        if key in grouped:
            continue
        grouped[key] = NetworkRequestRecord(
            domain=request.domain,
            party=request.party,
            phase=request.phase,
        )
    return list(grouped.values())


def _aggregate_fingerprint_events(
    events: list[FingerprintEventRecord],
) -> list[FingerprintEventRecord]:
    grouped: dict[tuple[str, ScanPhase], FingerprintEventRecord] = {}
    for event in events:
        key = (event.api, event.phase)
        if key not in grouped:
            grouped[key] = FingerprintEventRecord(
                api=event.api,
                count=max(1, int(event.count or 1)),
                phase=event.phase,
            )
            continue
        grouped[key].count += max(1, int(event.count or 1))
    return list(grouped.values())


def _aggregate_background_events(
    events: list[BackgroundTrackingEvent],
) -> list[BackgroundTrackingEvent]:
    grouped: dict[tuple[str, object, ScanPhase], BackgroundTrackingEvent] = {}
    for event in events:
        key = (event.kind, event.party, event.phase)
        if key not in grouped:
            grouped[key] = BackgroundTrackingEvent(
                kind=event.kind,
                count=max(1, int(event.count or 1)),
                party=event.party,
                phase=event.phase,
            )
            continue
        grouped[key].count += max(1, int(event.count or 1))
    return list(grouped.values())


def _aggregate_permission_events(
    events: list[PermissionEvent],
) -> list[PermissionEvent]:
    grouped: dict[tuple[str, ScanPhase], PermissionEvent] = {}
    for event in events:
        key = (event.permission_type, event.phase)
        if key not in grouped:
            grouped[key] = PermissionEvent(
                permission_type=event.permission_type,
                count=max(1, int(event.count or 1)),
                phase=event.phase,
            )
            continue
        grouped[key].count += max(1, int(event.count or 1))
    return list(grouped.values())


def _compact_script_analysis(
    scripts: list[ScriptAnalysisRecord],
) -> list[ScriptAnalysisRecord]:
    grouped: dict[tuple[bool, bool, bool, ScanPhase], ScriptAnalysisRecord] = {}
    for script in scripts:
        if not _script_has_risk(script):
            continue
        key = (
            script.has_eval,
            script.has_function_constructor,
            script.has_document_write,
            script.phase,
        )
        if key in grouped:
            continue
        grouped[key] = ScriptAnalysisRecord(
            has_eval=script.has_eval,
            has_function_constructor=script.has_function_constructor,
            has_document_write=script.has_document_write,
            phase=script.phase,
        )
    return list(grouped.values())


def _script_has_risk(script: ScriptAnalysisRecord) -> bool:
    return script.has_eval or script.has_function_constructor or script.has_document_write


def _aggregate_session_replay(
    records: list[SessionReplayDetection],
) -> list[SessionReplayDetection]:
    grouped: dict[tuple[str, ScanPhase], SessionReplayDetection] = {}
    for record in records:
        key = (record.technology, record.phase)
        if key not in grouped:
            grouped[key] = SessionReplayDetection(
                technology=record.technology,
                phase=record.phase,
            )
    return list(grouped.values())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run a tracking audit scan and write the structured JSON report."
    )
    parser.add_argument(
        "url",
        nargs="?",
        default="https://example.com",
        help="URL to scan. Defaults to https://example.com.",
    )
    parser.add_argument(
        "-o",
        "--output",
        default="output.json",
        help="Output JSON path. Use '-' to print to stdout. Defaults to output.json.",
    )
    parser.add_argument(
        "--headed",
        action="store_true",
        help="Run Chromium with a visible window instead of headless mode.",
    )
    parser.add_argument(
        "--single-phase",
        action="store_true",
        help="Run only the initial visit instead of pre/accept/reject consent phases.",
    )
    parser.add_argument(
        "--timeout-ms",
        type=int,
        default=30_000,
        help="Navigation timeout in milliseconds.",
    )
    parser.add_argument(
        "--wait-after-load-ms",
        type=int,
        default=1_500,
        help="Extra wait after page load before collecting final state.",
    )
    parser.add_argument(
        "--max-value-length",
        type=int,
        default=2_048,
        help="Maximum stored POST body length before truncation.",
    )
    parser.add_argument(
        "--no-script-bodies",
        action="store_true",
        help="Do not capture script bodies for lightweight pattern analysis.",
    )
    parser.add_argument(
        "--no-pii",
        action="store_true",
        help="Disable descriptive PII pattern detection in network data.",
    )
    args = parser.parse_args(argv)

    try:
        config = ScanConfig(
            headless=not args.headed,
            timeout_ms=args.timeout_ms,
            wait_after_load_ms=args.wait_after_load_ms,
            max_value_length=args.max_value_length,
            scan_phases=not args.single_phase,
            capture_script_bodies=not args.no_script_bodies,
            detect_pii=not args.no_pii,
        )
        report = scan_url_sync(args.url, config)
        payload = report.to_json()

        if args.output == "-":
            print(payload)
        else:
            output_path = Path(args.output)
            output_path.write_text(payload + "\n", encoding="utf-8")
            print(f"Wrote tracking audit report to {output_path}", file=sys.stderr)

        return 0
    except Exception:
        import traceback

        traceback.print_exc(file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
