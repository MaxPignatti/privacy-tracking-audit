"""High-level scan API: discovery, coverage states, and rule findings."""

from __future__ import annotations

from dataclasses import replace
from collections.abc import Sequence
from datetime import datetime, timezone
from typing import Callable, Literal
from urllib.parse import urlparse

from legal.discovery import run_discovery
from legal.findings_dedupe import (
    dedupe_findings,
    dedupe_findings_by_category_url_charoffset,
    merge_adjacent_similar_findings,
    shim_finding_confidence,
)
from legal.http_fetcher import (
    BROWSER_LIKE_USER_AGENT,
    Fetcher,
    PlaywrightFetcher,
    RequestsFetcher,
    playwright_available,
    playwright_import_help,
    requests_fetcher_like,
)
from legal.rules import (
    CLAUDETTE_RULES,
    EXTENDED_RULES,
    GDPR_SIGNAL_RULES,
    POSITIVE_DISCLOSURE_RULES,
    Rule,
    apply_rules,
)
from legal.llm_classifier import (
    DEFAULT_LLM_MODEL,
    LLMDocEntry,
    llm_classifier_available,
)
from legal.llm_pipeline import LlmPipelineConfig, run_llm_hybrid_pipeline
from legal.llm_retry import ensure_llm_logging
from legal.schema import (
    AnalysisResult,
    AttemptedUrlLogEntry,
    Coverage,
    DiscoveredDocument,
    DocumentType,
    ExtractionStatus,
    Finding,
)
from legal.document_types import content_covers_cookie_policy, content_covers_privacy_policy
from legal.url_candidates import _LOCALE_FIRST_SEGMENT, normalize_origin

ScanMode = Literal["fast", "deep"]

_DEFAULT_RULES: tuple[Rule, ...] = (
    CLAUDETTE_RULES + GDPR_SIGNAL_RULES + EXTENDED_RULES + POSITIVE_DISCLOSURE_RULES
)

_HOMEPAGE_BLOCKED_CODES = frozenset({401, 403, 429, 451})

_LLM_DOC_TYPE_ORDER: dict[DocumentType, int] = {
    DocumentType.TERMS_OF_SERVICE: 0,
    DocumentType.PRIVACY_POLICY: 1,
    DocumentType.COOKIE_POLICY: 2,
}


def _llm_doc_sort_key(page) -> tuple[int, str]:
    """Process ToS first in per-document deep scans for maximum contractual coverage."""
    order = _LLM_DOC_TYPE_ORDER.get(page.document.document_type, 99)
    return (order, page.url)


def _url_key(url: str) -> str:
    from legal.url_candidates import normalize_http_url

    return normalize_http_url(url).rstrip("/")


def _homepage_outcome(
    homepage_url: str,
    log: tuple[AttemptedUrlLogEntry, ...],
    *,
    accepted_document_count: int = 0,
) -> tuple[ExtractionStatus | None, int | None]:
    """
    Map the homepage fetch to a gate status for the rest of the scan.
    Returns (None, code) when the homepage responded with HTTP 200, or when the
    homepage was bot-blocked but at least one legal document was still discovered
    (e.g. via ``info.<domain>`` policy hosts).

    When the homepage is in a client-blocked HTTP class (401/403/429/451) and no
    legal pages were accepted, the gate is ``FAILED`` (not ``BLOCKED``): those
    slots are not “blocked by policy text”, they are unreachable to this fetcher;
    see ``coverage.limitation_codes`` and ``attempted_url_log`` for detail.
    """
    if not log:
        return ExtractionStatus.FAILED, None
    first = log[0]
    if _url_key(first.url) != _url_key(homepage_url):
        return ExtractionStatus.FAILED, first.status_code
    code = first.status_code
    if code == 200:
        return None, code
    if code == 0:
        return ExtractionStatus.FAILED, code
    if code in _HOMEPAGE_BLOCKED_CODES:
        if accepted_document_count > 0:
            return None, code
        return ExtractionStatus.FAILED, code
    if code == 404:
        return ExtractionStatus.NOT_FOUND, code
    if code >= 500:
        return ExtractionStatus.FAILED, code
    return ExtractionStatus.NOT_FOUND, code


def _docs_for_type(documents: tuple[DiscoveredDocument, ...], doc_type: DocumentType) -> list[DiscoveredDocument]:
    return [d for d in documents if d.document_type == doc_type]


def _input_locale_prefix(input_url: str) -> str | None:
    parsed = urlparse(input_url.strip())
    path = parsed.path or "/"
    m = _LOCALE_FIRST_SEGMENT.match(path)
    return m.group(1).lower() if m else None


def _tos_matches_for_coverage(
    matches: list[DiscoveredDocument], input_url: str
) -> list[DiscoveredDocument]:
    """
    When several distinct ToS translations are accepted, pick one canonical document
    for coverage / fairness gating so multilingual sites are not stuck in ``ambiguous``.
    """
    if len(matches) < 2:
        return matches
    if len({m.content_hash for m in matches}) < 2:
        return matches

    pref = _input_locale_prefix(input_url)

    def score(doc: DiscoveredDocument) -> tuple[float, float, float, str]:
        p = urlparse(doc.url.lower())
        segs = [s for s in (p.path or "").split("/") if s]
        pl = (p.path or "").lower()
        tail = segs[-1].lower() if segs else ""
        s = 0.0
        if pref and segs and segs[0].lower() == pref:
            s += 120.0
        if segs == ["terms"] or segs == ["tos"]:
            s += 100.0
        elif tail in ("terms", "tos", "terms-of-service", "terms-of-use", "terms-and-conditions", "condizioni", "termini"):
            s += 72.0
        if "/legal/terms" in pl or (len(segs) >= 2 and segs[-2].lower() == "legal" and "term" in tail):
            s += 18.0
        if any(pl.startswith(pfx) for pfx in ("/en/", "/en-us/", "/en-gb/")):
            s += 22.0
        depth = float(len(segs) if segs else 1)
        return (s, -depth, float(doc.word_count), doc.url)

    return [max(matches, key=score)]


def _privacy_matches_for_coverage(
    matches: list[DiscoveredDocument], input_url: str
) -> list[DiscoveredDocument]:
    """
    When several locale-specific privacy policies are accepted, pick one canonical URL
    for coverage rollup so translation duplicates do not force ``ambiguous``.
    """
    if len(matches) < 2:
        return matches
    if len({m.content_hash for m in matches}) < 2:
        return matches

    pref = _input_locale_prefix(input_url)

    def score(doc: DiscoveredDocument) -> tuple[float, float, float, str]:
        p = urlparse(doc.url.lower())
        segs = [s for s in (p.path or "").split("/") if s]
        pl = (p.path or "").lower()
        s = 0.0
        if pref and segs and segs[0].lower() == pref:
            s += 120.0
        if any(pl.endswith(sfx) for sfx in ("/privacy", "/privacy-policy", "/privacystatement")):
            s += 100.0
        elif segs and segs[-1].split("?")[0] in ("privacy", "privacystatement", "privacy-policy", "privacy_policy"):
            s += 85.0
        if any(
            pl.startswith(pfx)
            for pfx in (
                "/en/",
                "/en-us/",
                "/en-gb/",
                "/en_us/",
            )
        ):
            s += 28.0
        if "site-policy" in pl:
            s += 12.0
        depth = float(len(segs) if segs else 1)
        return (s, -depth, float(doc.word_count), doc.url)

    return [max(matches, key=score)]


def _extend_coverage_matches(
    documents: tuple[DiscoveredDocument, ...],
    document_bodies: dict[str, str] | None,
    *,
    primary_type: DocumentType,
    covers: Callable[..., bool],
) -> list[DiscoveredDocument]:
    """Include accepted documents whose body satisfies another policy type when bundled together."""
    matches = list(_docs_for_type(documents, primary_type))
    if not document_bodies:
        return matches
    seen = {doc.url for doc in matches}
    for doc in documents:
        if doc.url in seen:
            continue
        body = document_bodies.get(doc.url, "")
        if not body.strip():
            continue
        if covers(body, title=doc.title, url=doc.url):
            matches.append(doc)
            seen.add(doc.url)
    return matches


def _status_for_type(
    gate: ExtractionStatus | None,
    matches: list[DiscoveredDocument],
) -> ExtractionStatus:
    if gate is not None:
        return gate
    if not matches:
        return ExtractionStatus.NOT_FOUND
    if len(matches) >= 2 and len({m.content_hash for m in matches}) >= 2:
        strong = sum(1 for m in matches if m.document_type_confidence >= 0.5)
        if strong >= 2:
            return ExtractionStatus.AMBIGUOUS
    return ExtractionStatus.FOUND


def _dns_like_probe_failure(detail: str | None) -> bool:
    if not detail:
        return False
    d = detail.lower()
    return any(
        needle in d
        for needle in (
            "nameresolution",
            "name resolution",
            "getaddrinfo",
            "nodename nor servname",
            "failed to resolve",
            "could not resolve host",
            "temporary failure in name resolution",
            "name or service not known",
            "newconnectionerror",
            "eai_again",
        )
    )


def _coverage_limitation_codes(
    documents: tuple[DiscoveredDocument, ...],
    attempted_url_log: tuple[AttemptedUrlLogEntry, ...],
    input_url: str,
    normalized_origin: str,
) -> tuple[str, ...]:
    """Stable machine-readable codes for scan limitations (JSON ``coverage.limitation_codes``)."""
    from legal.url_candidates import normalize_http_url

    codes: list[str] = []
    host = (urlparse(normalized_origin).hostname or "").lower()
    path_has_segments = bool((urlparse(normalize_http_url(input_url)).path or "/").strip("/"))

    if not documents:
        if host == "outlook.cloud.microsoft" or host.endswith(".office.com"):
            codes.append("microsoft365_same_origin_discovery_requires_registry_or_browser_context")
        elif path_has_segments and len(attempted_url_log) >= 8:
            n_5xx = sum(1 for e in attempted_url_log[1:] if (e.status_code or 0) >= 500)
            if n_5xx >= 3:
                codes.append("many_server_errors_on_standard_legal_path_guesses")

        if attempted_url_log:
            hc = attempted_url_log[0].status_code or 0
            if hc == 403:
                codes.append("homepage_http_403_no_accepted_policies")
            elif hc == 429:
                codes.append("homepage_http_429_no_accepted_policies")
            elif hc == 401:
                codes.append("homepage_http_401_no_accepted_policies")
            elif hc == 451:
                codes.append("homepage_http_451_no_accepted_policies")

        if any(
            (e.status_code == 0 or e.status_code is None) and _dns_like_probe_failure(e.detail)
            for e in attempted_url_log[1:]
        ):
            codes.append("dns_resolution_error_on_policy_probe")

        if any(
            (e.status_code == 0 or e.status_code is None)
            and not _dns_like_probe_failure(e.detail)
            and (e.detail or "").strip()
            for e in attempted_url_log[1:]
        ):
            codes.append("non_dns_transport_error_on_policy_probe")

    return tuple(codes)


def _build_coverage(
    documents: tuple[DiscoveredDocument, ...],
    attempted_url_log: tuple[AttemptedUrlLogEntry, ...],
    homepage_url: str,
    *,
    input_url: str,
    normalized_origin: str,
    document_bodies: dict[str, str] | None = None,
) -> Coverage:
    gate, _ = _homepage_outcome(
        homepage_url, attempted_url_log, accepted_document_count=len(documents)
    )

    tos_matches = _tos_matches_for_coverage(
        _docs_for_type(documents, DocumentType.TERMS_OF_SERVICE),
        input_url,
    )
    privacy_primary = _docs_for_type(documents, DocumentType.PRIVACY_POLICY)
    cookie_primary = _docs_for_type(documents, DocumentType.COOKIE_POLICY)
    privacy_matches = _extend_coverage_matches(
        documents,
        document_bodies,
        primary_type=DocumentType.PRIVACY_POLICY,
        covers=content_covers_privacy_policy,
    )
    cookie_matches = _extend_coverage_matches(
        documents,
        document_bodies,
        primary_type=DocumentType.COOKIE_POLICY,
        covers=content_covers_cookie_policy,
    )
    privacy_matches = _privacy_matches_for_coverage(privacy_matches, input_url)

    tos_status = _status_for_type(gate, tos_matches)
    privacy_status = _status_for_type(gate, privacy_matches)
    cookie_status = _status_for_type(gate, cookie_matches)

    warnings: list[str] = []
    if (
        cookie_status == ExtractionStatus.FOUND
        and not cookie_primary
        and cookie_matches
    ):
        warnings.append(
            "Cookie disclosures appear bundled inside another accepted document "
            "(for example the privacy notice) rather than as a separate cookie policy page."
        )
    if (
        privacy_status == ExtractionStatus.FOUND
        and not privacy_primary
        and privacy_matches
    ):
        warnings.append(
            "Privacy transparency appears bundled inside another accepted document "
            "(for example the cookie policy) rather than as a separate privacy notice page."
        )
    if attempted_url_log and attempted_url_log[0].status_code in (403, 429) and documents:
        warnings.append(
            "Homepage was not directly accessible; some documents were reached via alternate URLs "
            "(for example an info.* policy host)."
        )
    if attempted_url_log and (attempted_url_log[0].status_code or 0) in _HOMEPAGE_BLOCKED_CODES and not documents:
        hc = attempted_url_log[0].status_code or 0
        warnings.append(
            f"Homepage returned HTTP {hc} and no legal pages were accepted after side-channel probes. "
            "Coverage statuses are failed (unreachable to this client), not blocked policy text; "
            "see limitation_codes and attempted_url_log for DNS vs HTTP probe outcomes. "
            "A browser context, a different User-Agent, known policy URLs, or a proxy may be required for some sites."
        )
    if gate is None and not _docs_for_type(documents, DocumentType.TERMS_OF_SERVICE):
        msg = "No terms-of-service document was identified in the accepted set."
        if privacy_matches or cookie_matches:
            msg += (
                " Privacy or cookie documents were found, so the scan is incomplete for contractual "
                "(ToS) fairness. Continue searching for Italian labels such as condizioni generali, "
                "termini di utilizzo, or termini e condizioni, and for common English paths (/terms, /legal/terms)."
            )
        warnings.append(msg)

    limitation_codes = _coverage_limitation_codes(
        documents, attempted_url_log, input_url, normalized_origin
    )

    return Coverage(
        tos_status=tos_status,
        privacy_policy_status=privacy_status,
        cookie_policy_status=cookie_status,
        attempted_urls=len(attempted_url_log),
        successful_documents=len(documents),
        attempted_url_log=attempted_url_log,
        warnings=tuple(warnings),
        limitation_codes=limitation_codes,
    )


def _mean(values: Sequence[float]) -> float:
    if not values:
        return 0.0
    return max(0.0, min(1.0, sum(values) / len(values)))


def _discovery_confidence(
    homepage_ok: bool,
    attempted_url_log: tuple[AttemptedUrlLogEntry, ...],
    n_accepted: int,
) -> float:
    if not homepage_ok:
        return 0.0
    n_log = len(attempted_url_log)
    probe_count = max(0, n_log - 1)
    hit_rate = n_accepted / max(1, probe_count)
    return min(1.0, 0.28 + 0.52 * hit_rate + 0.12 * min(n_accepted, 3))


def analyze_legal(
    url: str,
    *,
    fetcher: Fetcher,
    max_probe_urls: int = 30,
    rules: tuple[Rule, ...] | None = None,
    scan_mode: ScanMode = "fast",
    auto_browser_ua_on_homepage_block: bool = True,
    playwright_fallback_on_homepage_block: bool = True,
) -> AnalysisResult:
    """
    Run discovery, classify coverage, and apply clause rules.

    ``scan_mode`` is ``"fast"`` (regex only) or ``"deep"`` (regex plus LLM pipeline;
    requires ``google-genai`` and ``GEMINI_API_KEY``).

    When the homepage returns HTTP 403/429 with no accepted pages, discovery is retried
    with a browser-like User-Agent and optionally headless Playwright (disable via the
    ``auto_browser_ua_on_homepage_block`` / ``playwright_fallback_on_homepage_block`` flags).
    """
    scan_started_at = datetime.now(timezone.utc)
    active_rules = rules if rules is not None else _DEFAULT_RULES

    try:
        origin = normalize_origin(url)
    except ValueError:
        scan_finished_at = datetime.now(timezone.utc)
        empty_cov = Coverage(
            tos_status=ExtractionStatus.FAILED,
            privacy_policy_status=ExtractionStatus.FAILED,
            cookie_policy_status=ExtractionStatus.FAILED,
            attempted_urls=0,
            successful_documents=0,
            attempted_url_log=tuple(),
            warnings=("Could not parse a host from the given URL.",),
            limitation_codes=tuple(),
        )
        return AnalysisResult(
            input_url=url,
            normalized_origin="",
            documents=tuple(),
            findings=tuple(),
            coverage=empty_cov,
            discovery_confidence=0.0,
            extraction_confidence=0.0,
            classification_confidence=0.0,
            scan_started_at=scan_started_at,
            scan_finished_at=scan_finished_at,
        )

    try:
        discovery = run_discovery(url, fetcher=fetcher, max_probe_urls=max_probe_urls)
    except Exception as exc:
        scan_finished_at = datetime.now(timezone.utc)
        detail = str(exc)
        if len(detail) > 500:
            detail = detail[:497] + "..."
        failed_cov = Coverage(
            tos_status=ExtractionStatus.FAILED,
            privacy_policy_status=ExtractionStatus.FAILED,
            cookie_policy_status=ExtractionStatus.FAILED,
            attempted_urls=0,
            successful_documents=0,
            attempted_url_log=tuple(),
            warnings=(f"Discovery aborted: {detail}",),
            limitation_codes=tuple(),
        )
        return AnalysisResult(
            input_url=url,
            normalized_origin=origin,
            documents=tuple(),
            findings=tuple(),
            coverage=failed_cov,
            discovery_confidence=0.0,
            extraction_confidence=0.0,
            classification_confidence=0.0,
            scan_started_at=scan_started_at,
            scan_finished_at=scan_finished_at,
        )

    used_browser_ua_fallback = False
    log0 = discovery.attempted_url_log
    if (
        auto_browser_ua_on_homepage_block
        and isinstance(fetcher, RequestsFetcher)
        and fetcher.user_agent.strip() != BROWSER_LIKE_USER_AGENT.strip()
        and not discovery.accepted_pages
        and log0
        and (log0[0].status_code or 0) in (403, 429)
    ):
        try:
            discovery = run_discovery(
                url,
                fetcher=requests_fetcher_like(fetcher, user_agent=BROWSER_LIKE_USER_AGENT),
                max_probe_urls=max_probe_urls,
            )
            used_browser_ua_fallback = True
        except Exception:
            pass

    used_playwright_fallback = False
    playwright_note: str | None = None
    log0 = discovery.attempted_url_log
    if (
        playwright_fallback_on_homepage_block
        and isinstance(fetcher, RequestsFetcher)
        and not discovery.accepted_pages
        and log0
        and (log0[0].status_code or 0) in (403, 429)
    ):
        if not playwright_available():
            playwright_note = playwright_import_help()
        else:
            pw_fetcher: PlaywrightFetcher | None = None
            try:
                pw_timeout = float(max(15.0, min(60.0, fetcher.timeout_seconds * 2.0)))
                pw_fetcher = PlaywrightFetcher(timeout_seconds=pw_timeout)
                discovery = run_discovery(url, fetcher=pw_fetcher, max_probe_urls=max_probe_urls)
                used_playwright_fallback = True
            except Exception as exc:
                detail = str(exc)
                if len(detail) > 280:
                    detail = detail[:277] + "..."
                playwright_note = f"Playwright browser fallback failed: {detail}"
            finally:
                if pw_fetcher is not None:
                    pw_fetcher.close()

    documents = tuple(p.document for p in discovery.accepted_pages)
    homepage_url = discovery.homepage_url
    _, home_code = _homepage_outcome(
        homepage_url, discovery.attempted_url_log, accepted_document_count=len(documents)
    )
    homepage_ok = home_code == 200 or (
        home_code in _HOMEPAGE_BLOCKED_CODES and len(documents) > 0
    )

    findings: list[Finding] = []
    deep_warnings: list[str] = []
    llm_pipeline_meta: dict | None = None

    for page in discovery.accepted_pages:
        findings.extend(
            apply_rules(
                page.extracted.paragraphs,
                url=page.url,
                rules=active_rules,
                paragraph_spans=page.extracted.paragraph_spans,
                section_labels=page.extracted.section_labels,
            )
        )

    if scan_mode == "deep":
        ensure_llm_logging()
        if not llm_classifier_available():
            llm_pipeline_meta = {
                "skipped": True,
                "reason": "google-genai not installed or GEMINI_API_KEY missing",
            }
            deep_warnings.append(
                "Deep scan was requested but google-genai is not installed or "
                "GEMINI_API_KEY is not set. "
                "Add GEMINI_API_KEY to your .env file "
                "(free key: https://aistudio.google.com/apikey)"
            )
        elif discovery.accepted_pages:
            llm_pages = sorted(discovery.accepted_pages, key=_llm_doc_sort_key)
            llm_docs: list[LLMDocEntry] = [
                (
                    page.extracted.paragraphs,
                    page.url,
                    page.document.document_type.value.replace("_", " "),
                    page.extracted.paragraph_spans,
                    page.extracted.section_labels,
                )
                for page in llm_pages
            ]
            try:
                llm_result = run_llm_hybrid_pipeline(
                    llm_docs,
                    config=LlmPipelineConfig.deep_accurate(),
                    model_id=DEFAULT_LLM_MODEL,
                )
                findings.extend(llm_result.findings)
                llm_pipeline_meta = llm_result.meta
            except Exception as exc:
                detail = str(exc)
                if len(detail) > 280:
                    detail = detail[:277] + "..."
                llm_pipeline_meta = {
                    "failed": True,
                    "error": detail,
                }
                deep_warnings.append(f"LLM classifier failed: {detail}")
            if llm_pipeline_meta:
                counts = llm_pipeline_meta.get("parse_status_counts") or {}
                failed = (counts.get("failed", 0) or 0) + (counts.get("api_error", 0) or 0)
                recovered = counts.get("truncated_recovered", 0) or 0
                if failed:
                    deep_warnings.append(
                        f"LLM discovery failed on {failed} document(s); see "
                        "llm_pipeline.per_document for parse_status. Regex findings preserved."
                    )
                if recovered:
                    deep_warnings.append(
                        f"LLM discovery recovered {recovered} truncated response(s) — "
                        "trailing items may be missing."
                    )
        else:
            llm_pipeline_meta = {
                "skipped": True,
                "reason": "no accepted documents to analyze",
            }

    findings = dedupe_findings(findings)
    findings = merge_adjacent_similar_findings(findings)
    findings = dedupe_findings_by_category_url_charoffset(findings)
    findings = [shim_finding_confidence(f) for f in findings]

    document_bodies = {
        page.url: "\n\n".join(page.extracted.paragraphs) for page in discovery.accepted_pages
    }
    coverage = _build_coverage(
        documents,
        discovery.attempted_url_log,
        homepage_url,
        input_url=url,
        normalized_origin=origin,
        document_bodies=document_bodies,
    )
    if used_browser_ua_fallback:
        fb_msg = (
            "Discovery was automatically retried with a browser-like User-Agent after the homepage "
            "returned HTTP 403 or 429 with the default fetcher User-Agent."
        )
        if discovery.accepted_pages:
            fb_msg += " Additional policy pages were accepted on the retry."
        else:
            fb_msg += " No additional policy pages were accepted on the retry."
        coverage = replace(coverage, warnings=(fb_msg,) + tuple(coverage.warnings))

    pw_msgs: list[str] = []
    if used_playwright_fallback:
        pw_msgs.append(
            "Discovery was rerun using headless Playwright (Chromium) after HTTP 403 or 429 "
            "persisted on the homepage with Requests-based fetching."
        )
        if discovery.accepted_pages:
            pw_msgs[-1] += " Additional policy pages were accepted on that run."
        else:
            pw_msgs[-1] += " No additional policy pages were accepted on that run."
    if playwright_note:
        pw_msgs.append(playwright_note)
    if pw_msgs:
        coverage = replace(coverage, warnings=tuple(pw_msgs) + tuple(coverage.warnings))
    if deep_warnings:
        coverage = replace(coverage, warnings=tuple(deep_warnings) + tuple(coverage.warnings))

    disc_conf = _discovery_confidence(homepage_ok, discovery.attempted_url_log, len(documents))
    ext_conf = _mean([d.extraction_confidence for d in documents])
    cls_conf = _mean([d.document_type_confidence for d in documents])

    scan_finished_at = datetime.now(timezone.utc)
    return AnalysisResult(
        input_url=url,
        normalized_origin=origin,
        documents=documents,
        findings=tuple(findings),
        coverage=coverage,
        discovery_confidence=disc_conf,
        extraction_confidence=ext_conf,
        classification_confidence=cls_conf,
        scan_started_at=scan_started_at,
        scan_finished_at=scan_finished_at,
        llm_pipeline_meta=llm_pipeline_meta,
    )
