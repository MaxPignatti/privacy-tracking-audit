"""Deduplicate rule findings and apply lightweight confidence adjustments."""

from __future__ import annotations

import re
from collections.abc import Sequence

from legal.schema import Finding

_DETECTOR_RANK = {"regex": 0, "llm": 1, "verified": 2}

_MODAL_RE = re.compile(
    r"\b(?:may|might|can|could|will|shall|must|we\s+do\s+not|do\s+not\s+sell|non\s+vendiamo|non\s+raccogliamo)\b",
    re.IGNORECASE,
)


def _strongest_detector(findings: list[Finding]) -> str:
    best = findings[0].detector
    for f in findings[1:]:
        if _DETECTOR_RANK.get(f.detector, -1) > _DETECTOR_RANK.get(best, -1):
            best = f.detector
    return best


def _snippet_key(text: str, max_len: int = 120) -> str:
    t = re.sub(r"\s+", " ", text.strip().lower())
    return t[:max_len]


def _merged_positive_patterns(group: list[Finding]) -> list[str]:
    seen: set[str] = set()
    merged: list[str] = []
    for item in group:
        for p in item.score_trace.get("positive_patterns", []) or []:
            s = str(p)
            if s not in seen:
                seen.add(s)
                merged.append(s)
    return merged


def _merge_finding_group(
    group: list[Finding],
    *,
    trace_key: str,
    include_positive_patterns: bool = True,
) -> Finding:
    best = max(group, key=lambda x: x.confidence)
    trace = dict(best.score_trace or {})
    if include_positive_patterns:
        merged_pos = _merged_positive_patterns(group)
        if merged_pos:
            trace["positive_patterns"] = merged_pos
    trace["final_confidence"] = best.confidence
    trace[trace_key] = len(group)
    return Finding(
        id=best.id,
        category_id=best.category_id,
        category=best.category,
        risk_category=best.risk_category,
        severity=best.severity,
        confidence=best.confidence,
        label=best.label,
        rationale=best.rationale,
        detector=_strongest_detector(group),
        score_trace=trace,
        evidence=best.evidence,
    )


def merge_adjacent_similar_findings(findings: Sequence[Finding]) -> list[Finding]:
    """Collapse repeated hits for the same category, URL, and nearly identical text."""
    ordered = sorted(
        findings,
        key=lambda f: (f.evidence.url, f.evidence.paragraph_index, f.evidence.sentence_index),
    )
    groups: dict[tuple[str, str, str], list[Finding]] = {}
    key_order: list[tuple[str, str, str]] = []
    for f in ordered:
        key = (f.category_id, f.evidence.url, _snippet_key(f.evidence.text))
        if key not in groups:
            key_order.append(key)
            groups[key] = []
        groups[key].append(f)

    out: list[Finding] = []
    for key in key_order:
        grp = groups[key]
        if len(grp) == 1:
            out.append(grp[0])
            continue
        merged = _merge_finding_group(grp, trace_key="grouped_similar_occurrences", include_positive_patterns=False)
        out.append(merged)
    return out


def dedupe_findings(findings: Sequence[Finding]) -> list[Finding]:
    """Collapse rows with the same (id, evidence URL, char_offset)."""
    key_order: list[tuple[str, str, int | None]] = []
    buckets: dict[tuple[str, str, int | None], list[Finding]] = {}

    for f in findings:
        key = (f.id, f.evidence.url, f.evidence.char_offset)
        if key not in buckets:
            key_order.append(key)
            buckets[key] = []
        buckets[key].append(f)

    merged: list[Finding] = []
    for key in key_order:
        group = buckets[key]
        if len(group) == 1:
            merged.append(group[0])
            continue
        merged.append(_merge_finding_group(group, trace_key="dedupe_merged_from"))
    return merged


def dedupe_findings_by_category_url_charoffset(findings: Sequence[Finding]) -> list[Finding]:
    """Collapse rows sharing (category_id, URL, char_offset or paragraph/sentence index)."""
    key_order: list[tuple] = []
    buckets: dict[tuple, list[Finding]] = {}

    def _bucket_key(f: Finding) -> tuple:
        url = (f.evidence.url or "").split("#")[0].rstrip("/")
        co = f.evidence.char_offset
        if co is not None:
            return (f.category_id, url, "off", co)
        return (f.category_id, url, "ps", f.evidence.paragraph_index, f.evidence.sentence_index)

    for f in findings:
        key = _bucket_key(f)
        if key not in buckets:
            key_order.append(key)
            buckets[key] = []
        buckets[key].append(f)

    merged: list[Finding] = []
    for key in key_order:
        group = buckets[key]
        if len(group) == 1:
            merged.append(group[0])
            continue
        merged.append(
            _merge_finding_group(group, trace_key="dedupe_merged_from_category_location")
        )
    return merged


def shim_finding_confidence(finding: Finding) -> Finding:
    """Nudge confidence from evidence length and modal wording."""
    text = finding.evidence.text.strip()
    n = len(text)
    delta = 0.0
    if n > 0 and n < 48:
        delta -= 0.06
    if n > 140:
        delta += 0.02
    if _MODAL_RE.search(text):
        delta += 0.02

    base = float(finding.confidence)
    adj = round(max(0.0, min(1.0, base + delta)), 4)
    if adj == base:
        return finding

    trace = dict(finding.score_trace or {})
    trace["confidence_shim_delta"] = round(adj - base, 4)
    trace["final_confidence"] = adj
    return Finding(
        id=finding.id,
        category_id=finding.category_id,
        category=finding.category,
        risk_category=finding.risk_category,
        severity=finding.severity,
        confidence=adj,
        label=finding.label,
        rationale=finding.rationale,
        detector=finding.detector,
        score_trace=trace,
        evidence=finding.evidence,
    )
