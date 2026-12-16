"""Rule matching engine with negation and exception handling."""

from __future__ import annotations

import re
from dataclasses import dataclass

from legal.segmentation import split_sentences
from legal.schema import Evidence, Finding, Severity


@dataclass(frozen=True)
class Rule:
    id: str
    category_id: str
    category: str
    severity: Severity
    base_confidence: float
    label: str
    rationale: str
    positive_patterns: tuple[re.Pattern[str], ...]
    negative_patterns: tuple[re.Pattern[str], ...]
    exception_patterns: tuple[re.Pattern[str], ...]
    exception_suppresses: bool = False


def _negation_scan_text(paragraph: str, sentence: str, *, pad: int = 220) -> str:
    """
    Span used to evaluate ``negative_patterns`` alongside the current sentence.

    Legal pages often split a negated clause across sentence-like chunks (e.g. ``;``),
    so matching negatives only against ``sentence`` can miss ``… non si basa sulla profilazione``.
    """
    sent = sentence.strip()
    if not sent:
        return paragraph
    pos = paragraph.find(sent)
    if pos == -1 and len(sent) > 40:
        pos = paragraph.find(sent[:40])
    if pos == -1:
        return sent
    lo = max(0, pos - pad)
    hi = min(len(paragraph), pos + len(sent) + pad)
    return paragraph[lo:hi]


def _sentence_offsets_in_paragraph(paragraph: str, sentences: list[str]) -> list[int]:
    offsets: list[int] = []
    cursor = 0
    for sent in sentences:
        needle = sent.strip()
        if not needle:
            offsets.append(cursor)
            continue
        pos = paragraph.find(needle, cursor)
        if pos == -1:
            pos = paragraph.find(needle, 0)
        if pos == -1:
            pos = cursor
        offsets.append(pos)
        cursor = pos + len(needle)
    return offsets


def apply_rules(
    paragraphs: tuple[str, ...],
    *,
    url: str,
    rules: tuple[Rule, ...],
    paragraph_spans: tuple[tuple[int, int], ...] | None = None,
    section_labels: tuple[str | None, ...] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    use_spans = paragraph_spans is not None and len(paragraph_spans) == len(paragraphs)
    use_sections = section_labels is not None and len(section_labels) == len(paragraphs)

    for p_idx, paragraph in enumerate(paragraphs):
        sentences = split_sentences(paragraph)
        offsets_in_para = _sentence_offsets_in_paragraph(paragraph, sentences)
        para_start = paragraph_spans[p_idx][0] if use_spans else 0

        for s_idx, sentence in enumerate(sentences):
            for rule in rules:
                positive_hits = [p.pattern for p in rule.positive_patterns if p.search(sentence)]
                if not positive_hits:
                    continue
                neg_scan = _negation_scan_text(paragraph, sentence)
                negative_hits = [
                    p.pattern
                    for p in rule.negative_patterns
                    if p.search(sentence) or p.search(neg_scan)
                ]
                if negative_hits:
                    continue
                confidence = rule.base_confidence
                exception_hits = [p.pattern for p in rule.exception_patterns if p.search(paragraph)]
                if exception_hits and rule.exception_suppresses:
                    continue
                if exception_hits:
                    confidence = max(0.0, confidence - 0.3)

                fairness_context: str | None = None
                if rule.category_id in ("cat_behavioral_profiling", "cat_data_use_for_ads"):
                    cap = 8000
                    fairness_context = paragraph if len(paragraph) <= cap else paragraph[:cap]

                char_offset: int | None = None
                if use_spans and s_idx < len(offsets_in_para):
                    char_offset = para_start + offsets_in_para[s_idx]

                section = section_labels[p_idx] if use_sections else None

                trace: dict[str, object] = {
                    "base_confidence": rule.base_confidence,
                    "positive_patterns": positive_hits,
                    "negative_patterns": negative_hits,
                    "exception_patterns": exception_hits,
                    "exception_penalty": 0.3 if exception_hits else 0.0,
                    "final_confidence": round(min(1.0, confidence), 4),
                }
                if fairness_context is not None:
                    trace["fairness_context"] = fairness_context

                findings.append(
                    Finding(
                        id=rule.id,
                        category_id=rule.category_id,
                        category=rule.category,
                        risk_category=rule.category,
                        severity=rule.severity,
                        confidence=round(min(1.0, confidence), 4),
                        label=rule.label,
                        rationale=rule.rationale,
                        detector="regex",
                        score_trace=trace,
                        evidence=Evidence(
                            url=url,
                            section=section,
                            paragraph_index=p_idx,
                            sentence_index=s_idx,
                            text=sentence.strip(),
                            char_offset=char_offset,
                        ),
                    )
                )
    return findings
