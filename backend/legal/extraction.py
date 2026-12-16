"""Extraction baseline for legal pages."""

from __future__ import annotations

import hashlib
import re
import warnings
from dataclasses import dataclass

import trafilatura
from bs4 import BeautifulSoup, XMLParsedAsHTMLWarning
from langdetect import LangDetectException, detect

warnings.filterwarnings("ignore", category=XMLParsedAsHTMLWarning)


def _paragraph_blocks_from_text(text: str) -> list[str]:
    chunks = re.split(r"\n\s*\n+", text.replace("\r\n", "\n"))
    return [c.strip() for c in chunks if c.strip()]


@dataclass(frozen=True)
class ExtractedDocument:
    title: str | None
    headings: tuple[str, ...]
    paragraphs: tuple[str, ...]
    language: str | None
    word_count: int
    content_hash: str
    boilerplate_ratio: float
    paragraph_spans: tuple[tuple[int, int], ...] = ()
    section_labels: tuple[str | None, ...] = ()


def _sha256_prefixed(text: str) -> str:
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def _safe_lang(text: str) -> str | None:
    try:
        sample = text[:4000].strip()
        if not sample:
            return None
        return detect(sample)
    except LangDetectException:
        return None


def _count_words(text: str) -> int:
    return len(re.findall(r"\b[\w'-]+\b", text, flags=re.UNICODE))


def _paragraph_spans(paragraphs: tuple[str, ...]) -> tuple[tuple[int, int], ...]:
    spans: list[tuple[int, int]] = []
    pos = 0
    for i, para in enumerate(paragraphs):
        if i:
            pos += 2
        start = pos
        pos += len(para)
        spans.append((start, pos))
    return tuple(spans)


def _content_root(soup: BeautifulSoup) -> BeautifulSoup:
    for sel in ("main", '[role="main"]', "article"):
        node = soup.select_one(sel)
        if node:
            return node
    return soup.body or soup


def _dom_sectioned_paragraphs(soup: BeautifulSoup) -> tuple[list[str], list[str | None]]:
    root = _content_root(soup)
    stack: list[tuple[int, str]] = []
    paragraphs: list[str] = []
    sections: list[str | None] = []

    def current_section() -> str | None:
        if not stack:
            return None
        return " › ".join(h for _, h in stack)

    for el in root.find_all(["h1", "h2", "h3", "h4", "p", "li"], recursive=True):
        if el.name in ("h1", "h2", "h3", "h4"):
            level = int(el.name[1])
            text = el.get_text(" ", strip=True)
            if not text:
                continue
            while stack and stack[-1][0] >= level:
                stack.pop()
            stack.append((level, text))
            continue
        if el.name == "p":
            if any(a.name == "li" for a in el.parents):
                continue
        elif el.name == "li":
            if any(a.name == "li" for a in el.parents):
                continue
        else:
            continue

        text = el.get_text(" ", strip=True)
        if len(text) < 2:
            continue
        paragraphs.append(text)
        sections.append(current_section())

    return paragraphs, sections


def extract_document(html: str, *, url: str = "") -> ExtractedDocument:
    """
    Extract readable legal text from raw HTML.
    Primary extractor: trafilatura when the DOM is thin; otherwise prefer DOM-ordered
    blocks with nearest heading section labels.
    """
    raw_text = BeautifulSoup(html, "lxml").get_text(" ", strip=True)
    raw_words = _count_words(raw_text)

    primary_text = trafilatura.extract(
        html,
        url=url or None,
        include_comments=False,
        include_tables=False,
        favor_precision=True,
    )

    soup = BeautifulSoup(html, "lxml")
    for bad in soup(["script", "style", "noscript"]):
        bad.decompose()

    title_tag = soup.find("title")
    title = title_tag.get_text(strip=True) if title_tag else None
    headings = [h.get_text(" ", strip=True) for h in soup.find_all(["h1", "h2", "h3"])]
    headings = [h for h in headings if h]

    p_tags = [p.get_text(" ", strip=True) for p in soup.find_all("p")]
    p_tags = [p for p in p_tags if p]
    body_text = (soup.body or soup).get_text("\n", strip=True)

    dom_paras, dom_secs = _dom_sectioned_paragraphs(soup)

    paragraphs_list: list[str]
    section_labels_list: list[str | None]

    if len(dom_paras) >= 2:
        paragraphs_list = dom_paras
        section_labels_list = dom_secs
    elif primary_text and len(primary_text.strip()) >= 80:
        parsed = _paragraph_blocks_from_text(primary_text)
        if parsed and len(p_tags) < 2:
            paragraphs_list = parsed
        elif len(p_tags) >= 2:
            paragraphs_list = list(p_tags)
        else:
            paragraphs_list = parsed or (list(p_tags) if p_tags else _paragraph_blocks_from_text(body_text))
            if not paragraphs_list and body_text.strip():
                paragraphs_list = [body_text.strip()]
        section_labels_list = [None] * len(paragraphs_list)
    else:
        if len(p_tags) >= 2:
            paragraphs_list = list(p_tags)
        else:
            paragraphs_list = _paragraph_blocks_from_text(body_text)
            if not paragraphs_list and body_text.strip():
                paragraphs_list = [body_text.strip()]
        if len(dom_secs) == len(paragraphs_list):
            section_labels_list = list(dom_secs)
        else:
            section_labels_list = [None] * len(paragraphs_list)

    paragraphs_tuple = tuple(paragraphs_list)
    if len(section_labels_list) != len(paragraphs_tuple):
        section_labels_list = [None] * len(paragraphs_tuple)

    merged = "\n\n".join(paragraphs_tuple).strip()
    word_count = _count_words(merged)
    content_hash = _sha256_prefixed(merged)
    language = _safe_lang(merged)

    cleaned_words = max(word_count, 1)
    if raw_words <= 0:
        boilerplate_ratio = 0.0
    else:
        boilerplate_ratio = max(0.0, min(1.0, 1.0 - (cleaned_words / raw_words)))

    spans = _paragraph_spans(paragraphs_tuple)
    sections_tuple = tuple(section_labels_list[: len(paragraphs_tuple)])

    return ExtractedDocument(
        title=title,
        headings=tuple(headings[:50]),
        paragraphs=paragraphs_tuple,
        language=language,
        word_count=word_count,
        content_hash=content_hash,
        boilerplate_ratio=float(boilerplate_ratio),
        paragraph_spans=spans,
        section_labels=sections_tuple,
    )


def extraction_confidence(extracted: ExtractedDocument) -> float:
    wc_score = min(1.0, extracted.word_count / 500.0)
    headings_score = 1.0 if extracted.headings else 0.6
    clean_score = 1.0 - extracted.boilerplate_ratio
    section_boost = 0.05 if any(extracted.section_labels) else 0.0
    return max(0.0, min(1.0, (0.5 * wc_score) + (0.3 * headings_score) + (0.2 * clean_score) + section_boost))
