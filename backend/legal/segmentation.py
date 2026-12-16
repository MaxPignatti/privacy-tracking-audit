"""Sentence and paragraph boundary helpers for policy text."""

from __future__ import annotations

import re


def normalize_inline_whitespace(text: str) -> str:
    return re.sub(r"\s+", " ", text.replace("\r\n", "\n").replace("\r", "\n")).strip()


def split_sentences(paragraph: str) -> list[str]:
    """
    Split a paragraph into sentence-like units.

    Uses end punctuation and semicolon boundaries common in legal lists.
    """
    text = normalize_inline_whitespace(paragraph)
    if not text:
        return []

    # Semicolon often separates independent clauses in policies.
    clause_chunks: list[str] = []
    for semi_part in re.split(r";\s+", text):
        semi_part = semi_part.strip()
        if not semi_part:
            continue
        # Sentence-ending punctuation followed by space (English-style).
        sent_pieces = re.split(r"(?<=[.!?])\s+", semi_part)
        for piece in sent_pieces:
            p = piece.strip()
            if p:
                clause_chunks.append(p)

    return clause_chunks if clause_chunks else [text]
