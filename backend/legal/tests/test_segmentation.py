"""Tests for sentence/paragraph segmentation helpers."""

from legal.segmentation import split_sentences


def test_split_sentences_on_punctuation() -> None:
    semicolon = "You may use the service; you agree to these terms."
    assert len(split_sentences(semicolon)) == 2
    assert "agree" in split_sentences(semicolon)[1].lower()

    period = "First sentence here. Second sentence follows."
    assert len(split_sentences(period)) == 2
