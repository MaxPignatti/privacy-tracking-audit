"""Regression tests for Italian inflection coverage of ``cat_choice_of_law``."""

from __future__ import annotations

from legal.rules import CLAUDETTE_RULES, apply_rules


def _fires_choice_of_law(text: str) -> bool:
    findings = apply_rules((text,), url="t://choice", rules=CLAUDETTE_RULES)
    return any(f.category_id == "cat_choice_of_law" for f in findings)


def test_italian_choice_of_law_inflections_match() -> None:
    samples = (
        "Le presenti Condizioni sono disciplinate dalla legge italiana e "
        "dovranno essere interpretate secondo la stessa.",
        "La presente Informativa e' disciplinata dalla legge italiana.",
        "Il contratto e' disciplinato dalla legge italiana.",
        "I rapporti tra le parti sono disciplinati dalla legge italiana.",
        "Le clausole sono regolate dalla legge dello Stato.",
        "L'esecuzione del contratto e' regolata dalla legge italiana.",
        "La presente clausola e' soggetta alla legge della Repubblica Italiana.",
    )
    for text in samples:
        assert _fires_choice_of_law(text), repr(text)


def test_no_false_positive_on_generic_legge_phrase() -> None:
    text = "Si applicheranno le limitazioni previste ai sensi della legge applicabile."
    assert not _fires_choice_of_law(text)
