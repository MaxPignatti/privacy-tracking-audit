"""Tests for legal-page metadata extraction."""

from legal.metadata import (
    extract_jurisdiction,
    extract_metadata,
    extract_region,
)


def test_extract_metadata_iso_last_updated_and_effective_date() -> None:
    text = (
        "These Terms of Service apply to all users.\n"
        "Last updated: 2025-03-10.\n"
        "Effective date: 2025-04-01.\n"
        "These Terms are governed by the laws of the State of California, USA."
    )
    md = extract_metadata(text)
    assert md.last_updated == "2025-03-10"
    assert md.effective_date == "2025-04-01"


def test_extract_metadata_named_month_italian() -> None:
    text = "Ultimo aggiornamento: 12 marzo 2024. In vigore dal 1 aprile 2024."
    md = extract_metadata(text)
    assert md.last_updated == "2024-03-12"
    assert md.effective_date == "2024-04-01"


def test_extract_metadata_european_numeric_date() -> None:
    text = "Last updated 14/03/2025. Some content follows."
    md = extract_metadata(text)
    assert md.last_updated == "2025-03-14"


def test_extract_metadata_returns_none_when_absent() -> None:
    md = extract_metadata("Just a generic page without dates or jurisdictions.")
    assert md.last_updated is None
    assert md.effective_date is None
    assert md.jurisdiction is None
    assert md.region is None


def test_extract_jurisdiction_governing_law_clause() -> None:
    text = (
        "These Terms shall be governed by the laws of the State of California "
        "without regard to conflict of laws."
    )
    assert extract_jurisdiction(text) == "State of California"


def test_extract_jurisdiction_courts_of_clause() -> None:
    text = "Any disputes shall be brought before the courts located in Dublin, Ireland."
    j = extract_jurisdiction(text)
    assert j is not None
    assert "Dublin" in j


def test_extract_jurisdiction_italian_clause() -> None:
    text = (
        "Le presenti condizioni sono regolate dalle leggi della Repubblica Italiana. "
        "Foro competente di Milano."
    )
    j = extract_jurisdiction(text)
    assert j is not None
    assert "Repubblica Italiana" in j or "Milano" in j


def test_extract_region_eu_signal() -> None:
    text = "These terms apply to users in the European Union and reference GDPR."
    assert extract_region(text) == "EU"


def test_extract_region_uk_signal() -> None:
    text = "Disputes are governed by English law and subject to England and Wales courts."
    assert extract_region(text) == "UK"


def test_extract_region_italy_signal() -> None:
    text = "Il servizio si rivolge a utenti in Italia secondo il Codice del Consumo."
    assert extract_region(text) == "IT"
