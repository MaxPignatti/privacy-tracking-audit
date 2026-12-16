"""
Regression tests for ``cat_user_protective_disclosures`` precision.

These guards lock in the Task-8 narrowing: clauses that already trigger a
dedicated GDPR-rights category (``cat_consent_withdrawal``,
``cat_data_portability``, ``cat_right_to_rectification``, ...) must not
*also* fire ``cat_user_protective_disclosures``, because the dedicated rules
already carry the positive-disclosure semantics via
``fairness.USER_RIGHTS_CATEGORIES``.
"""

from __future__ import annotations

from legal.rules import (
    CLAUDETTE_RULES,
    EXTENDED_RULES,
    GDPR_SIGNAL_RULES,
    POSITIVE_DISCLOSURE_RULES,
    apply_rules,
)

_ALL = CLAUDETTE_RULES + GDPR_SIGNAL_RULES + EXTENDED_RULES + POSITIVE_DISCLOSURE_RULES


def _fired(text: str) -> set[str]:
    return {f.category_id for f in apply_rules((text,), url="t://upd", rules=_ALL)}


# ---------------------------------------------------------------------------
# Dedicated GDPR-rights rules must own these clauses (no UPD duplicate)
# ---------------------------------------------------------------------------


def test_withdraw_consent_only_fires_consent_withdrawal() -> None:
    fired = _fired(
        "You may withdraw your consent at any time by contacting the data protection officer."
    )
    assert "cat_consent_withdrawal" in fired
    assert "cat_user_protective_disclosures" not in fired


def test_data_portability_only_fires_portability() -> None:
    fired = _fired(
        "You may request a copy of your personal data in a structured, machine-readable format "
        "under the right to data portability."
    )
    assert "cat_data_portability" in fired
    assert "cat_user_protective_disclosures" not in fired


def test_portabilita_dei_dati_does_not_fire_upd_it() -> None:
    fired = _fired(
        "Hai diritto alla portabilita dei dati e puoi richiedere la copia dei dati in un formato strutturato."
    )
    assert "cat_data_portability" in fired
    assert "cat_user_protective_disclosures" not in fired


def test_right_to_rectification_only_fires_rectification() -> None:
    fired = _fired(
        "You have the right to rectification of inaccurate personal data and the right to erasure of "
        "data no longer needed."
    )
    assert "cat_right_to_rectification" in fired
    assert "cat_user_protective_disclosures" not in fired


# ---------------------------------------------------------------------------
# Genuine UPD clauses must still fire
# ---------------------------------------------------------------------------


def test_no_sale_disclosure_still_fires_upd() -> None:
    fired = _fired("We do not sell your personal information to third parties.")
    assert "cat_user_protective_disclosures" in fired


def test_content_ownership_still_fires_upd() -> None:
    fired = _fired(
        "We do not claim ownership of your content; you retain all rights to content you upload."
    )
    assert "cat_user_protective_disclosures" in fired


def test_request_deletion_fires_upd() -> None:
    fired = _fired(
        "You may request deletion of your personal data at any time and we will erase it within 30 days."
    )
    assert "cat_user_protective_disclosures" in fired


def test_advance_notice_with_any_material_changes_fires_upd() -> None:
    """Pattern allows optional ``any|all`` between "before" and "material changes"."""
    fired = _fired(
        "We will notify you at least 30 days before any material changes to these Terms take effect."
    )
    assert "cat_user_protective_disclosures" in fired


def test_advance_notice_without_any_still_fires_upd() -> None:
    fired = _fired(
        "We will notify you at least 30 days before material changes to these Terms take effect."
    )
    assert "cat_user_protective_disclosures" in fired


def test_genuine_opt_out_still_fires_upd() -> None:
    fired = _fired(
        "You may opt-out of interest-based advertising at any time using the link in our settings."
    )
    assert "cat_user_protective_disclosures" in fired
