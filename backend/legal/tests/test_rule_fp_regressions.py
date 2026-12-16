"""
Regression tests for rule false positives surfaced by the labeled benchmark.

These guards lock in the narrow patches applied to:

* ``cat_account_suspension_no_notice`` — the "with or without notice" phrase
  is ambiguous about notice (it belongs to ``cat_unilateral_termination``),
  so it must no longer co-fire here.
* ``cat_data_sale_to_third_parties`` — Italian protective phrasings such as
  "non vendiamo i dati personali a terze parti" must be recognised as
  protective disclosures, not as a data sale.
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
    return {f.category_id for f in apply_rules((text,), url="t://x", rules=_ALL)}


# ---------------------------------------------------------------------------
# cat_account_suspension_no_notice
# ---------------------------------------------------------------------------


def test_with_or_without_notice_does_not_fire_no_notice() -> None:
    """Boilerplate "with or without notice" is ambiguous; keep it as unilateral_termination only."""
    text = "We may terminate your account at any time, for any reason or no reason, with or without notice to you."
    fired = _fired(text)
    assert "cat_unilateral_termination" in fired
    assert "cat_account_suspension_no_notice" not in fired


def test_with_or_without_prior_notice_does_not_fire_no_notice() -> None:
    text = "We reserve the right to suspend the service with or without prior notice."
    fired = _fired(text)
    assert "cat_account_suspension_no_notice" not in fired


def test_con_o_senza_preavviso_does_not_fire_no_notice_it() -> None:
    text = "Possiamo terminare l'account in qualsiasi momento, con o senza preavviso all'utente."
    fired = _fired(text)
    assert "cat_account_suspension_no_notice" not in fired


def test_genuine_without_prior_notice_still_fires() -> None:
    """Make sure the negative pattern did not break the genuine no-notice signal."""
    text = "We may terminate or disable your account immediately without prior notice for any breach of these Terms."
    fired = _fired(text)
    assert "cat_account_suspension_no_notice" in fired


def test_genuine_immediately_terminate_still_fires() -> None:
    text = "We may immediately suspend or disable accounts that violate our policies."
    fired = _fired(text)
    assert "cat_account_suspension_no_notice" in fired


# ---------------------------------------------------------------------------
# cat_data_sale_to_third_parties
# ---------------------------------------------------------------------------


def test_non_vendiamo_i_dati_personali_does_not_fire_sale() -> None:
    """Italian "Non vendiamo i dati personali a terze parti" is protective, not a sale."""
    text = "Non vendiamo i dati personali a terze parti e non li utilizziamo per finalita estranee."
    fired = _fired(text)
    assert "cat_data_sale_to_third_parties" not in fired


def test_non_venderemo_dati_does_not_fire_sale() -> None:
    text = "Non venderemo i dati degli utenti a partner pubblicitari."
    fired = _fired(text)
    assert "cat_data_sale_to_third_parties" not in fired


def test_non_vendiamo_le_informazioni_does_not_fire_sale() -> None:
    text = "Non vendiamo le informazioni personali raccolte tramite il sito ad alcuna terza parte."
    fired = _fired(text)
    assert "cat_data_sale_to_third_parties" not in fired


def test_dati_non_saranno_venduti_does_not_fire_sale() -> None:
    text = "I dati personali non saranno venduti a terze parti per finalita di marketing."
    fired = _fired(text)
    assert "cat_data_sale_to_third_parties" not in fired


def test_genuine_italian_sale_still_fires() -> None:
    text = "La Societa potra' vendere i dati personali degli utenti a terze parti per finalita commerciali."
    fired = _fired(text)
    assert "cat_data_sale_to_third_parties" in fired


def test_genuine_english_sale_still_fires() -> None:
    text = "We may sell your personal information to third parties and business partners for advertising."
    fired = _fired(text)
    assert "cat_data_sale_to_third_parties" in fired
