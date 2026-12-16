from legal.findings_dedupe import (
    dedupe_findings,
    dedupe_findings_by_category_url_charoffset,
    merge_adjacent_similar_findings,
)
from legal.rules import (
    CLAUDETTE_RULES,
    EXTENDED_RULES,
    GDPR_SIGNAL_RULES,
    POSITIVE_DISCLOSURE_RULES,
    apply_rules,
    category_meta,
)
from legal.schema import Evidence, Finding, Severity


def test_rules_detect_positive_clauses() -> None:
    paragraphs = (
        "By using the service you agree to binding arbitration and waive class actions.",
        "We may change these terms at any time at our sole discretion.",
    )
    findings = apply_rules(paragraphs, url="https://example.com/terms", rules=CLAUDETTE_RULES)
    categories = {f.category for f in findings}
    category_ids = {f.category_id for f in findings}
    assert "arbitration" in categories
    assert "unilateral_change" in categories
    assert "cat_arbitration" in category_ids
    assert "cat_unilateral_change" in category_ids


def test_rules_apply_negation_and_exception_handling() -> None:
    paragraphs = (
        "We do not share with affiliates for marketing. We share only with consent.",
        "Data is kept as long as necessary.",
    )
    findings = apply_rules(paragraphs, url="https://example.com/privacy", rules=GDPR_SIGNAL_RULES)
    categories = [f.category for f in findings]
    assert "broad_third_party_sharing" not in categories
    assert "ambiguous_retention" in categories


def test_rules_gdpr_legitimate_interest_signal() -> None:
    paragraphs = ("We rely on legitimate interests when delivering the service.",)
    findings = apply_rules(paragraphs, url="https://example.com/privacy", rules=GDPR_SIGNAL_RULES)
    assert any(f.category_id == "cat_legal_basis_legitimate_interest" for f in findings)


def test_rules_exception_lowers_confidence() -> None:
    paragraphs = (
        "You agree to binding arbitration except where prohibited by law.",
    )
    findings = apply_rules(paragraphs, url="https://example.com/terms", rules=CLAUDETTE_RULES)
    arbitration = [f for f in findings if f.category == "arbitration"]
    assert arbitration
    assert arbitration[0].confidence <= 0.82
    assert arbitration[0].score_trace["base_confidence"] == 0.82
    assert arbitration[0].score_trace["exception_penalty"] == 0.3
    assert arbitration[0].score_trace["final_confidence"] == arbitration[0].confidence


def test_rules_detect_italian_variants() -> None:
    paragraphs = (
        "Utilizzando il servizio accetti l'arbitrato vincolante e l'azione collettiva e' esclusa.",
        "Possiamo modificare i termini in qualsiasi momento a nostra discrezione.",
        "Puoi revocare il consenso e opporsi al trattamento dei dati personali.",
    )
    findings = apply_rules(paragraphs, url="https://example.com/it/termini", rules=CLAUDETTE_RULES + GDPR_SIGNAL_RULES)
    category_ids = {f.category_id for f in findings}
    assert "cat_arbitration" in category_ids
    assert "cat_unilateral_change" in category_ids
    assert "cat_consent_withdrawal" in category_ids


def test_rules_no_false_arbitration_on_statutory_arbitrato_rituale() -> None:
    paragraphs = (
        "Per quanto non previsto, si applicano le norme del Codice di Procedura Civile relative all'arbitrato rituale.",
    )
    findings = apply_rules(paragraphs, url="https://example.com/statuto", rules=CLAUDETTE_RULES)
    assert not any(f.category_id == "cat_arbitration" for f in findings)


def test_rules_no_false_broad_sharing_for_cookie_third_party_infrastructure() -> None:
    paragraphs = (
        "I cookie vengono anche inseriti da terze parti che abbiamo ingaggiato.",
        "Le informazioni possono venire rispedite ai server di terze parti durante la visita.",
    )
    findings = apply_rules(paragraphs, url="https://example.com/cookie-policy", rules=GDPR_SIGNAL_RULES)
    assert not any(f.category_id == "cat_broad_third_party_sharing" for f in findings)


def test_rules_broad_sharing_when_data_explicitly_shared() -> None:
    paragraphs = (
        "We may share personal information with third parties for marketing purposes.",
        "Possiamo condividere i vostri dati personali con terze parti per finalità commerciali.",
    )
    findings = apply_rules(paragraphs, url="https://example.com/privacy", rules=GDPR_SIGNAL_RULES)
    assert any(f.category_id == "cat_broad_third_party_sharing" for f in findings)


def test_rules_no_vague_wording_on_bylaws_exemplary_council() -> None:
    paragraphs = ("Spetta, pertanto, fra l'altro, a titolo esemplificativo, al Consiglio;",)
    findings = apply_rules(paragraphs, url="https://example.com/statuto", rules=GDPR_SIGNAL_RULES)
    assert not any(f.category_id == "cat_vague_wording" for f in findings)


def test_rules_vague_wording_detects_open_ended_privacy_style() -> None:
    paragraphs = (
        "We may collect personal data for any purpose including but not limited to analytics.",
        "Il trattamento può avere luogo per qualsiasi finalità del trattamento dei dati.",
    )
    findings = apply_rules(paragraphs, url="https://example.com/privacy", rules=GDPR_SIGNAL_RULES)
    assert any(f.category_id == "cat_vague_wording" for f in findings)


def test_rules_consent_withdrawal_revocare_questo_consenso() -> None:
    paragraphs = (
        "hai il diritto di revocare questo consenso e di eliminare i tuoi dati personali.",
    )
    findings = apply_rules(paragraphs, url="https://acquadela.it/cookie-policy", rules=GDPR_SIGNAL_RULES)
    assert any(f.category_id == "cat_consent_withdrawal" for f in findings)


def test_rules_data_portability_diritto_di_trasferire() -> None:
    paragraphs = (
        "Diritto di trasferire i tuoi dati: hai il diritto di richiedere tutti i tuoi dati dal controllore e trasferirli tutti quanti ad un altro controllore.",
    )
    findings = apply_rules(paragraphs, url="https://acquadela.it/cookie-policy", rules=GDPR_SIGNAL_RULES)
    assert any(f.category_id == "cat_data_portability" for f in findings)


def test_rules_right_of_access_italian_and_english() -> None:
    paragraphs = (
        "Diritto di accesso: hai il diritto ad accedere ai tuoi dati personali dei quali siamo a conoscenza.",
        "You have the right of access to your personal data.",
    )
    findings = apply_rules(paragraphs, url="https://acquadela.it/cookie-policy", rules=GDPR_SIGNAL_RULES)
    assert sum(1 for f in findings if f.category_id == "cat_right_of_access") == 2


def test_rules_right_to_rectification_covers_rectification_and_erasure() -> None:
    paragraphs = (
        "Diritto di rettifica: hai il diritto di completare, correggere, cancellare o bloccare i tuoi dati personali quando lo desideri.",
    )
    findings = apply_rules(paragraphs, url="https://acquadela.it/cookie-policy", rules=GDPR_SIGNAL_RULES)
    assert any(f.category_id == "cat_right_to_rectification" for f in findings)


def test_rules_right_to_complaint_italian_and_english() -> None:
    paragraphs = (
        "hai anche il diritto di presentare un reclamo all'autorità di vigilanza.",
        "You have the right to lodge a complaint with the supervisory authority.",
    )
    findings = apply_rules(paragraphs, url="https://acquadela.it/cookie-policy", rules=GDPR_SIGNAL_RULES)
    assert sum(1 for f in findings if f.category_id == "cat_right_to_complaint") == 2


def test_rules_automated_decisions_requires_art22_style_language() -> None:
    paragraphs = (
        "Hai il diritto di non essere soggetto a una decisione basata unicamente sul trattamento automatizzato, "
        "che produca effetti giuridici o incida in modo analogo significativamente sulla tua persona.",
    )
    findings = apply_rules(paragraphs, url="https://example.com/privacy", rules=GDPR_SIGNAL_RULES)
    assert any(f.category_id == "cat_automated_decisions" for f in findings)


def test_rules_profiling_for_ads_not_classified_as_automated_decisions() -> None:
    from legal.analysis import _DEFAULT_RULES

    paragraphs = (
        "I cookie di marketing/tracciamento sono utilizzati per creare profili utente per visualizzare pubblicità "
        "o per tracciare l'utente su questo sito web o su diversi siti web.",
    )
    findings = apply_rules(paragraphs, url="https://acquadela.it/cookie-policy", rules=_DEFAULT_RULES)
    assert not any(f.category_id == "cat_automated_decisions" for f in findings)
    assert any(
        f.category_id in ("cat_behavioral_profiling", "cat_data_use_for_ads", "cat_third_party_tracking")
        for f in findings
    )


def test_rules_extended_broad_license_grant() -> None:
    paragraphs = (
        "By submitting content you grant us a worldwide, royalty-free, sublicensable license to use your posts.",
    )
    findings = apply_rules(paragraphs, url="https://example.com/terms", rules=EXTENDED_RULES)
    assert any(f.category_id == "cat_broad_license_grant" for f in findings)


def test_rules_extended_data_ads_negative_in_same_sentence() -> None:
    paragraphs = ("We do not use personal data for advertising purposes.",)
    findings = apply_rules(paragraphs, url="https://example.com/privacy", rules=EXTENDED_RULES)
    assert not any(f.category_id == "cat_data_use_for_ads" for f in findings)


def test_rules_extended_data_sale_to_third_parties() -> None:
    paragraphs = (
        "We may sell your personal information to third-party advertising partners.",
    )
    findings = apply_rules(paragraphs, url="https://example.com/privacy", rules=EXTENDED_RULES)
    assert any(f.category_id == "cat_data_sale_to_third_parties" for f in findings)


def test_rules_extended_data_sale_negative() -> None:
    paragraphs = ("We do not sell your personal information to anyone.",)
    findings = apply_rules(paragraphs, url="https://example.com/privacy", rules=EXTENDED_RULES)
    assert not any(f.category_id == "cat_data_sale_to_third_parties" for f in findings)


def test_rules_extended_name_likeness_rights() -> None:
    paragraphs = (
        "We may use your name, photo, or likeness in marketing and advertising materials.",
    )
    findings = apply_rules(paragraphs, url="https://example.com/terms", rules=EXTENDED_RULES)
    assert any(f.category_id == "cat_name_likeness_rights" for f in findings)


def test_rules_extended_auto_renewal() -> None:
    paragraphs = (
        "Your subscription automatically renews each month unless you cancel before the renewal date.",
    )
    findings = apply_rules(paragraphs, url="https://example.com/terms", rules=EXTENDED_RULES)
    assert any(f.category_id == "cat_auto_renewal" for f in findings)


def test_rules_extended_auto_renewal_negative() -> None:
    paragraphs = ("This is a one-time purchase and does not auto-renew.",)
    findings = apply_rules(paragraphs, url="https://example.com/terms", rules=EXTENDED_RULES)
    assert not any(f.category_id == "cat_auto_renewal" for f in findings)


def test_rules_extended_category_meta_registered() -> None:
    assert len(EXTENDED_RULES) == 17
    for rule in EXTENDED_RULES:
        assert category_meta(rule.category_id) is not None


def test_default_rules_include_extended() -> None:
    from legal.analysis import _DEFAULT_RULES

    assert any(r.id == "e_broad_license_grant" for r in _DEFAULT_RULES)
    assert any(r.id == "p_user_protective_disclosures" for r in _DEFAULT_RULES)


def test_dedupe_findings_merges_same_location() -> None:
    ev = Evidence(
        url="https://example.com/p",
        section=None,
        paragraph_index=0,
        sentence_index=0,
        text="Same sentence.",
        char_offset=5,
    )
    a = Finding(
        id="rule_x",
        category_id="cat_x",
        category="x",
        risk_category="x",
        severity=Severity.MEDIUM,
        confidence=0.7,
        label="L",
        rationale="R",
        score_trace={"positive_patterns": ["p1"], "final_confidence": 0.7},
        evidence=ev,
    )
    b = Finding(
        id="rule_x",
        category_id="cat_x",
        category="x",
        risk_category="x",
        severity=Severity.MEDIUM,
        confidence=0.85,
        label="L",
        rationale="R",
        score_trace={"positive_patterns": ["p2"], "final_confidence": 0.85},
        evidence=ev,
    )
    out = dedupe_findings([a, b])
    assert len(out) == 1
    assert out[0].confidence == 0.85
    assert out[0].score_trace["positive_patterns"] == ["p1", "p2"]
    assert out[0].score_trace.get("dedupe_merged_from") == 2


def test_extended_behavioral_profiling_suppresses_no_profiling_ad_sentence() -> None:
    for paragraph in (
        "Verrà infatti erogata pubblicità che non si basa sulla profilazione.",
        "Verrà erogata pubblicità che non si basa sulla profilazione.",
        "Verrà erogata pubblicità che non si basa sulla; profilazione.",
    ):
        findings = apply_rules((paragraph,), url="https://example.com/cookies", rules=EXTENDED_RULES)
        assert not any(f.category_id == "cat_behavioral_profiling" for f in findings), repr(paragraph)


def test_extended_behavioral_profiling_suppresses_senza_finalita_di_profilazione() -> None:
    paragraph = (
        "I dati saranno trattati senza alcuna finalità di profilazione individuale, "
        "solo per le finalità indicate."
    )
    findings = apply_rules((paragraph,), url="https://example.com/privacy-privati.htm", rules=EXTENDED_RULES)
    assert not any(f.category_id == "cat_behavioral_profiling" for f in findings)


def test_extended_contact_upload_ignores_rubricazione_annunci() -> None:
    paragraphs = ("Subito.it si riserva il diritto alla rubricazione degli annunci.",)
    findings = apply_rules(paragraphs, url="https://example.com/tos", rules=EXTENDED_RULES)
    assert not any(f.category_id == "cat_contact_data_upload" for f in findings)


def test_merge_adjacent_similar_findings_collapses_duplicate_snippets() -> None:
    ev0 = Evidence(
        url="https://example.com/p",
        section="s",
        paragraph_index=0,
        sentence_index=0,
        text="Same policy sentence about arbitration here.",
        char_offset=0,
    )
    ev1 = Evidence(
        url="https://example.com/p",
        section="s",
        paragraph_index=1,
        sentence_index=0,
        text="Same policy sentence about arbitration here.",
        char_offset=100,
    )
    a = Finding(
        id="rule_x",
        category_id="cat_arbitration",
        category="arbitration",
        risk_category="arbitration",
        severity=Severity.MEDIUM,
        confidence=0.71,
        label="L",
        rationale="R",
        score_trace={"final_confidence": 0.71},
        evidence=ev0,
    )
    b = Finding(
        id="rule_x",
        category_id="cat_arbitration",
        category="arbitration",
        risk_category="arbitration",
        severity=Severity.MEDIUM,
        confidence=0.8,
        label="L",
        rationale="R",
        score_trace={"final_confidence": 0.8},
        evidence=ev1,
    )
    out = merge_adjacent_similar_findings([a, b])
    assert len(out) == 1
    assert out[0].confidence == 0.8
    assert out[0].score_trace.get("grouped_similar_occurrences") == 2


def test_dedupe_findings_by_category_url_char_offset_merges_same_slot() -> None:
    ev = Evidence(
        url="https://example.com/informativa_cookies.html",
        section=None,
        paragraph_index=0,
        sentence_index=14,
        text="successivamente, ad intervalli di 6 mesi.",
        char_offset=2626,
    )
    a = Finding(
        id="e_behavioral_profiling",
        category_id="cat_behavioral_profiling",
        category="behavioral_profiling",
        risk_category="behavioral_profiling",
        severity=Severity.MEDIUM,
        confidence=0.65,
        label="L",
        rationale="R",
        score_trace={"positive_patterns": ["p1"], "final_confidence": 0.65},
        evidence=ev,
    )
    b = Finding(
        id="e_behavioral_profiling_dup",
        category_id="cat_behavioral_profiling",
        category="behavioral_profiling",
        risk_category="behavioral_profiling",
        severity=Severity.MEDIUM,
        confidence=0.65,
        label="L",
        rationale="R",
        score_trace={"positive_patterns": ["p2"], "final_confidence": 0.65},
        evidence=ev,
    )
    out = dedupe_findings_by_category_url_charoffset([a, b])
    assert len(out) == 1
    assert out[0].score_trace.get("dedupe_merged_from_category_location") == 2


def test_rules_positive_disclosure_no_sale() -> None:
    paragraphs = ("We do not sell your personal data.",)
    findings = apply_rules(paragraphs, url="https://example.com/privacy", rules=POSITIVE_DISCLOSURE_RULES)
    assert any(f.category_id == "cat_user_protective_disclosures" for f in findings)


def test_rules_positive_disclosure_deletion_notice() -> None:
    paragraphs = ("We will notify you at least 30 days before material changes to these terms.",)
    findings = apply_rules(paragraphs, url="https://example.com/terms", rules=POSITIVE_DISCLOSURE_RULES)
    assert any(f.id == "p_fair_process_and_notice" for f in findings)


def test_rules_positive_disclosure_arbitration_opt_out() -> None:
    paragraphs = ("You may opt out of binding arbitration within thirty days.",)
    findings = apply_rules(paragraphs, url="https://example.com/terms", rules=POSITIVE_DISCLOSURE_RULES)
    assert any(f.id == "p_fair_process_and_notice" for f in findings)


def test_rules_extended_profiling_skips_learn_more_pointer() -> None:
    paragraphs = (
        "You can also see our Privacy Policy to learn more about how we personalize your experience.",
    )
    findings = apply_rules(paragraphs, url="https://example.com/tos", rules=EXTENDED_RULES)
    assert not any(f.category_id == "cat_behavioral_profiling" for f in findings)


def test_account_suspension_no_fp_user_termination() -> None:
    paragraphs = (
        "If you wish to terminate this Contract at any time, you can do so by closing your account.",
    )
    findings = apply_rules(paragraphs, url="https://example.com/legal/user-agreement", rules=EXTENDED_RULES)
    assert not any(f.category_id == "cat_account_suspension_no_notice" for f in findings)


def test_account_suspension_no_fp_mutual_with_notice() -> None:
    paragraphs = ("Both you and LinkedIn may terminate this Contract at any time with notice to the other.",)
    findings = apply_rules(paragraphs, url="https://example.com/legal/user-agreement", rules=EXTENDED_RULES)
    assert not any(f.category_id == "cat_account_suspension_no_notice" for f in findings)


def test_account_suspension_tp_provider_unilateral() -> None:
    paragraphs = ("We may suspend your account at any time without notice.",)
    findings = apply_rules(paragraphs, url="https://example.com/terms", rules=EXTENDED_RULES)
    assert any(f.category_id == "cat_account_suspension_no_notice" for f in findings)


def test_choice_of_law_no_fp_bare_legge_applicabile() -> None:
    """Facebook-style incidental 'legge applicabile' should not trigger choice_of_law."""
    paragraphs = (
        "Non autorizzati dalla legge applicabile a raccogliere o utilizzare tali informazioni.",
        "Salvo la limitazione prevista dalla legge applicabile, Meta non è responsabile per danni indiretti.",
    )
    findings = apply_rules(paragraphs, url="https://facebook.com/privacy", rules=CLAUDETTE_RULES)
    assert not any(f.category_id == "cat_choice_of_law" for f in findings)


def test_choice_of_law_detects_governing_law_phrases() -> None:
    paragraphs = (
        "Il presente accordo è regolato dalla legge italiana.",
        "These terms are governed by the laws of the State of California.",
    )
    findings = apply_rules(paragraphs, url="https://example.com/terms", rules=CLAUDETTE_RULES)
    assert any(f.category_id == "cat_choice_of_law" for f in findings)


def test_limitation_liability_italian_patterns() -> None:
    paragraphs = (
        "In nessun caso Meta sarà responsabile per danni indiretti o consequenziali.",
        "La responsabilità complessiva è limitata al massimale di responsabilità previsto.",
    )
    findings = apply_rules(paragraphs, url="https://example.com/terms", rules=CLAUDETTE_RULES)
    assert any(f.category_id == "cat_limitation_of_liability" for f in findings)


def test_unilateral_change_italian_linked_section_patterns() -> None:
    paragraphs = (
        "Ci riserviamo il diritto di modificare le presenti condizioni in qualsiasi momento.",
        "Possiamo aggiornare le presenti condizioni a nostra discrezione.",
    )
    findings = apply_rules(paragraphs, url="https://example.com/it/termini", rules=CLAUDETTE_RULES)
    assert any(f.category_id == "cat_unilateral_change" for f in findings)


def test_arbitration_italian_foro_arbitrale() -> None:
    paragraphs = ("Le controversie devono essere risolte mediante arbitrato vincolante.",)
    findings = apply_rules(paragraphs, url="https://example.com/terms", rules=CLAUDETTE_RULES)
    assert any(f.category_id == "cat_arbitration" for f in findings)
