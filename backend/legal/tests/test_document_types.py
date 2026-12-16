from legal.document_types import (
    classify_document,
    content_covers_cookie_policy,
    content_covers_privacy_policy,
)
from legal.schema import DocumentType


def test_classify_document_terms() -> None:
    doc_type, confidence = classify_document(
        "https://example.com/terms",
        "Terms of Service",
        "By using this service you agree to these terms.",
    )
    assert doc_type == DocumentType.TERMS_OF_SERVICE
    assert confidence >= 0.7


def test_classify_document_privacy() -> None:
    doc_type, confidence = classify_document(
        "https://example.com/privacy-policy",
        "Privacy Policy",
        "This privacy policy explains how personal data is processed.",
    )
    assert doc_type == DocumentType.PRIVACY_POLICY
    assert confidence >= 0.8


def test_classify_user_agreement_prefers_terms_over_privacy_boilerplate() -> None:
    """Cross-links to a privacy policy must not classify a user agreement as privacy."""
    doc_type, confidence = classify_document(
        "https://example.com/legal/user-agreement",
        "User Agreement",
        "Please also read our Privacy Policy. By using the service you agree to these terms. "
        "These terms describe prohibited conduct and may suspend or terminate accounts for violations.",
    )
    assert doc_type == DocumentType.TERMS_OF_SERVICE
    assert confidence >= 0.7


def test_classify_user_agreement_as_tos() -> None:
    text = (
        "User Agreement. These terms are binding. "
        "Governing law and dispute rules apply to your use of the service."
    )
    doc_type, confidence = classify_document("https://example.com/legal/terms", "Welcome", text)
    assert doc_type == DocumentType.TERMS_OF_SERVICE
    assert confidence >= 0.85


def test_classify_cookie_policy() -> None:
    text = (
        "cookie cookie cookie cookie cookie. "
        "We explain browser storage and how to opt-out of cookies for advertising partners."
    )
    doc_type, confidence = classify_document("https://example.com/en/cookie-settings", "Cookies", text)
    assert doc_type == DocumentType.COOKIE_POLICY
    assert confidence >= 0.85


def test_classify_privacy_policy_unaffected() -> None:
    text = (
        "This privacy policy explains how we collect and use personal data. "
        "The data controller describes retention, processors, and your GDPR rights. "
        "Contact the data protection officer for questions about personal data."
    )
    doc_type, confidence = classify_document(
        "https://example.com/privacy-policy",
        "Privacy Policy",
        text,
    )
    assert doc_type == DocumentType.PRIVACY_POLICY
    assert confidence >= 0.8


def test_tos_wins_over_privacy_mixed() -> None:
    """Modern ToS often references personal data; stacked ToS signals must still win."""
    text = (
        "User Agreement. These terms govern your use of the service. "
        "By using the service you agree to these terms. "
        "Prohibited conduct includes misuse of personal data. "
        "Governing law and limitation of liability apply. "
        "We describe how we process personal data for service delivery only."
    )
    doc_type, confidence = classify_document(
        "https://example.com/legal/terms",
        "User Agreement",
        text,
    )
    assert doc_type == DocumentType.TERMS_OF_SERVICE
    assert confidence >= 0.85


def test_classify_privacy_url_resists_tos_boilerplate_in_body() -> None:
    """Dedicated /privacy pages often cite Terms of Service; path + title should still win."""
    body = (
        "Privacy Policy. These terms of service are incorporated by reference. "
        "By using the service you agree to these terms. Governing law and limitation of liability. "
        "This privacy policy explains how we collect and use personal data. "
        "The data controller and data protection officer handle your personal data. "
        "Your rights under the GDPR include access and erasure."
    )
    doc_type, confidence = classify_document(
        "https://cursor.com/en-US/privacy",
        "Privacy Policy",
        body,
    )
    assert doc_type == DocumentType.PRIVACY_POLICY
    assert confidence >= 0.7


def test_classify_cookie_tracciamento_path_prefers_cookie_policy() -> None:
    text = (
        "Cookie e tracciamento. Politica cookie e tecnologie di tracciamento. "
        "cookie cookie cookie. Strictly necessary cookies and third-party cookies. "
        "Browser storage and how to opt-out of cookies."
    ) * 8
    doc_type, confidence = classify_document(
        "https://virtuale.unibo.it/didattica/protezione-dati/cookie-e-tracciamento",
        "Cookie e tracciamento",
        text,
    )
    assert doc_type == DocumentType.COOKIE_POLICY
    assert confidence >= 0.7


def test_classify_note_legali_as_unknown_legal() -> None:
    text = (
        "Note legali. Informazioni legali sul sito. "
        "Dati societari e riferimenti normativi. Contatti per comunicazioni istituzionali."
    ) * 30
    doc_type, confidence = classify_document(
        "https://example.it/it/note-legali",
        "Note legali",
        text,
    )
    assert doc_type == DocumentType.UNKNOWN_LEGAL
    assert confidence >= 0.6


def test_classify_document_unknown() -> None:
    doc_type, confidence = classify_document(
        "https://example.com/about",
        "About",
        "Welcome to our company page.",
    )
    assert doc_type == DocumentType.UNKNOWN_LEGAL
    assert confidence <= 0.35


def test_classify_document_statuto_url_boosts_confidence() -> None:
    doc_type, confidence = classify_document(
        "https://example.com/index.php/statuto",
        "Statuto – Example APS",
        "Articolo 1. L'associazione è disciplinata dal presente statuto.",
    )
    assert doc_type == DocumentType.UNKNOWN_LEGAL
    assert confidence >= 0.6


def test_classify_document_statuto_in_body_only_does_not_boost() -> None:
    """Footer boilerplate must not raise unknown_legal confidence for activity pages."""
    body = "Per maggiori informazioni consultare lo Statuto dell'associazione. " * 25
    doc_type, confidence = classify_document(
        "https://example.com/index.php/attivita/kung-fu",
        "Kung Fu e Tai Chi – Example",
        body,
    )
    assert doc_type == DocumentType.UNKNOWN_LEGAL
    assert confidence < 0.5


def test_classify_marketing_privacy_title_is_unknown_legal() -> None:
    """Brave-style changelog pages must not be typed as binding privacy_policy (B2)."""
    text = (
        "This post describes privacy updates and new protections. "
        "We care about privacy and security features for our users. "
        "Personal data and GDPR rights may be mentioned in passing."
    ) * 25
    doc_type, confidence = classify_document(
        "https://brave.com/privacy-updates/january-2026/",
        "Privacy updates — January 2026",
        text,
    )
    assert doc_type == DocumentType.UNKNOWN_LEGAL
    assert confidence < 0.75


def test_classify_privacy_protection_security_features_title() -> None:
    body = (
        "Privacy Protection & Security Features. Learn about product capabilities. "
        "This page highlights browser features and is not the standalone privacy policy."
    ) * 30
    doc_type, _confidence = classify_document(
        "https://brave.com/shields/privacy-features/",
        "Privacy Protection & Security Features",
        body,
    )
    assert doc_type == DocumentType.UNKNOWN_LEGAL


def test_classify_canonical_privacy_path_overrides_marketing_phrase_in_title() -> None:
    """Dedicated /privacy URLs remain privacy_policy even if the title echoes marketing wording."""
    text = (
        "Privacy Policy. This privacy policy explains how we collect and use personal data. "
        "The data controller and data protection officer handle your personal data. "
        "Your rights under the GDPR include access and erasure."
    ) * 20
    doc_type, confidence = classify_document(
        "https://brave.com/privacy/",
        "Privacy Policy",
        text,
    )
    assert doc_type == DocumentType.PRIVACY_POLICY
    assert confidence >= 0.7


# ---------------------------------------------------------------------------
# Redirect / effective_url tests — probe URL vs final (canonical) URL
# ---------------------------------------------------------------------------


def test_facebook_legal_terms_probe_redirect_classified_as_tos() -> None:
    """
    Regression: https://www.facebook.com/legal/terms was classified as
    unknown_legal (0.35) because classify_document received the *probe* URL
    (/legal/) rather than the *effective* URL (/legal/terms) after the redirect.

    With effective_url supplied, /legal/terms must be recognised as ToS.
    """
    # Minimal Italian ToS text — no English phrases, so only the URL signal
    # distinguishes ToS from unknown.
    text = "Condizioni d\u2019uso. Usando Facebook, accetti le presenti condizioni d\u2019uso."
    doc_type, confidence = classify_document(
        "https://www.facebook.com/legal/",        # probe URL (what was fetched)
        "Condizioni d\u2019uso di Meta",
        text,
        effective_url="https://www.facebook.com/legal/terms",  # final URL after redirect
    )
    assert doc_type == DocumentType.TERMS_OF_SERVICE
    assert confidence >= 0.85


def test_legal_terms_effective_url_wins_over_bare_legal_probe() -> None:
    """/legal/ probe redirecting to /legal/terms must be typed ToS via effective_url."""
    text = "Terms and conditions apply. You agree to these terms of use."
    doc_type, confidence = classify_document(
        "https://example.com/legal/",
        "Terms",
        text,
        effective_url="https://example.com/legal/terms",
    )
    assert doc_type == DocumentType.TERMS_OF_SERVICE
    assert confidence >= 0.85


def test_legal_slash_probe_without_effective_url_still_uses_body_signals() -> None:
    """
    When effective_url is omitted the probe URL alone is used; a /legal/ probe
    URL carries no ToS fragment, so classification falls back to body signals.
    Enough English ToS phrases in the body must still win.
    """
    text = (
        "User Agreement. These terms are binding. "
        "By using the service you agree to these terms. "
        "Governing law and limitation of liability apply."
    )
    doc_type, confidence = classify_document(
        "https://example.com/legal/",
        "User Agreement",
        text,
    )
    assert doc_type == DocumentType.TERMS_OF_SERVICE
    assert confidence >= 0.85


def test_effective_url_tos_fragment_wins_even_with_privacy_heavy_text() -> None:
    """
    Even when the ToS page cross-links heavily to the privacy policy (common for
    Facebook-style meta-platforms), the effective_url /legal/terms path must
    dominate and produce TERMS_OF_SERVICE.
    """
    text = (
        "Condizioni d\u2019uso di Meta. "
        "Per sapere come raccogliamo i tuoi dati consulta l\u2019Informativa sulla privacy. "
        "Titolare del trattamento. I tuoi diritti. GDPR. "
        "Privacy policy. Data protection officer. Your personal data. "
        "How we collect and use personal data. "
    ) * 40
    doc_type, confidence = classify_document(
        "https://www.facebook.com/legal/",
        "Condizioni d\u2019uso di Meta",
        text,
        effective_url="https://www.facebook.com/legal/terms",
    )
    assert doc_type == DocumentType.TERMS_OF_SERVICE
    assert confidence >= 0.85


def test_effective_url_does_not_affect_callers_without_redirect() -> None:
    """
    Callers that already pass the canonical URL directly (no redirect) must
    produce the same result whether or not they supply effective_url.
    """
    url = "https://example.com/legal/terms"
    text = "These terms of service govern your use of the platform."
    result_without = classify_document(url, "Terms", text)
    result_with = classify_document(url, "Terms", text, effective_url=url)
    assert result_without == result_with
    assert result_without[0] == DocumentType.TERMS_OF_SERVICE


def test_instagram_legal_terms_effective_url() -> None:
    """/legal/terms path on a different platform is also covered."""
    text = "Condizioni d\u2019uso. Accettando, l\u2019utente acconsente alle condizioni."
    doc_type, confidence = classify_document(
        "https://www.instagram.com/legal/",
        "Condizioni d\u2019uso",
        text,
        effective_url="https://www.instagram.com/legal/terms",
    )
    assert doc_type == DocumentType.TERMS_OF_SERVICE
    assert confidence >= 0.85


def test_privacy_redirect_not_misclassified_as_tos() -> None:
    """
    A /legal/ probe that redirects to a privacy-policy URL must still be
    classified as PRIVACY_POLICY, not ToS.
    """
    text = (
        "Privacy Policy. This privacy policy explains how we collect and use personal data. "
        "Data controller and data protection officer. Your rights under the GDPR."
    ) * 15
    doc_type, confidence = classify_document(
        "https://example.com/legal/",
        "Privacy Policy",
        text,
        effective_url="https://example.com/legal/privacy-policy",
    )
    assert doc_type == DocumentType.PRIVACY_POLICY
    assert confidence >= 0.8


def test_classify_tos_without_terms_label_in_url_or_title() -> None:
    """Contractual body on a non-standard path must still type as ToS."""
    text = (
        "By using this platform you agree to be bound by this agreement. "
        "Governing law and limitation of liability apply. "
        "Disputes shall be resolved through binding arbitration. "
        "We may suspend or terminate your account for prohibited conduct. "
        "Indemnification and disclaimer of warranties are described below."
    ) * 4
    doc_type, confidence = classify_document(
        "https://example.com/legal/user-conditions",
        "Platform Rules",
        text,
    )
    assert doc_type == DocumentType.TERMS_OF_SERVICE
    assert confidence >= 0.68


def test_classify_privacy_without_privacy_in_title() -> None:
    """Data-protection body on /trust/data must type as privacy without 'Privacy Policy' title."""
    text = (
        "This notice explains how we collect personal information we collect from users. "
        "The data controller describes legal basis for processing and retention periods. "
        "Data subject rights include the right to erasure and access. "
        "Contact our data protection officer for GDPR requests."
    ) * 3
    doc_type, confidence = classify_document(
        "https://example.com/trust/data",
        "Your Data",
        text,
    )
    assert doc_type == DocumentType.PRIVACY_POLICY
    assert confidence >= 0.68


def test_classify_cookie_without_cookie_policy_title() -> None:
    """Cookie/consent body on a preferences URL must type as cookie policy."""
    text = (
        "We use strictly necessary cookies and analytics cookies on this site. "
        "Third-party cookies may be set by advertising partners. "
        "You can manage cookie preferences and opt-out of cookies below. "
        "cookie cookie cookie. Browser storage and tracking technologies are explained here."
    ) * 2
    doc_type, confidence = classify_document(
        "https://example.com/preferences",
        "Site Settings",
        text,
    )
    assert doc_type == DocumentType.COOKIE_POLICY
    assert confidence >= 0.68


def test_classify_conditions_of_use_path() -> None:
    text = (
        "Conditions of use. Acceptance of these conditions is required to use the service. "
        "Binding agreement between you and the company. Limitation of liability applies."
    )
    doc_type, confidence = classify_document(
        "https://example.com/legal/conditions-of-use",
        "Welcome",
        text,
    )
    assert doc_type == DocumentType.TERMS_OF_SERVICE
    assert confidence >= 0.85


# ---------------------------------------------------------------------------
# Privacy slug fallback — regression for subito.it-style misclassification
# ---------------------------------------------------------------------------


_PRIVACY_BODY_IT = (
    "Informativa privacy per gli utenti della piattaforma. "
    "Titolare del trattamento è la società. Base giuridica del trattamento e finalità. "
    "I tuoi diritti GDPR includono accesso, rettifica, cancellazione e portabilità. "
    "Il responsabile della protezione dei dati può essere contattato via email. "
    "Cookie e tecnologie di tracciamento sono trattati separatamente nella cookie policy, "
    "tuttavia menzioniamo qui i cookie tecnici utilizzati per la fornitura del servizio. "
    "Strictly necessary cookies and third-party cookies may be used by partners. "
    "Browser storage e opt-out of cookies sono spiegati nella cookie policy."
) * 4


def test_classify_privacy_privati_slug_with_cookie_body_signals() -> None:
    """
    Italian privacy notices (subito.it, immobiliare.it) often discuss cookies extensively
    under GDPR Art. 13 — the privacy slug in the URL must dominate the cookie body signals.
    """
    doc_type, confidence = classify_document(
        "https://info.subito.it/policies/privacy-privati.htm",
        "",
        _PRIVACY_BODY_IT,
    )
    assert doc_type == DocumentType.PRIVACY_POLICY
    assert confidence >= 0.7


def test_classify_privacy_professionisti_slug_with_cookie_body_signals() -> None:
    doc_type, confidence = classify_document(
        "https://info.subito.it/policies/privacy-professionisti.htm",
        "",
        _PRIVACY_BODY_IT,
    )
    assert doc_type == DocumentType.PRIVACY_POLICY
    assert confidence >= 0.7


def test_classify_informativa_slug_recognised_as_privacy() -> None:
    doc_type, _ = classify_document(
        "https://example.it/legal/informativa-privacy.htm",
        "",
        _PRIVACY_BODY_IT,
    )
    assert doc_type == DocumentType.PRIVACY_POLICY


def test_classify_privacy_clienti_slug_recognised_as_privacy() -> None:
    doc_type, _ = classify_document(
        "https://example.com/legal/privacy-clienti",
        "",
        _PRIVACY_BODY_IT,
    )
    assert doc_type == DocumentType.PRIVACY_POLICY


def test_content_covers_cookie_policy_inside_privacy_notice() -> None:
    assert content_covers_cookie_policy(
        _PRIVACY_BODY_IT,
        title="Informativa privacy",
        url="https://example.it/privacy",
    )


def test_content_covers_privacy_policy_from_dedicated_slug() -> None:
    assert content_covers_privacy_policy(
        "Short notice about personal data.",
        url="https://example.it/privacy-policy",
    )


def test_classify_cookie_policy_when_url_clearly_cookie() -> None:
    """The privacy slug fix must not steal away genuine cookie-policy URLs."""
    text = (
        "Cookie policy. Strictly necessary cookies and third-party cookies. "
        "Browser storage and opt-out of cookies. Manage cookie preferences. "
        "Analytics cookies and advertising cookies are explained below."
    ) * 4
    doc_type, _ = classify_document(
        "https://info.subito.it/policies/cookies.htm",
        "Cookie policy",
        text,
    )
    assert doc_type == DocumentType.COOKIE_POLICY


def test_classify_privacy_updates_marketing_page_still_unknown_legal() -> None:
    """The expanded slug list must not accidentally re-route marketing pages."""
    text = (
        "Privacy updates blog post. This release brings privacy improvements. "
        "Personal data and GDPR rights are mentioned in passing only."
    ) * 25
    doc_type, _ = classify_document(
        "https://brave.com/privacy-updates/january-2026/",
        "Privacy updates — January 2026",
        text,
    )
    assert doc_type == DocumentType.UNKNOWN_LEGAL

