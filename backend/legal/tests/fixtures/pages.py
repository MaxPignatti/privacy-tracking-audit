"""Shared HTML bodies for offline legal-module tests."""

# --- Homepages ---

HOME_FOOTER_TERMS = """
<html><body>
  <footer>
    <a href="/terms">Terms of Service</a>
  </footer>
</body></html>
"""

HOME_FOOTER_TERMS_AND_PRIVACY = """
<html><body>
  <footer>
    <a href="/terms">Terms of Service</a>
    <a href="/privacy">Privacy Policy</a>
  </footer>
</body></html>
"""

HOME_PRIVACY_ONLY = """
<html><body>
  <footer>
    <a href="/privacy">Privacy Policy</a>
  </footer>
</body></html>
"""

HOME_TWO_TERMS_LINKS = """
<html><body><footer>
  <a href="/terms">Terms</a>
  <a href="/legal/terms">Legal Terms</a>
</footer></body></html>
"""

HOME_ITALIAN_TERMS_LINK = """
<html><body>
  <nav>
    <a href="/it/termini">Termini e condizioni</a>
  </nav>
</body></html>
"""

# --- Accepted legal-like pages (enough words + signals for validate_legal_page) ---

_TERMS_CORE_EN = (
    "These terms of service explain the agreement governing your use of this service. "
    "Dispute resolution may include binding arbitration in your jurisdiction. "
    "We may change these terms at any time at our sole discretion. "
    "The privacy policy explains how we process personal data, your rights, consent, "
    "cookie preferences, information retention, liability limits, and governing law. "
    "You may terminate use of the service as described in this policy."
)

_TERMS_BODY_EN = "\n".join(f"<p>{_TERMS_CORE_EN}</p>" for _ in range(12))


def html_valid_terms(*, extra: str = "") -> str:
    """English ToS-like page; optional marker string changes the content hash."""
    return f"""
<html><head><title>Terms of Service</title></head><body>
{_TERMS_BODY_EN}
<p>Marker: {extra}</p>
</body></html>
"""


_PRIVACY_LENGTH_FILLER = "\n".join(
    (
        f"<p>Annex section {i}: we describe categories of personal data, purposes and legal bases for processing, "
        f"retention criteria, recipients including processors, international transfers when applicable, and your "
        f"rights of access, rectification, erasure, restriction, portability, objection, and withdrawal of consent.</p>"
    )
    for i in range(1, 45)
)


def html_valid_privacy(*, extra: str = "") -> str:
    return f"""
<html><head><title>Privacy Policy</title></head><body>
<p>This privacy policy describes how we handle your data.</p>
<p>Cookie policy references and governing law may apply.</p>
<p>Limitation of liability for data processing is outlined herein.</p>
<p>Additional content for validation word count and extraction scoring.</p>
<p>Additional content for validation word count and extraction scoring.</p>
<p>Additional content for validation word count and extraction scoring.</p>
<p>Additional content for validation word count and extraction scoring.</p>
{_PRIVACY_LENGTH_FILLER}
<p>Marker: {extra}</p>
</body></html>
"""


def html_terms_italian_path(*, extra: str = "") -> str:
    """Simulates /it/termini: Italian shell with English legal hooks so validation passes."""
    para = (
        "<p>Benvenuto. Terms of service e privacy policy: data processing, consent, rights, "
        "information, liability, governing law, cookie policy, agreement terms apply to this service.</p>\n"
    )
    return f"""
<html><head><title>Termini e condizioni</title></head><body>
{para * 14}
<p>Marker: {extra}</p>
</body></html>
"""


def html_valid_terms_it(*, extra: str = "") -> str:
    core = (
        "<p>Termini di servizio: binding arbitration, terms of service, privacy policy, data processing, "
        "consent, rights, information, liability, governing law, cookie policy, agreement e terminate account. "
        "Possiamo modificare i termini in qualsiasi momento a nostra discrezione.</p>\n"
    )
    return f"""
<html><head><title>Termini di Servizio</title></head><body>
{core * 14}
<p>Marker: {extra}</p>
</body></html>
"""


def html_valid_privacy_it(*, extra: str = "") -> str:
    return f"""
<html><head><title>Informativa privacy</title></head><body>
<p>Condividiamo dati con terze parti solo con il consenso quando necessario.</p>
<p>Puoi revocare il consenso e esercitare il diritto di opposizione al trattamento.</p>
<p>I dati possono essere trasferiti fuori dallo SEE in paesi terzi con garanzie adeguate.</p>
<p>La portabilita dei dati e disponibile in formato strutturato e leggibile da dispositivo automatico.</p>
<p>Paragrafo aggiuntivo per mantenere stabile la validazione automatica del test.</p>
{_PRIVACY_LENGTH_FILLER}
<p>Marker: {extra}</p>
</body></html>
"""


# --- Rejected candidates ---

HTML_SHORT_INVALID = """
<html><head><title>Sign in</title></head><body>
<p>404 not found. Please sign in to continue.</p>
</body></html>
"""

# Classifies as privacy policy but stays under the discovery word-count floor (~400 words).
HTML_PRIVACY_TOO_SHORT = """
<html><head><title>Privacy Policy</title></head><body>
<p>This privacy policy describes how we handle personal data and cookies.</p>
<p>You agree to processing as described herein. Governing law may apply.</p>
""" + (
    "<p>We explain categories of data, purposes, retention, recipients, and your rights under applicable law.</p>\n"
    * 10
)
