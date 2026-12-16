"""Document type classification for discovered legal pages."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse

from legal.schema import DocumentType

_SIGNAL_FLAGS = re.IGNORECASE | re.DOTALL

# Strong ToS cues (regex); privacy boilerplate often shares "data" language but rarely stacks these.
_TOS_STRONG_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"user\s+agreement", _SIGNAL_FLAGS),
    re.compile(r"\bthese\s+terms\b", _SIGNAL_FLAGS),
    re.compile(r"\bterms\s+of\s+(?:use|service)\b", _SIGNAL_FLAGS),
    re.compile(r"\bconditions\s+of\s+(?:use|service)\b", _SIGNAL_FLAGS),
    re.compile(r"\bby\s+using\b.{0,60}\bagree\b", _SIGNAL_FLAGS),
    re.compile(r"\bprohibited\s+conduct\b", _SIGNAL_FLAGS),
    re.compile(r"\bgoverning\s+law\b", _SIGNAL_FLAGS),
    re.compile(r"\bindemnif", _SIGNAL_FLAGS),
    re.compile(r"\bdisclaimer\s+of\s+warranties\b", _SIGNAL_FLAGS),
    re.compile(r"\blimitation\s+of\s+liability\b", _SIGNAL_FLAGS),
    re.compile(r"\btermination\s+of\s+(?:this\s+)?(?:contract|agreement)\b", _SIGNAL_FLAGS),
    re.compile(r"\bend[- ]user\s+licen", _SIGNAL_FLAGS),
    re.compile(r"\barbitration\b", _SIGNAL_FLAGS),
    re.compile(r"\bclass\s+action\b", _SIGNAL_FLAGS),
    re.compile(r"\bbinding\s+agreement\b", _SIGNAL_FLAGS),
    re.compile(r"\bacceptance\s+of\s+(?:these\s+)?(?:terms|conditions)\b", _SIGNAL_FLAGS),
    re.compile(r"\bintellectual\s+property\s+rights\b", _SIGNAL_FLAGS),
    re.compile(r"\bcondizioni\s+d['\u2019]?uso\b", _SIGNAL_FLAGS),
    re.compile(r"\bconditions\s+g[eé]n[eé]rales\b", _SIGNAL_FLAGS),
)

_PRIVACY_STRONG_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bdata\s+controller\b", _SIGNAL_FLAGS),
    re.compile(r"\bdata\s+protection\s+officer\b", _SIGNAL_FLAGS),
    re.compile(r"\btitolare\s+del\s+trattamento\b", _SIGNAL_FLAGS),
    re.compile(r"\blegal\s+basis\s+for\s+processing\b", _SIGNAL_FLAGS),
    re.compile(r"\bright\s+to\s+(?:erasure|access|rectification)\b", _SIGNAL_FLAGS),
    re.compile(r"\bdata\s+subject\s+rights\b", _SIGNAL_FLAGS),
    re.compile(r"\bpersonal\s+information\s+we\s+collect\b", _SIGNAL_FLAGS),
    re.compile(r"\bhow\s+we\s+use\s+(?:your\s+)?personal\s+(?:data|information)\b", _SIGNAL_FLAGS),
    re.compile(r"\bresponsable\s+du\s+traitement\b", _SIGNAL_FLAGS),
    re.compile(r"\bcategories\s+of\s+personal\s+data\b", _SIGNAL_FLAGS),
    re.compile(r"\bperiod\s+of\s+retention\b", _SIGNAL_FLAGS),
    re.compile(r"\bbase\s+giuridica\s+del\s+trattamento\b", _SIGNAL_FLAGS),
)

_COOKIE_STRONG_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bstrictly\s+necessary\s+cookies\b", _SIGNAL_FLAGS),
    re.compile(r"\bthird[- ]party\s+cookies\b", _SIGNAL_FLAGS),
    re.compile(r"\bconsent\s+(?:to|for)\s+cookies\b", _SIGNAL_FLAGS),
    re.compile(r"\bcookie\s+consent\b", _SIGNAL_FLAGS),
    re.compile(r"\banalytics\s+cookies\b", _SIGNAL_FLAGS),
    re.compile(r"\badvertising\s+(?:cookies|partners)\b", _SIGNAL_FLAGS),
    re.compile(r"\blocal\s+storage\b", _SIGNAL_FLAGS),
    re.compile(r"\bweb\s+beacons?\b", _SIGNAL_FLAGS),
    re.compile(r"\btracking\s+technologies\b", _SIGNAL_FLAGS),
    re.compile(r"\btecnologie\s+di\s+tracciamento\b", _SIGNAL_FLAGS),
    re.compile(r"\bmanage\s+(?:your\s+)?cookie\s+preferences\b", _SIGNAL_FLAGS),
)

_COOKIE_WORD_RE = re.compile(r"\bcookies?\b", _SIGNAL_FLAGS)
_BROWSER_STORAGE_RE = re.compile(r"\bbrowser\s+storage\b", _SIGNAL_FLAGS)
_OPT_OUT_COOKIES_RE = re.compile(r"\bopt[- ]out\s+of\s+cookies\b", _SIGNAL_FLAGS)
_COOKIE_POLICY_HEADING_RE = re.compile(r"\bcookie\s+policy\b", _SIGNAL_FLAGS)


def _pattern_hits(patterns: tuple[re.Pattern[str], ...], blob: str) -> int:
    return sum(1 for p in patterns if p.search(blob))


def _tos_strong_signal_hits(blob: str) -> int:
    return _pattern_hits(_TOS_STRONG_PATTERNS, blob)


def _privacy_strong_signal_hits(blob: str) -> int:
    return _pattern_hits(_PRIVACY_STRONG_PATTERNS, blob)


def _cookie_strong_pattern_hits(blob: str) -> int:
    return _pattern_hits(_COOKIE_STRONG_PATTERNS, blob)


def _cookie_policy_signal_hits(blob: str) -> int:
    hits = 0
    if len(_COOKIE_WORD_RE.findall(blob)) >= 3:
        hits += 1
    if _BROWSER_STORAGE_RE.search(blob):
        hits += 1
    if _OPT_OUT_COOKIES_RE.search(blob):
        hits += 1
    if _COOKIE_POLICY_HEADING_RE.search(blob):
        hits += 1
    hits += _cookie_strong_pattern_hits(blob)
    return hits


# ToS / agreement signals (checked before privacy so cross-references do not dominate).
_TOS_PHRASES: tuple[str, ...] = (
    "you agree",
    "by using",
    "by accessing",
    "these terms",
    "this agreement",
    "user agreement",
    "prohibited conduct",
    "prohibited uses",
    "terms of use",
    "terms of service",
    "terms and conditions",
    "conditions of use",
    "conditions of service",
    "may suspend or terminate",
    "terminate your account",
    "binding agreement",
    "acceptance of these",
    "termini e condizioni",
    "termini di utilizzo",
    "condizioni generali",
    "condizioni del servizio",
    "condizioni d'uso",
    "condizioni d\u2019uso",
)

_TOS_URL_FRAGMENTS: tuple[str, ...] = (
    "/terms",
    "/tos",
    "user-agreement",
    "/user-agreement",
    "terms-of-use",
    "terms-of-service",
    "conditions-of-use",
    "conditions-of-service",
    "user-conditions",
    "/legal/terms",
    "/legal/user",
    "/legal/agreement",
    "/agreement",
    "/conditions",
    "/termini",
    "condizioni-generali",
    "condizioni_generali",
    "condizioni-uso",
    "condizioni-d-uso",
    "/condizioni",
    "/conditions-generales",
)

# Cookie-specific (avoid treating a bare word "cookie" in a privacy page as a cookie policy).
_COOKIE_PHRASES: tuple[str, ...] = (
    "cookie policy",
    "browser storage",
    "opt out of cookies",
    "opt-out of cookies",
    "strictly necessary cookies",
    "use of cookies",
    "third-party cookies",
    "how we use cookies",
    "cookie consent",
    "analytics cookies",
    "tracking technologies",
    "politica cookie",
    "informativa sui cookie",
    "cookie e tracciamento",
    "tecnologie di tracciamento",
    "tecnologie simili",
    "manage cookie preferences",
)

# Privacy-specific (stronger than generic "information" / "personal data" alone).
_PRIVACY_PHRASES: tuple[str, ...] = (
    "privacy policy",
    "privacy notice",
    "informativa privacy",
    "informativa sulla privacy",
    "normativa sulla privacy",
    "data controller",
    "data protection officer",
    "titolare del trattamento",
    "your personal data",
    "personal information we collect",
    "how we collect and use",
    "how we use your data",
    "how we use personal data",
    "legal basis for processing",
    "data subject rights",
    "come raccogliamo",
    "your rights under",
    "i tuoi diritti",
    "gdpr",
    "rgpd",
    "data protection policy",
    "politique de confidentialité",
    "politique de confidentialite",
    "datenschutzerklärung",
    "datenschutzerklaerung",
)

_AGREEMENT_TITLE_MARKERS: tuple[str, ...] = (
    "user agreement",
    "terms of use",
    "terms of service",
    "terms and conditions",
    "conditions of use",
    "conditions of service",
    "legal agreement",
    "service agreement",
    "condizioni d'uso",
    "condizioni d\u2019uso",
)

_PRIVACY_TITLE_MARKERS: tuple[str, ...] = (
    "privacy policy",
    "privacy notice",
    "informativa privacy",
    "informativa sulla privacy",
    "normativa sulla privacy",
    "data privacy",
    "data protection",
    "politica sulla privacy",
    "politica de privacidad",
    "datenschutzrichtlinie",
    "datenschutzerklärung",
    "politique de confidentialité",
    "politique de confidentialite",
)

_COOKIE_TITLE_MARKERS: tuple[str, ...] = (
    "cookie policy",
    "cookie notice",
    "cookie information",
    "politica cookie",
    "informativa sui cookie",
    "cookie e tracciamento",
    "tracking technologies",
)

_LEGAL_NOTICE_PATH_FRAGMENTS: tuple[str, ...] = (
    "/note-legali",
    "/note_legali",
    "/note-legal",
    "/mentions-legales",
    "/impressum",
    "/legal-notice",
    "/informazioni-legali",
)

_LEGAL_NOTICE_TITLE_MARKERS: tuple[str, ...] = (
    "note legali",
    "mentions légales",
    "mentions legales",
    "impressum",
    "legal notices",
    "informazioni legali",
)

# Marketing / changelog pages that mention privacy but are not binding policy documents.
_MARKETING_PRIVACY_TITLE_RE: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bprivacy\s+updates?\b", _SIGNAL_FLAGS),
    re.compile(r"\bprivacy\s+protection\b.{0,60}\b(?:security\s+)?features?\b", _SIGNAL_FLAGS),
    re.compile(r"\bprivacy\s+protection\s+&\s+security\s+features?\b", _SIGNAL_FLAGS),
)


@dataclass(frozen=True)
class _ContentScores:
    tos: float
    privacy: float
    cookie: float


def _marketing_privacy_surrogate_title(title_l: str) -> bool:
    return any(p.search(title_l) for p in _MARKETING_PRIVACY_TITLE_RE)


_SECONDARY_HINTS: tuple[tuple[DocumentType, float, tuple[str, ...]], ...] = (
    (
        DocumentType.ACCEPTABLE_USE_POLICY,
        0.8,
        ("/acceptable-use", "/aup", "acceptable use"),
    ),
    (
        DocumentType.COMMUNITY_GUIDELINES,
        0.78,
        ("community guidelines", "/guidelines", "/community"),
    ),
    (
        DocumentType.DATA_PROCESSING_AGREEMENT,
        0.8,
        ("data processing agreement", "/dpa", "processing agreement"),
    ),
    (DocumentType.SUBSCRIPTION_TERMS, 0.74, ("subscription terms", "/subscription", "billing terms")),
    (DocumentType.MARKETPLACE_TERMS, 0.72, ("marketplace terms", "seller terms", "/seller")),
    (DocumentType.EULA, 0.9, ("eula", "end user license")),
)


def _path_lower(url: str) -> str:
    return (urlparse(url).path or "/").lower()


# File extensions stripped from the path tail before slug matching so
# ``privacy-privati.htm`` is recognised as the slug ``privacy-privati``.
_DOC_EXTENSION_RE = re.compile(r"\.(?:htm|html|aspx?|php|jsp|do)$", re.IGNORECASE)


def _privacy_dedicated_path(url: str) -> bool:
    """
    True when the URL path targets a canonical privacy statement page, not incidental
    ``privacy`` substrings elsewhere in the URL.

    Recognises:

    * canonical English/EU slugs (``privacy``, ``privacy-policy``, ``datenschutz`` …);
    * audience-suffixed Italian / French / German variants
      (``privacy-privati``, ``privacy-professionisti``, ``privacy-clienti``,
      ``informativa-privacy``, ``datenschutzerklarung``, ``politique-de-confidentialite`` …);
    * any path containing ``privacy-policy``, ``data-protection``, or the
      ``/privacy/policy`` pair.

    Marketing pages such as ``/privacy-updates/january-2026`` are not matched
    because their *tail* segment is the article slug, not a privacy-doc slug.
    """
    path = _path_lower(url)
    segments = [s for s in path.split("/") if s]
    if not segments:
        return False
    tail = segments[-1].split("?", 1)[0]
    tail_stem = _DOC_EXTENSION_RE.sub("", tail)
    privacy_tails = (
        "privacy",
        "privacy-policy",
        "privacy_policy",
        "privacystatement",
        "privacy-statement",
        "privacy-notice",
        "data-protection",
        "data-protection-policy",
        "personal-data",
        "datenschutz",
        "gdpr",
        "transparency",
        # Italian audience-suffixed informativa slugs (subito.it, immobiliare.it,
        # idealista.it, telepass.com, …).
        "privacy-privati",
        "privacy-professionisti",
        "privacy-business",
        "privacy-clienti",
        "privacy-aziendale",
        "privacy-utenti",
        "privacy-utente",
        "privacy-generale",
        "privacy-completa",
        "privacy-personal",
        "informativa",
        "informativa-privacy",
        "informativa-sulla-privacy",
        "informativa-utenti",
        "informativa-clienti",
        # French / German canonicals (with diacritics already normalised away).
        "datenschutzerklarung",
        "datenschutzerklaerung",
        "politique-de-confidentialite",
        "politique-confidentialite",
    )
    if tail_stem in privacy_tails:
        return True
    joined = "/".join(segments)
    if "privacy-policy" in joined or "privacy_policy" in joined:
        return True
    if "data-protection" in joined or "data_protection" in joined:
        return True
    if "privacy" in segments and "policy" in segments:
        return True
    if "trust" in segments and any(s in segments for s in ("data", "privacy", "policy")):
        return True
    return False


def _cookie_primary_path(url: str) -> bool:
    """URL path clearly targets cookies / tracking technologies (not bare /privacy)."""
    pl = _path_lower(url)
    if "/cookie" in pl or "cookie-policy" in pl or "cookie_policy" in pl or "cookie_settings" in pl:
        return True
    if "cookie" in pl and "tracciamento" in pl:
        return True
    if "cookie" in pl and "tracking" in pl:
        return True
    if "tracking-technologies" in pl or "tracking_technologies" in pl:
        return True
    if "/consent" in pl and "cookie" in pl:
        return True
    if pl.endswith("/consent") or "/cookie-consent" in pl:
        return True
    return False


def _legal_notice_signal(url_l: str, title_l: str) -> bool:
    if any(p in url_l for p in _LEGAL_NOTICE_PATH_FRAGMENTS):
        return True
    return any(t in title_l for t in _LEGAL_NOTICE_TITLE_MARKERS)


def _score_content_types(text: str) -> _ContentScores:
    """Body-only scores for ToS / privacy / cookie (no URL or title)."""
    body = text[:50000].lower()
    tos_phrase_hits = sum(1 for p in _TOS_PHRASES if p in body)
    privacy_phrase_hits = sum(1 for p in _PRIVACY_PHRASES if p in body)
    cookie_phrase_hits = sum(1 for p in _COOKIE_PHRASES if p in body)

    tos_strong = _tos_strong_signal_hits(body)
    privacy_strong = _privacy_strong_signal_hits(body)
    cookie_strong = _cookie_policy_signal_hits(body)

    tos = min(1.0, tos_strong * 0.11 + tos_phrase_hits * 0.06)
    privacy = min(1.0, privacy_strong * 0.12 + privacy_phrase_hits * 0.07)
    cookie = min(1.0, cookie_strong * 0.14 + cookie_phrase_hits * 0.08)
    return _ContentScores(tos=tos, privacy=privacy, cookie=cookie)


def _infer_type_from_content(
    content: _ContentScores,
    *,
    privacy_locked: bool,
    tos_strong_hits: int,
    cookie_signal_hits: int,
    privacy_strong_hits: int,
) -> tuple[DocumentType, float] | None:
    """
    Pick a primary type from body-only scores when URL/title labels are absent.

    Returns ``None`` when content signals are too weak or ambiguous.
    """
    ranked = sorted(
        (
            (DocumentType.TERMS_OF_SERVICE, content.tos),
            (DocumentType.PRIVACY_POLICY, content.privacy),
            (DocumentType.COOKIE_POLICY, content.cookie),
        ),
        key=lambda item: item[1],
        reverse=True,
    )
    best_type, best = ranked[0]
    second = ranked[1][1]
    if best < 0.38:
        return None
    if best - second < 0.10 and best < 0.55:
        return None

    if best_type == DocumentType.TERMS_OF_SERVICE:
        if privacy_locked and content.privacy > content.tos + 0.12:
            return None
        score = min(0.88, 0.68 + best * 0.22 + 0.01 * max(0, tos_strong_hits - 2))
        return DocumentType.TERMS_OF_SERVICE, score
    if best_type == DocumentType.PRIVACY_POLICY:
        if tos_strong_hits >= 6 and content.tos > content.privacy:
            return DocumentType.TERMS_OF_SERVICE, min(0.88, 0.70 + content.tos * 0.20)
        score = min(0.86, 0.66 + best * 0.22 + 0.01 * max(0, privacy_strong_hits - 2))
        return DocumentType.PRIVACY_POLICY, score
    score = min(0.86, 0.66 + best * 0.22 + 0.01 * max(0, cookie_signal_hits - 2))
    return DocumentType.COOKIE_POLICY, score


def classify_document(
    url: str,
    title: str | None,
    text: str,
    *,
    effective_url: str | None = None,
) -> tuple[DocumentType, float]:
    """
    Classify document type based on URL path, title, and content signals.

    When standard labels (``/terms``, ``Cookie Policy``, …) are missing, falls back
    to body vocabulary (arbitration, data controller, cookie consent, etc.).
    """
    url_for_path = effective_url or url

    url_l = url_for_path.lower()
    title_l = (title or "").lower()
    text_s = text[:8000].lower()
    text_signals = text[:50000].lower()
    blob = f"{url_l}\n{title_l}\n{text_s}"
    blob_signals = f"{url_l}\n{title_l}\n{text_signals}"

    tos_hits = sum(1 for p in _TOS_PHRASES if p in blob)
    tos_url = any(frag in url_l for frag in _TOS_URL_FRAGMENTS)
    agreement_title = any(m in title_l for m in _AGREEMENT_TITLE_MARKERS) and not any(
        m in title_l for m in _PRIVACY_TITLE_MARKERS + _COOKIE_TITLE_MARKERS
    )

    cookie_hits = sum(1 for p in _COOKIE_PHRASES if p in blob)
    cookie_primary = _cookie_primary_path(url_for_path)
    cookie_url = cookie_primary or "/cookie" in url_l or "cookie-policy" in url_l
    cookie_signal_hits = _cookie_policy_signal_hits(blob_signals)
    cookie_title = any(m in title_l for m in _COOKIE_TITLE_MARKERS)

    privacy_hits = sum(1 for p in _PRIVACY_PHRASES if p in blob)
    privacy_dedicated = _privacy_dedicated_path(url_for_path)
    pl = _path_lower(url_for_path)
    privacy_url = privacy_dedicated or "privacy-policy" in pl or "privacy_policy" in pl
    privacy_primary = (privacy_url and not cookie_primary) or any(m in title_l for m in _PRIVACY_TITLE_MARKERS)

    tos_strong_hits = _tos_strong_signal_hits(blob_signals)
    privacy_strong_hits = _privacy_strong_signal_hits(blob_signals)
    content_scores = _score_content_types(text)

    if _marketing_privacy_surrogate_title(title_l) and not privacy_dedicated:
        return DocumentType.UNKNOWN_LEGAL, 0.62

    if _legal_notice_signal(url_l, title_l) and not tos_url and not cookie_primary:
        has_privacy_shell = privacy_dedicated or any(m in title_l for m in _PRIVACY_TITLE_MARKERS)
        if not has_privacy_shell:
            return DocumentType.UNKNOWN_LEGAL, 0.68

    best_type = DocumentType.UNKNOWN_LEGAL
    best_score = 0.2

    if tos_url:
        best_type = DocumentType.TERMS_OF_SERVICE
        best_score = min(0.92, 0.86 + 0.01 * max(0, tos_hits - 2))
    elif privacy_primary:
        if (agreement_title or tos_strong_hits >= 6) and not privacy_dedicated:
            best_type = DocumentType.TERMS_OF_SERVICE
            best_score = min(0.92, 0.86 + 0.01 * max(0, tos_strong_hits - 3))
        else:
            best_type = DocumentType.PRIVACY_POLICY
            best_score = min(0.9, 0.84 + 0.01 * max(0, privacy_hits - 2))
    elif cookie_url or cookie_title or cookie_hits >= 2 or cookie_signal_hits >= 2:
        best_type = DocumentType.COOKIE_POLICY
        best_score = 0.87
    elif tos_hits >= 2 or (agreement_title and tos_hits >= 1):
        best_type = DocumentType.TERMS_OF_SERVICE
        best_score = min(0.92, 0.86 + 0.01 * max(0, tos_hits - 2))
    elif privacy_url or privacy_hits >= 2:
        if tos_url or agreement_title or tos_strong_hits >= 6:
            best_type = DocumentType.TERMS_OF_SERVICE
            best_score = min(0.92, 0.86 + 0.01 * max(0, tos_strong_hits - 3))
        else:
            best_type = DocumentType.PRIVACY_POLICY
            best_score = min(0.9, 0.84 + 0.01 * max(0, privacy_hits - 2))
    elif tos_hits >= 1:
        best_type = DocumentType.TERMS_OF_SERVICE
        best_score = 0.74
    elif privacy_hits >= 1:
        best_type = DocumentType.PRIVACY_POLICY
        best_score = 0.7

    if best_type == DocumentType.UNKNOWN_LEGAL:
        for doc_type, base_score, keys in _SECONDARY_HINTS:
            if any(k in blob for k in keys):
                if base_score > best_score:
                    best_type = doc_type
                    best_score = base_score

    if best_type == DocumentType.UNKNOWN_LEGAL and re.search(r"\bterms\b|\blegal\b|\bpolicy\b", blob):
        best_score = 0.35

    cookie_strong_hits = cookie_signal_hits
    strong_privacy = best_type == DocumentType.PRIVACY_POLICY and best_score > 0.92
    privacy_locked = (privacy_primary or privacy_dedicated) and not tos_url

    if tos_strong_hits >= 3 and not strong_privacy and not privacy_locked:
        best_type = DocumentType.TERMS_OF_SERVICE
        best_score = max(best_score, min(0.92, 0.87 + 0.01 * max(0, tos_strong_hits - 3)))
    elif (
        cookie_strong_hits >= 2
        and tos_strong_hits < 3
        and not tos_url
        and not privacy_url
        and not privacy_locked
    ):
        best_type = DocumentType.COOKIE_POLICY
        best_score = max(best_score, min(0.92, 0.87 + 0.01 * max(0, cookie_strong_hits - 2)))

    # Content-only fallback: non-standard URLs/titles (e.g. /legal/user-conditions, /trust/data).
    needs_content_fallback = (
        best_type == DocumentType.UNKNOWN_LEGAL
        or best_score < 0.55
        or (
            best_type == DocumentType.UNKNOWN_LEGAL
            and best_score <= 0.35
        )
    )
    if needs_content_fallback:
        inferred = _infer_type_from_content(
            content_scores,
            privacy_locked=privacy_locked,
            tos_strong_hits=tos_strong_hits,
            cookie_signal_hits=cookie_signal_hits,
            privacy_strong_hits=privacy_strong_hits,
        )
        if inferred is not None:
            inferred_type, inferred_score = inferred
            if inferred_score > best_score or best_type == DocumentType.UNKNOWN_LEGAL:
                best_type = inferred_type
                best_score = inferred_score
    elif best_type != DocumentType.UNKNOWN_LEGAL and best_score < 0.72:
        # Boost weak label-based hits when body content strongly agrees.
        inferred = _infer_type_from_content(
            content_scores,
            privacy_locked=privacy_locked,
            tos_strong_hits=tos_strong_hits,
            cookie_signal_hits=cookie_signal_hits,
            privacy_strong_hits=privacy_strong_hits,
        )
        if inferred is not None:
            inferred_type, inferred_score = inferred
            if inferred_type == best_type and inferred_score > best_score:
                best_score = inferred_score

    url_title = f"{url_for_path}\n{title or ''}"
    if re.search(r"\bstatuto\b|/statuto\b", url_title, re.IGNORECASE):
        best_score = max(best_score, 0.62)

    return best_type, best_score


def _word_count(text: str) -> int:
    return len(re.findall(r"\b[\w'-]+\b", text, flags=re.UNICODE))


def content_covers_cookie_policy(
    text: str,
    *,
    title: str | None = None,
    url: str | None = None,
    min_word_count: int = 200,
) -> bool:
    """
    True when ``text`` contains enough cookie / tracking disclosure to stand in for a
    dedicated cookie policy (common inside GDPR privacy notices).
    """
    if not (text or "").strip():
        return False
    url_part = url or ""
    if _cookie_primary_path(url_part):
        return True
    blob = f"{url_part}\n{title or ''}\n{text[:50000]}".lower()
    hits = _cookie_policy_signal_hits(blob)
    wc = _word_count(text)
    if hits >= 4:
        return True
    if hits >= 3 and any(
        marker in blob
        for marker in (
            "cookie policy",
            "politica cookie",
            "politica sui cookie",
            "informativa sui cookie",
            "cookie e tecnologie",
        )
    ):
        return True
    return hits >= 2 and wc >= min_word_count


def content_covers_privacy_policy(
    text: str,
    *,
    title: str | None = None,
    url: str | None = None,
    min_word_count: int = 350,
) -> bool:
    """
    True when ``text`` contains enough personal-data transparency to stand in for a
    dedicated privacy policy (occasionally bundled inside a cookie notice).
    """
    if not (text or "").strip():
        return False
    url_part = url or ""
    if _privacy_dedicated_path(url_part):
        return True
    blob = f"{url_part}\n{title or ''}\n{text[:50000]}".lower()
    strong_hits = _privacy_strong_signal_hits(blob)
    phrase_hits = sum(1 for phrase in _PRIVACY_PHRASES if phrase in blob)
    wc = _word_count(text)
    if strong_hits >= 3:
        return True
    if strong_hits >= 2 and wc >= min_word_count:
        return True
    if phrase_hits >= 4 and wc >= min_word_count:
        return True
    title_l = (title or "").lower()
    if any(marker in title_l for marker in _PRIVACY_TITLE_MARKERS) and wc >= 200:
        return True
    return False
