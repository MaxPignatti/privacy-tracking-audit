"""User-protective clauses — fairness ``positive_disclosure`` via ``Severity.INFO``."""

from __future__ import annotations

import re

from legal.rules.engine import Rule
from legal.schema import Severity

FLAGS = re.IGNORECASE


def _r(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, FLAGS)


POSITIVE_DISCLOSURE_RULES: tuple[Rule, ...] = (
    Rule(
        id="p_user_protective_disclosures",
        category_id="cat_user_protective_disclosures",
        category="user_protective_disclosures",
        severity=Severity.INFO,
        base_confidence=0.78,
        label="User-protective disclosures",
        rationale="Language limiting the platform or affirming user rights (ownership, choices, no sale, deletion).",
        # Patterns here must describe *additional* protective commitments not
        # already produced by the dedicated GDPR-rights rules in
        # ``gdpr_signals.py`` (cat_consent_withdrawal, cat_right_to_object,
        # cat_data_portability, cat_right_of_access, cat_right_to_rectification,
        # cat_right_to_complaint). Removing the overlap improved benchmark
        # precision for ``cat_user_protective_disclosures`` without losing the
        # positive_disclosure signal — the dedicated rules still fire and are
        # already members of ``USER_RIGHTS_CATEGORIES`` in fairness.py.
        positive_patterns=(
            _r(r"do\s+not\s+claim\s+ownership\s+(?:of|over)\s+(?:your|user)\s+content"),
            _r(r"you\s+retain\s+(?:ownership|all\s+rights)\s+(?:to|in)\s+(?:your\s+)?content"),
            _r(r"subject\s+to\s+(?:the\s+)?(?:choices|settings)\s+you\s+select"),
            _r(r"we\s+do\s+not\s+sell\s+(?:your\s+)?(?:personal\s+)?(?:data|information)"),
            _r(r"we\s+will\s+not\s+sell\s+(?:your\s+)?(?:personal\s+)?(?:data|information)"),
            _r(r"do\s+not\s+sell\s+(?:or\s+share\s+)?(?:your\s+)?personal"),
            # Narrowed from ``you\s+may\s+(?:opt[- ]?out|object|withdraw|...)``: the
            # object/withdraw/request-deletion/request-erasure branches duplicated
            # cat_right_to_object / cat_consent_withdrawal / cat_right_to_rectification.
            # The remaining opt-out / cancel branches have no dedicated rule.
            _r(r"you\s+may\s+opt[- ]?out\s+(?:of|from)\s+\S"),
            _r(r"you\s+may\s+cancel\s+(?:your\s+)?(?:subscription|account)\s+at\s+any\s+time"),
            _r(r"(?:delete|remove|close)\s+your\s+(?:account|data)\s+(?:at\s+any\s+time|on\s+request|whenever)"),
            _r(r"non\s+vendiamo\s+(?:i\s+|le\s+)?(?:dati\s+personali|informazioni)"),
            _r(r"non\s+venderemo\s+(?:i\s+|le\s+)?(?:dati|informazioni)"),
            _r(r"rimani\s+titolare\s+(?:dei\s+diritti|del\s+contenuto)"),
            _r(r"ne\s+vendons?\s+pas\s+(?:vos\s+)?donn[eé]es\s+personnelles"),
            _r(r"verkaufen\s+(?:Ihre\s+)?personenbezogene\s+daten\s+nicht"),
            _r(
                r"(?:non|not|nessun).{0,120}(?:trasferiment[oi]|transfer|trasferit[ei]).{0,140}"
                r"(?:fuori|outside|al\s+di\s+fuori).{0,60}"
                r"(?:ue|eea|unione\s+europea|spazio\s+economico\s+europeo)"
            ),
            _r(
                r"consenso\s+(?:espresso|esplicito|explicit).{0,140}profilazione|"
                r"profilazione.{0,120}consenso\s+(?:espresso|esplicito|explicit)"
            ),
        ),
        negative_patterns=(
            _r(r"except\s+where\s+we\s+may"),
            _r(r"salvo\s+che\s+non"),
        ),
        exception_patterns=(),
    ),
    Rule(
        id="p_deletion_and_data_control",
        category_id="cat_user_protective_disclosures",
        category="user_protective_disclosures",
        severity=Severity.INFO,
        base_confidence=0.76,
        label="Deletion and data control",
        rationale="User can delete data, export it, or control processing through settings.",
        # The previously-included patterns ``data\s+portability``,
        # ``portabilit[aà]\s+dei\s+dati``, ``diritto\s+all\u2019oblio``,
        # ``right\s+to\s+(?:be\s+forgotten|erasure|deletion)``,
        # ``withdraw\s+(?:your\s+)?consent\s+at\s+any\s+time`` and
        # ``revoke\s+(?:your\s+)?consent`` were removed because they exactly
        # duplicated cat_data_portability / cat_right_to_rectification /
        # cat_consent_withdrawal and inflated cat_user_protective_disclosures
        # without adding new information. The patterns retained below describe
        # protective signals (request deletion, data download, settings-based
        # controls, correcting data) that have no dedicated GDPR-rights rule.
        positive_patterns=(
            _r(r"request\s+(?:deletion|erasure|deletion\s+of)\s+(?:of\s+)?(?:your\s+)?(?:personal\s+)?(?:data|information)"),
            _r(r"download\s+(?:a\s+copy\s+of\s+)?(?:your\s+)?(?:personal\s+)?data"),
            _r(r"cancellazione\s+(?:dei\s+dati|del\s+account)"),
            _r(r"access\s+and\s+correct\s+(?:your\s+)?personal\s+information"),
            _r(r"correct\s+inaccurate\s+(?:personal\s+)?data"),
            _r(r"manage\s+(?:your\s+)?privacy\s+(?:settings|preferences|controls)"),
        ),
        negative_patterns=(_r(r"we\s+may\s+retain.{0,80}after\s+deletion"),),
        exception_patterns=(),
    ),
    Rule(
        id="p_fair_process_and_notice",
        category_id="cat_user_protective_disclosures",
        category="user_protective_disclosures",
        severity=Severity.INFO,
        base_confidence=0.77,
        label="Fair process and notice",
        rationale="Advance notice, opt-out, or consumer-friendly dispute/change terms.",
        positive_patterns=(
            _r(r"(?:at\s+least\s+)?(?:\d+\s+)?days?\s+(?:prior\s+)?notice\s+(?:before|of)\s+(?:material\s+)?(?:changes|change)"),
            # Added optional ``any|all`` between ``before`` and ``material changes`` so
            # boilerplate like "notify you at least 30 days before any material changes"
            # is still treated as a protective advance-notice commitment.
            _r(r"notify\s+you\s+(?:in\s+advance|before|at\s+least\s+\d+\s+days?\s+before)\s+(?:any\s+|all\s+)?(?:material\s+)?(?:changes|we\s+change)"),
            _r(r"preavviso\s+(?:di\s+)?(?:\d+\s+)?(?:giorni|days)"),
            _r(r"opt[- ]?out\s+(?:of|from)\s+(?:binding\s+)?arbitration"),
            _r(r"may\s+bring\s+(?:claims|actions)\s+in\s+(?:small\s+claims\s+court|your\s+local\s+court)"),
            _r(r"do\s+not\s+(?:waive|require)\s+(?:a\s+)?jury\s+trial"),
            _r(r"except\s+where\s+prohibited\s+by\s+law"),
            _r(r"non\s+rinuncia\s+ai\s+diritti\s+(?:indispensabili|imprescindibili)"),
            _r(r"diritti\s+(?:dei\s+consumatori|del\s+consumatore)\s+(?:non\s+sono|restano)"),
            _r(r"terminate\s+(?:this\s+)?(?:contract|agreement|subscription)\s+at\s+any\s+time"),
            _r(r"cancel\s+(?:your\s+)?subscription\s+(?:at\s+any\s+time|whenever)"),
        ),
        negative_patterns=(),
        exception_patterns=(),
    ),
    Rule(
        id="p_liability_and_license_fairness",
        category_id="cat_user_protective_disclosures",
        category="user_protective_disclosures",
        severity=Severity.INFO,
        base_confidence=0.75,
        label="Liability and license fairness",
        rationale="Carve-outs, caps, or limits that protect users from broad company claims.",
        positive_patterns=(
            _r(r"does\s+not\s+limit\s+(?:our\s+)?liability\s+for\s+(?:death|personal\s+injury|gross\s+negligence|fraud)"),
            _r(r"nothing\s+(?:in\s+these\s+terms\s+)?(?:excludes|limits)\s+(?:our\s+)?liability\s+for"),
            _r(r"non\s+limit(?:a|iamo)\s+(?:la\s+)?responsabilit[aà]\s+(?:per|in\s+caso\s+di)"),
            _r(r"limited\s+license\s+(?:to\s+)?(?:use|display)\s+(?:your\s+)?content"),
            _r(r"license\s+(?:ends|terminates)\s+when\s+you\s+(?:delete|remove)"),
            _r(r"you\s+grant\s+(?:us\s+)?(?:only\s+)?a\s+(?:non[- ]exclusive|limited|revocable)\s+license"),
            _r(r"we\s+do\s+not\s+(?:claim|assert)\s+(?:ownership|intellectual\s+property)\s+(?:over|in)\s+your"),
        ),
        negative_patterns=(_r(r"perpetual\s+irrevocable"),),
        exception_patterns=(),
    ),
)
