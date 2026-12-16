"""Rule engine exports."""

from legal.rules.engine import Rule, apply_rules
from legal.rules.claudette_rules import CLAUDETTE_RULES
from legal.rules.extended_rules import EXTENDED_RULES
from legal.rules.gdpr_signals import GDPR_SIGNAL_RULES
from legal.rules.positive_disclosure_rules import POSITIVE_DISCLOSURE_RULES
from legal.rules.taxonomy import CATEGORY_INDEX, category_meta

__all__ = [
    "Rule",
    "apply_rules",
    "CLAUDETTE_RULES",
    "EXTENDED_RULES",
    "GDPR_SIGNAL_RULES",
    "POSITIVE_DISCLOSURE_RULES",
    "CATEGORY_INDEX",
    "category_meta",
]
