"""Stable category identifiers for rule findings."""

from __future__ import annotations

from typing import TypedDict


class CategoryMeta(TypedDict):
    label: str
    claudette_theme: str
    gdpr_note: str


# Stable keys use the ``cat_*`` prefix so JSON and exports stay grep-friendly.
CATEGORY_INDEX: dict[str, CategoryMeta] = {
    "cat_arbitration": {
        "label": "Arbitration",
        "claudette_theme": "Dispute resolution / ADR",
        "gdpr_note": "Related to effective remedy (Arts. 77–79 GDPR) only at a high level; clause is not itself GDPR.",
    },
    "cat_unilateral_change": {
        "label": "Unilateral change",
        "claudette_theme": "Unilateral modification",
        "gdpr_note": "Transparency/fairness context; overlaps with Art. 13(1)(c) if material changes not explained.",
    },
    "cat_content_removal": {
        "label": "Content removal",
        "claudette_theme": "Moderation / removal",
        "gdpr_note": "May interact with expression and retention principles; fact-specific.",
    },
    "cat_jurisdiction": {
        "label": "Jurisdiction",
        "claudette_theme": "Forum selection",
        "gdpr_note": "Brussels Ia / consumer rules may limit exclusivity; not assessed here.",
    },
    "cat_choice_of_law": {
        "label": "Choice of law",
        "claudette_theme": "Governing law",
        "gdpr_note": "Mandatory consumer law may still apply.",
    },
    "cat_limitation_of_liability": {
        "label": "Limitation of liability",
        "claudette_theme": "Liability caps / exclusions",
        "gdpr_note": "Does not replace GDPR liability regimes for controllers/processors.",
    },
    "cat_unilateral_termination": {
        "label": "Unilateral termination",
        "claudette_theme": "Termination discretion",
        "gdpr_note": "Erasure/retention follow separate rules.",
    },
    "cat_contract_by_using": {
        "label": "Contract by use",
        "claudette_theme": "Browse-wrap / implied acceptance",
        "gdpr_note": "Consent under Art. 4(11) GDPR has separate requirements.",
    },
    "cat_vague_wording": {
        "label": "Vague wording",
        "claudette_theme": "Indefinite phrasing",
        "gdpr_note": "Art. 12 GDPR (transparent information) as contextual reference.",
    },
    "cat_broad_third_party_sharing": {
        "label": "Broad third-party sharing",
        "claudette_theme": "Recipients / sharing breadth",
        "gdpr_note": "Arts. 13–14 GDPR (categories of recipients) as contextual reference.",
    },
    "cat_ambiguous_retention": {
        "label": "Ambiguous retention",
        "claudette_theme": "Storage period clarity",
        "gdpr_note": "Art. 13(2)(a) GDPR (storage period) as contextual reference.",
    },
    "cat_class_action_waiver": {
        "label": "Class-action waiver",
        "claudette_theme": "Collective redress limitations",
        "gdpr_note": "Consumer ADR/directive context varies by jurisdiction.",
    },
    "cat_assignment": {
        "label": "Assignment",
        "claudette_theme": "Successors and assigns",
        "gdpr_note": "Controller changes may trigger Art. 13/14 updates; not modeled here.",
    },
    "cat_indemnification": {
        "label": "Indemnification",
        "claudette_theme": "Risk shifting to user",
        "gdpr_note": "Not a GDPR-specific category.",
    },
    "cat_automated_decisions": {
        "label": "Automated decisions",
        "claudette_theme": "Profiling / automation",
        "gdpr_note": "Art. 22 GDPR (automated decision-making) as thematic anchor.",
    },
    "cat_international_transfer": {
        "label": "International transfer",
        "claudette_theme": "Cross-border transfers",
        "gdpr_note": "Chapter V GDPR (transfer tools) as thematic anchor.",
    },
    "cat_consent_withdrawal": {
        "label": "Withdraw consent",
        "claudette_theme": "Consent mechanics",
        "gdpr_note": "Art. 7(3) GDPR (withdrawal) as thematic anchor.",
    },
    "cat_right_to_object": {
        "label": "Right to object",
        "claudette_theme": "Objection / opt-out",
        "gdpr_note": "Art. 21 GDPR as thematic anchor.",
    },
    "cat_data_portability": {
        "label": "Data portability",
        "claudette_theme": "Portability / export",
        "gdpr_note": "Art. 20 GDPR as thematic anchor.",
    },
    "cat_right_of_access": {
        "label": "Right of access",
        "claudette_theme": "Transparency / data subject rights",
        "gdpr_note": "Art. 15 GDPR as thematic anchor.",
    },
    "cat_right_to_rectification": {
        "label": "Rectification and erasure",
        "claudette_theme": "Transparency / data subject rights",
        "gdpr_note": "Arts. 16 and 17 GDPR as thematic anchor.",
    },
    "cat_right_to_complaint": {
        "label": "Complaint to supervisory authority",
        "claudette_theme": "Transparency / data subject rights",
        "gdpr_note": "Art. 77 GDPR as thematic anchor.",
    },
    "cat_legal_basis_legitimate_interest": {
        "label": "Legitimate interests",
        "claudette_theme": "Legal basis disclosure",
        "gdpr_note": "Art. 6(1)(f) + recital transparency expectations.",
    },
    "cat_user_protective_disclosures": {
        "label": "User-protective disclosures",
        "claudette_theme": "Transparency / user-friendly commitments",
        "gdpr_note": "Informational clauses; not a substitute for legal assessment of fairness or compliance.",
    },
    "cat_data_use_for_ads": {
        "label": "Data use for advertising",
        "claudette_theme": "Marketing / ad personalization",
        "gdpr_note": "Often overlaps Arts. 6(1)(a)/(f) and Art. 21 context for direct marketing; not a legal assessment.",
    },
    "cat_cross_platform_data_sharing": {
        "label": "Cross-platform data sharing",
        "claudette_theme": "Single-ecosystem data linkage",
        "gdpr_note": "Transparency and purpose limitation (Arts. 5, 13–14) may be relevant when accounts or data are merged.",
    },
    "cat_third_party_tracking": {
        "label": "Third-party tracking",
        "claudette_theme": "Vendor or partner collection",
        "gdpr_note": "Controller vs processor roles and Art. 28 / joint-controller questions are fact-specific.",
    },
    "cat_law_enforcement_disclosure": {
        "label": "Law enforcement disclosure",
        "claudette_theme": "Government / safety disclosures",
        "gdpr_note": "Art. 6(1)(c)/(e) and national implementing rules govern many disclosures; breadth of exceptions varies.",
    },
    "cat_behavioral_profiling": {
        "label": "Behavioral profiling",
        "claudette_theme": "Inferences and profiles",
        "gdpr_note": "Arts. 4(4), 21, and 22 may apply depending on processing; clause text alone is not a determination.",
    },
    "cat_data_collected_from_third_parties": {
        "label": "Data from third parties",
        "claudette_theme": "Indirect collection / enrichment",
        "gdpr_note": "Art. 14 GDPR may require separate information when data are not obtained from the data subject.",
    },
    "cat_sensitive_data_collection": {
        "label": "Sensitive or special category data",
        "claudette_theme": "Special categories",
        "gdpr_note": "Art. 9 GDPR and conditions for processing; mention in a policy is not proof of lawful processing.",
    },
    "cat_broad_license_grant": {
        "label": "Broad content license",
        "claudette_theme": "IP / content license breadth",
        "gdpr_note": "Primarily copyright/contract; distinct from personal data processing unless content includes personal data.",
    },
    "cat_account_suspension_no_notice": {
        "label": "Account suspension without notice",
        "claudette_theme": "Termination / access restrictions",
        "gdpr_note": "May interact with consumer fairness and data retention/erasure timelines; jurisdiction-specific.",
    },
    "cat_minors_data": {
        "label": "Children and minors",
        "claudette_theme": "Age limits / parental controls",
        "gdpr_note": "Children's consent rules (Art. 8 GDPR) and national age thresholds vary; policy mention is informational.",
    },
    "cat_contact_data_upload": {
        "label": "Contact or address book uploads",
        "claudette_theme": "Third-party contact processing",
        "gdpr_note": "Contact data about non-users may implicate transparency and legal basis for those individuals.",
    },
    "cat_off_platform_tracking": {
        "label": "Off-platform tracking",
        "claudette_theme": "Cross-site / embedded tracking",
        "gdpr_note": "ePrivacy / cookie rules and joint-controller scenarios may apply depending on implementation.",
    },
    "cat_ai_generated_content": {
        "label": "AI-generated content",
        "claudette_theme": "Artificial intelligence / content generation",
        "gdpr_note": (
            "Arts. 13–14 GDPR (transparency) and Art. 22 (automated decisions) may apply when "
            "AI-generated content constitutes a decision with significant effects; EU AI Act "
            "transparency obligations for certain AI-generated output are emerging."
        ),
    },
    "cat_algorithmic_pricing": {
        "label": "Algorithmic or dynamic pricing",
        "claudette_theme": "Automated pricing / differential pricing",
        "gdpr_note": (
            "Art. 22 GDPR may apply where price calculation constitutes automated decision-making "
            "with significant effects on the user; national consumer fairness rules may further "
            "constrain personalised or differential pricing practices."
        ),
    },
    "cat_data_sale_to_third_parties": {
        "label": "Data sale to third parties",
        "claudette_theme": "Commercial data monetisation",
        "gdpr_note": (
            "Selling personal data is restricted under GDPR (no dedicated 'sale' concept, but "
            "purpose limitation Arts. 5, 6 and transparency Arts. 13–14 apply); the CCPA/CPRA "
            "grants explicit opt-out rights for data sales, which may also benefit EU residents "
            "under equivalent national laws."
        ),
    },
    "cat_name_likeness_rights": {
        "label": "Right to use name or likeness",
        "claudette_theme": "Personality rights / marketing use",
        "gdpr_note": (
            "Processing a user's name, photo, or voice for marketing purposes requires a lawful "
            "basis under Art. 6 GDPR; explicit consent is typically required under Art. 7 when "
            "the data subject is identifiable in promotional materials."
        ),
    },
    "cat_auto_renewal": {
        "label": "Auto-renewal of paid subscription",
        "claudette_theme": "Subscription / billing continuity",
        "gdpr_note": (
            "Automatic renewal clauses are regulated by consumer protection rules in many "
            "jurisdictions (e.g. EU Consumer Rights Directive, Italian Codice del Consumo); "
            "not itself a GDPR category, but may involve processing payment data."
        ),
    },
}


def category_meta(category_id: str) -> CategoryMeta | None:
    return CATEGORY_INDEX.get(category_id)
