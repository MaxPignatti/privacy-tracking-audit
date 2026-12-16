# Category map (stable IDs)

This table links each stable `category_id` emitted on findings to a short label and to **thematic** references to CLAUDETTE-style fairness themes and GDPR articles. It is not legal advice or an adequacy assessment.

| `category_id` | Label (JSON `category` slug) | CLAUDETTE-style theme | GDPR note (high level) |
|-----------------|--------------------------------|------------------------|-------------------------|
| `cat_arbitration` | arbitration | Dispute resolution / ADR | Remedies context (Arts. 77–79) |
| `cat_unilateral_change` | unilateral_change | Unilateral modification | Transparency if material changes unclear |
| `cat_content_removal` | content_removal | Moderation / removal | Expression / retention are fact-specific |
| `cat_jurisdiction` | jurisdiction | Forum selection | Consumer/jurisdiction limits vary |
| `cat_choice_of_law` | choice_of_law | Governing law | Mandatory law may still apply |
| `cat_limitation_of_liability` | limitation_of_liability | Liability caps | Not a substitute for GDPR liability rules |
| `cat_unilateral_termination` | unilateral_termination | Termination discretion | Erasure/retention are separate |
| `cat_contract_by_using` | contract_by_using | Browse-wrap acceptance | Consent under GDPR is stricter |
| `cat_vague_wording` | vague_wording | Indefinite phrasing | Art. 12 transparency (context) |
| `cat_broad_third_party_sharing` | broad_third_party_sharing | Recipient breadth | Arts. 13–14 (context) |
| `cat_ambiguous_retention` | ambiguous_retention | Storage clarity | Art. 13(2)(a) (context) |
| `cat_class_action_waiver` | class_action_waiver | Collective redress limits | Jurisdiction-specific |
| `cat_assignment` | assignment | Successors / assigns | Controller-change transparency (context) |
| `cat_indemnification` | indemnification | Risk shifting | Not GDPR-specific |
| `cat_automated_decisions` | automated_decisions | Profiling / automation | Art. 22 (anchor) |
| `cat_international_transfer` | international_transfer | Cross-border transfers | Chapter V (anchor) |
| `cat_consent_withdrawal` | consent_withdrawal | Consent mechanics | Art. 7(3) (anchor) |
| `cat_right_to_object` | right_to_object | Objection / opt-out | Art. 21 (anchor) |
| `cat_data_portability` | data_portability | Export / portability | Art. 20 (anchor) |
| `cat_legal_basis_legitimate_interest` | legal_basis_legitimate_interest | Legal basis disclosure | Art. 6(1)(f) (anchor) |

| `cat_ai_generated_content` | ai_generated_content | Artificial intelligence / content generation | Arts. 13–14 and 22 GDPR (context); EU AI Act obligations emerging |
| `cat_algorithmic_pricing` | algorithmic_pricing | Automated pricing / differential pricing | Art. 22 GDPR (context); national consumer fairness rules may apply |

Authoritative machine-readable list: `legal/rules/taxonomy.py` (`CATEGORY_INDEX`).
