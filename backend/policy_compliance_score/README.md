# Policy Compliance Score

This module compares:

- what `backend/legal` extracts from policy documents
- what `backend/tracking_audit` observes in the browser
- the existing deterministic `backend/tracking_score`

The output is a `policy_compliance_score.v1` report. Higher scores mean the
observed behaviour is more consistent with the policy and the GDPR-oriented
risk dimensions are better covered.

## Design

The module is structured as a pipeline:

1. Normalize `tracking_audit.v4`, `legal.compact.v1`, and optional
   `tracking_score.v2` inputs.
2. Build a compact comparison payload with audit summaries, legal data-use
   claims, relevant findings, and existing tracking score findings.
3. Ask Gemini for a structured JSON alignment judgement.
4. Normalize and cap the LLM findings deterministically.
5. Compute GDPR-oriented dimension scores:
   - Transparency: 40%
   - Lawfulness and consent compliance: 20%
   - Data minimization: 15%
   - Profiling and automated decision risk: 10%
   - Third-party sharing and transfers: 10%
   - User rights coverage: 5%
6. Apply a conservative score calibration that preserves a perfect `100`, but
   makes each observed issue reduce the public score more sharply.
7. Compute:
   - `raw_policy_alignment_score`: `100 - capped LLM penalties`
   - `tracking_privacy_score`: existing `tracking_score.v2.privacy_score`
   - `raw_final_score`: weighted GDPR-oriented final score before reliability caps
   - `final_score`: the public score after legal coverage, audit coverage, and
     confidence caps

The LLM does not decide the final score. It only classifies semantic alignment
between policy claims and observed behaviour. Deterministic guardrails prevent a
high public score when legal documents are missing, confidence is low, consent
interactions were not exercised, or the LLM reports topics outside the observable
policy-vs-audit scope.

The GDPR layer is deterministic and uses the available module inputs only. Topics
that require data not currently emitted by `legal` or `tracking_audit`, such as
precise third-country endpoint locations or full consent-banner UI parity, are
approximated conservatively and should be improved at the source modules.

## Python Usage

```python
import json

from backend.policy_compliance_score import score_policy_compliance

tracking_report = json.load(open("tracking_report.json", encoding="utf-8"))
legal_compact = json.load(open("legal_compact.json", encoding="utf-8"))

report = score_policy_compliance(tracking_report, legal_compact)
print(report.to_json())
```

For tests or offline runs, pass a mock `llm_client` returning `PolicyLlmResult`.

## CLI Usage

```bash
.venv/bin/python -m backend.policy_compliance_score \
  data/ebay_tracking_report.json \
  backend/legal_results/ebay-it_compact.json \
  -o policy_score.json \
  --pretty
```

With a precomputed tracking score:

```bash
.venv/bin/python -m backend.policy_compliance_score \
  data/ebay_tracking_report.json \
  backend/legal_results/ebay-it_compact.json \
  --tracking-score data/ebay_score.json \
  -o policy_score.json \
  --pretty
```

Live LLM calls require `GEMINI_API_KEY`. The Gemini retry, fallback-model chain,
and cache behaviour reuse the patterns from `backend/legal`.

## Output

The output includes:

- `final_score`: integer `0-100`
- `raw_final_score`: GDPR-oriented weighted score before deterministic reliability caps
- `policy_alignment_score`: policy-vs-behaviour score after deterministic caps
- `raw_policy_alignment_score`: LLM-finding score before legal/audit caps
- `tracking_privacy_score`: the existing technical tracking score used as input
- `confidence`: combined confidence from audit completeness, legal coverage,
  and LLM confidence
- `legal_coverage_score` and `audit_coverage_score`: compact reliability signals
- `components`: weighted GDPR dimensions used by `final_score`
- `findings`: normalized policy alignment findings with capped penalties
- `score_modifiers`: deterministic caps applied to the raw scores
- `llm_meta`: model, prompt version, cache/API outcome, and fallback metadata

## Upstream Data Gaps

The GDPR layer can be made more precise if other modules emit richer evidence:

- `tracking_audit`: consent-banner UI parity (reject availability, equal
  prominence, preselected toggles), script vendor/purpose classification,
  endpoint country or transfer-region metadata, and storage categories.
- `tracking_score`: separate component signals for surveillance, profiling,
  manipulation, and international-transfer risk instead of requiring this module
  to infer them from compact audit fields.
- `legal`: structured declared purposes, recipients, international-transfer
  safeguards, retention periods, legal bases per processing category, and
  per-right coverage for access/rectification/erasure/restriction/portability/
  objection/withdrawal.

## Tests

```bash
.venv/bin/python -m pytest backend/policy_compliance_score/tests -q
```
