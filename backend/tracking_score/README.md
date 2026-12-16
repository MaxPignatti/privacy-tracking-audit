# Tracking Score

Independent scoring module for reports produced by `backend.tracking_audit`.

The module consumes a structured `tracking_audit.v4` report and returns a deterministic
`tracking_score.v2` JSON payload with a privacy score from `0` to `100`, where `100`
means fewer privacy-impacting technical signals were observed.

This module does not run Playwright and does not rescan the target site. It only scores
signals already present in the tracking audit output.

The scorer is conservative about incomplete observations: if the audit appears to have hit
an anti-bot/challenge page, or if a consent platform is clearly present but the automated
accept/reject actions were not exercised, the resulting score is capped to avoid falsely
optimistic outputs.

## Setup

From the project root:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
```

No extra dependency is required beyond the backend requirements.

## Python Usage

```python
from backend.tracking_audit import scan_url
from backend.tracking_score import score_tracking_report

tracking_report = await scan_url("https://example.com")
score_report = score_tracking_report(tracking_report)

payload = score_report.to_dict()
json_payload = score_report.to_json()
```

The scorer also accepts a dictionary loaded from JSON:

```python
import json

from backend.tracking_score import score_tracking_report

with open("tracking_report.json", encoding="utf-8") as fh:
    tracking_payload = json.load(fh)

score_report = score_tracking_report(tracking_payload)
```

The input must use schema `tracking_audit.v4`. Older tracking audit schemas are rejected
instead of being scored in a best-effort compatibility mode.

## CLI Usage

From the project root:

```bash
.venv/bin/python -m backend.tracking_score tracking_report.json -o score.json --pretty
```

Use `-o -` or omit `-o` to print the score report to stdout:

```bash
.venv/bin/python -m backend.tracking_score tracking_report.json --pretty
```

## Output

The output schema is `tracking_score.v2` and includes:

- `privacy_score`: integer `0-100`, where higher is better
- `band`: `excellent`, `good`, `fair`, `poor`, or `critical`
- `confidence`: `0.0-1.0` confidence in the completeness of the score inputs
- `components`: component-level max penalty and applied penalty
- `findings`: compact scored findings with id, component, severity, penalty, and label

The model also includes lightweight heuristics for telemetry-style endpoints and uses
source-aware weights for PII-like findings so that CSRF/session machinery is not scored
as aggressively as direct identifiers in query strings or request bodies.

`privacy_score` is the final score after reliability caps are applied. In incomplete
observations such as challenge/interstitial pages or unexercised CMP flows, the final
score can therefore be lower than `100 - sum(components.penalty)`.

The score output intentionally omits verbose traces, evidence dumps, and compliance
hint sections. Those made the JSON much larger without materially improving the scoring
contract.

## Scoring Model

The detailed model is documented in `backend/tracking_score/scoring_model.md`.

## Test

```bash
.venv/bin/python -m pytest backend/tracking_score/tests -q
```
