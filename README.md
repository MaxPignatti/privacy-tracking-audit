# privacy-tracking-audit

*Project · June 2026*

Privacy and tracking audit toolkit for the AI Ethics course (UniBo / Pika Lab). It scans a website’s legal policies, observes real browser tracking behavior, scores technical privacy signals, and compares policy claims to what the site actually does.

## Repository layout

| Path | Role |
|------|------|
| [`backend/legal`](backend/legal/README.md) | Discover and analyze ToS / privacy / cookie policies (regex; optional Gemini deep mode) |
| [`backend/tracking_audit`](backend/tracking_audit/README.md) | Playwright-based technical tracking audit (`tracking_audit.v4`) |
| [`backend/tracking_score`](backend/tracking_score/README.md) | Deterministic privacy score from a tracking audit report (`tracking_score.v2`) |
| [`backend/policy_compliance_score`](backend/policy_compliance_score/README.md) | Policy vs. behavior alignment score using legal + audit + tracking score (`policy_compliance_score.v1`) |
| [`frontend`](frontend/README.md) | Static dashboard for saved scan results and (with API) live scans |
| [`scripts`](scripts/) | Full-site pipeline, dev server, frontend data sync, Vercel API config |

## Quick start

From the project root:

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows
# source .venv/bin/activate     # macOS / Linux
pip install -r backend/requirements.txt
playwright install chromium
cp .env.example .env            # set GEMINI_API_KEY for deep legal / policy scoring
```

Run the full pipeline for one URL (writes under `data/<label>/`):

```bash
./scripts/generate_site_outputs.sh https://www.example.com
# or: python scripts/run_site_scan.py https://www.example.com --sync-frontend
```

Preview the dashboard with live scanning:

```bash
python scripts/dev_server.py
# http://127.0.0.1:8080
```

See [`frontend/README.md`](frontend/README.md) for Vercel static deploy and optional Render scan API.

## Authors

- **Massimo Pignatti** – [@MaxPignatti](https://github.com/MaxPignatti)
- **Filippo Terzi** – [@thefffilo](https://github.com/thefffilo)

Developed for the *Ethics in Artificial Intelligence* course, University of Bologna (June 2026).

## Environment

| Variable | Used by |
|----------|---------|
| `GEMINI_API_KEY` | Legal deep mode, policy compliance LLM alignment |
| `HF_TOKEN` | Listed in `.env.example` / Render template; optional unless you add Hugging Face–based models |

Module-specific setup, CLI flags, schemas, and tests are documented in each backend folder’s README.
