# Legal

Scans a website for terms, privacy, and cookie policies, runs fairness/GDPR-style checks, and writes JSON results.

Run from `backend/`:

```bash
python -m legal https://www.subito.it
python -m legal https://www.subito.it --scan-mode deep
```

Both `python -m legal` and `python -m legal.main` work.

## What happens

1. **Find policies** — fetch the homepage, follow legal links, try common paths (`/terms`, `/privacy`, …), and fall back to mirrors or a browser if the site blocks bots.
2. **Extract text** — pull clean text from each accepted page and label it (terms, privacy, cookie, …).
3. **Run checks** — scan every document with regex rules (unfair clauses, GDPR signals, and similar).
4. **Deep mode only** — send each document to Gemini for extra findings; drop quotes that are not in the source text; double-check important hits.
5. **Summarize** — merge duplicates, assign fairness labels, and report what was found vs missing (ToS / privacy / cookie).
6. **Write JSON** — save `legal_results/{site}_full.json` and `{site}_compact.json`.

## Setup

From the project root:

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r backend/requirements.txt
```

**Deep mode** needs `GEMINI_API_KEY` in `.env` or the environment ([free key](https://aistudio.google.com/apikey)).

Some blocked sites also need Playwright for a browser fallback:

```bash
playwright install chromium
```

## Scan modes

| Mode | What it does |
|------|----------------|
| `fast` (default) | Regex rules only. Offline, no API key. |
| `deep` | Regex rules plus LLM enrichment per document (ToS first). Needs `GEMINI_API_KEY`. |

## Output

Each run writes two files under `legal_results/` (created automatically):

| File | Purpose |
|------|---------|
| `{site}_full.json` | Complete result — findings, coverage, documents, debug fields |
| `{site}_compact.json` | Smaller LLM-ready summary with `data_use_claims` topic grouping |

The `{site}` name comes from the hostname (`example.com` → `example`, `amazon.it` → `amazon-it`).

Nothing is printed to stdout; check the JSON files.

## Tests

From `backend/`:

```bash
python -m pytest legal/tests -q
```

Regex rule quality can be checked separately (no API calls):

```bash
python -m legal.benchmark.evaluate
```

## Package layout

| Module | Role |
|--------|------|
| `main.py` | CLI |
| `analysis.py` | Scan orchestration |
| `discovery.py` | Find and fetch policy pages |
| `rules/` | Clause detection rules |
| `llm_classifier.py`, `llm_pipeline.py`, `llm_retry.py` | Deep-mode LLM pipeline |
| `scan_output.py` | Full/compact JSON shaping |
| `benchmark/` | Regex evaluation dataset |
