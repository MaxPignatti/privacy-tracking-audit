# Site Tracking Audit — Frontend

Vanilla HTML/CSS/JS dashboard that visualizes pipeline outputs from `backend/legal`, `backend/tracking_audit`, `backend/tracking_score`, and `backend/policy_compliance_score`.

## What this is

A read-only demo UI for comparing **what a site’s privacy policy claims** with **what the browser actually does** (trackers, consent flows, fingerprinting, etc.).

**Features**

- **Saved sites** — pick a pre-scanned site from the dropdown (`sites.json` + `data/<label>/`).
- **Live scan** — enter a URL in the search bar when a scan API is available (see below).
- **Report tabs** — Overview, Policy alignment, Tracking audit, Legal scan.

**Stack**

- No build step, no framework — static files served as-is.
- ES modules in `js/` (`app.js`, `render.js`, `api.js`, `config.js`, …).
- Styles in `css/styles.css`.

Bundled examples under `data/` include `example`, `google`, `youtube`, `linkedin`, `aranzulla-it`, `ign`, and others.

## Run locally

### Full experience (saved sites + live scan)

From the **repo root**, start the dev server. It serves the frontend and exposes `POST /api/scan` on the same origin:

```bash
python scripts/dev_server.py
# Open http://127.0.0.1:8080
```

The browser cannot run the Python/Playwright pipeline itself; `dev_server.py` runs `run_site_scan.py` and syncs results into `frontend/data/`. No `api-config.json` changes needed — `apiBase` stays empty and requests go to the same host.

### Static only (saved sites, no live scan)

```bash
cd frontend && python -m http.server 8080
# Open http://localhost:8080/?site=example
```

Works with bundled data under `data/example/` (and any other committed `data/<label>/` folders). The **Scan** bar is disabled unless you point the UI at a remote API (next section).

### Scan from the CLI (no dev server)

```bash
python scripts/run_site_scan.py https://www.example.com --sync-frontend
# or: ./scripts/generate_site_outputs.sh https://www.example.com
#     python scripts/sync_frontend_data.py
```

Then refresh the static server or pick the new label from **Saved**.

## Connect a remote scan API

If the backend runs elsewhere (e.g. Docker on another machine, or a hosted scan service), set its origin in `frontend/api-config.json`:

```json
{
  "apiBase": "https://your-scan-api.example.com"
}
```

Use the base URL only — **no trailing slash**. Leave `"apiBase": ""` for same-origin (local `dev_server.py`).

On load, the app reads this file and, when `apiBase` is set:

- Checks `GET {apiBase}/api/health` to enable the **Scan** bar.
- Loads new scan results from `{apiBase}/data/…` if they are not in local `frontend/data/`.
- Calls `{apiBase}/api/scan`, `/api/jobs/…`, etc. for live scans.

Verify the backend with:

```bash
curl https://your-scan-api.example.com/api/health
# → {"ok": true, "scan_api": true}
```

Serve the frontend with any static host (`python -m http.server`, nginx, etc.) after editing `api-config.json`.

## Add a scanned site to the bundle

1. Run `scripts/generate_site_outputs.sh https://yoursite.com [label]`
2. Run `scripts/sync_frontend_data.sh` (or `--sync-frontend` on `run_site_scan.py`)
3. The new folder appears under `frontend/data/<label>/` and can be listed in `sites.json`

## Data layout

Each site label maps to a folder:

```
frontend/data/<label>/
  run_meta.json
  legal_compact.json
  legal_full.json          # optional for UI (not loaded by default)
  tracking_audit.json
  tracking_score.json
  policy_compliance_score.json
```

`sites.json` lists available labels for the **Saved** dropdown.
