# Tracking Audit

Independent module for collecting technical tracking signals from a web page with Playwright Chromium.

Version 4 runs automated browser visits, including optional pre-consent, post-accept, and post-reject phases. It intercepts network traffic, collects cookies and browser storage, classifies known tracker domains, records high-signal fingerprinting API usage, analyzes risky scripts, monitors background tracking and permission API calls, detects descriptive PII patterns, collects security/privacy headers, and returns a compact structured JSON report. Consent interactions are best-effort: the scanner searches for common CMP controls in the main page and child frames, but some banners, anti-bot challenges, or interstitial flows may still prevent a full accept/reject exercise. The module does not assign scores, assess GDPR compliance, or produce qualitative judgments.

If you need a deterministic privacy score from the structured output, use the separate `backend.tracking_score` consumer module. `tracking_audit` remains the data collection layer and `tracking_score` performs downstream scoring on `tracking_audit.v4` reports.

## Setup

From the project root:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
python -m playwright install chromium
```

## Async Usage

```python
from backend.tracking_audit import ScanConfig, scan_url

report = await scan_url(
    "https://example.com",
    ScanConfig(
        headless=True,
        timeout_ms=30_000,
        wait_after_load_ms=1_500,
    ),
)

data = report.to_dict()
json_payload = report.to_json()
```

## Sync Usage

```python
from backend.tracking_audit import scan_url_sync

report = scan_url_sync("https://example.com")
print(report.to_json())
```

`scan_url_sync` must not be called from an already running event loop. In that case, use `await scan_url(...)`.

## CLI Usage

From the project root:

```bash
.venv/bin/python -m backend.tracking_audit https://example.com -o output.json
```

Equivalent command if you want to run the orchestrator module directly:

```bash
.venv/bin/python -m backend.tracking_audit.orchestrator https://example.com -o output.json
```

Without arguments, the CLI scans `https://example.com` and writes `output.json`.

Useful options:

```bash
.venv/bin/python -m backend.tracking_audit https://example.com -o output.json --single-phase
.venv/bin/python -m backend.tracking_audit https://example.com -o output.json --no-script-bodies
.venv/bin/python -m backend.tracking_audit https://example.com -o output.json --no-pii
```

## Output

The report uses schema `tracking_audit.v4` and includes:

- target URL and final URL
- execution timing and minimal phase summaries for `pre_consent`, `post_accept`, and `post_reject`
- best-effort consent interaction outcomes for accept/reject phases, including `not_found` when no workable control was exercised
- phase diffs only for new cookies and known trackers after accept/reject actions
- compact network request records with domain, first/third-party classification, and phase
- compact cookies with first/third-party and session/persistent classification
- browser storage counts for `localStorage`, `sessionStorage`, IndexedDB, CacheStorage, and storage mutations
- descriptive tracker classifications only for matched known trackers, including fraud/challenge providers when they match local rules
- aggregated fingerprinting events for Canvas, WebGL, Audio, WebRTC, and selected hardware APIs
- deduplicated script analysis records only for scripts with `eval`, `Function`, or `document.write`
- aggregated background tracking events from `sendBeacon`, `fetch keepalive`, hidden iframes, and confirmed tracking pixels
- aggregated permission API events for geolocation, notifications, media, clipboard, and sensors
- descriptive PII pattern findings in query parameters, request bodies, and sensitive custom headers; raw samples are omitted and represented by `sample_sha256`
- security/privacy headers from the main document response
- session replay detections normalized to technology names
- non-blocking errors collected during the scan

When the browser is served a challenge or anti-bot interstitial instead of the normal page, the report still records the observed final URL, network domains, cookies, headers, and consent outcome. Downstream consumers are expected to use those signals to decide how trustworthy the observation is.

The JSON output avoids raw URL/query values, full request/response headers, cookie values,
storage values, request body samples, stack traces, script bodies, and repeated raw event
streams in the serialized report.

## Test

```bash
.venv/bin/python -m pytest backend/tracking_audit/tests
```

Playwright tests require Chromium to be installed and an environment where the headless browser can launch. In sandboxed environments, they may be skipped or may require execution outside the sandbox.

## Specification

The original module specification is stored in `backend/tracking_audit/product_spec.md`.
