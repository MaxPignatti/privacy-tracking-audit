#!/usr/bin/env python3
"""
Local dev server: static frontend + API to scan new websites.

  python scripts/dev_server.py
  # open http://127.0.0.1:8080
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import traceback
import uuid
from http import HTTPStatus
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

# Allow importing sibling scripts
_SCRIPTS = Path(__file__).resolve().parent
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))

from run_site_scan import pythonpath, repo_root, resolve_python, site_label  # noqa: E402
from sync_frontend_data import sync_all  # noqa: E402

try:
    from http.server import SimpleHTTPRequestHandler
except ImportError:  # pragma: no cover
    raise

ROOT = repo_root()
FRONTEND = ROOT / "frontend"
FRONTEND_DATA = FRONTEND / "data"
DATA_DIR = Path(os.environ.get("DATA_DIR", ROOT / "data"))
JOBS_DIR = DATA_DIR / ".jobs"

_jobs_lock = threading.Lock()
_jobs: dict[str, dict] = {}


def _json_response(handler: SimpleHTTPRequestHandler, status: int, payload: dict) -> None:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Access-Control-Allow-Origin", "*")
    handler.end_headers()
    handler.wfile.write(body)


def _read_json_body(handler: SimpleHTTPRequestHandler) -> dict:
    length = int(handler.headers.get("Content-Length", 0))
    raw = handler.rfile.read(length) if length else b"{}"
    return json.loads(raw.decode("utf-8") or "{}")


def _normalize_url(url: str) -> str:
    url = url.strip()
    if not url:
        raise ValueError("URL is required")
    if not url.startswith(("http://", "https://")):
        url = f"https://{url}"
    parsed = urlparse(url)
    if not parsed.netloc:
        raise ValueError(f"Invalid URL: {url}")
    return url.rstrip("/") or url


def _job_path(job_id: str) -> Path:
    return JOBS_DIR / f"{job_id}.json"


def _save_job(job_id: str) -> None:
    with _jobs_lock:
        job = _jobs.get(job_id)
    if not job:
        return
    JOBS_DIR.mkdir(parents=True, exist_ok=True)
    _job_path(job_id).write_text(
        json.dumps(job, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _load_job(job_id: str) -> dict | None:
    path = _job_path(job_id)
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None


def _get_job(job_id: str) -> dict | None:
    with _jobs_lock:
        job = _jobs.get(job_id)
    if job is not None:
        return job
    job = _load_job(job_id)
    if job is not None:
        with _jobs_lock:
            _jobs[job_id] = job
    return job


def _put_job(job: dict) -> None:
    job_id = job["id"]
    with _jobs_lock:
        _jobs[job_id] = job
    _save_job(job_id)


def _update_job(job_id: str, **fields) -> None:
    with _jobs_lock:
        job = _jobs.get(job_id)
        if not job:
            return
        job.update(fields)
    _save_job(job_id)


def _append_job_log(job_id: str, line: str) -> None:
    if not line:
        return
    with _jobs_lock:
        job = _jobs.get(job_id)
        if not job:
            return
        job.setdefault("log", []).append(line)
    _save_job(job_id)


def _pipeline_env() -> dict[str, str]:
    return {
        **os.environ,
        "PYTHONPATH": pythonpath(ROOT),
        "LEGAL_LLM_CACHE_DIR": os.environ.get(
            "LEGAL_LLM_CACHE_DIR", str(ROOT / "backend" / ".legal_cache")
        ),
        "DATA_DIR": str(DATA_DIR),
    }


def _site_exists(label: str) -> bool:
    return (FRONTEND_DATA / label / "run_meta.json").is_file()


def _list_sites() -> list[dict]:
    manifest_path = FRONTEND / "sites.json"
    if manifest_path.is_file():
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        return list(data.get("sites", []))

    sites = []
    if FRONTEND_DATA.is_dir():
        for entry in sorted(FRONTEND_DATA.iterdir()):
            meta = entry / "run_meta.json"
            if meta.is_file():
                meta_json = json.loads(meta.read_text(encoding="utf-8"))
                url = meta_json.get("site_url", "")
                title = urlparse(url).netloc if url else entry.name
                sites.append({"label": entry.name, "title": title or entry.name})
    return sites


def _resolve_label(site_url: str, label: str | None = None) -> str:
    python = resolve_python(ROOT)
    return site_label(ROOT, python, site_url, label)


def _run_job(job_id: str, site_url: str, label: str | None, resolved_label: str) -> None:
    """Run the scan in a subprocess so Playwright OOM does not kill the HTTP server."""
    try:
        _update_job(job_id, status="running", stage="pipeline")
        _append_job_log(job_id, f"Scanning {site_url}…")

        python = resolve_python(ROOT)
        cmd = [
            str(python),
            str(_SCRIPTS / "run_site_scan.py"),
            "--data-dir",
            str(DATA_DIR),
            site_url,
        ]
        if label:
            cmd.append(label)

        proc = subprocess.Popen(
            cmd,
            cwd=ROOT,
            env=_pipeline_env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )

        output_lines: list[str] = []
        assert proc.stdout is not None
        for line in proc.stdout:
            stripped = line.rstrip()
            output_lines.append(stripped)
            _append_job_log(job_id, stripped)

        rc = proc.wait()
        if rc != 0:
            tail = "\n".join(output_lines[-20:]).strip()
            message = f"Scan pipeline exited with code {rc}"
            if tail:
                message = f"{message}\n{tail}"
            raise RuntimeError(message)

        _update_job(job_id, stage="sync")
        _append_job_log(job_id, "Syncing to frontend/data…")
        sync_all(labels=[resolved_label])

        _update_job(
            job_id,
            status="done",
            label=resolved_label,
            stage="done",
        )
    except Exception as exc:
        _update_job(
            job_id,
            status="error",
            error=str(exc),
            traceback=traceback.format_exc(),
        )


class DevHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(FRONTEND), **kwargs)

    def log_message(self, format: str, *args) -> None:
        if str(args[0]).startswith("GET /api"):
            super().log_message(format, *args)

    def do_OPTIONS(self) -> None:
        self.send_response(HTTPStatus.NO_CONTENT)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/api/health":
            _json_response(self, 200, {"ok": True, "scan_api": True})
            return
        if path == "/api/sites":
            _json_response(self, 200, {"sites": _list_sites()})
            return
        if path == "/api/resolve":
            qs = parse_qs(urlparse(self.path).query)
            try:
                raw_url = (qs.get("url") or [""])[0]
                explicit = (qs.get("label") or [None])[0]
                site_url = _normalize_url(raw_url)
                label = _resolve_label(site_url, explicit or None)
                _json_response(
                    self,
                    200,
                    {
                        "url": site_url,
                        "label": label,
                        "exists": _site_exists(label),
                    },
                )
            except Exception as exc:
                _json_response(self, 400, {"error": str(exc)})
            return
        if path.startswith("/api/jobs/"):
            job_id = path.removeprefix("/api/jobs/").strip("/")
            job = _get_job(job_id)
            if not job:
                _json_response(
                    self,
                    404,
                    {
                        "error": "Job not found",
                        "hint": "The scan service may have restarted. Try scanning again.",
                    },
                )
                return
            _json_response(self, 200, job)
            return
        super().do_GET()

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        if path != "/api/scan":
            self.send_error(HTTPStatus.NOT_FOUND)
            return

        try:
            body = _read_json_body(self)
            site_url = _normalize_url(body.get("url", ""))
            explicit_label = body.get("label") or None
            force = bool(body.get("force"))
            label = _resolve_label(site_url, explicit_label)

            if _site_exists(label) and not force:
                _json_response(
                    self,
                    200,
                    {
                        "status": "ready",
                        "cached": True,
                        "label": label,
                        "url": site_url,
                    },
                )
                return

            job_id = str(uuid.uuid4())
            _put_job(
                {
                    "id": job_id,
                    "status": "queued",
                    "url": site_url,
                    "label": label,
                    "stage": "queued",
                    "log": [],
                }
            )

            thread = threading.Thread(
                target=_run_job,
                args=(job_id, site_url, explicit_label, label),
                daemon=True,
            )
            thread.start()

            _json_response(
                self,
                202,
                {
                    "status": "queued",
                    "job_id": job_id,
                    "label": label,
                    "url": site_url,
                },
            )
        except Exception as exc:
            _json_response(self, 400, {"error": str(exc)})


def main() -> int:
    port = int(os.environ.get("PORT", "8080"))
    host = os.environ.get("HOST", "127.0.0.1")

    # On cloud restarts, frontend/data may be empty even when DATA_DIR is persistent.
    # Rehydrate frontend/data + sites.json from DATA_DIR before serving requests.
    try:
        synced = sync_all()
        print(f"Boot sync complete ({len(synced)} sites).")
    except FileNotFoundError as exc:
        print(f"Boot sync skipped: {exc}")
    except Exception as exc:
        print(f"Boot sync warning: {exc}")

    server = ThreadingHTTPServer((host, port), DevHandler)
    server.daemon_threads = True
    print(f"Serving frontend + scan API at http://{host}:{port}")
    print("Use the search bar in the UI to scan new sites (requires .venv + Playwright).")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
