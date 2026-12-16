from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest

from backend.tracking_audit import ScanConfig, scan_url
from backend.tracking_audit.models import PartyType, ScanPhase

from .conftest import ensure_chromium_available


class _AuditTestHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path.startswith("/app.js"):
            body = b"""
            window._hjSettings = {hjid: 1};
            eval("window.eval_seen = true");
            new Function("return 1");
            document.cookie = "client_cookie=1; path=/; SameSite=Lax";
            localStorage.setItem("audit_local", "local-value");
            sessionStorage.setItem("audit_session", "session-value");
            const canvas = document.createElement("canvas");
            canvas.toDataURL();
            if (window.Notification && Notification.requestPermission) {
              Notification.requestPermission().catch(() => {});
            }
            const dynamicScript = document.createElement("script");
            dynamicScript.textContent = "window.dynamic_script_seen = true;";
            document.body.appendChild(dynamicScript);
            """
            self._send(200, body, "application/javascript")
            return

        if self.path.startswith("/pixel.gif"):
            self._send(200, b"GIF89a", "image/gif")
            return

        if self.path.startswith("/regular.jpg"):
            self._send(200, b"regular image", "image/jpeg")
            return

        if self.path.startswith("/hidden"):
            self._send(200, b"<html></html>", "text/html")
            return

        body = b"""
        <!doctype html>
        <html>
          <head>
            <script>
              function acceptCookies() {
                document.cookie = "consent_choice=accept; path=/; SameSite=Lax";
                navigator.sendBeacon("/beacon?email=person@example.com", "auth_token=abcdefghijklmnopqrstuvwxyz123456");
                fetch("/keepalive?uid=user123&uuid=123e4567-e89b-12d3-a456-426614174000", {
                  method: "POST",
                  keepalive: true,
                  body: "phone=+1 555 123 4567"
                }).catch(() => {});
              }
              function rejectCookies() {
                document.cookie = "consent_choice=reject; path=/; SameSite=Lax";
                navigator.sendBeacon("/reject-beacon", "reject=1");
              }
            </script>
            <script src="/app.js?email=reader@example.com&token=abcdefghijklmnopqrstuvwxyz123456"></script>
          </head>
          <body>
            <iframe src="/hidden" style="display:none"></iframe>
            <img src="/pixel.gif?uid=abc123" width="1" height="1" />
            <img src="/regular.jpg" width="250" height="46" style="display:none" />
            <div id="cookie-banner">
              <button id="accept-cookies" onclick="acceptCookies()">Accept all</button>
              <button id="reject-cookies" onclick="rejectCookies()">Reject all</button>
            </div>
          </body>
        </html>
        """
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Set-Cookie", "server_cookie=1; Path=/; SameSite=Lax")
        self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline' 'unsafe-eval'")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "geolocation=()")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length:
            self.rfile.read(length)
        self._send(204, b"", "text/plain")

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format: str, *_args: object) -> None:
        return


@pytest.mark.asyncio
async def test_scan_url_collects_compact_structured_browser_signals() -> None:
    await ensure_chromium_available()

    server = ThreadingHTTPServer(("127.0.0.1", 0), _AuditTestHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/"
        report = await scan_url(
            url,
            ScanConfig(timeout_ms=5_000, wait_after_load_ms=500),
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    payload = report.to_dict()
    json.dumps(payload)

    assert payload["schema_version"] == "tracking_audit.v4"
    assert report.final_url == url
    assert {phase.phase for phase in report.phases} == {
        ScanPhase.PRE_CONSENT,
        ScanPhase.POST_ACCEPT,
        ScanPhase.POST_REJECT,
    }
    assert any(
        phase.phase == ScanPhase.POST_ACCEPT
        and phase.consent_interaction
        and phase.consent_interaction.success
        for phase in report.phases
    )
    assert any(
        diff.compare_phase == ScanPhase.POST_ACCEPT
        and "consent_choice" in diff.added_cookie_names
        for diff in report.phase_diffs
    )
    assert "reader@example.com" not in json.dumps(payload)
    assert "abcdefghijklmnopqrstuvwxyz123456" not in json.dumps(payload)
    assert set(payload["network_requests"][0]) == {"domain", "party", "phase"}
    assert any(cookie.name == "server_cookie" for cookie in report.cookies)
    assert all(cookie.party == PartyType.FIRST_PARTY for cookie in report.cookies)
    assert report.storage.local_storage_count >= 1
    assert report.storage.session_storage_count >= 1
    assert report.storage.mutation_count >= 1
    assert any(event.api == "canvas.toDataURL" for event in report.fingerprint_events)
    assert any(script.has_eval for script in report.script_analysis)
    assert any(event.kind == "sendBeacon" for event in report.background_tracking)
    assert any(event.kind == "fetch_keepalive" for event in report.background_tracking)
    assert any(event.kind == "tracking_pixel" for event in report.background_tracking)
    assert any(event.permission_type == "notifications" for event in report.permission_events)
    assert any(finding.pattern_type == "email" for finding in report.pii_findings)
    assert any(finding.pattern_type == "persistent_uuid" for finding in report.pii_findings)
    assert report.security_headers.content_security_policy == "default-src 'self' 'unsafe-inline' 'unsafe-eval'"
    assert report.security_headers.referrer_policy == "no-referrer"
    assert any(record.technology == "Hotjar" for record in report.session_replay)
