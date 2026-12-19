"""End-to-end integration tests for the compiled KindGuard Rust daemon + Manifest V3 extension."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parent.parent
EXE_NAME = "kindguard.exe" if os.name == "nt" else "kindguard"
DAEMON_BIN = ROOT / "daemon" / "target" / "release" / EXE_NAME
EXT_DIR = ROOT / "extension"


def http_json(url: str, payload: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"} if data is not None else {},
        method="POST" if data is not None else "GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))


def test_extension_manifest_and_privacy_audit():
    manifest = json.loads((EXT_DIR / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3
    assert manifest["host_permissions"] == ["http://127.0.0.1:47821/*"]
    for rel in ["background.js", "content.js", "popup.html", "popup.js",
                "icons/icon16.png", "icons/icon48.png", "icons/icon128.png"]:
        assert (EXT_DIR / rel).is_file(), f"Missing extension asset: {rel}"
    # Verify background worker never calls any external cloud server!
    bg = (EXT_DIR / "background.js").read_text(encoding="utf-8")
    assert "http://127.0.0.1:47821" in bg
    assert "https://" not in bg


def test_daemon_live_kill_chains_pin_and_webhook():
    assert DAEMON_BIN.is_file(), f"Compile daemon first: {DAEMON_BIN}"

    # Start tiny local mock family webhook receiver
    received_webhooks: list[dict] = []

    class WebhookHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            received_webhooks.append({"raw": raw})
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args):
            pass

    wh_srv = HTTPServer(("127.0.0.1", 0), WebhookHandler)
    wh_port = wh_srv.server_port
    wh_thread = threading.Thread(target=wh_srv.serve_forever, daemon=True)
    wh_thread.start()

    port = 47899
    base = f"http://127.0.0.1:{port}"
    with tempfile.TemporaryDirectory(prefix="kg_test_") as td:
        env = os.environ.copy()
        env["KINDGUARD_DATA_DIR"] = td
        proc = subprocess.Popen(
            [str(DAEMON_BIN), "--port", str(port), "--monitor-only", "--no-browser"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            # Wait for HTTP server ready
            ready = False
            for _ in range(30):
                try:
                    code, st = http_json(f"{base}/api/status")
                    if code == 200:
                        ready = True
                        break
                except Exception:
                    time.sleep(0.15)
            assert ready, "KindGuard daemon did not become ready"

            # 1. Dashboard HTML served cleanly
            with urllib.request.urlopen(f"{base}/", timeout=5) as resp:
                html = resp.read().decode("utf-8")
                assert resp.status == 200
                assert "KindGuard Family Scam Shield" in html
                assert "100% Local" in html

            # 2. Configure Family Contact, PIN, and local test webhook
            code, res = http_json(
                f"{base}/api/family/settings",
                {
                    "family_contact_name": "Sarah (Daughter)",
                    "family_contact_phone": "(555) 234-5678",
                    "family_webhook_url": f"http://127.0.0.1:{wh_port}/alert",
                    "new_pin": "4829",
                    "protection_mode": "monitor",
                },
            )
            assert code == 200 and res["ok"] is True

            # Verify plaintext PIN is NEVER stored on disk!
            cfg_text = (Path(td) / "config.json").read_text(encoding="utf-8")
            assert "4829" not in cfg_text
            assert '"pin_hash": "' in cfg_text

            # 3. Changing settings without current PIN must be blocked (403)
            code, res = http_json(
                f"{base}/api/family/settings",
                {"family_contact_name": "Scammer", "current_pin": "0000"},
            )
            assert code == 403 and res["ok"] is False

            # 4. Pausing protection requires valid Family PIN
            code, res = http_json(f"{base}/api/family/pause", {"pin": "9999", "minutes": 30})
            assert code == 403
            code, res = http_json(f"{base}/api/family/pause", {"pin": "4829", "minutes": 30})
            assert code == 200 and res["pause_remaining_s"] > 1700
            code, res = http_json(f"{base}/api/family/resume", {})
            assert code == 200

            # 5. Browser event: Fake-Refund DevTools on Banking Page -> CRITICAL!
            code, res = http_json(
                f"{base}/api/browser-event",
                {
                    "url": "https://secure.chase.com/web/auth/dashboard",
                    "title": "Chase Online Banking",
                    "category": "banking",
                    "devtools_open": True,
                    "fullscreen_locker": False,
                },
            )
            assert code == 200
            assert res["level"] == "critical"
            assert "FAKE REFUND" in res["summary"]

            # 6. Browser event: Fake Fullscreen Virus Popup -> CRITICAL!
            code, res = http_json(
                f"{base}/api/browser-event",
                {
                    "url": "https://fake-alert.example/locked",
                    "title": "Windows Defender Security Center Alert",
                    "category": "fake_virus",
                    "devtools_open": False,
                    "fullscreen_locker": True,
                },
            )
            assert code == 200
            assert res["level"] == "critical"
            assert "FAKE VIRUS" in res["summary"]

            # 7. Safe Simulation + Verify real local Family Webhook fired!
            code, res = http_json(f"{base}/api/simulate", {"scenario": "bank_remote"})
            assert code == 200 and res["ok"] is True
            for _ in range(25):
                if received_webhooks:
                    break
                time.sleep(0.15)
            assert len(received_webhooks) >= 1, "Family webhook alert was not delivered!"

            code, res = http_json(f"{base}/api/clear-alert", {})
            assert code == 200
        finally:
            proc.terminate()
            proc.wait(timeout=5)
            wh_srv.shutdown()
