# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""
Edge probe heartbeat watch (backend/tools/edge_probe/omnia_probe.py), without Omnia: the failure
counter alerts once after N failures and once on recovery, the heartbeat check reads {"ok": true}
(429 counts as alive), and the alert webhook is signed with X-Omnia-Signature. Local HTTP servers only.
"""
import hashlib
import hmac
import importlib.util
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

PROBE = Path(__file__).resolve().parents[1] / "tools" / "edge_probe" / "omnia_probe.py"


@pytest.fixture(scope="module")
def probe():
    spec = importlib.util.spec_from_file_location("omnia_probe_under_test", PROBE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Server:
    def __init__(self, status=200, body=b'{"ok": true, "ts": 1}'):
        self.status, self.body, self.received = status, body, []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self):
                outer.received.append((self.command, self.path, dict(self.headers),
                                       self.rfile.read(int(self.headers.get("Content-Length") or 0))))
                self.send_response(outer.status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(outer.body)

            do_GET = do_POST = _answer

            def log_message(self, *args):
                pass

        self.httpd = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def test_monitor_alerts_once_after_the_threshold_and_once_on_recovery(probe):
    m = probe.HeartbeatMonitor(3)
    assert [m.record(False) for _ in range(2)] == [None, None]
    assert m.record(True) is None, "a success before the threshold resets the count"
    assert [m.record(False) for _ in range(3)] == [None, None, "down"]
    assert [m.record(False) for _ in range(5)] == [None] * 5, "down is sent once"
    assert m.record(True) == "recovered"
    assert m.record(True) is None


@pytest.mark.parametrize("status,body,alive", [
    (200, b'{"ok": true, "ts": 1}', True),
    (200, b'{"ok": false, "ts": 1}', False),
    (503, b'{"ok": false, "ts": 1}', False),
    (429, b'{"ok": false, "ts": 1}', True),
    (200, b"<html>captive portal</html>", False),
])
def test_heartbeat_check_reads_the_answer(probe, status, body, alive):
    server = _Server(status, body)
    try:
        assert probe.check_heartbeat(server.url, timeout=5) is alive
        assert server.received[0][1] == "/api/heartbeat"
    finally:
        server.close()


def test_heartbeat_check_fails_when_nothing_listens(probe):
    server = _Server()
    url = server.url
    server.close()
    assert probe.check_heartbeat(url, timeout=2) is False


def test_webhook_alert_is_signed(probe):
    server = _Server(200, b"{}")
    try:
        alert = probe.heartbeat_alert("down", 3)
        assert alert["event"] == "OMNIA_HEARTBEAT_LOST" and alert["severity"] == "CRITICAL"
        assert probe.send_webhook(server.url + "/hook", "s3cret", alert, timeout=5)
        method, path, headers, body = server.received[0]
        assert (method, path) == ("POST", "/hook")
        assert json.loads(body) == alert
        expected = "sha256=" + hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
        assert headers["X-Omnia-Signature"] == expected
        assert probe.heartbeat_alert("recovered", 3)["event"] == "OMNIA_HEARTBEAT_RECOVERED"
    finally:
        server.close()


def test_webhook_refuses_other_schemes(probe):
    assert probe.send_webhook("file:///etc/passwd", "", {"x": 1}) is False
