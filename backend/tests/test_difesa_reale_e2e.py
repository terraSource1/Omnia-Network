# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""
Omnia "Difesa Reale" end to end: the Rust binary on the throwaway test database, driven only through
its real routes (plus the database for set-up, as the other e2e modules do). Checks:

- malware engine (dr-malware): engine status; a directory scan of a temp folder finds a runtime-built
  EICAR file (YARA rule `Omnia_EICAR_Test_File`) and a file listed in the local hash list, both
  recorded as MALWARE_FILE_DETECTED threats; calendar `malware_scan` validation and run-now;
- threat intelligence (dr-intel): the status lists the real source names, a seeded Feodo Tracker
  copy is loaded and its IP is matched with the real source name;
- alert channels (dr-channels): a webhook to a local receiver (test override) carries a valid
  X-Omnia-Signature HMAC, an Autopilot level change sends POLICY_CHANGED, the secret is masked;
- watching the watcher (dr-watch): the public heartbeat ({ok, ts} only, no session) and the
  human-approved anomaly baseline fed by the real detector feed (learning → proposed → approved by an
  Admin only → a fast latency climb raises BASELINE_DRIFT → re-learn).

The gateway runs with OMNIA_TESTING=1, a fake permissive iptables, the anomaly detector feed on, a
3-second learning window (OMNIA_BASELINE_WINDOW_SECS, test runs only) and its own project root (a temp
folder linking backend/ and frontend/, with its own data/feeds/), so nothing is written into the
repository. Network access is never needed: feeds are never downloaded in test runs.
Run with CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0.
"""
import hashlib
import hmac
import json
import shutil
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
import requests

from tests._credentials import TEST_ADMIN_PASSWORD, TEST_ADMIN_USERNAME
from tests._db import REPO_ROOT, get_db_connection, hash_password
from tests.test_rust_gateway import _free_port, _start_gateway, _stop, _wait_until_up

pytestmark = pytest.mark.skipif(shutil.which("cargo") is None, reason="Rust toolchain not installed")

LAN = {"X-Forwarded-For": "192.168.50.79"}
WORKER = ("dr-worker", "Dr-Worker-Pass-1")
BASELINE = "/api/anomaly/baseline"
# devices fed to the anomaly detector (their own IP range: the tables are not reset per test)
PUMPS = [(f"dr-pump-{i}", f"10.93.0.{i}", f"02:D7:00:00:00:{i:02X}") for i in (1, 2, 3)]
FEODO_FIXTURE = REPO_ROOT / "backend" / "tests" / "fixtures" / "threat_feeds" / "feodo.txt"
FEODO_IP = "198.51.100.7"
# a file whose SHA-256 the local hash list names (built at run time, never committed)
HASHED_CONTENT = b"omnia difesa reale e2e: listed by hash only " + str(time.time_ns()).encode()
WEBHOOK_SECRET = "dr-e2e-webhook-secret"
YARA_TIMEOUT = 300  # the first scan compiles the whole YARA bundle (slow in debug builds)


def _eicar() -> bytes:
    """The EICAR test string, assembled at run time so the repository never holds it whole."""
    parts = ["X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-", "TEST-FILE!$H+H*"]
    return "".join(parts).encode()


class _Receiver:
    """A local webhook receiver: records every POST (path, headers, raw body)."""

    def __init__(self):
        self.received = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                outer.received.append((self.path, dict(self.headers), body))
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args):
                pass

        self.httpd = HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def events(self) -> list:
        return [json.loads(body) for _, _, body in self.received]

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture(scope="module")
def receiver():
    r = _Receiver()
    yield r
    r.close()


@pytest.fixture(scope="module")
def project_root(tmp_path_factory) -> Path:
    root = tmp_path_factory.mktemp("dr-root")
    (root / "backend").symlink_to(REPO_ROOT / "backend", target_is_directory=True)
    (root / "frontend").symlink_to(REPO_ROOT / "frontend", target_is_directory=True)
    feeds = root / "data" / "feeds"
    feeds.mkdir(parents=True)
    shutil.copy(FEODO_FIXTURE, feeds / "feodo.txt")
    (feeds / "malware_sha256_custom.txt").write_text(
        "# e2e test list\n" + hashlib.sha256(HASHED_CONTENT).hexdigest() + "\n")
    return root


@pytest.fixture(scope="module")
def gateway(tmp_path_factory, project_root, receiver):
    fake = tmp_path_factory.mktemp("iptables") / "iptables"
    fake.write_text("#!/bin/sh\nexit 0\n")
    fake.chmod(0o755)
    port = _free_port(False)
    process = _start_gateway(
        f"127.0.0.1:{port}", None,
        OMNIA_IPTABLES=str(fake), OMNIA_TESTING="1",
        OMNIA_ANOMALY_DETECTOR="rust", OMNIA_BASELINE_WINDOW_SECS="3",
        OMNIA_PROJECT_ROOT=str(project_root), OMNIA_TEST_WEBHOOK_PORT=str(receiver.port),
    )
    try:
        _wait_until_up(f"http://127.0.0.1:{port}/api/status", process)
        yield f"http://127.0.0.1:{port}"
    finally:
        _stop(process)


def _login(base: str, username: str, password: str) -> requests.Session:
    session = requests.Session()
    session.headers.update(LAN)
    res = session.post(base + "/api/login", json={"username": username, "password": password}, timeout=10)
    assert res.status_code == 200, res.text
    return session


@pytest.fixture
def admin(gateway) -> requests.Session:
    return _login(gateway, TEST_ADMIN_USERNAME, TEST_ADMIN_PASSWORD)


@pytest.fixture
def worker(gateway, admin) -> requests.Session:
    with get_db_connection() as conn:
        conn.execute("DELETE FROM users WHERE username = ?;", (WORKER[0],))
        conn.execute(
            # the settings area: these Workers read the Autopilot/Defence settings (areas.rs)
            "INSERT INTO users (username, password, role, scope, assigned_location, allowed_areas, assigned_department) "
            # Global: these tests check role levels; network-wide routes refuse a Local scope (session 10)
            "VALUES (?, ?, 'Worker', 'Global', 'Hannover', '[\"scanner-lan\", \"settings\"]', 'IT');",
            (WORKER[0], hash_password(WORKER[1])))
    return _login(gateway, *WORKER)


def _wait(predicate, timeout: float, what: str):
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.5)
    pytest.fail(f"timed out waiting for {what}")


def _threats(kind: str, after_id: int = 0) -> list:
    with get_db_connection() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT id, severity, details, source_ip, status FROM Network_Threats WHERE threat_type = ? AND id > ? ORDER BY id;",
            (kind, after_id))]


def _max_threat_id() -> int:
    with get_db_connection() as conn:
        return conn.execute("SELECT COALESCE(MAX(id), 0) FROM Network_Threats;").fetchone()[0]


# --- malware engine ----------------------------------------------------------------------------

def test_malware_engine_status_names_its_sources(gateway, worker):
    res = worker.get(gateway + "/api/security/malware-engine", timeout=YARA_TIMEOUT)
    assert res.status_code == 200, res.text
    body = res.json()
    for key in ("yara_rules", "yara_sources", "hashes", "hashes_updated_at", "hashes_source"):
        assert key in body, (key, body)
    assert body["hashes"] == 1, body
    assert body["hashes_source"].startswith("Local list"), body
    assert requests.get(gateway + "/api/security/malware-engine", headers=LAN, timeout=10).status_code in (401, 403)


def test_directory_scan_finds_yara_and_hash_matches(gateway, admin, tmp_path):
    folder = tmp_path / "share"
    folder.mkdir()
    (folder / "eicar.com").write_bytes(_eicar())
    (folder / "invoice.bin").write_bytes(HASHED_CONTENT)
    (folder / "minutes.txt").write_text("meeting at ten, nothing to see here")
    before = _max_threat_id()
    res = admin.post(gateway + "/api/security/scan-directory",
                     json={"target_type": "directory", "target_path": str(folder), "lang": "en"}, timeout=YARA_TIMEOUT)
    assert res.status_code == 200, res.text
    answer = res.json()
    assert answer["threats_count"] == 2, answer
    rules = sorted(f["rule"] for f in answer["threats"] if f.get("threat_type") == "MALWARE_FILE_DETECTED")
    assert rules == ["hash:custom", "yara:Omnia_EICAR_Test_File"], answer["threats"]
    rows = _threats("MALWARE_FILE_DETECTED", before)
    assert rows, "the findings are recorded as threats"
    # findings of one host may merge into one open threat: at least one rule is named
    details = " ".join(r["details"] for r in rows)
    assert "yara:Omnia_EICAR_Test_File" in details or "hash:custom" in details, rows
    assert any(r["severity"] == "CRITICAL" for r in rows), rows

    # the engine now reports its compiled rules
    engine = admin.get(gateway + "/api/security/malware-engine", timeout=10).json()
    assert engine["yara_rules"] > 1, engine
    assert any("ReversingLabs" in str(s) for s in engine["yara_sources"]), engine["yara_sources"]


def test_calendar_malware_scan_is_validated_and_runs(gateway, admin, worker, tmp_path):
    def schedule(target):
        return {"title": "DR e2e malware scan", "item_type": "malware_scan", "target": target,
                "scheduled_date": "2026-11-03", "scheduled_time": "02:00"}

    not_a_dir = tmp_path / "file.txt"
    not_a_dir.write_text("x")
    for bad in ["relative/folder", "/proc", "/sys/kernel", "/dev", str(tmp_path / "missing"), str(not_a_dir)]:
        res = admin.post(gateway + "/api/calendar/schedule", json=schedule(bad), timeout=10)
        assert res.status_code == 400, (bad, res.status_code, res.text)
    folder = tmp_path / "scheduled"
    folder.mkdir()
    (folder / "test.com").write_bytes(_eicar())
    assert worker.post(gateway + "/api/calendar/schedule", json=schedule(str(folder)), timeout=10).status_code == 403
    res = admin.post(gateway + "/api/calendar/schedule", json=schedule(str(folder)), timeout=10)
    assert res.status_code == 200, res.text
    item = res.json()["id"]
    try:
        run = admin.post(f"{gateway}/api/calendar/items/{item}/run-now", timeout=YARA_TIMEOUT)
        assert run.status_code == 200, run.text
        body = run.json()
        assert (body["status"], body["scanned_files"], body["threats_count"]) == ("success", 1, 1), body
        assert "threat_alerts" in body, body
    finally:
        with get_db_connection() as conn:
            conn.execute("DELETE FROM scheduled_scans WHERE id = ?;", (item,))


# --- threat intelligence -----------------------------------------------------------------------

def test_threat_intel_status_lists_the_real_sources(gateway, worker):
    res = worker.get(gateway + "/api/security/threat-intel/status", timeout=10)
    assert res.status_code == 200, res.text
    intel = res.json()["threat_intel"]
    sources = {s["id"]: s for s in intel["sources"]}
    assert sources["feodo"]["name"] == "abuse.ch Feodo Tracker"
    assert sources["spamhaus_drop"]["name"] == "Spamhaus DROP"
    assert all(s["licence"] for s in intel["sources"]), intel
    # the seeded Feodo copy is loaded (never downloaded in test runs); DROP has no copy
    assert sources["feodo"]["ok"] is True and sources["feodo"]["entries"] == 2, sources["feodo"]
    assert sources["spamhaus_drop"]["entries"] == 0
    assert intel["total"] >= 2


def test_feed_ip_is_matched_with_the_real_source_name(gateway, admin):
    res = admin.post(gateway + "/api/security/threat-intel/check", json={"ip": FEODO_IP}, timeout=10)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["is_threat"] is True, body
    assert body["details"]["feed"] == "abuse.ch Feodo Tracker", body
    clean = admin.post(gateway + "/api/security/threat-intel/check", json={"ip": "192.168.1.20"}, timeout=10).json()
    assert clean["is_threat"] is False


# --- alert channels ----------------------------------------------------------------------------

def _signed(headers: dict, body: bytes) -> bool:
    expected = "sha256=" + hmac.new(WEBHOOK_SECRET.encode(), body, hashlib.sha256).hexdigest()
    got = {k.lower(): v for k, v in headers.items()}.get("x-omnia-signature", "")
    return hmac.compare_digest(got, expected)


def test_webhook_is_signed_and_level_changes_are_alerted(gateway, admin, worker, receiver):
    url = f"http://127.0.0.1:{receiver.port}/omnia-hook"
    settings = {"url": url, "secret": WEBHOOK_SECRET, "enabled": True, "min_severity": "MEDIUM"}
    assert worker.post(gateway + "/api/notifications/webhook", json=settings, timeout=10).status_code == 403
    res = admin.post(gateway + "/api/notifications/webhook", json=settings, timeout=10)
    assert res.status_code == 200, res.text
    shown = admin.get(gateway + "/api/notifications/webhook", timeout=10).json()["config"]
    assert WEBHOOK_SECRET not in json.dumps(shown), shown
    status = worker.get(gateway + "/api/alerts/status", timeout=10).json()
    assert status["webhook"]["configured"] is True and status["webhook"]["enabled"] is True, status

    # a test message, signed
    assert worker.post(gateway + "/api/alerts/test/webhook", timeout=10).status_code == 403
    res = admin.post(gateway + "/api/alerts/test/webhook", timeout=15)
    assert res.status_code == 200 and res.json()["success"] is True, res.text
    _wait(lambda: receiver.received, 10, "the test webhook")
    path, headers, body = receiver.received[-1]
    assert path == "/omnia-hook"
    assert _signed(headers, body), headers
    event = json.loads(body)
    assert set(event) >= {"event", "severity", "title", "details", "timestamp"}, event
    assert WEBHOOK_SECRET not in body.decode()

    # an Autopilot level change → POLICY_CHANGED, HIGH when raised to confirm/auto
    seen = len(receiver.received)
    for level in ("off", "confirm"):
        assert admin.put(gateway + "/api/automations/nightly_scan", json={"level": level}, timeout=10).status_code == 200
    policy = _wait(lambda: [e for e in receiver.events()[seen:] if e["event"] == "POLICY_CHANGED"
                            and e["severity"] == "HIGH"], 15, "a POLICY_CHANGED webhook")
    assert "nightly_scan" in policy[-1]["details"], policy
    for _, headers, body in receiver.received[seen:]:
        assert _signed(headers, body)
    admin.put(gateway + "/api/automations/nightly_scan", json={"level": "off"}, timeout=10)

    # switching the channel off is itself alerted (through the channel, one last time)
    seen = len(receiver.received)
    res = admin.post(gateway + "/api/notifications/webhook", json={**settings, "secret": "", "enabled": False}, timeout=10)
    assert res.status_code == 200, res.text
    _wait(lambda: [e for e in receiver.events()[seen:] if e["event"] == "POLICY_CHANGED"], 15, "the channel-off alert")


# --- heartbeat ---------------------------------------------------------------------------------

def test_heartbeat_is_public_and_says_nothing_else(gateway):
    res = requests.get(gateway + "/api/heartbeat", headers=LAN, timeout=10)
    assert res.status_code == 200, res.text
    body = res.json()
    assert set(body) == {"ok", "ts"} and body["ok"] is True
    assert abs(body["ts"] - time.time()) < 60
    assert res.headers["cache-control"] == "no-store"


# --- human-approved anomaly baseline ---------------------------------------------------------------

class _Pinger:
    """Plays the network monitor's pinger: every second writes a fresh Ultimo_Ping and the latency."""

    def __init__(self, latency: float):
        self.latency = latency
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        while not self.stop.is_set():
            stamp = time.strftime("%Y-%m-%d %H:%M:%S") + f".{time.time_ns() % 1_000_000_000:09d}"
            with get_db_connection() as conn:
                for i, (_, ip, _) in enumerate(PUMPS):
                    conn.execute("UPDATE Asset_Hardware SET Latenza_ms = ?, Ultimo_Ping = ?, Stato_Connessione = 'Connesso' "
                                 "WHERE IP_Address = ?;", (self.latency + i, stamp, ip))
            self.stop.wait(1.0)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join(timeout=5)


def _drift_threats() -> list:
    with get_db_connection() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT id, severity, details, source_ip FROM Network_Threats WHERE threat_type = 'BASELINE_DRIFT';")]


def test_baseline_learns_waits_for_an_admin_and_raises_drift(gateway, admin, worker):
    with get_db_connection() as conn:
        for name, ip, mac in PUMPS:
            conn.execute("DELETE FROM Asset_Hardware WHERE IP_Address = ?;", (ip,))
            conn.execute(
                "INSERT INTO Asset_Hardware (Nome, Reparto, Tipo_Dispositivo, IP_Address, MAC_Address, Stato_Manutenzione, "
                "Stato_Connessione, Latenza_ms, Ultimo_Ping) VALUES (?, 'Produzione', 'PLC', ?, ?, 'Operativo', 'Connesso', 10, '2026-01-01 00:00:00');",
                (name, ip, mac))
    before_threats = len(_drift_threats())
    assert worker.get(gateway + BASELINE, timeout=10).status_code == 200
    assert requests.get(gateway + BASELINE, headers=LAN, timeout=10).status_code in (401, 403)

    with _Pinger(10.0):
        body = _wait(lambda: (b := admin.get(gateway + BASELINE, timeout=10).json())["state"] == "proposed" and b,
                     90, "a proposed baseline")
    proposed = body["proposed"]
    assert proposed["metrics"]["samples"] >= 20
    assert proposed["metrics"]["devices"] >= 3
    assert 10.0 <= proposed["metrics"]["latency_ms"] <= 13.0, proposed
    labels = {d["device"] for d in proposed["devices"]}
    assert any("dr-pump-1" in label for label in labels), labels

    # only an Admin approves or re-learns
    assert worker.post(gateway + BASELINE + "/approve", timeout=10).status_code == 403
    assert worker.post(gateway + BASELINE + "/relearn", timeout=10).status_code == 403
    res = admin.post(gateway + BASELINE + "/approve", timeout=10)
    assert res.status_code == 200, res.text
    assert res.json()["state"] == "approved"
    assert res.json()["approved"]["approved_by"] == TEST_ADMIN_USERNAME
    assert admin.post(gateway + BASELINE + "/approve", timeout=10).status_code == 409

    # the latency climbs far above the approved value: BASELINE_DRIFT (HIGH) once
    with _Pinger(80.0):
        _wait(lambda: len(_drift_threats()) > before_threats, 90, "a BASELINE_DRIFT threat")
    new = _drift_threats()[before_threats:]
    assert len(new) == 1, new
    assert new[0]["severity"] == "HIGH" and "latency_ms" in new[0]["details"]
    body = worker.get(gateway + BASELINE, timeout=10).json()
    assert body["drift"]["items"][0]["metric"] == "latency_ms"
    assert body["live"]["latency_ms"] > 40

    # the anomaly list measures the devices against the approved baseline
    anomalies = admin.get(gateway + "/api/security/anomalies", timeout=10).json()["anomalies"]
    assert any(a["method"] == "approved_baseline" and "dr-pump" in a["device"] for a in anomalies), anomalies

    res = admin.post(gateway + BASELINE + "/relearn", timeout=10)
    assert res.status_code == 200, res.text
    assert res.json()["state"] == "learning"
    assert res.json()["approved"]["approved_by"] == TEST_ADMIN_USERNAME
    # the heartbeat card line: the first test called it
    assert res.json()["heartbeat"]["last_seen"] is not None
