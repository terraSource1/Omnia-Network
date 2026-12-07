# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""
Correzione 1 "Omnia Verità" end to end: the Rust binary on the throwaway test database, driven only
through its real routes. Every feature either does what the UI says or the answer says exactly what
it did:

- quarantine (agent A): the test process is unprivileged, so isolating a device records the row but
  answers `enforcement: recorded_only` with a message that never claims the traffic is blocked;
  `/api/security/enforcement` says the firewall is not available;
- malware scan (agent B): a directory with a file matching a content rule becomes a
  `MALWARE_FILE_DETECTED` threat in `/api/security/threats`; a benign directory records nothing;
- alert channels (agent C): `/api/alerts/status` has the documented shape and never echoes an SMTP
  secret; every frontend path fixed in this round answers something other than 404;
- AI actions (agent D): the flag-only routes answer `recorded` and say nothing changed on the devices,
  the CVE audit names its rule count, the threat score its formula; the UI no longer offers
  train-and-level.

Run with CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0.
"""
import json
import os
import shutil
from pathlib import Path

import pytest
import requests

from tests._credentials import TEST_ADMIN_PASSWORD, TEST_ADMIN_USERNAME
from tests._db import get_db_connection
from tests.test_rust_gateway import _free_port, _start_gateway, _stop, _wait_until_up

pytestmark = pytest.mark.skipif(shutil.which("cargo") is None, reason="Rust toolchain not installed")

REPO = Path(__file__).resolve().parents[2]
FRONTEND_JS = REPO / "frontend" / "js"
LAN = {"X-Forwarded-For": "192.168.50.79"}
ISOLATED_IP = "192.168.77.41"
# matches the WEBSHELL_BACKDOOR content rule (HIGH)
WEBSHELL = "<?php eval(base64_decode($_POST['x'])); ?>"
SMTP_SECRET = "c1-e2e-very-secret-pw"


@pytest.fixture(scope="module")
def gateway():
    port = _free_port(False)
    process = _start_gateway(f"127.0.0.1:{port}", None)
    try:
        _wait_until_up(f"http://127.0.0.1:{port}/api/status", process)
        yield f"http://127.0.0.1:{port}"
    finally:
        _stop(process)


@pytest.fixture
def admin(gateway) -> requests.Session:
    session = requests.Session()
    session.headers.update(LAN)
    res = session.post(gateway + "/api/login", json={"username": TEST_ADMIN_USERNAME, "password": TEST_ADMIN_PASSWORD}, timeout=10)
    assert res.status_code == 200, res.text
    return session


def _threats(base: str, admin: requests.Session) -> list:
    res = admin.get(base + "/api/security/threats", timeout=10)
    assert res.status_code == 200, res.text
    return res.json()["threats"]


# --- A: quarantine tells the truth -------------------------------------------------------------

@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="as root the firewall rule really applies")
def test_isolation_is_recorded_only_and_says_so(gateway, admin):
    enforcement = admin.get(gateway + "/api/security/enforcement", timeout=10)
    assert enforcement.status_code == 200, enforcement.text
    assert enforcement.json()["firewall_available"] is False
    assert isinstance(enforcement.json()["reason"], str) and enforcement.json()["reason"]

    try:
        res = admin.post(gateway + "/api/security/threats/isolate", json={"ip": ISOLATED_IP, "reason": "c1 e2e"}, timeout=30)
        assert res.status_code == 200, res.text
        body = res.json()
        assert body["success"] is True, body  # the row is still recorded: the owner may block it on the switch
        assert body["firewall_applied"] is False and body["enforcement"] == "recorded_only", body
        message = body["message"]
        assert "NON" in message and "non è bloccato" in message, message
        for lie in ("neutralizzato", "con successo"):
            assert lie not in message, message
        quarantined = admin.get(gateway + "/api/security/quarantined", timeout=10).json()["devices"]
        assert any(ISOLATED_IP in json.dumps(d) for d in quarantined), quarantined
    finally:
        admin.post(gateway + "/api/security/threats/unblock", json={"ip": ISOLATED_IP}, timeout=30)


# --- B: malware scan findings become threats ---------------------------------------------------

def _scan(base: str, admin: requests.Session, folder: Path) -> dict:
    res = admin.post(base + "/api/security/scan-directory",
                     json={"target_type": "directory", "target_path": str(folder), "lang": "en"}, timeout=60)
    assert res.status_code == 200, res.text
    return res.json()


def test_directory_scan_finding_becomes_a_threat(gateway, admin, tmp_path):
    with get_db_connection() as conn:
        conn.execute("DELETE FROM Network_Threats WHERE threat_type = 'MALWARE_FILE_DETECTED'")
    folder = tmp_path / "infected"
    folder.mkdir()
    (folder / "payload.php").write_text(WEBSHELL)
    (folder / "notes.md").write_text("meeting at ten")

    answer = _scan(gateway, admin, folder)
    assert answer["threats_count"] >= 1, answer
    assert "threat_alerts" in answer, answer
    found = [t for t in _threats(gateway, admin) if t["threat_type"] == "MALWARE_FILE_DETECTED"]
    assert found, _threats(gateway, admin)
    assert found[0]["severity"] in ("HIGH", "CRITICAL")
    assert "payload.php" in json.dumps(found[0]), found[0]


def test_benign_directory_scan_records_nothing(gateway, admin, tmp_path):
    with get_db_connection() as conn:
        before = conn.execute("SELECT COUNT(*) FROM Network_Threats").fetchone()[0]
    folder = tmp_path / "benign"
    folder.mkdir()
    for name in ("contingency.xlsx", "archive.zip", "silverlight.dll", "notes.md"):
        (folder / name).write_text("quarterly figures")

    answer = _scan(gateway, admin, folder)
    assert answer["threats_count"] == 0, answer
    with get_db_connection() as conn:
        assert conn.execute("SELECT COUNT(*) FROM Network_Threats").fetchone()[0] == before


# --- C: alert channel status and the fixed dead buttons ----------------------------------------

def test_alerts_status_shape_without_secrets(gateway, admin):
    config = {"enabled": True, "smtp_server": "smtp.c1-e2e.example", "smtp_user": "mailer@c1-e2e.example",
              "smtp_password": SMTP_SECRET, "sender_email": "alerts@c1-e2e.example",
              "recipient_emails": ["it@c1-e2e.example"], "min_severity": "high"}
    with get_db_connection() as conn:
        conn.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('email_alert_config', ?)", (json.dumps(config),))
    try:
        res = admin.get(gateway + "/api/alerts/status", timeout=10)
        assert res.status_code == 200, res.text
        off = {"configured": False, "enabled": False, "min_severity": "MEDIUM"}
        assert res.json() == {"email": {"configured": True, "enabled": True, "min_severity": "HIGH"},
                              "webhook": off, "telegram": off, "realtime": True}
        for secret in (SMTP_SECRET, "smtp.c1-e2e.example", "mailer@", "alerts@", "it@c1-e2e"):
            assert secret not in res.text
    finally:
        with get_db_connection() as conn:
            conn.execute("DELETE FROM system_settings WHERE key = 'email_alert_config'")
    res = admin.get(gateway + "/api/alerts/status", timeout=10)
    assert res.json()["email"]["configured"] is False


FIXED_PATHS = [
    ("GET", "/api/security/report/pdf"),
    ("GET", "/api/security/threats"),
    ("GET", "/api/it-assets/access-points"),
    ("GET", "/api/it-assets/overview"),
    ("GET", "/api/alerts/status"),
    ("GET", "/api/security/enforcement"),
]
DEAD_PATHS = ["/api/reports/security-audit/pdf", "/api/security/threats/active", "/api/fleet/infrastructure",
              "/api/it-assets/dashboard-data", "/api/security/cable-diagnostics/test"]


def _frontend_text() -> str:
    return "\n".join(p.read_text(encoding="utf-8") for p in FRONTEND_JS.rglob("*.js") if "locales" not in p.parts)


@pytest.mark.parametrize("method,path", FIXED_PATHS)
def test_fixed_frontend_paths_answer(gateway, admin, method, path):
    res = admin.request(method, gateway + path, timeout=60)
    assert res.status_code != 404, (path, res.status_code)
    assert res.status_code < 500, (path, res.status_code, res.text[:200])


def test_cable_test_route_exists_and_validates(gateway, admin):
    # an interface that is not a wired port of this machine: refused, never run, never 404
    res = admin.post(gateway + "/api/security/cable-test", json={"interface": "eth0; reboot"}, timeout=30)
    assert res.status_code == 200, (res.status_code, res.text)
    assert "invalid or non-physical" in res.json()["data"]["error"], res.text


def test_frontend_uses_no_dead_path():
    text = _frontend_text()
    for dead in DEAD_PATHS:
        assert dead not in text, dead
    for _, path in FIXED_PATHS[:4]:
        assert path in text, path
    assert "/api/security/cable-test" in text


# --- D: AI actions say what they really do -----------------------------------------------------

@pytest.mark.parametrize("path,effect", [
    ("/api/ai/roaming/optimize", "dead_zone_alerts_muted_24h"),
    ("/api/ai/cve/harden", "devices_marked_hardened"),
    ("/api/ai/agents/train-and-level", "flags_recorded"),
])
def test_flag_only_ai_actions_answer_recorded(gateway, admin, path, effect):
    res = admin.post(gateway + path, timeout=60)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["status"] == "recorded" and body["effect"] == effect, body
    assert body["devices_changed"] is False
    assert "No change was made" in body["message"], body["message"]
    for boast in ("executed", "completed", "calibrated", "100% integrity", "leveled"):
        assert boast not in body["message"], body["message"]
    # backward compatible: the old payload fields are still there
    assert ("data" in body) if path != "/api/ai/agents/train-and-level" else ("wifi_card" in body and "cve_card" in body)


def test_cve_audit_names_its_rules_and_score_its_formula(gateway, admin):
    audit = admin.get(gateway + "/api/ai/cve/audit", timeout=30)
    assert audit.status_code == 200, audit.text
    assert audit.json()["check_kind"] == "known_rules" and audit.json()["rules_count"] >= 4
    score = admin.get(gateway + "/api/ai/predictive-threat-score", timeout=30)
    assert score.status_code == 200, score.text
    assert "15" in score.json()["formula"] and score.json()["scored_threats_window"] == 50


def test_agent_hub_offers_no_fake_actions():
    hub = (FRONTEND_JS / "components" / "agent_hub.js").read_text(encoding="utf-8")
    assert "train-and-level" not in hub and "triggerAgentTraining" not in hub
    for key in ("ai_actions.mute_rf", "ai_actions.mark_hardened", "ai_actions.cve_check"):
        assert key in hub, key
