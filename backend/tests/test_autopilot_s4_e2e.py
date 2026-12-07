# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""
Omnia Autopilot 4 (device quarantine, nightly scan, Wake-on-LAN, network configuration checks) end to
end: the Rust binary on the throwaway test database, driven only through its real routes. Checks:

- levels: `device_quarantine` and `wake_on_lan` refuse `auto` (never automatic), `network_config_change`
  refuses anything above `suggest`, `nightly_scan` accepts `auto`;
- the nightly-scan hour API: GET for every logged-in user, PUT Admin only, 400 outside 0..23;
- a CRITICAL threat (POST /api/security/simulate-threat) proposes isolating its source IP (nothing at
  off, nothing for a HIGH threat, nothing for a safe-listed device, no second open entry); confirm
  isolates it (quarantined list, threat `isolated`), undo removes it (threat back to `active`), undo
  refuses after a manual unblock;
- two assets with the same IP (assets API) → a `review_network_config` entry for `duplicate_ip`,
  suggestion only;
- a hostile hostname is stored as data, cut and without control characters, and never changes the
  action or the target.

The background loops are off (conftest.py); the automation tables are not in the per-test database
reset, so every test uses its own IP/MAC range. The module skips when the server has no
/api/automations/nightly-scan route yet. Run with CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0.
"""
import shutil
import time

import pytest
import requests

from tests._credentials import TEST_ADMIN_PASSWORD, TEST_ADMIN_USERNAME
from tests._db import get_db_connection, hash_password
from tests.test_rust_gateway import _free_port, _start_gateway, _stop, _wait_until_up

pytestmark = pytest.mark.skipif(shutil.which("cargo") is None, reason="Rust toolchain not installed")

LAN = {"X-Forwarded-For": "192.168.50.78"}
NIGHTLY = "/api/automations/nightly-scan"
HOSTILE = "<img src=x onerror=alert(1)>\x07\x1b[31m '; DROP TABLE Network_Threats; -- " + "z" * 200
WORKER = ("ap4-worker", "Ap4-Worker-Pass-1")
WAIT = 10.0  # seconds: proposals are written by spawned tasks


@pytest.fixture(scope="module")
def gateway(tmp_path_factory):
    # A fake iptables that accepts every rule (a host with CAP_NET_ADMIN): confirm/undo of a
    # quarantine is about Omnia's own bookkeeping; the real firewall is never touched
    fake = tmp_path_factory.mktemp("iptables") / "iptables"
    fake.write_text("#!/bin/sh\nexit 0\n")
    fake.chmod(0o755)
    port = _free_port(False)
    process = _start_gateway(f"127.0.0.1:{port}", None, OMNIA_IPTABLES=str(fake), OMNIA_TESTING="1")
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
    session = _login(gateway, TEST_ADMIN_USERNAME, TEST_ADMIN_PASSWORD)
    if session.get(gateway + NIGHTLY, timeout=10).status_code == 404:
        pytest.skip("this build has no /api/automations/nightly-scan route yet (Autopilot 4 not merged)")
    return session


@pytest.fixture
def worker(gateway, admin) -> requests.Session:
    with get_db_connection() as conn:
        conn.execute("DELETE FROM users WHERE username = ?;", (WORKER[0],))
        conn.execute(
            # the settings area: these Workers read the Autopilot/Defence settings (areas.rs)
            "INSERT INTO users (username, password, role, scope, assigned_location, allowed_areas, assigned_department) "
            "VALUES (?, ?, 'Worker', 'Local', 'Hannover', '[\"scanner-lan\", \"settings\"]', 'IT');",
            (WORKER[0], hash_password(WORKER[1])))
    return _login(gateway, *WORKER)


def _set_level(base: str, admin: requests.Session, activity: str, level: str) -> requests.Response:
    return admin.put(f"{base}/api/automations/{activity}", json={"level": level}, timeout=10)


def _level_ok(base: str, admin: requests.Session, activity: str, level: str):
    res = _set_level(base, admin, activity, level)
    assert res.status_code == 200, res.text


def _max_log_id(base: str, admin: requests.Session) -> int:
    entries = admin.get(base + "/api/automations/log?limit=1", timeout=10).json()["entries"]
    return entries[0]["id"] if entries else 0


def _entries(base: str, admin: requests.Session, activity: str, after_id: int, target: str | None = None) -> list:
    res = admin.get(f"{base}/api/automations/log?activity={activity}&limit=100", timeout=10)
    assert res.status_code == 200, res.text
    assert res.headers["content-type"].startswith("application/json")
    return [e for e in res.json()["entries"]
            if e["id"] > after_id and e["action"] != "policy_changed" and (target is None or e["target"] == target)]


def _wait_entries(base, admin, activity, after_id, target=None, count=1) -> list:
    deadline = time.time() + WAIT
    while True:
        found = _entries(base, admin, activity, after_id, target)
        if len(found) >= count or time.time() > deadline:
            return found
        time.sleep(0.2)


def _decide(base: str, admin: requests.Session, entry_id: int, kind: str) -> requests.Response:
    return admin.post(f"{base}/api/automations/log/{entry_id}/{kind}", timeout=10)


# --- levels ------------------------------------------------------------------------------------

@pytest.mark.parametrize("activity,refused", [
    ("device_quarantine", ["auto"]),
    ("wake_on_lan", ["auto"]),
    ("network_config_change", ["confirm", "auto"]),
])
def test_max_levels_are_enforced(gateway, admin, activity, refused):
    for level in refused:
        assert _set_level(gateway, admin, activity, level).status_code == 400, (activity, level)
    activities = {a["id"]: a for a in admin.get(gateway + "/api/automations", timeout=10).json()["activities"]}
    assert activities[activity]["level"] not in refused, activities[activity]
    _level_ok(gateway, admin, activity, "suggest")
    _level_ok(gateway, admin, activity, "off")


def test_nightly_scan_accepts_every_level(gateway, admin):
    for level in ["suggest", "confirm", "auto", "off"]:
        _level_ok(gateway, admin, "nightly_scan", level)


# --- nightly scan hour -------------------------------------------------------------------------

def test_nightly_scan_hour_api(gateway, admin, worker):
    res = admin.get(gateway + NIGHTLY, timeout=10)
    assert res.status_code == 200, res.text
    assert isinstance(res.json()["hour"], int) and 0 <= res.json()["hour"] <= 23
    for hour in [0, 23, 5]:
        res = admin.put(gateway + NIGHTLY, json={"hour": hour}, timeout=10)
        assert res.status_code == 200, res.text
        assert admin.get(gateway + NIGHTLY, timeout=10).json()["hour"] == hour
    for bad in [24, -1, 2.5, "3", None, "x; DROP TABLE system_settings"]:
        res = admin.put(gateway + NIGHTLY, json={"hour": bad}, timeout=10)
        assert res.status_code in (400, 422), (bad, res.status_code, res.text)
    assert admin.put(gateway + NIGHTLY, json={}, timeout=10).status_code in (400, 422)
    assert admin.get(gateway + NIGHTLY, timeout=10).json()["hour"] == 5
    # everyone reads it, only Admin writes it
    assert worker.get(gateway + NIGHTLY, timeout=10).json()["hour"] == 5
    assert worker.put(gateway + NIGHTLY, json={"hour": 4}, timeout=10).status_code == 403
    assert requests.get(gateway + NIGHTLY, headers=LAN, timeout=10).status_code in (401, 403)
    assert admin.get(gateway + NIGHTLY, timeout=10).json()["hour"] == 5


# --- device quarantine -------------------------------------------------------------------------

def _threat(base, admin, ip, mac=None, severity="CRITICAL", kind="AGGRESSIVE_PORT_SCAN", details=None) -> dict:
    body = {"threat_type": kind, "source_ip": ip, "source_mac": mac, "severity": severity}
    if details is not None:
        body["details"] = details
    res = admin.post(base + "/api/security/simulate-threat", json=body, timeout=10)
    assert res.status_code == 200, res.text
    return res.json()["threat"]


def _threat_status(threat_id: int) -> str:
    with get_db_connection() as conn:
        return conn.execute("SELECT status FROM Network_Threats WHERE id = ?;", (threat_id,)).fetchone()[0]


def _quarantined_ips(base, admin) -> list:
    res = admin.get(base + "/api/security/quarantined", timeout=10)
    assert res.status_code == 200, res.text
    return [d["ip_address"] for d in res.json()["devices"]]


def test_quarantine_off_writes_nothing(gateway, admin):
    _level_ok(gateway, admin, "device_quarantine", "off")
    before = _max_log_id(gateway, admin)
    _threat(gateway, admin, "10.90.1.10")
    time.sleep(2)
    assert _entries(gateway, admin, "device_quarantine", before) == []


def test_high_threat_and_safe_listed_device_get_no_proposal(gateway, admin):
    _level_ok(gateway, admin, "device_quarantine", "confirm")
    before = _max_log_id(gateway, admin)
    _threat(gateway, admin, "10.90.2.10", severity="HIGH")
    with get_db_connection() as conn:
        conn.execute("INSERT INTO Network_Exceptions (IP_Address, MAC_Address, Hostname, Motivo) VALUES (?, ?, ?, ?);",
                     ("10.90.2.11", "02:A4:00:00:02:11", "ap4-admin-pc", "ap4 e2e"))
    _threat(gateway, admin, "10.90.2.11", mac="02:A4:00:00:02:11")
    time.sleep(2)
    assert _entries(gateway, admin, "device_quarantine", before) == []
    assert "10.90.2.11" not in _quarantined_ips(gateway, admin)


@pytest.mark.parametrize("level,status", [("suggest", "proposed"), ("confirm", "awaiting_confirmation")])
def test_critical_threat_proposes_quarantine(gateway, admin, level, status):
    _level_ok(gateway, admin, "device_quarantine", level)
    ip = "10.90.3.1" + ("1" if level == "suggest" else "2")
    before = _max_log_id(gateway, admin)
    threat = _threat(gateway, admin, ip)
    entries = _wait_entries(gateway, admin, "device_quarantine", before, ip)
    assert len(entries) == 1, entries
    entry = entries[0]
    assert entry["status"] == status and entry["action"] == "quarantine_device", entry
    assert entry["reason"] == "critical_threat", entry
    assert entry["details"]["threat_id"] == threat["id"] and entry["details"]["ip"] == ip, entry
    assert entry["details"]["severity"] == "CRITICAL", entry
    # nothing is isolated before a confirmation; a second threat does not open a second entry
    assert ip not in _quarantined_ips(gateway, admin)
    _threat(gateway, admin, ip, kind="ROGUE_DEVICE")
    time.sleep(1)
    assert len(_entries(gateway, admin, "device_quarantine", before, ip)) == 1
    if level == "suggest":
        assert _decide(gateway, admin, entry["id"], "confirm").status_code == 409


def _awaiting_quarantine(gateway, admin, ip, mac=None) -> tuple:
    _level_ok(gateway, admin, "device_quarantine", "confirm")
    before = _max_log_id(gateway, admin)
    threat = _threat(gateway, admin, ip, mac=mac)
    entries = _wait_entries(gateway, admin, "device_quarantine", before, ip)
    assert len(entries) == 1 and entries[0]["status"] == "awaiting_confirmation", entries
    return threat, entries[0]


def test_confirm_isolates_and_undo_releases(gateway, admin):
    ip = "10.90.4.10"
    threat, entry = _awaiting_quarantine(gateway, admin, ip)
    res = _decide(gateway, admin, entry["id"], "confirm")
    assert res.status_code == 200, res.text
    assert res.json()["status"] == "done" and res.json()["undo_available"] is True, res.json()
    assert ip in _quarantined_ips(gateway, admin)
    assert _threat_status(threat["id"]) == "isolated"
    with get_db_connection() as conn:
        assert conn.execute("SELECT isolated_by FROM Quarantined_Devices WHERE ip_address = ?;", (ip,)).fetchone()[0] == "omnia_autopilot"

    res = _decide(gateway, admin, entry["id"], "undo")
    assert res.status_code == 200, res.text
    assert res.json()["status"] == "undone", res.json()
    assert ip not in _quarantined_ips(gateway, admin)
    assert _threat_status(threat["id"]) == "active"
    assert _decide(gateway, admin, entry["id"], "undo").status_code == 409


def test_undo_refuses_after_a_manual_unblock(gateway, admin):
    ip = "10.90.5.10"
    threat, entry = _awaiting_quarantine(gateway, admin, ip)
    assert _decide(gateway, admin, entry["id"], "confirm").status_code == 200
    res = admin.post(gateway + "/api/security/threats/unblock", json={"ip": ip}, timeout=10)
    assert res.status_code == 200, res.text
    assert ip not in _quarantined_ips(gateway, admin)
    res = _decide(gateway, admin, entry["id"], "undo")
    assert res.status_code != 200 or res.json()["status"] != "undone", res.text
    assert _threat_status(threat["id"]) != "active", "undo must not re-open what the user resolved"


def test_confirm_fails_when_the_threat_is_no_longer_active(gateway, admin):
    ip = "10.90.6.10"
    threat, entry = _awaiting_quarantine(gateway, admin, ip)
    with get_db_connection() as conn:
        conn.execute("UPDATE Network_Threats SET status = 'resolved' WHERE id = ?;", (threat["id"],))
    res = _decide(gateway, admin, entry["id"], "confirm")
    assert res.status_code == 200 and res.json()["status"] == "failed", res.text
    assert ip not in _quarantined_ips(gateway, admin)


def test_hostile_hostname_is_data_and_never_changes_the_decision(gateway, admin):
    ip, mac = "10.90.7.10", "02:A4:00:00:07:10"
    with get_db_connection() as conn:
        conn.execute("INSERT INTO Asset_Hardware (Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Note) "
                     "VALUES (?, 'PC', 'IT', ?, ?, 'ap4 e2e');", (HOSTILE, mac, ip))
    threat, entry = _awaiting_quarantine(gateway, admin, ip, mac=mac)
    assert entry["action"] == "quarantine_device" and entry["target"] == ip, entry
    assert entry["reason"] == "critical_threat"
    hostname = entry["details"].get("hostname") or ""
    assert len(hostname) <= 128, hostname
    assert not any(ord(c) < 32 or ord(c) == 127 for c in hostname), repr(hostname)
    assert HOSTILE not in (entry["target"], entry["reason"])
    assert _decide(gateway, admin, entry["id"], "confirm").status_code == 200
    assert ip in _quarantined_ips(gateway, admin)
    assert _decide(gateway, admin, entry["id"], "undo").status_code == 200
    with get_db_connection() as conn:  # the injection text never ran
        assert conn.execute("SELECT COUNT(*) FROM Network_Threats WHERE id = ?;", (threat["id"],)).fetchone()[0] == 1


# --- network configuration checks --------------------------------------------------------------

def _create_asset(base, admin, name, mac, ip):
    res = admin.post(base + "/api/it-assets/devices", json={
        "Nome": name, "Tipo_Dispositivo": "PC", "Reparto": "IT", "MAC_Address": mac, "IP_Address": ip}, timeout=10)
    assert res.status_code == 200, res.text


def _run_network_check(base, admin):
    # the checks run inline when the activity is switched on (and after a LAN scan, daily at 6:00)
    _level_ok(base, admin, "network_config_change", "off")
    _level_ok(base, admin, "network_config_change", "suggest")


def test_duplicate_ip_is_suggested(gateway, admin):
    ip = "10.91.1.10"
    _create_asset(gateway, admin, "ap4-dup-a", "02:A4:00:01:01:01", ip)
    _create_asset(gateway, admin, HOSTILE, "02:A4:00:01:01:02", ip)
    before = _max_log_id(gateway, admin)
    _run_network_check(gateway, admin)
    entries = _wait_entries(gateway, admin, "network_config_change", before, f"duplicate_ip:{ip}")
    assert len(entries) == 1, entries
    entry = entries[0]
    assert entry["status"] == "proposed" and entry["action"] == "review_network_config", entry
    assert entry["reason"] == "duplicate_ip", entry
    assert entry["details"]["check"] == "duplicate_ip" and entry["details"]["count"] == 2, entry
    assert ip in entry["details"]["ips"], entry
    assert "<img" not in str(entry), "scan/user text never reaches target or details"
    # suggestion only: a proposal is neither confirmed nor carried out
    assert _decide(gateway, admin, entry["id"], "confirm").status_code == 409
    # running the checks again while the entry is open writes no second one
    _run_network_check(gateway, admin)
    assert len(_entries(gateway, admin, "network_config_change", before, f"duplicate_ip:{ip}")) == 1


def test_network_check_off_writes_nothing(gateway, admin):
    _level_ok(gateway, admin, "network_config_change", "off")
    ip = "10.91.2.10"
    before = _max_log_id(gateway, admin)
    _create_asset(gateway, admin, "ap4-off-a", "02:A4:00:01:02:01", ip)
    _create_asset(gateway, admin, "ap4-off-b", "02:A4:00:01:02:02", ip)
    time.sleep(1)
    assert _entries(gateway, admin, "network_config_change", before, f"duplicate_ip:{ip}") == []
