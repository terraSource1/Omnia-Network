# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""
Omnia Autopilot S6 (loose ends + collaudo) end to end: the Rust binary on the throwaway test
database, driven only through its real routes. Covers the Autopilot paths that had no end-to-end
test before:

- "Ignore" of a `proposed` entry (suggest level): reject accepts it, the entry becomes `rejected`,
  nothing runs, a second reject is a 409 and the same target is not proposed again (cooldown);
- reject of an `awaiting_confirmation` entry: nothing runs, no new proposal for that target;
- an entry awaiting confirmation expires when an Admin lowers the level below `confirm` before
  confirming it (confirm answers 409 and the entry is `expired`, nothing runs);
- every level change writes a `policy_changed` entry with the Admin as actor;
- the network-check hour API (`/api/automations/network-check`): GET for every logged-in user,
  PUT Admin only, 400 outside 0..23, the value survives a reload;
- decisions are Admin only (a Worker gets 403 on confirm / reject / undo and on level changes);
  unknown ids are 404, malformed ids are refused, undo of an entry that was never done is a 409.

Paths that no route can drive offline stay with their Rust tests: `wake_on_lan` and the
`nightly_scan` levels run from the background schedulers (off in the tests, conftest.py), see
backend/tests/autopilot_scan_wol.rs; `register_device` / `open_incident` need a real LAN scan or the
anomaly feed, see backend/tests/autopilot_triage.rs and autopilot_anomaly.rs.

Every test uses its own IP range (the automation tables are not in the per-test database reset).
The module skips when the server has no /api/automations/network-check route yet.
Run with CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0.
"""
import shutil
import time

import pytest
import requests

from tests._credentials import TEST_ADMIN_PASSWORD, TEST_ADMIN_USERNAME
from tests._db import get_db_connection, hash_password
from tests.test_rust_gateway import _free_port, _start_gateway, _stop, _wait_until_up

pytestmark = pytest.mark.skipif(shutil.which("cargo") is None, reason="Rust toolchain not installed")

LAN = {"X-Forwarded-For": "192.168.50.79"}
NETWORK_CHECK = "/api/automations/network-check"
WORKER = ("ap6-worker", "Ap6-Worker-Pass-1")
WAIT = 10.0  # seconds: proposals are written by spawned tasks


@pytest.fixture(scope="module")
def gateway(tmp_path_factory):
    # a fake iptables that accepts every rule: nothing here may isolate anything, and if a bug
    # did, the real firewall is never touched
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
    if session.get(gateway + NETWORK_CHECK, timeout=10).status_code == 404:
        pytest.skip("this build has no /api/automations/network-check route yet (Autopilot S6 not merged)")
    return session


@pytest.fixture
def worker(gateway, admin) -> requests.Session:
    with get_db_connection() as conn:
        conn.execute("DELETE FROM users WHERE username = ?;", (WORKER[0],))
        conn.execute(
            "INSERT INTO users (username, password, role, scope, assigned_location, allowed_areas, assigned_department) "
            "VALUES (?, ?, 'Worker', 'Global', 'Hannover', '[\"settings\"]', 'IT');",
            (WORKER[0], hash_password(WORKER[1])))
    return _login(gateway, *WORKER)


def _level_ok(base, admin, activity, level):
    res = admin.put(f"{base}/api/automations/{activity}", json={"level": level}, timeout=10)
    assert res.status_code == 200, res.text


def _max_log_id(base, admin) -> int:
    entries = admin.get(base + "/api/automations/log?limit=1", timeout=10).json()["entries"]
    return entries[0]["id"] if entries else 0


def _all_entries(base, admin, activity, after_id) -> list:
    res = admin.get(f"{base}/api/automations/log?activity={activity}&limit=100", timeout=10)
    assert res.status_code == 200, res.text
    return [e for e in res.json()["entries"] if e["id"] > after_id]


def _entries(base, admin, activity, after_id, target) -> list:
    return [e for e in _all_entries(base, admin, activity, after_id) if e["action"] != "policy_changed" and e["target"] == target]


def _wait_entries(base, admin, activity, after_id, target) -> list:
    deadline = time.time() + WAIT
    while True:
        found = _entries(base, admin, activity, after_id, target)
        if found or time.time() > deadline:
            return found
        time.sleep(0.2)


def _decide(base, session, entry_id, kind) -> requests.Response:
    return session.post(f"{base}/api/automations/log/{entry_id}/{kind}", timeout=10)


def _threat(base, admin, ip) -> dict:
    body = {"threat_type": "AGGRESSIVE_PORT_SCAN", "source_ip": ip, "source_mac": None, "severity": "CRITICAL"}
    res = admin.post(base + "/api/security/simulate-threat", json=body, timeout=10)
    assert res.status_code == 200, res.text
    return res.json()["threat"]


def _quarantined_ips(base, admin) -> list:
    res = admin.get(base + "/api/security/quarantined", timeout=10)
    assert res.status_code == 200, res.text
    return [d["ip_address"] for d in res.json()["devices"]]


def _quarantine_entry(base, admin, level, ip) -> dict:
    _level_ok(base, admin, "device_quarantine", level)
    before = _max_log_id(base, admin)
    _threat(base, admin, ip)
    entries = _wait_entries(base, admin, "device_quarantine", before, ip)
    assert len(entries) == 1, entries
    return entries[0]


# --- "Ignore" of a proposed entry ----------------------------------------------------------------

def test_proposed_entry_can_be_dismissed_and_is_not_proposed_again(gateway, admin):
    ip = "10.96.1.10"
    entry = _quarantine_entry(gateway, admin, "suggest", ip)
    assert entry["status"] == "proposed", entry
    # a suggestion is never confirmed...
    assert _decide(gateway, admin, entry["id"], "confirm").status_code == 409
    # ...but it can be dismissed
    res = _decide(gateway, admin, entry["id"], "reject")
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["status"] == "rejected" and body["decided_by"] == TEST_ADMIN_USERNAME, body
    assert body["undo_available"] is False, body
    assert _decide(gateway, admin, entry["id"], "reject").status_code == 409, "dismissed only once"
    assert _decide(gateway, admin, entry["id"], "confirm").status_code == 409
    assert ip not in _quarantined_ips(gateway, admin)
    # the same target is not proposed again during the cooldown
    before = _max_log_id(gateway, admin)
    _threat(gateway, admin, ip)
    time.sleep(1)
    assert _entries(gateway, admin, "device_quarantine", before, ip) == []
    _level_ok(gateway, admin, "device_quarantine", "off")


def test_dismissed_network_finding_stays_dismissed(gateway, admin):
    ip = "10.96.2.10"
    for name, mac in [("ap6-dup-a", "02:A6:00:02:00:01"), ("ap6-dup-b", "02:A6:00:02:00:02")]:
        res = admin.post(gateway + "/api/it-assets/devices", json={
            "Nome": name, "Tipo_Dispositivo": "PC", "Reparto": "IT", "MAC_Address": mac, "IP_Address": ip}, timeout=10)
        assert res.status_code == 200, res.text
    before = _max_log_id(gateway, admin)
    _level_ok(gateway, admin, "network_config_change", "off")
    _level_ok(gateway, admin, "network_config_change", "suggest")
    entries = _wait_entries(gateway, admin, "network_config_change", before, f"duplicate_ip:{ip}")
    assert len(entries) == 1 and entries[0]["status"] == "proposed", entries
    res = _decide(gateway, admin, entries[0]["id"], "reject")
    assert res.status_code == 200 and res.json()["status"] == "rejected", res.text
    # running the checks again does not bring the dismissed finding back
    _level_ok(gateway, admin, "network_config_change", "off")
    _level_ok(gateway, admin, "network_config_change", "suggest")
    time.sleep(1)
    assert len(_entries(gateway, admin, "network_config_change", before, f"duplicate_ip:{ip}")) == 1
    _level_ok(gateway, admin, "network_config_change", "off")


# --- reject and expiry of entries awaiting confirmation ------------------------------------------

def test_reject_runs_nothing_and_cools_down(gateway, admin):
    ip = "10.96.3.10"
    entry = _quarantine_entry(gateway, admin, "confirm", ip)
    assert entry["status"] == "awaiting_confirmation", entry
    res = _decide(gateway, admin, entry["id"], "reject")
    assert res.status_code == 200 and res.json()["status"] == "rejected", res.text
    assert ip not in _quarantined_ips(gateway, admin)
    assert _decide(gateway, admin, entry["id"], "confirm").status_code == 409, "a rejected entry is final"
    assert _decide(gateway, admin, entry["id"], "undo").status_code == 409
    before = _max_log_id(gateway, admin)
    _threat(gateway, admin, ip)
    time.sleep(1)
    assert _entries(gateway, admin, "device_quarantine", before, ip) == []
    _level_ok(gateway, admin, "device_quarantine", "off")


def test_lowering_the_level_expires_an_awaiting_entry(gateway, admin):
    ip = "10.96.4.10"
    entry = _quarantine_entry(gateway, admin, "confirm", ip)
    _level_ok(gateway, admin, "device_quarantine", "suggest")
    res = _decide(gateway, admin, entry["id"], "confirm")
    assert res.status_code == 409, res.text
    after = [e for e in _all_entries(gateway, admin, "device_quarantine", entry["id"] - 1) if e["id"] == entry["id"]]
    assert after and after[0]["status"] == "expired", after
    assert ip not in _quarantined_ips(gateway, admin)
    _level_ok(gateway, admin, "device_quarantine", "off")


# --- policy changes, permissions, ids ------------------------------------------------------------

def test_level_changes_are_logged(gateway, admin):
    before = _max_log_id(gateway, admin)
    _level_ok(gateway, admin, "wake_on_lan", "suggest")
    _level_ok(gateway, admin, "wake_on_lan", "off")
    changes = [e for e in _all_entries(gateway, admin, "wake_on_lan", before) if e["action"] == "policy_changed"]
    assert len(changes) == 2, changes
    assert all(e["actor"] == TEST_ADMIN_USERNAME for e in changes), changes


def test_decisions_and_levels_are_admin_only(gateway, admin, worker):
    entry = _quarantine_entry(gateway, admin, "confirm", "10.96.5.10")
    for kind in ["confirm", "reject", "undo"]:
        assert _decide(gateway, worker, entry["id"], kind).status_code == 403, kind
    assert worker.put(gateway + "/api/automations/device_quarantine", json={"level": "auto"}, timeout=10).status_code == 403
    after = [e for e in _all_entries(gateway, admin, "device_quarantine", entry["id"] - 1) if e["id"] == entry["id"]]
    assert after[0]["status"] == "awaiting_confirmation", after
    assert _decide(gateway, admin, entry["id"], "reject").status_code == 200
    _level_ok(gateway, admin, "device_quarantine", "off")


def test_unknown_and_malformed_ids(gateway, admin):
    for kind in ["confirm", "reject", "undo"]:
        assert _decide(gateway, admin, 987654321, kind).status_code == 404, kind
        assert _decide(gateway, admin, "abc", kind).status_code in (400, 422), kind
        assert _decide(gateway, admin, "-1", kind).status_code in (400, 404, 422), kind


# --- network check hour --------------------------------------------------------------------------

def test_network_check_hour_api(gateway, admin, worker):
    res = admin.get(gateway + NETWORK_CHECK, timeout=10)
    assert res.status_code == 200, res.text
    assert res.json() == {"hour": 6}, "default 6:00 until an Admin changes it"
    for hour in [0, 23, 4]:
        res = admin.put(gateway + NETWORK_CHECK, json={"hour": hour}, timeout=10)
        assert res.status_code == 200 and res.json() == {"hour": hour}, res.text
        assert admin.get(gateway + NETWORK_CHECK, timeout=10).json()["hour"] == hour
    for bad in [24, -1, 2.5, "3", None, True, "x; DROP TABLE system_settings"]:
        res = admin.put(gateway + NETWORK_CHECK, json={"hour": bad}, timeout=10)
        assert res.status_code == 400, (bad, res.status_code, res.text)
    for body in [{}, {"hour": 3, "extra": 1}, [3]]:
        assert admin.put(gateway + NETWORK_CHECK, json=body, timeout=10).status_code == 400, body
    assert admin.put(gateway + NETWORK_CHECK, data="nope", headers={"content-type": "application/json"}, timeout=10).status_code == 400
    with get_db_connection() as conn:
        assert conn.execute("SELECT value FROM system_settings WHERE key = 'network_check_hour';").fetchone()[0] == "4"
    # everyone reads it, only Admin writes it
    assert worker.get(gateway + NETWORK_CHECK, timeout=10).json()["hour"] == 4
    assert worker.put(gateway + NETWORK_CHECK, json={"hour": 1}, timeout=10).status_code == 403
    assert requests.get(gateway + NETWORK_CHECK, headers=LAN, timeout=10).status_code in (401, 403)
    assert admin.get(gateway + NETWORK_CHECK, timeout=10).json()["hour"] == 4
