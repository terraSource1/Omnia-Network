# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""
Omnia Autopilot 3 (new devices, anomalies, department assignment) end to end: the Rust binary on the
throwaway test database, driven only through its real routes. Checks:

- the assignment rules API: 201 / 400 (bad CIDR, unknown department, duplicate) / 404, writes Admin
  only, reads for every logged-in user;
- adding a rule runs the sweep: a registered asset in the subnet with another department gets one
  `device_assignment` entry (`proposed` at suggest, `awaiting_confirmation` at confirm, nothing at
  off); the level `auto` is refused (the activity's max is confirm), so the sweep never acts alone;
- the most specific rule wins, and an open entry is never written twice for the same device;
- confirm assigns the department, undo restores it, undo refuses once the asset changed again;
- a hostile asset name and department (text a scan or a user controls) is stored and returned as
  plain JSON data and never changes the decision (action, target, new department).

`register_device` (new_device_triage) and `open_incident` (anomaly_incident) need a real LAN scan or
the anomaly detector's feed, which no route can drive offline: they are covered by the Rust tests of
those modules (backend/tests/autopilot_*.rs) and skipped here with that reason.

The background loops are off (conftest.py). The automation tables are created lazily and are not in
the per-test database reset, so every test uses its own MAC/IP range and removes the rules first.
The whole module skips when the server has no /api/automations/assignment-rules route yet.
Build note (as in test_digest_e2e.py): conftest.py runs `cargo build`; with several builds on one
machine run with CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 to keep debuginfo off the disk.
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
RULES = "/api/automations/assignment-rules"
ACTIVITY = "device_assignment"
OFFICES = "AP3 Uffici"
PRODUCTION = "AP3 Produzione"
WAREHOUSE = "AP3 Magazzino"
HOSTILE = "<img src=x onerror=alert(1)> '; DROP TABLE Asset_Hardware; -- zz-ap3"
WORKER = ("ap3-worker", "Ap3-Worker-Pass-1")
SWEEP_WAIT = 10.0  # seconds: the sweep after a rule is added may run in the background


@pytest.fixture(scope="module")
def gateway():
    port = _free_port(False)
    process = _start_gateway(f"127.0.0.1:{port}", None)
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
    res = session.get(gateway + RULES, timeout=10)
    if res.status_code == 404:
        pytest.skip("this build has no /api/automations/assignment-rules route yet (Autopilot 3 not merged)")
    assert res.status_code == 200, res.text
    # the rules table is not part of the per-test database reset: start from no rules
    for rule in res.json()["rules"]:
        assert session.delete(f"{gateway}{RULES}/{rule['id']}", timeout=10).status_code in (200, 204)
    with get_db_connection() as conn:
        conn.executemany("INSERT OR IGNORE INTO departments (name) VALUES (?);", [(OFFICES,), (PRODUCTION,), (WAREHOUSE,)])
    return session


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


def _asset(name: str, department: str, mac: str, ip: str) -> int:
    with get_db_connection() as conn:
        cur = conn.execute(
            "INSERT INTO Asset_Hardware (Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Note) "
            "VALUES (?, 'PC', ?, ?, ?, 'ap3 e2e');", (name, department, mac, ip))
        return cur.lastrowid


def _department_of(asset_id: int) -> str:
    with get_db_connection() as conn:
        return conn.execute("SELECT Reparto FROM Asset_Hardware WHERE rowid = ?;", (asset_id,)).fetchone()[0]


def _set_level(base: str, admin: requests.Session, level: str):
    res = admin.put(f"{base}/api/automations/{ACTIVITY}", json={"level": level}, timeout=10)
    assert res.status_code == 200, res.text


def _max_log_id(base: str, admin: requests.Session) -> int:
    entries = admin.get(base + "/api/automations/log?limit=1", timeout=10).json()["entries"]
    return entries[0]["id"] if entries else 0


def _entries(base: str, admin: requests.Session, after_id: int, target: str) -> list:
    res = admin.get(f"{base}/api/automations/log?activity={ACTIVITY}&limit=50", timeout=10)
    assert res.status_code == 200, res.text
    assert res.headers["content-type"].startswith("application/json")
    return [e for e in res.json()["entries"] if e["id"] > after_id and e["target"] == target and e["action"] != "policy_changed"]


def _wait_entries(base: str, admin: requests.Session, after_id: int, target: str, count: int = 1) -> list:
    deadline = time.time() + SWEEP_WAIT
    while True:
        found = _entries(base, admin, after_id, target)
        if len(found) >= count or time.time() > deadline:
            return found
        time.sleep(0.2)


def _add_rule(base: str, admin: requests.Session, cidr: str, department: str) -> dict:
    res = admin.post(base + RULES, json={"cidr": cidr, "department": department}, timeout=10)
    assert res.status_code == 201, res.text
    return res.json()


def _decide(base: str, admin: requests.Session, entry_id: int, kind: str) -> requests.Response:
    return admin.post(f"{base}/api/automations/log/{entry_id}/{kind}", timeout=10)


# --- rules API ---------------------------------------------------------------------------------

def test_rules_api_validates_and_normalises(gateway, admin):
    rule = _add_rule(gateway, admin, "10.55.1.9/24", OFFICES)
    assert rule["cidr"] == "10.55.1.0/24", rule  # normalised to the network address
    assert rule["department"] == OFFICES and isinstance(rule["id"], int)
    listed = admin.get(gateway + RULES, timeout=10).json()["rules"]
    assert [r["id"] for r in listed] == [rule["id"]]

    for bad in ["10.55.2.0", "10.55.2.0/7", "10.55.2.0/33", "300.1.1.0/24", "fe80::/64", "x/24", "", HOSTILE]:
        res = admin.post(gateway + RULES, json={"cidr": bad, "department": OFFICES}, timeout=10)
        # an over-long value fails the FastAPI-style length check first (422), like other routes
        assert res.status_code in (400, 422), (bad, res.status_code, res.text)
    res = admin.post(gateway + RULES, json={"cidr": "10.55.3.0/24", "department": "AP3 does not exist"}, timeout=10)
    assert res.status_code == 400, res.text
    res = admin.post(gateway + RULES, json={"cidr": "10.55.3.0/24", "department": HOSTILE}, timeout=10)
    assert res.status_code in (400, 422), res.text
    res = admin.post(gateway + RULES, json={"cidr": "10.55.1.0/24", "department": PRODUCTION}, timeout=10)
    assert res.status_code == 400, "a duplicate CIDR must be refused"
    assert len(admin.get(gateway + RULES, timeout=10).json()["rules"]) == 1

    assert admin.delete(f"{gateway}{RULES}/{rule['id']}", timeout=10).status_code in (200, 204)
    assert admin.delete(f"{gateway}{RULES}/{rule['id']}", timeout=10).status_code == 404
    assert admin.delete(f"{gateway}{RULES}/999999", timeout=10).status_code == 404
    assert admin.get(gateway + RULES, timeout=10).json()["rules"] == []


def test_rule_writes_are_admin_only(gateway, admin, worker):
    rule = _add_rule(gateway, admin, "10.78.0.0/16", OFFICES)
    res = worker.get(gateway + RULES, timeout=10)
    assert res.status_code == 200, res.text
    assert [r["id"] for r in res.json()["rules"]] == [rule["id"]]
    assert worker.post(gateway + RULES, json={"cidr": "10.78.5.0/24", "department": OFFICES}, timeout=10).status_code == 403
    assert worker.delete(f"{gateway}{RULES}/{rule['id']}", timeout=10).status_code == 403
    assert worker.put(f"{gateway}/api/automations/{ACTIVITY}", json={"level": "confirm"}, timeout=10).status_code == 403
    assert len(admin.get(gateway + RULES, timeout=10).json()["rules"]) == 1
    anonymous = requests.get(gateway + RULES, headers=LAN, timeout=10)
    assert anonymous.status_code in (401, 403)


# --- levels ------------------------------------------------------------------------------------

def test_level_auto_is_refused(gateway, admin):
    _set_level(gateway, admin, "confirm")
    res = admin.put(f"{gateway}/api/automations/{ACTIVITY}", json={"level": "auto"}, timeout=10)
    assert res.status_code == 400, res.text
    activity = next(a for a in admin.get(gateway + "/api/automations", timeout=10).json()["activities"] if a["id"] == ACTIVITY)
    assert activity["max_level"] == "confirm" and activity["level"] == "confirm", activity


def test_level_off_writes_nothing(gateway, admin):
    _set_level(gateway, admin, "off")
    mac = "02:A3:00:00:01:01"
    asset_id = _asset("ap3-off", WAREHOUSE, mac, "10.79.1.10")
    before = _max_log_id(gateway, admin)
    _add_rule(gateway, admin, "10.79.1.0/24", OFFICES)
    time.sleep(2)  # give a background sweep the time to (wrongly) write something
    assert _entries(gateway, admin, before, mac) == []
    assert _department_of(asset_id) == WAREHOUSE


@pytest.mark.parametrize("level,status", [("suggest", "proposed"), ("confirm", "awaiting_confirmation")])
def test_rule_proposes_the_department(gateway, admin, level, status):
    _set_level(gateway, admin, level)
    mac = "02:A3:00:00:02:0" + ("1" if level == "suggest" else "2")
    ip = "10.80.1.1" + ("1" if level == "suggest" else "2")
    asset_id = _asset(f"ap3-{level}", WAREHOUSE, mac, ip)
    same = _asset(f"ap3-{level}-already", OFFICES, mac.replace(":02:", ":03:"), ip.replace("10.80.1.", "10.80.1.2"))
    before = _max_log_id(gateway, admin)
    rule = _add_rule(gateway, admin, "10.80.1.0/24", OFFICES)
    entries = _wait_entries(gateway, admin, before, mac)
    assert len(entries) == 1, entries
    entry = entries[0]
    assert entry["status"] == status and entry["action"] == "assign_department", entry
    assert entry["reason"] == "subnet_rule", entry
    details = entry["details"]
    assert details["asset_id"] == asset_id and details["mac"] == mac and details["ip"] == ip, details
    assert details["from"] == WAREHOUSE and details["to"] == OFFICES, details
    assert details["rule_id"] == rule["id"] and details["cidr"] == "10.80.1.0/24", details
    assert entry["undo_available"] is False
    # an asset already in the rule's department gets nothing; nothing changes before a confirmation
    assert _entries(gateway, admin, before, mac.replace(":02:", ":03:")) == []
    assert _department_of(asset_id) == WAREHOUSE and _department_of(same) == OFFICES
    if level == "suggest":
        # a proposal is not something to confirm
        assert _decide(gateway, admin, entry["id"], "confirm").status_code == 409


def test_most_specific_rule_wins_and_open_entries_are_not_repeated(gateway, admin):
    _set_level(gateway, admin, "off")
    mac = "02:A3:00:00:04:01"
    asset_id = _asset("ap3-specific", WAREHOUSE, mac, "10.81.5.20")
    wide = _add_rule(gateway, admin, "10.81.0.0/16", PRODUCTION)
    narrow = _add_rule(gateway, admin, "10.81.5.0/24", OFFICES)
    _set_level(gateway, admin, "confirm")
    before = _max_log_id(gateway, admin)
    _add_rule(gateway, admin, "10.82.0.0/16", PRODUCTION)  # adding any rule runs the sweep
    entries = _wait_entries(gateway, admin, before, mac)
    assert len(entries) == 1, entries
    assert entries[0]["details"]["to"] == OFFICES and entries[0]["details"]["rule_id"] == narrow["id"], entries[0]
    assert entries[0]["details"]["rule_id"] != wide["id"]
    # another sweep while the entry is open: still one entry for this device
    _add_rule(gateway, admin, "10.83.0.0/16", PRODUCTION)
    time.sleep(2)
    assert len(_entries(gateway, admin, before, mac)) == 1
    assert _department_of(asset_id) == WAREHOUSE


# --- confirm / undo ----------------------------------------------------------------------------

def _awaiting_entry(gateway, admin, name, department, mac, ip, cidr):
    _set_level(gateway, admin, "confirm")
    asset_id = _asset(name, department, mac, ip)
    before = _max_log_id(gateway, admin)
    _add_rule(gateway, admin, cidr, OFFICES)
    entries = _wait_entries(gateway, admin, before, mac)
    assert len(entries) == 1 and entries[0]["status"] == "awaiting_confirmation", entries
    return asset_id, entries[0]


def test_confirm_assigns_and_undo_restores(gateway, admin):
    asset_id, entry = _awaiting_entry(gateway, admin, "ap3-confirm", WAREHOUSE, "02:A3:00:00:05:01", "10.84.1.10", "10.84.1.0/24")
    res = _decide(gateway, admin, entry["id"], "confirm")
    assert res.status_code == 200, res.text
    done = res.json()
    assert done["status"] == "done" and done["undo_available"] is True, done
    assert _department_of(asset_id) == OFFICES
    assert _decide(gateway, admin, entry["id"], "confirm").status_code == 409  # decided once only

    res = _decide(gateway, admin, entry["id"], "undo")
    assert res.status_code == 200, res.text
    assert res.json()["status"] == "undone", res.json()
    assert _department_of(asset_id) == WAREHOUSE
    assert _decide(gateway, admin, entry["id"], "undo").status_code == 409  # undone once only


def test_undo_refuses_after_the_asset_changed(gateway, admin):
    asset_id, entry = _awaiting_entry(gateway, admin, "ap3-changed", WAREHOUSE, "02:A3:00:00:06:01", "10.85.1.10", "10.85.1.0/24")
    assert _decide(gateway, admin, entry["id"], "confirm").status_code == 200
    assert _department_of(asset_id) == OFFICES
    with get_db_connection() as conn:  # someone moves the device by hand afterwards
        conn.execute("UPDATE Asset_Hardware SET Reparto = ? WHERE rowid = ?;", (PRODUCTION, asset_id))
    res = _decide(gateway, admin, entry["id"], "undo")
    assert res.status_code != 200, res.text
    assert _department_of(asset_id) == PRODUCTION, "undo must not overwrite a later change"
    after = _entries(gateway, admin, entry["id"] - 1, entry["target"])
    assert [e["status"] for e in after if e["id"] == entry["id"]] == ["done"]


def test_confirm_fails_when_the_rule_was_removed(gateway, admin):
    asset_id, entry = _awaiting_entry(gateway, admin, "ap3-gone", WAREHOUSE, "02:A3:00:00:07:01", "10.86.1.10", "10.86.1.0/24")
    assert admin.delete(f"{gateway}{RULES}/{entry['details']['rule_id']}", timeout=10).status_code in (200, 204)
    res = _decide(gateway, admin, entry["id"], "confirm")
    assert res.status_code == 200 and res.json()["status"] == "failed", res.text
    assert _department_of(asset_id) == WAREHOUSE


# --- hostile data ------------------------------------------------------------------------------

def test_hostile_asset_text_is_data_and_never_changes_the_decision(gateway, admin):
    mac = "02:A3:00:00:08:01"
    asset_id, entry = _awaiting_entry(gateway, admin, HOSTILE, HOSTILE, mac, "10.87.1.10", "10.87.1.0/24")
    # the decision comes from the rule and the validated MAC/IP only
    assert entry["action"] == "assign_department" and entry["target"] == mac, entry
    assert entry["details"]["to"] == OFFICES and entry["details"]["mac"] == mac, entry
    # the hostile department is shown as it was, as a JSON string (the UI escapes it)
    assert entry["details"]["from"] == HOSTILE, entry
    assert HOSTILE not in (entry["target"], entry["reason"])
    assert _decide(gateway, admin, entry["id"], "confirm").status_code == 200
    assert _department_of(asset_id) == OFFICES
    assert _decide(gateway, admin, entry["id"], "undo").status_code == 200
    assert _department_of(asset_id) == HOSTILE
    with get_db_connection() as conn:  # the injection text in the payload never ran
        assert conn.execute("SELECT COUNT(*) FROM Asset_Hardware WHERE rowid = ?;", (asset_id,)).fetchone()[0] == 1


# --- not drivable offline ----------------------------------------------------------------------

@pytest.mark.skip(reason="register_device needs a real LAN scan (POST /api/it-assets/scan-network); covered by the Rust tests of device_triage")
def test_register_device_end_to_end():
    pass


@pytest.mark.skip(reason="open_incident needs the anomaly detector's live feed; covered by the Rust tests of anomaly_incident")
def test_open_incident_end_to_end():
    pass
