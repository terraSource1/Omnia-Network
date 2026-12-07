# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""
Idle session expiry, end to end against the Rust binary: an administrator sets the timeout with
PUT /api/settings/session-timeout, a session idle for longer than that answers 401 with
`X-Omnia-Session: expired`, background polling (`X-Omnia-Background: 1`) does not keep a session
alive, POST /api/auth/session/keepalive does, and 0 means sessions never expire.

Every request carries X-Forwarded-For, so it is a LAN client and never the local console (which
needs no session, see access_control.rs). Idle time is simulated by moving `last_active` back in
the database, no sleeping.
"""
import hashlib
import shutil
import time

import pytest
import requests

from tests._credentials import TEST_ADMIN_PASSWORD, TEST_ADMIN_USERNAME
from tests._db import get_db_connection, hash_password
from tests.test_rust_gateway import _add_user, _free_port, _start_gateway, _stop, _wait_until_up

pytestmark = pytest.mark.skipif(shutil.which("cargo") is None, reason="Rust toolchain not installed")

LAN = {"X-Forwarded-For": "192.168.50.77"}
BACKGROUND = {**LAN, "X-Omnia-Background": "1"}
SETTING = "/api/settings/session-timeout"
KEEPALIVE = "/api/auth/session/keepalive"
PROBE = "/api/warehouses"  # any route a logged-in user of every role may read
WORKER = "Session Expiry Worker"
WORKER_PASSWORD = "Expiry-Pass-1"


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
    assert "omnia_session" in session.cookies
    return session


@pytest.fixture
def admin(gateway) -> requests.Session:
    return _login(gateway, TEST_ADMIN_USERNAME, TEST_ADMIN_PASSWORD)


@pytest.fixture
def worker(gateway) -> requests.Session:
    _add_user(WORKER, hash_password(WORKER_PASSWORD), "Worker")
    return _login(gateway, WORKER, WORKER_PASSWORD)


def _set_timeout(base: str, admin: requests.Session, minutes: int):
    res = admin.put(base + SETTING, json={"idle_minutes": minutes}, timeout=10)
    assert res.status_code == 200, res.text
    assert res.json() == {"idle_minutes": minutes}


def _token_hash(session: requests.Session) -> str:
    return hashlib.sha256(session.cookies["omnia_session"].encode()).hexdigest()


def _idle_for(session: requests.Session, seconds: float):
    """Moves the session's last activity `seconds` into the past."""
    with get_db_connection() as conn:
        updated = conn.execute("UPDATE user_sessions SET last_active = ? WHERE token_hash = ?;",
                               (time.time() - seconds, _token_hash(session))).rowcount
    assert updated == 1


def _last_active(session: requests.Session) -> float:
    with get_db_connection() as conn:
        return conn.execute("SELECT last_active FROM user_sessions WHERE token_hash = ?;",
                            (_token_hash(session),)).fetchone()[0]


def test_timeout_defaults_to_an_hour_and_only_admins_change_it(gateway, admin, worker):
    # nothing written yet: one hour (security test 2026-11-16, M1); an admin may still choose never (0)
    assert admin.get(gateway + SETTING, timeout=10).json() == {"idle_minutes": 60}
    _set_timeout(gateway, admin, 15)
    assert admin.get(gateway + SETTING, timeout=10).json() == {"idle_minutes": 15}
    for minutes in (5, 1440, 0):
        _set_timeout(gateway, admin, minutes)
    for bad in (1, 4, 1441, -5):
        assert admin.put(gateway + SETTING, json={"idle_minutes": bad}, timeout=10).status_code == 422, bad
    assert worker.put(gateway + SETTING, json={"idle_minutes": 30}, timeout=10).status_code == 403
    assert admin.get(gateway + SETTING, timeout=10).json() == {"idle_minutes": 0}
    # without a session a LAN client may not change it either
    assert requests.put(gateway + SETTING, json={"idle_minutes": 30}, headers=LAN, timeout=10).status_code == 401


def test_idle_session_expires(gateway, admin, worker):
    _set_timeout(gateway, admin, 5)
    assert worker.get(gateway + PROBE, timeout=10).status_code == 200
    _idle_for(worker, 6 * 60)
    res = worker.get(gateway + PROBE, timeout=10)
    assert res.status_code == 401
    assert res.headers.get("X-Omnia-Session") == "expired"
    # activity afterwards does not bring the session back
    assert worker.get(gateway + PROBE, timeout=10).status_code == 401
    # a session idle for less than the limit still works
    fresh = _login(gateway, WORKER, WORKER_PASSWORD)
    _idle_for(fresh, 4 * 60)
    assert fresh.get(gateway + PROBE, timeout=10).status_code == 200


def test_background_requests_do_not_keep_a_session_alive(gateway, admin, worker):
    _set_timeout(gateway, admin, 5)
    _idle_for(worker, 4 * 60)
    before = _last_active(worker)
    assert worker.get(gateway + PROBE, headers=BACKGROUND, timeout=10).status_code == 200
    assert _last_active(worker) == pytest.approx(before, abs=1)
    # past the limit although background polling went on
    _idle_for(worker, 6 * 60)
    res = worker.get(gateway + PROBE, headers=BACKGROUND, timeout=10)
    assert res.status_code == 401
    assert res.headers.get("X-Omnia-Session") == "expired"


def test_keepalive_extends_the_session_and_keeps_the_cookie(gateway, admin, worker):
    _set_timeout(gateway, admin, 5)
    token = worker.cookies["omnia_session"]
    _idle_for(worker, 4 * 60)
    assert worker.post(gateway + KEEPALIVE, timeout=10).status_code == 200
    assert time.time() - _last_active(worker) < 30
    # four more minutes: eight since the last real request, but only four since the keepalive
    _idle_for(worker, 4 * 60)
    assert worker.get(gateway + PROBE, timeout=10).status_code == 200
    # the login cookie is unchanged and still works on its own
    assert worker.cookies["omnia_session"] == token
    alone = requests.get(gateway + PROBE, cookies={"omnia_session": token}, headers=LAN, timeout=10)
    assert alone.status_code == 200


def test_keepalive_cannot_revive_an_expired_session(gateway, admin, worker):
    _set_timeout(gateway, admin, 5)
    _idle_for(worker, 6 * 60)
    assert worker.post(gateway + KEEPALIVE, timeout=10).status_code == 401
    assert worker.get(gateway + PROBE, timeout=10).status_code == 401


def test_zero_restores_never_expire(gateway, admin, worker):
    _set_timeout(gateway, admin, 5)
    _set_timeout(gateway, admin, 0)
    _idle_for(worker, 400 * 86400)
    assert worker.get(gateway + PROBE, timeout=10).status_code == 200
    _idle_for(worker, 400 * 86400)
    assert worker.get(gateway + PROBE, headers=BACKGROUND, timeout=10).status_code == 200
