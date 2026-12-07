# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""
Session 4 ("Autopilot S6 + Login multilingua") end to end: the Rust binary on the throwaway test
database, driven only through its real routes (plus raw SELECTs to check what is stored).

- secrets at rest: SMTP password, webhook secret and Telegram token are stored sealed (`sb1:`),
  answers stay masked, the key file exists with owner-only permissions and is in no backup bundle;
- Autopilot S6: a `proposed` entry can be dismissed; the network-check hour is validated;
- per-user language: saved and returned, unknown languages refused;
- server-side areas: a Read user limited to one area gets 403 `area_not_allowed` elsewhere;
- 2FA: enrol (setup + enable), the password alone gives a challenge, the code opens a session once,
  a replayed code and a used recovery code are refused, the challenge is bound to the IP; an Admin
  without 2FA under the policy gets 403 `two_factor_required` until enrolled;
- accounts: an old PBKDF2 hash becomes Argon2id at login, an unknown user and a wrong password get
  the same answer, there is no user cap (the 61st user is created), role/scope/area validated;
- backup upload: wrong magic bytes are refused.

Test-only way through 2FA for fixtures: enrol through the real API and compute the TOTP codes from
the secret shown at setup (`_totp`); the policy stays at its test-run default (off) for the other
tests. No production bypass exists.

Run with CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0.
"""
import base64
import hashlib
import hmac
import io
import json
import os
import shutil
import sqlite3
import stat
import struct
import time
import zipfile
from pathlib import Path

import pytest
import requests

from tests._credentials import TEST_ADMIN_PASSWORD, TEST_ADMIN_USERNAME
from tests._db import get_db_connection, get_db_path, hash_password
from tests.test_rust_gateway import _free_port, _start_gateway, _stop, _wait_until_up

pytestmark = pytest.mark.skipif(shutil.which("cargo") is None, reason="Rust toolchain not installed")

LAN = {"X-Forwarded-For": "192.168.50.84"}
SMTP_PASSWORD = "s4-Smtp-Pässword"
WEBHOOK_SECRET = "s4-webhook-secret-value"
BOT_TOKEN = "123456789:AAEhBP0av28qEbX5PzD_pK8ZxkRwzr5aq1A"
READER = ("s4-reader", "S4-Reader-Pass-1")
WAIT = 10.0


@pytest.fixture(scope="module")
def gateway(tmp_path_factory):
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
    return _login(gateway, TEST_ADMIN_USERNAME, TEST_ADMIN_PASSWORD)


def _add_user(username: str, password: str, role: str, areas: str):
    with get_db_connection() as conn:
        conn.execute("DELETE FROM users WHERE username = ?;", (username,))
        conn.execute(
            "INSERT INTO users (username, password, role, scope, assigned_location, allowed_areas, assigned_department) "
            "VALUES (?, ?, ?, 'Global', 'Hannover', ?, 'IT');",
            (username, hash_password(password), role, areas))


def _setting(key: str) -> str:
    with get_db_connection() as conn:
        row = conn.execute("SELECT value FROM system_settings WHERE key = ?;", (key,)).fetchone()
    assert row, key
    return row[0]


# --- secrets at rest -----------------------------------------------------------------------------

def test_smtp_password_is_sealed_in_the_database_and_masked(gateway, admin):
    body = {"enabled": False, "smtp_server": "smtp.acme.it", "smtp_port": 587, "smtp_user": "omnia@acme.it",
            "smtp_password": SMTP_PASSWORD, "use_tls": True, "use_ssl": False, "sender_name": "Omnia",
            "sender_email": "omnia@acme.it", "recipient_emails": ["it@acme.it"], "min_severity": "HIGH"}
    res = admin.post(gateway + "/api/notifications/email", json=body, timeout=10)
    assert res.status_code == 200, res.text
    raw = _setting("email_alert_config")
    assert json.loads(raw)["smtp_password"].startswith("sb1:"), raw
    assert SMTP_PASSWORD not in raw
    shown = admin.get(gateway + "/api/notifications/email", timeout=10).json()["config"]
    assert shown["smtp_password"] == "********", shown


def test_alert_channel_secrets_are_sealed(gateway, admin):
    res = admin.post(gateway + "/api/notifications/telegram",
                     json={"enabled": False, "chat_id": "-1001234", "bot_token": BOT_TOKEN, "min_severity": "HIGH"}, timeout=10)
    assert res.status_code == 200, res.text
    res = admin.post(gateway + "/api/notifications/webhook",
                     json={"enabled": False, "url": "https://192.0.2.10/hook", "secret": WEBHOOK_SECRET, "min_severity": "HIGH"}, timeout=10)
    assert res.status_code == 200, res.text
    for key, secret in [("telegram_alert_config", BOT_TOKEN), ("webhook_alert_config", WEBHOOK_SECRET)]:
        raw = _setting(key)
        assert "sb1:" in raw and secret not in raw, raw
    for channel, secret in [("telegram", BOT_TOKEN), ("webhook", WEBHOOK_SECRET)]:
        shown = admin.get(f"{gateway}/api/notifications/{channel}", timeout=10).text
        assert secret not in shown, shown


def _key_file() -> Path:
    return Path(get_db_path()).parent / "keys" / "secret.key"


def test_key_file_is_owner_only_and_in_no_backup_bundle(gateway, admin):
    key = _key_file()
    assert key.is_file(), key
    if os.name == "posix":
        assert stat.S_IMODE(key.stat().st_mode) == 0o600
        assert stat.S_IMODE(key.parent.stat().st_mode) == 0o700
    key_text = key.read_bytes().strip()
    res = admin.post(gateway + "/api/system/backup/create", json={"format": "zip"}, timeout=60)
    assert res.status_code == 200, res.text
    name = res.json()["filename"]
    res = admin.get(gateway + "/api/system/backup/download", params={"filename": name}, timeout=60)
    assert res.status_code == 200, res.text
    with zipfile.ZipFile(io.BytesIO(res.content)) as bundle:
        names = bundle.namelist()
        assert sorted(names) == ["MANIFEST.txt", "omnia_database.db"], names
        for entry in names:
            assert key_text not in bundle.read(entry), entry
    # the key is not reachable through the backup download either
    for trick in ["../keys/secret.key", "keys/secret.key", "secret.key"]:
        res = admin.get(gateway + "/api/system/backup/download", params={"filename": trick}, timeout=10)
        assert res.status_code == 404 or key_text not in res.content, trick
    # the database snapshot holds the secrets sealed only
    res = admin.post(gateway + "/api/system/backup/create", json={"format": "sqlite"}, timeout=60)
    assert res.status_code == 200, res.text
    snapshot = Path(get_db_path()).parent / "backups" / res.json()["filename"]
    with sqlite3.connect(snapshot) as conn:
        values = " ".join(v for (v,) in conn.execute("SELECT value FROM system_settings;"))
    assert SMTP_PASSWORD not in values and BOT_TOKEN not in values and WEBHOOK_SECRET not in values


# --- Autopilot S6 --------------------------------------------------------------------------------

def test_proposed_entry_is_dismissed(gateway, admin):
    res = admin.put(gateway + "/api/automations/device_quarantine", json={"level": "suggest"}, timeout=10)
    assert res.status_code == 200, res.text
    ip = "10.94.1.10"
    res = admin.post(gateway + "/api/security/simulate-threat",
                     json={"threat_type": "AGGRESSIVE_PORT_SCAN", "source_ip": ip, "source_mac": None, "severity": "CRITICAL"}, timeout=10)
    assert res.status_code == 200, res.text
    deadline, entry = time.time() + WAIT, None
    while entry is None and time.time() < deadline:
        entries = admin.get(gateway + "/api/automations/log?activity=device_quarantine&limit=50", timeout=10).json()["entries"]
        entry = next((e for e in entries if e["target"] == ip and e["status"] == "proposed"), None)
        time.sleep(0.2)
    assert entry, "a proposed quarantine entry"
    res = admin.post(f"{gateway}/api/automations/log/{entry['id']}/reject", timeout=10)
    assert res.status_code == 200 and res.json()["status"] == "rejected", res.text
    admin.put(gateway + "/api/automations/device_quarantine", json={"level": "off"}, timeout=10)


def test_network_check_hour_is_validated(gateway, admin):
    assert admin.put(gateway + "/api/automations/network-check", json={"hour": 21}, timeout=10).json() == {"hour": 21}
    for bad in [24, -1, "7", 7.5, None]:
        assert admin.put(gateway + "/api/automations/network-check", json={"hour": bad}, timeout=10).status_code == 400, bad
    assert admin.get(gateway + "/api/automations/network-check", timeout=10).json() == {"hour": 21}


# --- language and areas --------------------------------------------------------------------------

def test_language_is_saved_and_returned(gateway, admin):
    assert admin.get(gateway + "/api/auth/me/language", timeout=10).status_code == 200
    res = admin.put(gateway + "/api/auth/me/language", json={"language": "de"}, timeout=10)
    assert res.status_code == 200 and res.json() == {"language": "de"}, res.text
    assert admin.get(gateway + "/api/auth/me/language", timeout=10).json() == {"language": "de"}
    for bad in ["klingon", "", "it; DROP TABLE users"]:
        assert admin.put(gateway + "/api/auth/me/language", json={"language": bad}, timeout=10).status_code in (400, 422), bad
    # a new login keeps it
    again = _login(gateway, TEST_ADMIN_USERNAME, TEST_ADMIN_PASSWORD)
    assert again.get(gateway + "/api/auth/me/language", timeout=10).json() == {"language": "de"}
    admin.put(gateway + "/api/auth/me/language", json={"language": "it"}, timeout=10)
    assert requests.get(gateway + "/api/auth/me/language", headers=LAN, timeout=10).status_code in (401, 403)


def test_area_outside_the_user_areas_is_refused(gateway, admin):
    _add_user(*READER, role="Read", areas='["scanner-lan"]')
    reader = _login(gateway, *READER)
    assert reader.get(gateway + "/api/it-assets/scan-history", timeout=10).status_code == 200
    res = reader.get(gateway + "/api/automations", timeout=10)
    assert res.status_code == 403 and res.json()["detail"] == "area_not_allowed", res.text
    res = reader.get(gateway + "/api/fleet/vertical-presets", timeout=10)
    assert res.status_code == 403 and res.json()["detail"] == "area_not_allowed", res.text
    # the Admin has every area
    assert admin.get(gateway + "/api/automations", timeout=10).status_code == 200
    assert admin.get(gateway + "/api/fleet/vertical-presets", timeout=10).status_code == 200


# --- two-factor authentication (Agent B) ---------------------------------------------------------
# Test-only way through 2FA: enrol through the real API and compute the codes here from the secret
# the setup answer shows once (RFC 6238, as an authenticator app does). No production bypass.

TWO_FA_USER = ("s4-2fa-user", "S4-2fa-User-Pass-1")
TWO_FA_ADMIN = ("s4-2fa-admin", "S4-2fa-Admin-Pass-1")
TWO_FA_IP = "192.168.50.85"


def _totp(secret_b32: str, step: int) -> str:
    key = base64.b32decode(secret_b32.upper() + "=" * (-len(secret_b32) % 8))
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def _step() -> int:
    return int(time.time()) // 30


def _session(ip: str) -> requests.Session:
    session = requests.Session()
    session.headers.update({"X-Forwarded-For": ip})
    return session


def _enrol(base: str, session: requests.Session) -> tuple:
    res = session.post(base + "/api/auth/2fa/setup", timeout=10)
    assert res.status_code == 200, res.text
    setup = res.json()
    assert setup["otpauth_uri"].startswith("otpauth://totp/") and "<svg" in setup["qr_svg"], list(setup)
    res = session.post(base + "/api/auth/2fa/enable", json={"code": _totp(setup["secret"], _step())}, timeout=10)
    assert res.status_code == 200, res.text
    codes = res.json()["recovery_codes"]
    assert len(codes) == 10, codes
    return setup["secret"], codes


def _password_step(base: str, session: requests.Session, user: tuple) -> dict:
    res = session.post(base + "/api/login", json={"username": user[0], "password": user[1]}, timeout=10)
    assert res.status_code == 200, res.text
    return res.json()


def _second_step(base: str, challenge: str, code: str, ip: str = TWO_FA_IP) -> requests.Response:
    return requests.post(base + "/api/login/2fa", json={"challenge": challenge, "code": code},
                         headers={"X-Forwarded-For": ip}, timeout=10)


def test_two_factor_enrol_login_replay_and_recovery_code(gateway):
    _add_user(*TWO_FA_USER, role="Worker", areas='["settings"]')
    session = _session(TWO_FA_IP)
    first = _password_step(gateway, session, TWO_FA_USER)
    # the session is the HttpOnly cookie only, never a token in the JSON (security test 2026-11-16, M1)
    assert "omnia_session" in session.cookies and "token" not in first and not first.get("two_factor_required"), "2FA is optional for a Worker"
    secret, recovery = _enrol(gateway, session)
    with get_db_connection() as conn:
        stored = conn.execute("SELECT secret_enc FROM user_totp WHERE username = ?;", (TWO_FA_USER[0],)).fetchone()[0]
    assert stored.startswith("sb1:") and secret not in stored, "the TOTP secret is sealed"

    # the password alone no longer opens a session
    login = _password_step(gateway, _session(TWO_FA_IP), TWO_FA_USER)
    assert login.get("two_factor_required") is True and "token" not in login, login
    # the enrolment step is spent; the next step (inside the ±1 window) works once
    code = _totp(secret, _step() + 1)
    res = _second_step(gateway, login["challenge"], code)
    assert res.status_code == 200 and res.cookies.get("omnia_session") and "token" not in res.json(), res.text
    assert _second_step(gateway, login["challenge"], code).status_code == 401, "a challenge is single-use"

    # replay: the same code on a new challenge is refused
    login = _password_step(gateway, _session(TWO_FA_IP), TWO_FA_USER)
    res = _second_step(gateway, login["challenge"], code)
    assert res.status_code == 401 and res.json()["detail"] == "invalid_code", res.text

    # a recovery code opens a session once
    login = _password_step(gateway, _session(TWO_FA_IP), TWO_FA_USER)
    res = _second_step(gateway, login["challenge"], recovery[0])
    assert res.status_code == 200 and res.cookies.get("omnia_session") and "token" not in res.json(), res.text
    login = _password_step(gateway, _session(TWO_FA_IP), TWO_FA_USER)
    assert _second_step(gateway, login["challenge"], recovery[0]).status_code == 401, "a recovery code is single-use"

    # the challenge is bound to the address that passed the password step
    login = _password_step(gateway, _session(TWO_FA_IP), TWO_FA_USER)
    res = _second_step(gateway, login["challenge"], recovery[1], ip="192.168.50.99")
    assert res.status_code == 401 and res.json()["detail"] == "challenge_invalid", res.text


def test_admin_without_two_factor_is_blocked_until_enrolled(gateway, admin):
    _add_user(*TWO_FA_ADMIN, role="Administrator", areas='[]')
    res = admin.put(gateway + "/api/auth/2fa/policy", json={"admin_required": True}, timeout=10)
    assert res.status_code == 200 and res.json() == {"admin_required": True}, res.text
    try:
        session = _session("192.168.50.86")
        profile = _password_step(gateway, session, TWO_FA_ADMIN)
        assert "omnia_session" in session.cookies and "token" not in profile and profile.get("two_factor_setup_required") is True, profile
        for path in ["/api/automations", "/api/users"]:
            res = session.get(gateway + path, timeout=10)
            assert res.status_code == 403 and res.json()["detail"] == "two_factor_required", (path, res.text)
        assert session.get(gateway + "/api/auth/2fa/status", timeout=10).status_code == 200
        _enrol(gateway, session)
        assert session.get(gateway + "/api/automations", timeout=10).status_code == 200
        # the enrolled Admin switches the policy back off (an audited Admin action)
        res = session.put(gateway + "/api/auth/2fa/policy", json={"admin_required": False}, timeout=10)
        assert res.status_code == 200 and res.json() == {"admin_required": False}, res.text
    finally:
        # whatever failed above, the other tests keep their test-run default
        with get_db_connection() as conn:
            conn.execute("DELETE FROM system_settings WHERE key = 'admin_2fa_required';")
    assert admin.get(gateway + "/api/automations", timeout=10).status_code == 200


# --- passwords, accounts and backups (Agent A) ---------------------------------------------------

LEGACY = ("s4-legacy-user", "S4-Legacy-Pass-1")


def _stored_hash(username: str) -> str:
    with get_db_connection() as conn:
        return conn.execute("SELECT password FROM users WHERE username = ?;", (username,)).fetchone()[0]


def test_old_pbkdf2_password_is_upgraded_to_argon2id_on_login(gateway):
    _add_user(*LEGACY, role="Worker", areas='["settings"]')
    assert _stored_hash(LEGACY[0]).startswith("pbkdf2_sha256$")
    _login(gateway, *LEGACY)
    upgraded = _stored_hash(LEGACY[0])
    assert upgraded.startswith("$argon2id$v=19$m=19456,t=2,p=1$"), upgraded
    _login(gateway, *LEGACY)  # and the new hash keeps working


def test_unknown_user_and_wrong_password_get_the_same_answer(gateway):
    _add_user(*LEGACY, role="Worker", areas='["settings"]')
    wrong = requests.post(gateway + "/api/login", json={"username": LEGACY[0], "password": "not-the-password"},
                          headers={"X-Forwarded-For": "192.168.50.87"}, timeout=10)
    unknown = requests.post(gateway + "/api/login", json={"username": "s4-nobody-here", "password": "not-the-password"},
                            headers={"X-Forwarded-For": "192.168.50.88"}, timeout=10)
    assert wrong.status_code == unknown.status_code == 401, (wrong.text, unknown.text)
    assert wrong.json() == unknown.json(), (wrong.text, unknown.text)


def test_there_is_no_user_cap(gateway, admin):
    # the old commercial cap was 60 accounts: fill up to 60 and the 61st is created all the same
    # the "N/60" counter route is gone: the path is only /api/users/:username now, which has no GET
    assert admin.get(gateway + "/api/users/limit", timeout=10).status_code == 405
    with get_db_connection() as conn:
        missing = 60 - conn.execute("SELECT COUNT(*) FROM users;").fetchone()[0]
    assert missing >= 1, missing
    filler = [f"s4-fill-{i:02d}" for i in range(missing - 1)]
    try:
        with get_db_connection() as conn:
            for name in filler:
                conn.execute("INSERT INTO users (username, password, role, scope, assigned_location, allowed_areas, "
                             "assigned_department) VALUES (?, 'x', 'Viewer', 'Local', 'Hannover', '[\"settings\"]', 'IT');", (name,))
        body = {"username": "s4-sixtieth", "password": "Lantern-Quiet-77", "role": "Worker", "scope": "Local",
                "assigned_location": "Hannover", "assigned_department": "IT", "allowed_areas": ["settings"]}
        res = admin.post(gateway + "/api/users", json=body, timeout=10)
        assert res.status_code in (200, 201), res.text
        with get_db_connection() as conn:
            assert conn.execute("SELECT COUNT(*) FROM users;").fetchone()[0] == 60
        res = admin.post(gateway + "/api/users", json={**body, "username": "s4-sixty-first"}, timeout=10)
        assert res.status_code in (200, 201), res.text
        # role, scope and areas are validated
        for bad, detail in [({"role": "Emperor"}, "invalid_role"), ({"scope": "Galaxy"}, "invalid_scope"),
                            ({"allowed_areas": ["directory-scan"]}, "invalid_area")]:
            res = admin.put(gateway + "/api/users/s4-sixtieth", json={**body, **bad}, timeout=10)
            assert res.status_code == 400 and res.json()["detail"] == detail, (bad, res.text)
    finally:
        with get_db_connection() as conn:
            conn.executemany("DELETE FROM users WHERE username = ?;", [(n,) for n in filler + ["s4-sixtieth", "s4-sixty-first"]])


def _upload(base: str, admin: requests.Session, name: str, content: bytes) -> requests.Response:
    return admin.post(base + "/api/system/backup/upload", files={"file": (name, content, "application/octet-stream")}, timeout=30)


def test_backup_upload_checks_the_magic_bytes(gateway, admin):
    for name, content in [("fake.db", b"MZ\x90\x00 not a database"), ("fake.zip", b"%PDF-1.7 not a zip"),
                          ("fake.sql", b"\xff\xfe\x00 not utf-8 \xc3\x28")]:
        res = _upload(gateway, admin, name, content)
        assert res.status_code == 400, (name, res.status_code, res.text)
    res = _upload(gateway, admin, "good.sql", "-- Omnia dump\nSELECT 1;\n".encode())
    assert res.status_code == 200, res.text
