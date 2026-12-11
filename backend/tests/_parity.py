# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""
Parity reference for the Rust migration tests: the answers of the Python backend, frozen.

The `test_rust_*` tests compare what the Rust gateway answers with what the Python backend answered
for the same request. Python is gone, so its answers were recorded (backend/tests/parity_snapshots/<test
module>.json) and are handed back here in its place. Every call that reaches a registered Python
address (`register_python`) is answered from the snapshot, whatever helper made it: requests,
http.client (`python_exchange`) or Python's in-process client (`python_client`). A call is matched by
test node id, then by method and path, in the order recorded.

Python's side effects on the shared SQLite database were recorded with its answer (a row-level diff)
and are applied again on replay, so the Rust gateway and the tests' own queries see what Python would
have left behind.

Values that depend on the moment of recording (timestamps near "now") are flagged in the snapshot
and compare as "same shape": they cannot be equal to a value produced days later.
"""
import base64
import gzip
import hashlib
import io
import json
import os
import re
import sqlite3
import threading
import time
from email import message_from_string
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlsplit

import requests
from requests.adapters import HTTPAdapter
from requests.structures import CaseInsensitiveDict
from urllib3.response import HTTPResponse

from tests import _parity_time as moments

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SNAPSHOT_DIR = Path(__file__).resolve().parent / "parity_snapshots"
FORMAT = 1
BLOB_THRESHOLD = 2048  # text and binary bodies at least this long are stored once per file
NOW_WINDOW = timedelta(hours=1)
PY_PORT = "@@PYPORT@@"
MAX_PACING = 30.0  # seconds a replayed answer may be held back to keep its recorded offset in the test



_lock = threading.RLock()
_ports: set[int] = set()
_roots: list[tuple[str, str]] = []  # (path, token): machine-specific paths found in Python's answers
_current: str | None = None
_loaded: dict[str, dict] = {}  # snapshot file name -> parsed file
_used: dict[str, set[int]] = {}  # node id -> indexes already handed back
_test_started: dict[str, float] = {}  # node id -> when its body started
_test_ports: dict[str, list[int]] = {}  # node id -> the ports it picked, in order


def register_python(port: int):
    """Calls to 127.0.0.1:<port> are Python's: they are answered from the snapshot."""
    _ports.add(port)


def set_roots(*pairs):
    """Paths that differ from machine to machine, as (path, token) pairs, longest first."""
    _roots[:] = sorted({(str(p), t) for p, t in pairs if p}, key=lambda pair: -len(pair[0]))


# ------------------------------------------------------------------ snapshot files

def _file_name(module: str) -> Path:
    return SNAPSHOT_DIR / (Path(module).stem + ".json")


# Rust serves self-hosted fonts and allows no inline <style> blocks and no style attributes (session 4n)
# (only the vendor 3D graph's, by hash, and the empty one it appends first)
_PYTHON_STYLE = "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:;"
_RUST_STYLE = ("style-src 'self'; style-src-elem 'self' 'sha256-0/4q5IwejFb2zgHlQwwtwmGHS8ZbXE1kmz/TkRFlZ7M=' "
               "'sha256-9xjtvxMT1ApHlgn9ohbh2FNfvK5Tqtzy94BjfXBeMSY=' 'sha256-yfc2FhpkFR0EAy3T+zDsaAFGXSP9B3ELNvaJKDzNhkk=' "
               "'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='; "
               "style-src-attr 'none'; font-src 'self' data:;")


def _rust_csp(value: str) -> str:
    # form-action 'self': added by Rust after the security test of 2026-11-16 (I1)
    return value.replace(" 'unsafe-eval'", "").replace("script-src 'self' 'unsafe-inline'", "script-src 'self'") \
        .replace(_PYTHON_STYLE, _RUST_STYLE).replace("base-uri 'self'; frame-ancestors", "base-uri 'self'; form-action 'self'; frame-ancestors")


def _load(module: str) -> dict:
    """The snapshot file of a test module; header pairs are expanded in place."""
    path = _file_name(module)
    if path.name not in _loaded:
        data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else \
            {"format": FORMAT, "header_pairs": [], "blobs": {}, "tests": {}}
        # Rust no longer allows eval() or inline scripts/handlers in pages: the recorded Python CSP is
        # compared without 'unsafe-eval', the script-src 'unsafe-inline' and the inline <style> blocks (_rust_csp)
        pairs = [[k, _rust_csp(v) if k.lower() == "content-security-policy" else v]
                 for k, v in data["header_pairs"]]
        for calls in data["tests"].values():
            for call in calls:
                if isinstance(call, dict) and call.get("headers") and isinstance(call["headers"][0], int):
                    call["headers"] = [pairs[i] for i in call["headers"]]
        _loaded[path.name] = data
    return _loaded[path.name]


def _module_of(node_id: str) -> str:
    return node_id.split("::", 1)[0]


def recorded_paths(node_id: str, prefix: str) -> list[str]:
    """The paths under `prefix`, in order, that the snapshot of test `node_id` recorded: the list fixed
    at recording time, for a test whose requests depend on the machine (its mimetypes, say)."""
    calls = _load(_module_of(node_id))["tests"].get(node_id, [])
    return [call["path"] for call in calls if call["path"].startswith(prefix)]


# ------------------------------------------------------------------ bodies

def note_port(port: int) -> int:
    """A port this test picked (a stand-in service, a closed port): it differs from run to run, so it is stored
    as its position in the test's list of ports, and put back on replay."""
    if _current is not None:
        with _lock:
            _test_ports.setdefault(_current, []).append(port)
    return port


def _tokenize(text: str, port: int | None) -> str:
    for path, token in _roots:
        text = text.replace(path, token)
    for index, test_port in enumerate(_test_ports.get(_current, [])):
        text = re.sub(rf"(?<!\d){test_port}(?!\d)", f"@@P{index}@@", text)
    return re.sub(rf"(?<!\d){port}(?!\d)", PY_PORT, text) if port else text

def _db_mark(value) -> str:
    return "CAST(? AS TEXT)" if isinstance(value, dict) and "$rawtext" in value else "?"

def _detokenize(text: str, port: int | None) -> str:
    for path, token in _roots:
        text = text.replace(token, path)
    for index, test_port in enumerate(_test_ports.get(_current, [])):
        text = text.replace(f"@@P{index}@@", str(test_port))
    return text.replace(PY_PORT, str(port)) if port else text


# ------------------------------------------------------------------ Python's side effects on the database

def _db_path() -> str | None:
    return os.environ.get("DB_PATH")


class _RawText(bytes):
    """TEXT that is not UTF-8 (a test stores such a value on purpose)."""


def _read_text(raw: bytes):
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return _RawText(raw)


class _Database:
    """Row-level view of the shared database, to see what one call of Python wrote."""

    def __init__(self, path: str):
        self.path = path
        self.conn = sqlite3.connect(path, timeout=30, check_same_thread=False)
        self.conn.text_factory = _read_text
        self.version = None
        self.rows: dict | None = None

    @staticmethod
    def tables_of(conn):
        found = conn.execute(
            "SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").fetchall()
        return [name for name, sql in found
                if "VIRTUAL" not in (sql or "").upper() and "WITHOUT ROWID" not in (sql or "").upper()]

    def _tables(self):
        return self.tables_of(self.conn)

    def data_version(self) -> int:
        return self.conn.execute("PRAGMA data_version").fetchone()[0]

def _db_value(value):
    if isinstance(value, str):
        return _tokenize(value, None)
    if isinstance(value, _RawText):
        return {"$rawtext": base64.b64encode(value).decode("ascii")}
    return {"$b64": base64.b64encode(value).decode("ascii")} if isinstance(value, bytes) else value


def _db_restore(value):
    if isinstance(value, dict):
        return base64.b64decode(value.get("$b64") or value["$rawtext"])
    return _detokenize(value, None) if isinstance(value, str) else value


def apply_database_changes(changes: dict, at: float, delta: float):
    path = _db_path()
    if not changes or not path:
        return
    with sqlite3.connect(path, timeout=30) as conn:
        conn.execute("PRAGMA foreign_keys = OFF")
        for table, change in changes.items():
            for rowid in change["delete"]:
                conn.execute(f'DELETE FROM "{table}" WHERE rowid = ?', (rowid,))
            columns = ", ".join(f'"{c}"' for c in change["columns"])
            for rowid, values in change["put"].items():
                marks = ", ".join(["?"] + [_db_mark(v) for v in values])
                moved = [moments.shift_stored_value(v, at, delta) for v in values]
                conn.execute(f'INSERT OR REPLACE INTO "{table}" (rowid, {columns}) VALUES ({marks})',
                             [int(rowid)] + [_db_restore(v) for v in moved])


_database: _Database | None = None


def _watched_database() -> _Database | None:
    global _database
    path = _db_path()
    if path and (_database is None or _database.path != path) and Path(path).exists():
        _database = _Database(path)
    return _database


# ------------------------------------------------------------------ the same database at the start of every test

INSTALLATION_ID = "00000000-0000-4000-8000-000000000028"
# Python writes this table once per process (which guardrail engine it loaded), not on every request:
# emptying it would leave Rust without the row Python is not going to write again
KEEP_TABLES = ("ai_guardrail_stats",)
SUPPORT_SECRET = "parity-support-challenge-secret-0028"
RUST_STARTUP_SETTINGS = ("structure_rooms_v2", "migration_good_neighbour_v1", "egress_consent", "egress_rules_auto",
                         "egress_threat_feeds", "egress_threat_news", "egress_update_check", "egress_vuln_lists",
                         "host_firewall_mode", "self_defense.traps", "listen_default_addr",
                         "host_firewall_legacy_cleanup_v1")
PYTHON_DEPARTMENTS = ("Logistica / Spedizioni", "Produzione / Linee di Taglio", "Uffici / Direzione", "Werkstatt / Manutenzione")
_baseline: dict | None = None


def reset_database():
    """Every test starts from the database the suite began with (rows, rowids and AUTOINCREMENT counters), so that
    the ids and rowids in a recorded answer of Python are the ones Rust assigns in the replay, whatever ran before."""
    global _baseline
    path = _db_path()
    if not path:
        return
    conn = sqlite3.connect(path, timeout=30)
    conn.text_factory = _read_text
    try:
        conn.execute("PRAGMA foreign_keys = OFF")
        if _baseline is None:
            # Python seeded the session timeout as rows 1 and 2 of system_settings and the recordings name
            # the rowids after them; Rust no longer seeds it (sessions do not expire), so they are put back here
            if not conn.execute("SELECT 1 FROM system_settings WHERE key LIKE 'session_timeout_%'").fetchone():
                conn.execute("UPDATE system_settings SET rowid = rowid + 1000000")
                conn.execute("UPDATE system_settings SET rowid = rowid - 1000000 + 2")
                conn.executemany("INSERT INTO system_settings (rowid, key, value) VALUES (?, ?, ?)",
                                 [(1, "session_timeout_hours", "11"), (2, "session_timeout_minutes", "01")])
            # Python seeded four example departments as rows 1-4 and the recordings list them; Rust no longer
            # seeds them (session 20c: a new installation starts empty), so they are put back here
            if not conn.execute("SELECT 1 FROM departments").fetchone():
                conn.executemany("INSERT INTO departments (id, name) VALUES (?, ?)", list(enumerate(PYTHON_DEPARTMENTS, start=1)))
            # a fixed installation id: licences and their answers name it
            conn.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('installation_id', ?)", (INSTALLATION_ID,))
            # the secret behind support challenges is made at random by whichever process needs it first
            conn.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('support_challenge_secret', ?)", (SUPPORT_SECRET,))
            # Settings Rust writes once at start and Python never had (the places conversion, release 0.3.0's
            # good_neighbour_v1) take negative rowids, and the others are numbered from 1 again: a row a test adds
            # then gets the rowid it had under Python, which a recorded delete or update names
            marks = ", ".join("?" * len(RUST_STARTUP_SETTINGS))
            conn.execute(f"UPDATE system_settings SET rowid = -rowid WHERE key IN ({marks})", RUST_STARTUP_SETTINGS)
            conn.execute("UPDATE system_settings SET rowid = rowid + 1000000 WHERE rowid > 0")
            for number, (rowid,) in enumerate(conn.execute("SELECT rowid FROM system_settings WHERE rowid > 0 ORDER BY rowid").fetchall(), 1):
                conn.execute("UPDATE system_settings SET rowid = ? WHERE rowid = ?", (number, rowid))
            conn.commit()
            _baseline = {"tables": {}, "sequence": conn.execute("SELECT name, seq FROM sqlite_sequence").fetchall()}
            for table in _Database.tables_of(conn):
                cursor = conn.execute(f'SELECT rowid, * FROM "{table}"')
                _baseline["tables"][table] = ([d[0] for d in cursor.description][1:], cursor.fetchall())
            return
        with conn:
            for table, (columns, rows) in _baseline["tables"].items():
                if table in KEEP_TABLES:
                    continue
                # a Rust table a restored backup did not have (session 19k) is created again by Rust when needed
                if not conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)).fetchone():
                    continue
                conn.execute(f'DELETE FROM "{table}"')
                names = ", ".join(f'"{c}"' for c in columns)
                for row in rows:
                    marks = ", ".join(["?"] + ["CAST(? AS TEXT)" if isinstance(v, _RawText) else "?" for v in row[1:]])
                    conn.execute(f'INSERT INTO "{table}" (rowid, {names}) VALUES ({marks})', row)
            marks = ", ".join("?" * len(KEEP_TABLES))
            conn.execute(f"DELETE FROM sqlite_sequence WHERE name NOT IN ({marks})", tuple(KEEP_TABLES))
            conn.executemany("INSERT INTO sqlite_sequence (name, seq) VALUES (?, ?)",
                             [row for row in _baseline["sequence"] if row[0] not in KEEP_TABLES])
    finally:
        conn.close()


# ------------------------------------------------------------------ record and replay of one call

FILE_CONTENT_LIMIT = 2 * 1024 * 1024  # larger files are replayed as zeros of the same size: listings agree, contents do not


def _data_dir() -> Path | None:
    path = _db_path()
    return Path(path).parent if path else None


def apply_file_changes(changes: dict, blobs: dict, at: float, delta: float):
    root = _data_dir()
    if not changes or root is None:
        return
    for name in changes["delete"]:
        (root / moments.shift_text(name, at, delta)).unlink(missing_ok=True)
    for entry in changes["put"]:
        target = root / moments.shift_text(entry["path"], at, delta)
        target.parent.mkdir(parents=True, exist_ok=True)
        content = gzip.decompress(base64.b64decode(blobs[entry["blob"]]["gz"])) if "blob" in entry else bytes(entry["size"])
        try:
            # a text file Python wrote (a log, a JSON export) names the moment in it like the answer does
            content = moments.shift_text(content.decode("utf-8"), at, delta).encode("utf-8")
        except UnicodeDecodeError:
            pass
        target.write_bytes(content)
        moved = entry["mtime"] + delta if abs(entry["mtime"] - at) <= moments.WINDOW.total_seconds() else entry["mtime"]
        os.utime(target, (moved, moved))


class _Replayed:
    """A recorded answer of Python, moved to now (see _parity_time)."""

    def __init__(self, call: dict, body: bytes, headers: list, wild_paths: list):
        self.status = call["status"]
        self.body, self.headers, self.wild_paths = body, headers, wild_paths


def _fetch(method: str, path: str, port: int | None) -> _Replayed:
    """The next recorded call of this test that asked for `method path`; apply its database changes."""
    node = _current
    if node is None:
        raise AssertionError(f"Python was asked {method} {path} outside of a test")
    data = _load(_module_of(node))
    calls = data["tests"].get(node)
    if calls is None:
        raise AssertionError(f"no parity snapshot for {node}: it was added after the snapshots were recorded")
    wanted = _tokenize(path, port)
    with _lock:
        used = _used.setdefault(node, set())
        for index, call in enumerate(calls):
            if index not in used and call["method"] == method and call["path"] == wanted:
                used.add(index)
                break
        else:
            raise AssertionError(
                f"{node}: the snapshot has no further recorded answer of Python for {method} {path}; "
                f"the test changed since it was recorded")
    at = call["at"]
    # Moved by what the test's clock gained since the recording, not by what this call took: values the test computes
    # from "now" (a device online since three hours ago) then agree with the moved ones to the second. For the moved
    # values never to lie in the future, the answer is given no earlier than it was recorded (counted from the start of
    # the test, so that the replay is as slow as the recording only where the test itself waited or ran Python).
    started = _test_started.get(node)
    if started and "since_start" in call:
        time.sleep(max(0.0, min(started + call["since_start"] - time.time(), MAX_PACING)))
        delta = started - (at - call["since_start"])
    else:
        delta = time.time() - at
    apply_database_changes(call.get("database", {}), at, delta)
    apply_file_changes(call.get("files", {}), data["blobs"], at, delta)

    stored = call["body"]
    if "blob" in stored:
        stored = data["blobs"][stored["blob"]]
    wild_paths = []
    if "json" in stored:
        text = _detokenize(json.dumps(stored["json"], separators=(",", ":"), ensure_ascii=False), port)
        tree, wild_paths = moments.shift_tree(json.loads(text), at, delta)
        if wild_paths:
            wild_paths += [p for p in moments.digest_paths(tree) if p not in wild_paths]
        body = json.dumps(tree, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    elif "text" in stored:
        text = _detokenize(stored["text"], port)
        body = moments.shift_text(text, at, delta).encode("utf-8")
        wild_paths = [[]] if body != text.encode("utf-8") else []
    else:
        body = base64.b64decode(stored["b64"])
    if wild_paths:
        body = moments.WildBytes(body)

    headers = []
    for name, value in call["headers"]:
        value = _detokenize(value, port)
        moved = moments.shift_text(value, at, delta)
        headers.append((name, moments.WildStr(moved) if moved != value else value))
    # the length of what is served: moved values and baseline edits (session 20c neutral defaults) change it.
    # A HEAD answer has no body: its recorded length is the one of the GET and stays as recorded.
    if (wild_paths or method != "HEAD") and not any(k.lower() == "content-encoding" for k, _ in headers):
        headers = [(k, str(len(body)) if k.lower() == "content-length" else v) for k, v in headers]
    return _Replayed(call, body, headers, wild_paths)


# ------------------------------------------------------------------ requests

class ReplayResponse(requests.Response):
    """A recorded answer of Python as a requests.Response. Values that were moved to now compare by shape."""
    _wild_paths: list = []

    @property
    def content(self):
        content = super().content
        return moments.WildBytes(content) if self._wild_paths and not isinstance(content, moments.WildBytes) else content

    @property
    def text(self):
        text = super().text
        return moments.WildStr(text) if self._wild_paths else text

    def json(self, **kwargs):
        value = super().json(**kwargs)
        return moments.mark(value, self._wild_paths) if self._wild_paths != [[]] else value


class _Original:
    """The part of http.client's response that requests reads: the headers for the cookie jar."""
    version = 11

    def __init__(self, msg):
        self.msg = msg

    def isclosed(self):
        return True

    def close(self):
        pass


def _as_response(replayed: _Replayed, response: requests.Response) -> requests.Response:
    response.__class__ = ReplayResponse
    response._wild_paths = replayed.wild_paths
    response.headers = CaseInsensitiveDict(replayed.headers)
    return response


def _replay_response(adapter, request, port):
    replayed = _fetch(request.method, request.path_url, port)
    wire = [(k, v) for k, v in replayed.headers
            if k.lower() not in ("content-encoding", "content-length", "transfer-encoding")]
    set_cookies = "".join(f"{k}: {v}\r\n" for k, v in replayed.headers if k.lower() == "set-cookie")
    original = _Original(message_from_string(set_cookies + "\r\n"))
    raw = HTTPResponse(body=io.BytesIO(bytes(replayed.body)), headers=wire, status=replayed.status, reason="", version=11,
                       preload_content=False, decode_content=False, original_response=original)
    return _as_response(replayed, adapter.build_response(request, raw))


_original_send = HTTPAdapter.send


_WRITES = {"POST", "PUT", "PATCH", "DELETE"}


def _as_browser(request):
    """A write with the session cookie names its page, as a browser's always does: Rust refuses one that
    names none (threat model 2026-12-10, T-015). `Origin` is the address the request goes to."""
    headers = request.headers
    if (request.method or "").upper() in _WRITES and "omnia_session=" in headers.get("Cookie", "") \
            and "Origin" not in headers and "Referer" not in headers:
        parts = urlsplit(request.url)
        headers["Origin"] = f"{parts.scheme}://{parts.netloc}"


# The local console is no longer trusted on its own (ADR 0001, section 8): a request from this machine
# needs a session like any other. The parity tests were written when it did not, and Python's recorded
# answers are those of the console, so a request to a Rust server on loopback that carries no credential
# of its own gets the session of the test administrator, as the console's logged-in browser would send.
# A request that plays a LAN client (X-Forwarded-For) or carries a cookie or token is left as it is.
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_CREDENTIAL_HEADERS = ("Cookie", "Authorization", "X-Server-Token", "X-Omnia-Agent-Token", "X-Forwarded-For")
_console_token = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode()


def _console_cookie() -> str | None:
    """The console's session cookie, its row (re)written in the test database; None without one."""
    path = _db_path()
    if not path or not os.path.exists(path):
        return None
    from tests._credentials import TEST_ADMIN_USERNAME
    now = time.time()
    try:
        with sqlite3.connect(path, timeout=30) as conn:
            conn.execute("INSERT OR REPLACE INTO user_sessions (token_hash, username, role, ip, created_at, last_active) "
                         "VALUES (?, ?, 'Administrator', '127.0.0.1', ?, ?)",
                         (hashlib.sha256(_console_token.encode()).hexdigest(), TEST_ADMIN_USERNAME, now, now))
    except sqlite3.OperationalError:
        return None  # no sessions table yet: the server has not made its schema
    return f"omnia_session={_console_token}"


def _console_session(request):
    parts = urlsplit(request.url)
    if parts.hostname not in _LOOPBACK_HOSTS or any(h in request.headers for h in _CREDENTIAL_HEADERS):
        return
    cookie = _console_cookie()
    if cookie:
        request.headers["Cookie"] = cookie


def console_ws_headers(url: str) -> dict:
    """The headers of the console's browser for a WebSocket on loopback: its session and its page
    (`Origin`, required on the upgrade, threat model 2026-12-10, T-015). Empty for any other host."""
    parts = urlsplit(url)
    cookie = _console_cookie() if parts.hostname in _LOOPBACK_HOSTS else None
    if not cookie:
        return {}
    scheme = "https" if parts.scheme == "wss" else "http"
    return {"Cookie": cookie, "Origin": f"{scheme}://{parts.netloc}"}


def _send(self, request, **kwargs):
    port = urlsplit(request.url).port
    if port not in _ports:
        _console_session(request)
        _as_browser(request)
        return _original_send(self, request, **kwargs)
    return _replay_response(self, request, port)


HTTPAdapter.send = _send


# ------------------------------------------------------------------ http.client (paths sent exactly as written)

def python_exchange(port: int, method: str, path: str, headers=None):
    """(status, lower-case headers, body) of Python for a path sent exactly as written (no dot-segment removal)."""
    replayed = _fetch(method, path, port)
    return replayed.status, {k.lower(): v for k, v in replayed.headers}, replayed.body


# ------------------------------------------------------------------ Python's app in the test process

class _Verbs:
    """The four verbs of a test client, in terms of request()."""

    def get(self, url, **kw): return self.request("GET", url, **kw)
    def post(self, url, **kw): return self.request("POST", url, **kw)
    def put(self, url, **kw): return self.request("PUT", url, **kw)
    def delete(self, url, **kw): return self.request("DELETE", url, **kw)


class _ReplayClient(_Verbs):
    """Stands in for Python's TestClient: answers come from the snapshot."""

    def __init__(self, port: int | None):
        self.port = port

    def request(self, method, url, **kwargs):
        replayed = _fetch(method.upper(), url, self.port)
        response = requests.Response()
        response.status_code = replayed.status
        response._content = bytes(replayed.body)
        return _as_response(replayed, response)


def python_client(make_client=None):
    """Stands in for Python's app in the test process; its answers come from the snapshot."""
    return _ReplayClient(None)


# ------------------------------------------------------------------ results of Python code run by the test itself

def is_python(port: int) -> bool:
    return port in _ports


def _thaw(value):
    if isinstance(value, list):
        return [_thaw(v) for v in value]
    if isinstance(value, dict):
        if "$tuple" in value:
            return tuple(_thaw(v) for v in value["$tuple"])
        if "$b64" in value:
            return base64.b64decode(value["$b64"])
        return {_thaw(k): _thaw(v) for k, v in value["$dict"]}
    return value


def keep_wild(original, new):
    """`new`, a text made from `original` by a replace or a substitution, as lenient as `original` was."""
    return moments.WildStr(new) if isinstance(original, moments.WildStr) else new


def blur(value):
    """`value` with its moments reduced to their shape (see _parity_time.blur)."""
    return moments.blur(value)


def python_value(produce=None):
    """The result Python code (run by the test itself, in this process) gave when it was recorded: tuples, bytes,
    dicts and plain JSON values. Calls are matched in the order they are made in the test."""
    node = _current
    data = _load(_module_of(node))
    with _lock:
        index = len(_used.setdefault(node + "#values", set()))
        _used[node + "#values"].add(index)
    values = data["tests"].get(node + "#values")
    if values is None or index >= len(values):
        raise AssertionError(f"{node}: no recorded Python result #{index}")
    return _thaw(values[index])


def python_file(path, produce=None):
    """The file Python built at `path` when it was recorded: its bytes are written there."""
    Path(path).write_bytes(python_value())


# ------------------------------------------------------------------ pytest hooks (called from conftest.py)

def body_starts():
    """The test's own code starts (module fixtures are up): the moment recorded answers are moved relative to."""
    if _current:
        _test_started[_current] = time.time()


def start_test(node_id: str):
    global _current
    _current = node_id
    _used.pop(node_id, None)
    _used.pop(node_id + "#values", None)
    _test_ports.pop(node_id, None)


def finish_test(node_id: str, passed: bool):
    global _current
    _current = None

