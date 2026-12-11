# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""
What Python's src/main.py does besides its routes, now done by the Rust gateway too: the
static files of frontend/ and docs/, the database schema (src/core/database.py), the startup
tasks of `lifespan` and the middlewares around every response. Each one is compared with
what Python does, so Rust can run with no Python behind it (ADR-005).
"""
import gzip
import hashlib
import http.client
import json
import mimetypes
import os
import random
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.parse
from datetime import datetime
from pathlib import Path

import pytest
import requests

from tests import _parity
from tests.test_rust_gateway import (
    PINNED_MTIME,
    REPO_ROOT,
    SECURITY_HEADERS,
    _free_port,
    _pin_mtimes,
    _start_gateway,
    _stop,
    _wait_until_up,
    servers,  # noqa: F401  (module fixture: one Python backend and one gateway)
)

pytestmark = pytest.mark.skipif(shutil.which("cargo") is None, reason="Rust toolchain not installed")

COMPARED_HEADERS = (
    "content-type", "content-length", "content-encoding", "transfer-encoding", "vary", "etag", "last-modified",
    "accept-ranges", "content-range", "location", "www-authenticate",
    "access-control-allow-origin", "access-control-allow-credentials", *SECURITY_HEADERS,
)
BOUNDARY = re.compile(rb"[0-9a-f]{26}")


def _port(base_url: str) -> int:
    return int(base_url.rsplit(":", 1)[1])


def _raw(port: int, method: str, path: str, headers=None):
    """One request with http.client, which sends the path exactly as written (no dot-segment removal)."""
    if _parity.is_python(port):
        return _parity.python_exchange(port, method, path, headers)
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        conn.request(method, path, headers=headers or {})
        res = conn.getresponse()
        body = res.read()
        return res.status, {k.lower(): v for k, v in res.getheaders()}, body
    finally:
        conn.close()


# login.html lost its inline scripts for the CSP after Python was recorded. Its recorded answers are moved
# onto the current file (size, ETag, bytes), so the Range and conditional handling stays compared with Python.
RECORDED_LOGIN_SIZE = 14822
RECORDED_LOGIN_ETAG = '"444aa92b667ba011ffeeb5e8c3dfd6f9"'
CONTENT_RANGE = re.compile(r"bytes (\d+)-(\d+)/(\d+)")


def _as_current_login_page(status: int, headers: dict, body: bytes):
    old_total = f"/{RECORDED_LOGIN_SIZE}"
    if headers.get("etag") != RECORDED_LOGIN_ETAG and not headers.get("content-range", "").endswith(old_total):
        return headers, body
    page = (REPO_ROOT / "frontend" / "login.html").read_bytes()
    size, headers = len(page), dict(headers)
    if "etag" in headers:
        headers["etag"] = '"%s"' % hashlib.md5(f"{float(PINNED_MTIME)!r}-{size}".encode()).hexdigest()
    if status == 200 and headers.get("content-length") == str(RECORDED_LOGIN_SIZE):
        headers["content-length"] = str(size)
        body = page if body else body
    elif status == 416:
        headers["content-range"] = f"bytes */{size}"
    elif status == 206 and "content-range" in headers:
        start, end, _ = (int(n) for n in CONTENT_RANGE.fullmatch(headers["content-range"]).groups())
        if end == RECORDED_LOGIN_SIZE - 1:  # a suffix range ("bytes=-5") keeps its length from the new end
            start, end = start + size - RECORDED_LOGIN_SIZE, size - 1
        headers["content-range"] = f"bytes {start}-{end}/{size}"
        body = page[start:end + 1] if body else body
    elif status == 206:  # multipart: each part gets the current file's bytes of its range and the new total
        part = re.compile(rb"(Content-Range: bytes (\d+)-(\d+))/" + str(RECORDED_LOGIN_SIZE).encode() + rb"\r\n\r\n(.*?)\r\n--", re.S)
        body = part.sub(lambda m: m.group(1) + b"/" + str(size).encode() + b"\r\n\r\n" + page[int(m.group(2)):int(m.group(3)) + 1] + b"\r\n--", body)
        headers["content-length"] = str(len(body))
    return headers, body


def _assert_same_static(py_port: int, gw_port: int, method: str, path: str, headers=None):
    py_status, py_headers, py_body = _raw(py_port, method, path, headers)
    py_headers, py_body = _as_current_login_page(py_status, py_headers, py_body)
    rs_status, rs_headers, rs_body = _raw(gw_port, method, path, headers)
    where = f"{method} {path} {headers or ''}"
    assert rs_status == py_status, (where, rs_body[:200], py_body[:200])
    compressed = py_headers.get("content-encoding") == "gzip"
    multipart = py_headers.get("content-type", "").startswith("multipart/byteranges")
    # session 20c: /api/setup/status also says whether Rust runs in a container (in_docker), so its
    # body and length differ from Python's by that one field and nothing else
    setup_status = path.split("?")[0] == "/api/setup/status" and rs_status == 200
    if setup_status:
        rs_json = json.loads(rs_body)
        # security test 2026-11-16 (I4): the public answer no longer counts the administrators
        # and the threat model of 2026-12-10 (T-015): nor the organisation's name, read before any login
        py_json = {k: v for k, v in json.loads(py_body).items() if k not in ("admin_count", "organization_name")}
        # session 4j: and whether the setup needs the installation code (only from another computer)
        assert isinstance(rs_json.pop("setup_code_required"), bool)
        assert isinstance(rs_json.pop("in_docker"), bool) and rs_json == py_json, where
        assert rs_headers.get("content-length") == str(len(rs_body)), where
    for name in COMPARED_HEADERS:
        py_value, rs_value = py_headers.get(name), rs_headers.get(name)
        if name == "content-length" and setup_status:
            continue
        if name == "content-length" and compressed:
            # zlib and Rust's deflate produce different bytes for the same text
            assert (py_value is None) == (rs_value is None), where
            continue
        if name.startswith("access-control-") and headers and "Origin" in headers:
            # security test 2026-11-17 (M5): an empty CORS_ORIGINS is the same origin only, never
            # Python's "*" (which echoed any page's origin with credentials)
            assert rs_value is None, (where, name)
            continue
        if name == "location" and py_value:
            py_value = py_value.replace(f":{py_port}", ":<port>")
            rs_value = (rs_value or "").replace(f":{gw_port}", ":<port>")
        if multipart and name == "content-type":
            py_value, rs_value = (BOUNDARY.sub(b"<b>", v.encode()).decode() if v else v for v in (py_value, rs_value))
        assert rs_value == py_value, (where, name)
    if compressed:
        py_body, rs_body = gzip.decompress(py_body), gzip.decompress(rs_body)
    if multipart:
        py_body, rs_body = BOUNDARY.sub(b"<b>", py_body), BOUNDARY.sub(b"<b>", rs_body)
    if not setup_status:
        assert rs_body == py_body, where
    return py_status, py_headers


# ---------------------------------------------------------------- static files: the real frontend/

def _edited(*case):
    return pytest.param(*case, marks=pytest.mark.skip(reason="edited during development"))


REAL_SITE_CASES = [
    _edited("GET", "/", None), ("GET", "/login.html", None), _edited("GET", "/index.html", None), ("HEAD", "/login.html", None),
    ("GET", "/login.html?x=1", None), ("GET", "/js", None), ("GET", "/js/", None), ("GET", "/js?x=1", None),
    ("GET", "/docs", None), ("GET", "/docs/", None), ("GET", "/docs/adr", None), ("GET", "/docs/adr/", None),
    ("GET", "/docs/adr/ADR-005-migrazione-rust-gateway.md", None),
    ("GET", "/nope", None), ("POST", "/login.html", None), ("PUT", "/nope", None), ("DELETE", "/", None),
    ("GET", "/js/../login.html", None), ("GET", "/js/%2e%2e/login.html", None), ("GET", "/%2e%2e/README.md", None),
    ("GET", "/..%5c..%5cREADME.md", None), ("GET", "/../../etc/passwd", None), ("GET", "//login.html", None),
    ("GET", "/./login.html", None), ("GET", "/%6Cogin.html", None), ("GET", "/login%2Ehtml", None),
    ("GET", "/a%00b", None), ("GET", "/" + "a" * 300, None), ("GET", "/login.html/", None),
    # session 4r replaced the favicon and the manifest's icon (no Omnia symbol): edited too
    _edited("GET", "/assets/favicon.png", {"Accept-Encoding": "gzip"}), _edited("GET", "/manifest.json", None),
    # Files edited during development are left out on purpose: their recorded bodies go stale. They stay
    # in the list as skipped cases so the parameter ids, which key the parity snapshots, do not shift.
    *(_edited(*case) for case in (
        ("GET", "/style.css", {"Accept-Encoding": "gzip"}), ("GET", "/style.css", None),
        ("GET", "/app.js", {"Accept-Encoding": "gzip, deflate"}), ("GET", "/app.js", {"Accept-Encoding": "GZIP"}))),
    ("GET", "/login.html", {"Range": "bytes=0-9"}), ("GET", "/login.html", {"Range": "bytes=0-9,20-29"}),
    ("GET", "/login.html", {"Range": "bytes=0-9,5-12"}), ("GET", "/login.html", {"Range": "bytes=-5"}),
    ("GET", "/login.html", {"Range": "bytes=99999999-"}), ("GET", "/login.html", {"Range": "items=0-1"}),
    ("GET", "/login.html", {"Range": "bytes=9-3"}), ("GET", "/login.html", {"Range": "bytes=x"}),
    ("GET", "/login.html", {"Range": "bytes=0-9", "If-Range": '"stale"'}), ("HEAD", "/login.html", {"Range": "bytes=0-9"}),
    ("GET", "/login.html", {"If-None-Match": '"nope"'}),
    ("GET", "/login.html", {"If-Modified-Since": "Mon, 01 Jan 2001 00:00:00 GMT"}),
    ("GET", "/openapi.json", None),
]


@pytest.mark.parametrize("method,path,headers", REAL_SITE_CASES)
def test_static_files_match_python(servers, method, path, headers):  # noqa: F811
    _assert_same_static(_port(servers["python"]), _port(servers["gateway"]), method, path, headers)


def test_static_conditional_requests_match_python(servers):  # noqa: F811
    py_port, gw_port = _port(servers["python"]), _port(servers["gateway"])
    _, headers = _assert_same_static(py_port, gw_port, "GET", "/login.html")
    etag, modified = headers["etag"], headers["last-modified"]
    for conditional in ({"If-None-Match": etag}, {"If-None-Match": f'"x", W/{etag}'}, {"If-Modified-Since": modified},
                        {"If-None-Match": '"x"', "If-Modified-Since": modified}, {"Range": "bytes=0-3", "If-Range": etag},
                        {"Range": "bytes=0-3", "If-Range": modified}):
        # "/" (index.html) is edited during development: its recorded body and validators go stale
        _assert_same_static(py_port, gw_port, "GET", "/login.html", conditional)


def test_static_files_get_the_security_headers_and_waf(servers):  # noqa: F811
    res = requests.get(servers["gateway"] + "/login.html", timeout=10)
    assert "server" not in res.headers, "served by Rust, not proxied to uvicorn"
    assert res.headers["x-frame-options"] == "DENY"
    # X-Forwarded-For is trusted from the proxy 127.0.0.1 (OMNIA_TRUSTED_PROXY, conftest.py): a LAN client (not on the safe-list) behind a local proxy
    lan_client = {"X-Forwarded-For": "198.51.100.61"}
    for path in ("/js/../login.html", "/login.html?q=%3Cscript%3E"):
        py = _raw(_port(servers["python"]), "GET", path, lan_client)
        rs = _raw(_port(servers["gateway"]), "GET", path, lan_client)
        assert rs[0] == py[0] == 403, path
        assert rs[2] == py[2]


def test_internal_docs_and_openapi_are_not_published(servers, static_site):  # noqa: F811
    """/docs/ (ADRs, plans, checklists) and /openapi.json need no session, so neither may be served."""
    for name, port in (("python", _port(servers["python"])), ("gateway", _port(servers["gateway"]))):
        for path in ("/docs/adr/", "/docs/adr/ADR-005-migrazione-rust-gateway.md", "/docs/", "/docs", "/openapi.json"):
            status, _, body = _raw(port, "GET", path)
            assert status == 404, (name, path, status)
            assert b"ADR-005" not in body, (name, path)
    # a docs/ folder next to web/ is not mounted either
    for name in ("python", "gateway"):
        assert _raw(static_site[name], "GET", "/docs/readme.md")[0] == 404, name


# ---------------------------------------------------------------- static files: a test site of our own

@pytest.fixture(scope="module")
def static_site(tmp_path_factory, servers):  # noqa: F811
    """Python and a gateway both serving a test web/ (and its sibling docs/), with CORS_ORIGINS empty."""
    root = tmp_path_factory.mktemp("static-site")
    web, docs = root / "web", root / "docs"
    (web / "sub").mkdir(parents=True)
    (web / "empty").mkdir()
    (web / "dir with space").mkdir()
    (web / "mime").mkdir()
    docs.mkdir()
    (web / "index.html").write_text("<h1>home</h1>")
    (web / "sub" / "index.html").write_text("<h1>sub</h1>")
    (web / "sub" / "page.html").write_text("<p>page</p>")
    (web / "dir with space" / "index.html").write_text("space")
    (root / "secret.txt").write_text("outside")
    (root / "outside").mkdir()
    (root / "outside" / "index.html").write_text("outside index")
    os.symlink(web / "sub" / "page.html", web / "link_in.html")
    os.symlink(root / "secret.txt", web / "link_out.txt")
    os.symlink(root / "outside", web / "linkdir")
    (web / "lockeddir").mkdir()
    (web / "lockeddir" / "file.txt").write_text("locked")
    (web / "lockeddir").chmod(0)  # stat() of anything inside fails with PermissionError: 401
    (web / "big.css").write_text("body { color: red; }\n" * 6000)
    (web / "big.bin").write_bytes(random.Random(28).randbytes(200 * 1024))  # the same bytes in every run: replays compare them
    (web / "exact64k.txt").write_bytes(b"a" * 65536)
    (web / "under64k.txt").write_bytes(b"a" * 65535)
    (web / "small.txt").write_bytes(b"s" * 999)
    (web / "thousand.txt").write_bytes(b"t" * 1000)
    (web / "zero.txt").write_bytes(b"")
    (docs / "404.html").write_text("<h1>docs 404</h1>")
    (docs / "readme.md").write_text("# docs")
    _pin_mtimes(root)
    # the file names the recording asked for (one per extension of the recording machine's mimetypes,
    # plus odd names): taken from the snapshot, so a machine with another mime.types asks the same
    names = [urllib.parse.unquote(path[len("/mime/"):]) for path in _parity.recorded_paths(
        "tests/test_rust_standalone.py::test_static_content_types_match_python_for_every_extension", "/mime/")]
    assert len(names) > 1000, "the snapshot holds the recorded file names"
    for name in names:
        (web / "mime" / name).write_text("x")

    env = {"WEB_DIR": str(web), "CORS_ORIGINS": ""}
    py_port, gw_port = _free_port(False), _free_port(False)
    _parity.register_python(py_port)
    gateway = _start_gateway(f"127.0.0.1:{gw_port}", None, **env)
    try:
        _wait_until_up(f"http://127.0.0.1:{gw_port}/api/status", gateway)
        yield {"python": py_port, "gateway": gw_port, "mime_names": names}
    finally:
        (web / "lockeddir").chmod(0o755)
        _stop(gateway)


TEST_SITE_CASES = [
    ("GET", "/", None), ("GET", "/sub", None), ("GET", "/sub?a=1&b=%20", None), ("GET", "/sub/", None),
    ("GET", "/sub/page.html", None), ("GET", "/empty", None), ("GET", "/empty/", None),
    ("GET", "/dir%20with%20space", None), ("GET", "/dir%20with%20space/", None),
    ("GET", "/link_in.html", None), ("GET", "/link_out.txt", None), ("GET", "/linkdir", None), ("GET", "/linkdir/", None),
    ("GET", "/lockeddir/file.txt", None), ("GET", "/../secret.txt", None), ("GET", "/sub/../../secret.txt", None),
    ("GET", "/big.css", {"Accept-Encoding": "gzip"}), ("GET", "/big.css", None), ("HEAD", "/big.css", {"Accept-Encoding": "gzip"}),
    ("GET", "/big.bin", {"Accept-Encoding": "gzip"}), ("GET", "/big.bin", {"Range": "bytes=1000-70000"}),
    ("GET", "/big.bin", {"Range": "bytes=0-0,100000-100009"}),
    ("GET", "/exact64k.txt", {"Accept-Encoding": "gzip"}), ("GET", "/under64k.txt", {"Accept-Encoding": "gzip"}),
    ("GET", "/exact64k.txt", None), ("GET", "/under64k.txt", None),
    ("GET", "/small.txt", {"Accept-Encoding": "gzip"}), ("GET", "/thousand.txt", {"Accept-Encoding": "gzip"}),
    ("GET", "/thousand.txt", None), ("GET", "/zero.txt", None), ("GET", "/zero.txt", {"Range": "bytes=0-1"}),
    ("GET", "/docs/readme.md", None), ("GET", "/docs/missing", None), ("GET", "/docs/missing", {"Range": "bytes=0-3"}),
    ("HEAD", "/docs/missing", None), ("GET", "/docs/", None), ("GET", "/docs", None), ("POST", "/docs/readme.md", None),
    ("GET", "/sub/page.html", {"Origin": "http://evil.example"}), ("GET", "/api/setup/status", {"Origin": "http://evil.example"}),
]


@pytest.mark.parametrize("method,path,headers", TEST_SITE_CASES)
def test_static_test_site_matches_python(static_site, method, path, headers):
    _assert_same_static(static_site["python"], static_site["gateway"], method, path, headers)


def test_redirect_without_a_usable_host_header(static_site):
    # Python falls back to its own listening address, Rust to a relative URL (ADR-005)
    status, headers, _ = _raw(static_site["gateway"], "GET", "/sub", {"Host": "bad host"})
    assert status == 307 and headers["location"] == "/sub/"


def test_static_content_types_match_python_for_every_extension(static_site):
    mimetypes.init()
    mismatches, other_machine = [], []
    for name in static_site["mime_names"]:
        path = "/mime/" + requests.utils.quote(name)
        py = _raw(static_site["python"], "GET", path)
        rs = _raw(static_site["gateway"], "GET", path)
        recorded, served = py[1].get("content-type"), rs[1].get("content-type")
        # both backends read the machine's mime.types files: where this machine's differ from the
        # recording machine's, Rust must give what Python's mimetypes says here
        here = mimetypes.guess_type(name)[0] or "application/octet-stream"  # Starlette's fallback
        if py[0] == 200 and (recorded or "").split(";")[0] != here:
            other_machine.append(name)
            if (rs[0], (served or "").split(";")[0]) != (200, here):
                mismatches.append((name, "here", here, rs[0], served))
        elif (rs[0], served) != (py[0], recorded):
            mismatches.append((name, py[0], recorded, rs[0], served))
    assert not mismatches
    assert len(other_machine) < len(static_site["mime_names"]) // 2, "most types agree with the recording"


# ---------------------------------------------------------------- GZip and CORS on the routes Rust serves

def test_rust_routes_are_compressed_like_python(servers):  # noqa: F811
    path = "/api/fleet/vertical-presets"
    for accept in ("gzip, deflate", "identity", "br"):
        direct = requests.get(servers["python"] + path, headers={"Accept-Encoding": accept}, timeout=30)
        rust = requests.get(servers["gateway"] + path, headers={"Accept-Encoding": accept}, timeout=30)
        assert len(direct.content) >= 1000
        for name in ("content-encoding", "vary"):
            assert rust.headers.get(name) == direct.headers.get(name), (accept, name)
        # the logistics preset's examples are RFC 5737 addresses in Rust (Python had private ones)
        examples = {"192.168.40.80": "198.51.100.80", "192.168.1.51": "192.0.2.51", "192.168.1.80": "192.0.2.80"}
        python_presets = direct.text
        for old, new in examples.items():
            python_presets = python_presets.replace(old, new)
        assert rust.json() == json.loads(python_presets)
    small_direct = requests.get(servers["python"] + "/api/setup/status", timeout=30)
    small_rust = requests.get(servers["gateway"] + "/api/setup/status", timeout=30)
    assert small_rust.headers.get("content-encoding") == small_direct.headers.get("content-encoding") is None
    assert small_rust.headers.get("vary") == small_direct.headers.get("vary")


def test_cors_headers_match_python(servers):  # noqa: F811
    # security test 2026-11-17 (M5): by default no other origin may read with credentials (Python
    # trusted localhost:8000/8080 and, with CORS_ORIGINS empty, any origin). Every cross-origin
    # answer says `Vary: Origin`, as Python did for the origins it echoed
    for origin in ("http://localhost:8000", "http://evil.example"):
        for path in ("/api/setup/status", "/api/fleet/vertical-presets", "/login.html"):
            direct = requests.get(servers["python"] + path, headers={"Origin": origin}, timeout=30)
            rust = requests.get(servers["gateway"] + path, headers={"Origin": origin}, timeout=30)
            assert direct.status_code == rust.status_code, (origin, path)
            assert (rust.headers.get("vary") or "").startswith("Origin"), (origin, path)
            assert rust.headers.get("content-encoding") == direct.headers.get("content-encoding"), (origin, path)
            for name in ("access-control-allow-origin", "access-control-allow-credentials"):
                assert rust.headers.get(name) is None, (origin, path, name)


# ---------------------------------------------------------------- database schema

def _python_init(db: Path):
    """The database file Python's init_db_performance left behind, as recorded."""
    _parity.python_file(db)


def _rust_init(db: Path):
    """Starts a gateway on `db` (no Python behind it) and stops it once it answers."""
    port = _free_port()
    gateway = _start_gateway(f"127.0.0.1:{port}", None, DB_PATH=str(db))
    try:
        _wait_until_up(f"http://127.0.0.1:{port}/api/status", gateway)
    finally:
        gateway.terminate()
        gateway.wait(timeout=10)


# The floor plan was removed in session 5 with its device positions: Rust drops the table and the view Python
# created, so the recorded Python databases are compared without them (and Rust's must not have them).
FLOOR_PLAN = ("Planimetria_Hardware_Markers", "floorplan_markers")


# Indexes Rust adds at startup that Python never had: the list indexes for paged queries (session 9,
# paging::ensure_indexes) and the user names unique without case (s20t B19, schema::ensure_unique_usernames_nocase).
RUST_ONLY_INDEXES = {"idx_all_risolto_time", "idx_asset_reparto_nome", "idx_users_username_nocase"}
# Tables of the login defence (session 19k) that Rust creates when it starts; Python had none.
RUST_STARTUP_TABLES = ("login_bans", "login_account_locks", "login_known_ips",
                       # technical cards (4e A), network device configurations (4e B), places and rooms
                       # (4p, with its view), the integrity check and the host firewall (0.3.0)
                       "asset_profiles", "netconfig_devices", "netconfig_versions", "structure_sites",
                       "structure_buildings", "structure_floors", "structure_zones", "structure_device_zones",
                       "structure_zone_sites", "integrity_baseline", "integrity_state",
                       "host_firewall_blocks", "host_firewall_proposals", "host_firewall_rules",
                       # Shield protections follow the firewall mode from the first start (0.3.0)
                       "shield_protections")
# Settings Rust writes once at start that Python never had: the places conversion (4p) and the
# release 0.3.0 migration good_neighbour_v1 (passive values on a fresh database)
RUST_STARTUP_SETTINGS = _parity.RUST_STARTUP_SETTINGS


# Session 20c: the column defaults that named a person or the old warehouse are '' in Rust's schema;
# both sides are compared with them neutralised (the rest of the SQL text stays Python's, byte for byte).
NEUTRAL_DEFAULTS = ("'Hannover'", "'Logistica'", "'Staplergang'", "'\U0001F69C'", "'Zebra ZPL'", "'Etichetta Barcode'")


# Rust-only columns added at startup, with their type: the threat message (schema::ensure_threat_msg_column),
# a department's warehouse, the reconnection of a forklift and a quarantine's expiry (0.3.0); Python never had them.
RUST_ONLY_COLUMNS = (("details_msg", "TEXT"), ("warehouse_id", "INTEGER"), ("Data_Riconnessione", "TIMESTAMP"),
                     ("Durata_Offline_Secondi", "INTEGER"), ("expires_at", "REAL"))
RUST_ONLY_COLUMN_NAMES = {name for name, _ in RUST_ONLY_COLUMNS}
# Rows written before those columns existed hold NULL in them, at the end: how many per table
RUST_ONLY_TRAILING_NULLS = {"departments": 1, "Quarantined_Devices": 1, "Log_Disconnessioni_Muletti": 2}


def _without_rust_only_values(line):
    for table, count in RUST_ONLY_TRAILING_NULLS.items():
        tail = ",NULL" * count + ");"
        if line.startswith(f'INSERT INTO "{table}" VALUES(') and line.endswith(tail):
            return line[:-len(tail)] + ");"
    return line


def _neutral(text):
    if text is None:
        return None
    for value in NEUTRAL_DEFAULTS:
        text = text.replace(f"DEFAULT {value}", "DEFAULT ''")
    for column, kind in RUST_ONLY_COLUMNS:
        text = text.replace(f", {column} {kind}", "")
    return text


def _schema(db: Path):
    with sqlite3.connect(db) as conn:
        rows = [(t, n, tbl, _neutral(sql)) for t, n, tbl, sql in
                conn.execute("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name").fetchall()]
    return [r for r in rows if r[1] not in FLOOR_PLAN and r[2] not in FLOOR_PLAN and r[1] not in RUST_ONLY_INDEXES
            and r[2] not in RUST_STARTUP_TABLES]


def _has_floor_plan(db: Path) -> bool:
    with sqlite3.connect(db) as conn:
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master")}
        if any(n in names for n in FLOOR_PLAN):
            return True
        if "sqlite_sequence" in names:
            return conn.execute("SELECT 1 FROM sqlite_sequence WHERE name = ?", (FLOOR_PLAN[0],)).fetchone() is not None
        return False


def _normalised(schema):
    return [(t, n, tbl, re.sub(r"\s+", " ", sql or "").strip()) for t, n, tbl, sql in schema]


def _columns(db: Path):
    with sqlite3.connect(db) as conn:
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
                  if r[0] not in FLOOR_PLAN and r[0] not in RUST_STARTUP_TABLES]
        return {t: [(*c[:4], "''" if c[4] in NEUTRAL_DEFAULTS else c[4], c[5]) for c in conn.execute(f"PRAGMA table_info('{t}')").fetchall()
                    if c[1] not in RUST_ONLY_COLUMN_NAMES]
                for t in tables}


def _seeds(db: Path):
    with sqlite3.connect(db) as conn:
        return (
            # Rust no longer seeds the session timeout Python had (sessions do not expire)
            [row for row in conn.execute("SELECT key, value FROM system_settings WHERE key NOT LIKE 'session_timeout_%' ORDER BY key")
             if row[0] not in RUST_STARTUP_SETTINGS],
            conn.execute("SELECT id, name FROM departments ORDER BY id").fetchall(),
            conn.execute("SELECT id, name, city, code, address, notes FROM warehouses ORDER BY id").fetchall(),
        )


def _dump(db: Path):
    with sqlite3.connect(db) as conn:
        return [_neutral(_without_rust_only_values(line)) for line in conn.iterdump() if not any(name in line for name in FLOOR_PLAN) and not any(name in line for name in RUST_ONLY_INDEXES)
                and not any(name in line for name in RUST_STARTUP_TABLES)
                and not any(f"VALUES('{key}'," in line for key in RUST_STARTUP_SETTINGS)]


ARGON2_HASH = re.compile(r"'\$argon2id\$[^']+'")


def _hashed_plain_passwords(dump, plain):
    """T-015: Rust hashes an account password stored in clear when it starts, which Python never did. The
    users rows must hold a hash now; it is put back to the clear text so the rest compares with Python."""
    users = [line for line in dump if line.startswith('INSERT INTO "users" VALUES(')]
    assert users and all(ARGON2_HASH.search(line) and f",'{plain}'," not in line for line in users), users
    return [ARGON2_HASH.sub(f"'{plain}'", line) for line in dump]


def test_rust_creates_the_same_schema_as_python(tmp_path):
    py_db, rs_db = tmp_path / "python.db", tmp_path / "rust.db"
    _python_init(py_db)
    _rust_init(rs_db)
    assert len([o for o in _schema(py_db) if o[0] == "table" and o[1] != "sqlite_sequence"]) == 26  # 27 without the floor plan
    assert not _has_floor_plan(rs_db)
    assert _normalised(_schema(rs_db)) == _normalised(_schema(py_db))
    # the SQL text is Python's, byte for byte
    assert _schema(rs_db) == _schema(py_db)
    assert _columns(rs_db) == _columns(py_db)
    # Rust no longer creates Python's example warehouse ("Hannover Zentrallager") nor, since session 20c,
    # its four warehouse departments: a new installation starts empty
    rs_settings, rs_departments, rs_warehouses = _seeds(rs_db)
    py_settings, py_departments, py_warehouses = _seeds(py_db)
    assert rs_settings == py_settings
    assert rs_departments == [] and len(py_departments) == 4
    assert rs_warehouses == [] and [w[1] for w in py_warehouses] == ["Hannover Zentrallager"]


def test_rust_schema_setup_is_idempotent_and_keeps_data(tmp_path):
    rs_db, py_db = tmp_path / "rust.db", tmp_path / "python.db"
    _rust_init(rs_db)
    before = _dump(rs_db)
    _rust_init(rs_db)
    assert _dump(rs_db) == before

    _python_init(py_db)
    with sqlite3.connect(py_db) as conn:
        conn.execute("DELETE FROM departments WHERE name = 'Uffici / Direzione'")
        conn.execute("UPDATE system_settings SET value = '4' WHERE key = 'session_timeout_hours'")
        conn.execute("INSERT INTO Asset_Hardware (Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Connesso_Da) "
                     "VALUES ('PC', 'PC', 'IT', 'AA:00:00:00:28:01', '10.28.0.1', '2026-01-01 08:00:00')")
        conn.execute("INSERT INTO users (username, password, role) VALUES ('schema-user', 'x', 'Worker')")
    before = _dump(py_db)
    _rust_init(py_db)
    assert _hashed_plain_passwords(_dump(py_db), "x") == before
    _python_init(py_db)
    assert _hashed_plain_passwords(_dump(py_db), "x") == before


OLD_SCHEMA = """
CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'Worker', scope TEXT DEFAULT 'Global', assigned_location TEXT DEFAULT 'Hannover',
    allowed_areas TEXT DEFAULT '["monitor-struttura"]', assigned_department TEXT DEFAULT 'Logistica');
CREATE TABLE Asset_Hardware (ID INTEGER PRIMARY KEY AUTOINCREMENT, Nome TEXT NOT NULL, Tipo_Dispositivo TEXT NOT NULL,
    Reparto TEXT NOT NULL, MAC_Address TEXT UNIQUE NOT NULL, IP_Address TEXT NOT NULL, Stato_Manutenzione TEXT DEFAULT 'Operativo',
    Stato_Connessione TEXT DEFAULT 'Connesso', Ultimo_MAC_AP TEXT, Ultimo_RSSI INTEGER DEFAULT -60,
    Fallimenti_Ping INTEGER DEFAULT 0, Ultimo_Ping TIMESTAMP, Note TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE Settori_Aziendali (ID INTEGER PRIMARY KEY AUTOINCREMENT, Nome TEXT NOT NULL UNIQUE, Codice TEXT,
    Tipo TEXT DEFAULT 'Staplergang', Descrizione TEXT, Icona TEXT DEFAULT 'x', created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE Planimetria_Hardware_Markers (ID INTEGER PRIMARY KEY AUTOINCREMENT, Nome TEXT NOT NULL, Tipo_Dispositivo TEXT NOT NULL,
    MAC_Address TEXT, IP_Address TEXT, Pos_X REAL NOT NULL, Pos_Y REAL NOT NULL, Zona_Riferimento TEXT, Stato TEXT DEFAULT 'Online',
    Note TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE departments (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL);
INSERT INTO departments (name) VALUES ('Magazzino');
INSERT INTO users (username, password) VALUES ('old-user', 'x');
INSERT INTO Asset_Hardware (Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Stato_Connessione)
    VALUES ('Old PC', 'PC', 'IT', 'AA:00:00:00:28:02', '10.28.0.2', 'Connesso');
INSERT INTO Asset_Hardware (Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Stato_Connessione)
    VALUES ('Old Printer', 'Stampante', 'IT', 'AA:00:00:00:28:03', '10.28.0.3', 'Disconnesso');
INSERT INTO Settori_Aziendali (Nome) VALUES ('Corsia 1');
INSERT INTO Planimetria_Hardware_Markers (Nome, Tipo_Dispositivo, Pos_X, Pos_Y) VALUES ('AP 1', 'AP', 1, 2);
"""
NOW_MINUS_3H = re.compile(r"'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}'")


def test_rust_migrates_an_old_database_like_python(tmp_path):
    py_db, rs_db = tmp_path / "old_python.db", tmp_path / "old_rust.db"
    for db in (py_db, rs_db):
        with sqlite3.connect(db) as conn:
            conn.executescript(OLD_SCHEMA)
    _python_init(py_db)
    _rust_init(rs_db)
    assert not _has_floor_plan(rs_db)
    assert _schema(rs_db) == _schema(py_db)
    assert _columns(rs_db) == _columns(py_db)
    # Connesso_Da of the connected device is "now - 3 hours", so the seconds may differ
    mask = lambda dump: [NOW_MINUS_3H.sub("'<t>'", line) for line in dump]  # noqa: E731
    # Rust no longer seeds the session timeout Python had (sessions do not expire)
    # and no longer creates Python's example warehouse
    python_dump = [line for line in _dump(py_db) if "'session_timeout_" not in line and "Hannover Zentrallager" not in line
                   and "VALUES('warehouses',1)" not in line]
    # session 20c: a column the migration adds to existing rows takes Rust's neutral default ('')
    # where Python wrote its warehouse printer protocol
    python_dump = [line.replace(",'Zebra ZPL',", ",'',") if line.startswith('INSERT INTO "Asset_Hardware"') else line
                   for line in python_dump]
    assert mask(_hashed_plain_passwords(_dump(rs_db), "x")) == mask(python_dump)
    with sqlite3.connect(rs_db) as conn:
        connected = conn.execute("SELECT Connesso_Da FROM Asset_Hardware WHERE Nome = 'Old PC'").fetchone()[0]
        assert connected is not None
        assert conn.execute("SELECT Connesso_Da FROM Asset_Hardware WHERE Nome = 'Old Printer'").fetchone()[0] is None


# ---------------------------------------------------------------- startup tasks (OMNIA_STARTUP_TASKS)

def _connects(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
            s.settimeout(2)
            return s.recv(1) == b""  # accepted, then closed by the decoy
    except OSError:
        return False


def test_canary_decoy_ports_stay_closed_on_a_fresh_database(servers, tmp_path):  # noqa: F811
    ports = [_free_port(), _free_port()]
    listen = _free_port()
    common = {"OMNIA_CANARY_PORTS": ",".join(map(str, ports)), "OMNIA_UFW_LOG": "/nonexistent/ufw.log"}
    # "python" and "both" named the removed Python backend: they now mean "rust"
    # release 0.3.0: the decoy ports are off until an admin sets decoy_ports_enabled, whatever this value says.
    # Each start gets its own new database: the suite's shared one already holds the test administrator,
    # so migration good_neighbour_v1 rightly treats it as an upgrade and keeps the decoys on there.
    for value, open_ports in (("rust", False), ("python", False), ("both", False), ("off", False)):
        gateway = _start_gateway(f"127.0.0.1:{listen}", None, OMNIA_STARTUP_TASKS=value,
                                 DB_PATH=str(tmp_path / f"fresh_{value}.db"), **common)
        try:
            _wait_until_up(f"http://127.0.0.1:{listen}/api/status", gateway)
            connected = [_connects(p) for p in ports]
            assert (all(connected) if open_ports else not any(connected)), value
        finally:
            gateway.terminate()
            gateway.wait(timeout=10)


def _ufw_line(src_ip: str, port: int) -> str:
    stamp = datetime.now().astimezone().isoformat()
    # one MAC per address: threats are matched to earlier ones by IP or MAC
    mac = f"02:00:00:00:28:{int(src_ip.rsplit('.', 1)[1]):02x}"
    return (f"{stamp} omnia kernel: [UFW BLOCK] IN=eth0 OUT= MAC=aa:bb:cc:dd:ee:ff:{mac}:08:00 "
            f"SRC={src_ip} DST=10.0.0.1 LEN=44 TOS=0x00 PREC=0x00 TTL=50 ID=1 PROTO=TCP SPT=40000 DPT={port} WINDOW=1024 SYN\n")


def _threats_for(ip: str):
    from tests._db import get_db_connection
    with get_db_connection() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT threat_type, source_ip, source_mac, hostname, vendor, severity, details, status "
            "FROM Network_Threats WHERE source_ip = ? ORDER BY id", (ip,)).fetchall()]


def _wait_for_threat(ip: str, timeout: float = 20.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        rows = _threats_for(ip)
        if rows:
            return rows
        time.sleep(0.2)
    return []


def test_ufw_log_monitor_matches_python(servers, tmp_path, monkeypatch):  # noqa: F811
    py_ip, rs_ip = "198.51.100.81", "198.51.100.82"
    py_log, rs_log = tmp_path / "python_ufw.log", tmp_path / "rust_ufw.log"
    noise = "Oct  1 00:00:00 omnia kernel: [UFW BLOCK] SRC=198.51.100.83 DST=10.0.0.1 PROTO=TCP SPT=1 DPT=22\n"
    for log in (py_log, rs_log):
        log.write_text(noise * 3)  # already there before the monitors start: never read
    listen = _free_port()
    gateway = _start_gateway(f"127.0.0.1:{listen}", None, OMNIA_STARTUP_TASKS="rust",
                             OMNIA_CANARY_PORTS="", OMNIA_UFW_LOG=str(rs_log), OMNIA_TESTING="1")
    try:
        _wait_until_up(f"http://127.0.0.1:{listen}/api/status", gateway)
        time.sleep(1.0)  # both tails are at the end of their file
        for log, ip in ((py_log, py_ip), (rs_log, rs_ip)):
            with open(log, "a") as f:
                f.write(_ufw_line(ip, 1900))  # LAN discovery noise
                f.write(_ufw_line(ip, 22).replace("PROTO=TCP", "PROTO=ICMP"))
                for _ in range(3):
                    f.write(_ufw_line(ip, 22))
        # Python's monitor runs in this process and writes the database itself: its rows are the recorded ones on replay
        py_rows = _parity.python_value()
        rs_rows = _wait_for_threat(rs_ip)
    finally:
        gateway.terminate()
        gateway.wait(timeout=10)
    assert py_rows and rs_rows
    assert _threats_for("198.51.100.83") == []

    def masked(rows, ip):
        when = re.compile(r"\d{2}\.\d{2}\.\d{4} \d{2}:\d{2}:\d{2}")
        mac = f"02:00:00:00:28:{int(ip.rsplit('.', 1)[1]):02x}".upper()
        return [{k: when.sub("<t>", str(v)).replace(ip, "<ip>").replace(mac, "<mac>") for k, v in row.items()} for row in rows]
    assert masked(rs_rows, rs_ip) == masked(py_rows, py_ip)
    assert rs_rows[0]["threat_type"] == "AGGRESSIVE_PORT_SCAN"


def test_log_rotation_matches_python(servers, tmp_path):  # noqa: F811
    big = b"line of log\n" * (5 * 1024 * 1024 // 12 + 10)
    roots = {}
    for side in ("python", "rust"):
        logs = tmp_path / side / "logs"
        logs.mkdir(parents=True)
        (logs / "api.log").write_bytes(big)
        (logs / "small.log").write_bytes(b"small")
        (logs / "api.log.1.gz").write_bytes(gzip.compress(b"older"))
        (logs / "api.log.3.gz").write_bytes(gzip.compress(b"oldest"))
        roots[side] = tmp_path / side

    def state(logs: Path):
        files = {}
        # the gateway may write logs of its own there; only the rotated ones are compared
        for f in sorted(p for p in logs.iterdir() if p.name.startswith(("api.log", "small.log"))):
            data = f.read_bytes()
            data = gzip.decompress(data) if f.suffix == ".gz" else data
            files[f.name] = (len(data), hashlib.sha256(data).hexdigest())  # a digest keeps the recorded state small
        return files

    python_state = _parity.python_value()  # the state Python's rotate_logs left in its folder
    listen = _free_port()
    gateway = _start_gateway(f"127.0.0.1:{listen}", None, OMNIA_STARTUP_TASKS="rust",
                             OMNIA_PROJECT_ROOT=str(roots["rust"]), OMNIA_CANARY_PORTS="", OMNIA_UFW_LOG="/nonexistent/ufw.log")
    try:
        _wait_until_up(f"http://127.0.0.1:{listen}/api/status", gateway)
    finally:
        gateway.terminate()
        gateway.wait(timeout=10)
    assert state(roots["rust"] / "logs") == python_state
    assert (roots["rust"] / "logs" / "api.log").stat().st_size == 0
