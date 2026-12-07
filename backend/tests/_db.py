# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""
The throwaway SQLite database of the test run, for the tests' own queries and set-up.

The server under test is the Rust binary, which owns the schema: `create_schema` has it build the
tables and seed rows by running its `reset-admin --list-users` command on the file. The password
hash is the format Rust's login verifies (`passwords.rs`): `pbkdf2_sha256$<salt>$<key>`.
"""
import hashlib
import os
import re
import secrets
import sqlite3
import subprocess
from contextlib import contextmanager
from pathlib import Path
from typing import Generator, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
RUST_DIR = REPO_ROOT / "backend"
# cargo's own CARGO_TARGET_DIR moves the build output (a shared target folder); the tests follow it
GATEWAY_BINARY = Path(os.environ.get("CARGO_TARGET_DIR") or RUST_DIR / "target") / "debug" / "omnia_backend_rust"
PBKDF2_ITERATIONS = 100_000


def get_db_path() -> str:
    """The database of this run (DB_PATH is set by conftest.py before any test starts)."""
    return os.environ["DB_PATH"]


def hash_password(password: str) -> str:
    if not password:
        return ""
    salt = secrets.token_hex(16)
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), PBKDF2_ITERATIONS).hex()
    return f"pbkdf2_sha256${salt}${key}"


def create_schema(db_path: str):
    """Every table, migration and seed row, made by the Rust binary (built by the caller)."""
    subprocess.run([str(GATEWAY_BINARY), "reset-admin", "--list-users", "--db-path", db_path],
                   check=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=120)


@contextmanager
def get_db_connection() -> Generator[sqlite3.Connection, None, None]:
    """A connection that commits on success and rolls back on an error."""
    conn = sqlite3.connect(get_db_path(), check_same_thread=False, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def get_default_gateway_info() -> Tuple[Optional[str], Optional[str]]:
    """The default gateway's IP and MAC address as this machine reports them (None when there is no default route,
    as the Rust side reports "not detected")."""
    gw_ip: Optional[str] = None
    try:
        res = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=2)
        found = re.search(r"default\s+via\s+(\d+\.\d+\.\d+\.\d+)", res.stdout)
        gw_ip = found.group(1) if found else None
    except Exception:
        pass
    if not gw_ip and os.path.exists("/proc/net/route"):
        try:
            with open("/proc/net/route") as f:
                for line in f.readlines()[1:]:
                    parts = line.strip().split()
                    if len(parts) >= 3 and parts[1] == "00000000":
                        gw_ip = ".".join(str(int(parts[2][i:i + 2], 16)) for i in (6, 4, 2, 0))
                        break
        except Exception:
            pass
    gw_mac: Optional[str] = None
    try:
        if os.path.exists("/proc/net/arp"):
            with open("/proc/net/arp") as f:
                for line in f.readlines()[1:]:
                    parts = line.split()
                    if gw_ip and len(parts) >= 4 and parts[0] == gw_ip and parts[3].upper() != "00:00:00:00:00:00":
                        gw_mac = parts[3].upper()
                        break
    except Exception:
        pass
    return gw_ip, gw_mac
