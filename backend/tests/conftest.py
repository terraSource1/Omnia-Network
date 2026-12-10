# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
import os
import shutil
import sqlite3
import subprocess
import tempfile
from pathlib import Path

import pytest

from tests import _db, _parity
from tests._credentials import TEST_ADMIN_USERNAME, TEST_ADMIN_PASSWORD

# Every test runs against a throwaway database, so the real data/omnia_database.db and its backups/
# folder are never touched. The Rust servers the tests start inherit DB_PATH.
_TEST_DATA_DIR = Path(tempfile.mkdtemp(prefix="omnia-tests-"))
os.environ["DB_PATH"] = str(_TEST_DATA_DIR / "omnia_test.db")
# No background calendar scheduler picks up the items tests create; the scheduler tests start their own.
os.environ.setdefault("OMNIA_CALENDAR_SCHEDULER", "off")
# OMNIA_LOCAL_CONSOLE=trusted is gone (ADR 0001, section 8): loopback needs a session like every client.
# The parity tests below that still call the binary without logging in are known to need a session.
# the tests play LAN clients behind a local proxy with X-Forwarded-For: believed only from a trusted proxy
os.environ.setdefault("OMNIA_TRUSTED_PROXY", "127.0.0.1")
os.environ.setdefault("OMNIA_DIGESTS", "off")
# No background pinger: tests run ping cycles on demand.
os.environ["NETWORK_MONITOR_ENABLED"] = "false"
# Nobody trains the anomaly detector; the feed test starts its own gateway.
os.environ.setdefault("OMNIA_ANOMALY_DETECTOR", "off")
# No log rotation of the repository's logs/, no canary decoy ports and no UFW log monitor in the
# test servers; the tests that need them start their own.
os.environ.setdefault("OMNIA_STARTUP_TASKS", "off")
# No metric history jobs (compaction, triggers, service checks) and no ping samples in the test servers.
os.environ.setdefault("OMNIA_METRICS", "off")
# No vulnerability list downloads (NVD, CISA KEV, OSV) in the test servers.
os.environ.setdefault("OMNIA_VULN", "off")
# No endpoint agents and no WinRM connections to Windows PCs in the test servers.
os.environ.setdefault("OMNIA_ENDPOINT_AGENTS", "off")
os.environ.setdefault("OMNIA_WINRM", "off")
# network device configuration backups (session 4e B): no SSH session from the test server
os.environ.setdefault("OMNIA_NETCONFIG", "off")
# No log collection, syslog receiver or Wazuh connector in the test servers (session 8).
os.environ.setdefault("OMNIA_LOGS", "off")
os.environ.setdefault("OMNIA_SYSLOG", "off")
os.environ.setdefault("OMNIA_WAZUH", "off")
# No deep file analysis in the malware scans: the recorded answers of the old backend predate it.
os.environ.setdefault("OMNIA_FILE_INSPECT", "off")
# No NIS2 deadline reminders in the test servers (session 8b).
os.environ.setdefault("OMNIA_NIS2_REMINDERS", "off")
# session 8b: supplier review reminders
os.environ.setdefault("OMNIA_SUPPLIER_REMINDERS", "off")
# scheduled backup restore test (session 8b)
os.environ.setdefault("OMNIA_RESTORE_TEST", "off")
# nightly automatic backup (session 19l)
os.environ.setdefault("OMNIA_AUTO_BACKUP", "off")
# session 12 B: Omnia Shield expiry job
os.environ.setdefault("OMNIA_SHIELD_EXPIRY", "off")
# session 12 D: Omnia Shield re-check job
os.environ.setdefault("OMNIA_SHIELD_VERIFY", "off")
# session 12 C: Omnia Shield exploitation-attempt watch
os.environ.setdefault("OMNIA_SHIELD_WATCH", "off")
# The fake printers listen on 127.0.0.x, which debug builds may reach only with this set.
os.environ["OMNIA_TEST_LOOPBACK_PRINTERS"] = "1"

BUILD_TIMEOUT = 1800
ADMIN_AREAS = ('["monitor-struttura", "scanner-lan", "infrastruttura-rete", "inventario-hardware", '
               '"registro-disconnessioni", "directory-scan", "manutenzione", "settings"]')


@pytest.fixture(scope="session", autouse=True)
def setup_test_db():
    """Create the throwaway database with its tables and the test administrator; remove it afterwards."""
    db_path = Path(_db.get_db_path())
    if _TEST_DATA_DIR not in db_path.parents:
        pytest.exit(f"Refusing to run tests against {db_path}: it is not the throwaway test database.", returncode=1)
    if shutil.which("cargo") is not None:  # without Rust the test modules skip themselves
        subprocess.run(["cargo", "build", "--quiet"], cwd=_db.RUST_DIR, check=True, timeout=BUILD_TIMEOUT)
        _db.create_schema(str(db_path))
        with sqlite3.connect(db_path) as conn:
            conn.execute("""
                INSERT OR IGNORE INTO users (username, password, role, scope, assigned_location, allowed_areas, assigned_department, tenant_id)
                VALUES (?, ?, 'Administrator', 'Global', 'Hannover', ?, 'IT Infrastructure', 'default');
            """, (TEST_ADMIN_USERNAME, _db.hash_password(TEST_ADMIN_PASSWORD), ADMIN_AREAS))
            conn.commit()
    yield
    shutil.rmtree(_TEST_DATA_DIR, ignore_errors=True)


# ---- parity reference (backend/tests/_parity.py): the Python backend's answers, recorded before it was removed

@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_protocol(item, nextitem):
    # the snapshots are keyed "tests/<file>::<test>", whether pytest runs from backend/ or from the repository root
    node = item.nodeid.removeprefix("backend/")
    item.stash_failed = False
    _parity.start_test(node)
    yield
    _parity.finish_test(node, passed=not item.stash_failed)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    if outcome.get_result().failed:
        item.stash_failed = True


@pytest.fixture(scope="session", autouse=True)
def parity_roots(tmp_path_factory):
    """Machine-specific paths in Python's answers are stored as tokens and put back on replay."""
    _parity.set_roots((_parity.REPO_ROOT, "@@REPO@@"), (_TEST_DATA_DIR, "@@TESTDATA@@"),
                      (tmp_path_factory.getbasetemp(), "@@PYTEST@@"), (Path.home(), "@@HOME@@"))


@pytest.fixture(autouse=True)
def parity_database(setup_test_db):
    """Every test starts from the same database (backend/tests/_parity.py: reset_database)."""
    _parity.reset_database()
    _parity.body_starts()
