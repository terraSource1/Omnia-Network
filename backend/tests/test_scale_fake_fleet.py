# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""Session 9 (D): the test-only fake-device generator fills a throwaway database and refuses the live one."""
import shutil
import sqlite3
import sys
from pathlib import Path

import pytest

from tests._db import REPO_ROOT, create_schema

sys.path.insert(0, str(REPO_ROOT / "backend" / "tools"))
import scale_fake_fleet  # noqa: E402

pytestmark = pytest.mark.skipif(shutil.which("cargo") is None, reason="Rust toolchain not installed")


def _count(db: Path, sql: str) -> int:
    with sqlite3.connect(db) as conn:
        return conn.execute(sql).fetchone()[0]


def test_generator_fills_a_throwaway_database_in_proportion(tmp_path):
    db = tmp_path / "scale.db"
    create_schema(str(db))
    counts = scale_fake_fleet.generate(db, 300, 2, 9)
    assert counts["devices"] == 300
    assert _count(db, "SELECT COUNT(*) FROM Asset_Hardware WHERE IP_Address LIKE '127.20.%'") == 300
    assert _count(db, "SELECT COUNT(*) FROM Asset_Hardware WHERE IP_Address NOT LIKE '127.%'") == 0
    assert _count(db, "SELECT COUNT(*) FROM Allarmi_Rete") == 300 * scale_fake_fleet.ALARMS_PER_DEVICE
    # 300 devices = two /24 chunks, one scan per chunk per day
    assert _count(db, "SELECT COUNT(*) FROM lan_scan_history") == 2 * 2
    assert _count(db, "SELECT COUNT(*) FROM metric_samples_min") <= scale_fake_fleet.METRIC_CAPS["metric_samples_min"]
    assert _count(db, "SELECT value FROM system_settings WHERE key = 'scan_auto_enabled'") == "false"
    with pytest.raises(SystemExit):  # a second run on the same copy is refused
        scale_fake_fleet.generate(db, 10, 1, 9)


def test_generator_refuses_the_live_data_folder():
    with pytest.raises(SystemExit, match="live data folder"):
        scale_fake_fleet.check_target(REPO_ROOT / "data" / "omnia_database.db")
