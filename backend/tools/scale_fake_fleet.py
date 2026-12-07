#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""
Test-only generator: fills a THROWAWAY Omnia database with N fake devices and the history that
N real devices leave behind (alarms, connection log, disconnections, threats, LAN scan history,
calendar scan results, ping metrics, log events, Autopilot log), for the session 9 scale
measurements (docs/S9_SCALE.md). It is never shipped as a route and never run by the server.

Every fake device lives on the loopback network 127.20.0.0/16 (MAC 02:53:39:xx:xx:xx, locally
administered): the network monitor and a LAN scan of a fake /24 only ever talk to this machine,
nothing leaves it.

    python3 backend/tools/scale_fake_fleet.py --db /tmp/x/omnia.db --devices 2000

The database must already hold Omnia's schema (`omnia_backend_rust reset-admin --list-users
--db-path <file>` creates it). The live database (`data/omnia_database.db` of this repository)
is refused. Only the standard library is used.
"""
import argparse
import json
import random
import sqlite3
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
LIVE_DATA_DIR = (REPO_ROOT / "data").resolve()
MAX_DEVICES = 60_000
DEVICES_PER_SUBNET = 250
FAKE_NET = "127.20"
MAC_PREFIX = "02:53:39"
MARKER_KEY = "s9_fake_fleet"

# Proportions per device, from the live installation's ratios rounded up (two weeks of data)
ALARMS_PER_DEVICE = 3
CONNECTION_LOG_PER_DEVICE = 5
DISCONNECTIONS_PER_DEVICE = 2
LOG_EVENTS_PER_DEVICE = 10
THREAT_EVERY = 20          # one threat per 20 devices
AUTOMATION_EVERY = 10      # one Autopilot log row per 10 devices
ACCESS_POINT_EVERY = 50    # one access point per 50 devices
DECOMMISSIONED_EVERY = 33  # ~3 % of the inventory is decommissioned
# Caps the server applies itself (metrics_compaction.rs, log_collector/store.rs)
METRIC_CAPS = {"metric_samples_min": 600_000, "metric_samples_hour": 400_000, "metric_samples_day": 200_000}
LOG_EVENTS_CAP = 100_000
METRIC_STEP = {"metric_samples_min": 300, "metric_samples_hour": 3600, "metric_samples_day": 86_400}
METRIC_SPAN = {"metric_samples_min": 86_400, "metric_samples_hour": 30 * 86_400, "metric_samples_day": 365 * 86_400}

# Rust-only tables the server creates on first use, copied from schema.rs (METRICS_TABLES),
# log_collector/store.rs and automation_log.rs; IF NOT EXISTS, so an existing table wins.
FIRST_USE_TABLES = """
CREATE TABLE IF NOT EXISTS metric_samples_min (target TEXT NOT NULL, metric TEXT NOT NULL, bucket INTEGER NOT NULL,
    source TEXT NOT NULL, device_id INTEGER, sum REAL NOT NULL, min REAL NOT NULL, max REAL NOT NULL, count INTEGER NOT NULL,
    PRIMARY KEY (target, metric, bucket)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_metric_samples_min_bucket ON metric_samples_min (bucket);
CREATE TABLE IF NOT EXISTS metric_samples_hour (target TEXT NOT NULL, metric TEXT NOT NULL, bucket INTEGER NOT NULL,
    source TEXT NOT NULL, device_id INTEGER, sum REAL NOT NULL, min REAL NOT NULL, max REAL NOT NULL, count INTEGER NOT NULL,
    PRIMARY KEY (target, metric, bucket)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_metric_samples_hour_bucket ON metric_samples_hour (bucket);
CREATE TABLE IF NOT EXISTS metric_samples_day (target TEXT NOT NULL, metric TEXT NOT NULL, bucket INTEGER NOT NULL,
    source TEXT NOT NULL, device_id INTEGER, sum REAL NOT NULL, min REAL NOT NULL, max REAL NOT NULL, count INTEGER NOT NULL,
    PRIMARY KEY (target, metric, bucket)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_metric_samples_day_bucket ON metric_samples_day (bucket);
CREATE TABLE IF NOT EXISTS log_events (id INTEGER PRIMARY KEY AUTOINCREMENT, received_at REAL NOT NULL, event_ts REAL,
    origin TEXT NOT NULL, agent_id INTEGER, host TEXT NOT NULL DEFAULT '', facility INTEGER, severity INTEGER NOT NULL,
    app TEXT NOT NULL DEFAULT '', event_id INTEGER, rule_id TEXT, src_ip TEXT, user_name TEXT, message TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_log_events_received ON log_events (received_at);
CREATE INDEX IF NOT EXISTS idx_log_events_rule ON log_events (rule_id);
CREATE TABLE IF NOT EXISTS automation_log (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL,
    activity TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL DEFAULT '', level TEXT NOT NULL, status TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '', actor TEXT NOT NULL, details_json TEXT NOT NULL DEFAULT '{}', undo_json TEXT,
    decided_at TEXT, decided_by TEXT, undone_at TEXT, undone_by TEXT);
CREATE INDEX IF NOT EXISTS idx_automation_log_created_at ON automation_log (created_at);
CREATE INDEX IF NOT EXISTS idx_automation_log_status_activity ON automation_log (status, activity);
"""

DEPARTMENTS = ["Produzione", "Logistica", "Magazzino", "Uffici", "Qualita", "Manutenzione", "Spedizioni", "IT"]
DEVICE_TYPES = [  # (type, weight)
    ("PC Fisso", 30), ("Terminale Rugged", 25), ("Stampante Zebra", 10), ("Muletto", 10),
    ("Telecamera IP", 8), ("Switch", 5), ("Access Point", 4), ("Smartphone", 8),
]
ALARM_TYPES = ["Connection Loss", "High Latency", "IP Conflict", "Service Down"]
THREAT_TYPES = ["AGGRESSIVE_PORT_SCAN", "ROGUE_DEVICE", "ARP_SPOOFING", "UNKNOWN_DEVICE"]


def device_ip(i: int) -> str:
    return f"{FAKE_NET}.{i // DEVICES_PER_SUBNET}.{i % DEVICES_PER_SUBNET + 1}"


def device_mac(i: int) -> str:
    return f"{MAC_PREFIX}:{(i >> 16) & 0xFF:02X}:{(i >> 8) & 0xFF:02X}:{i & 0xFF:02X}"


def check_target(db: Path) -> None:
    resolved = db.resolve()
    if LIVE_DATA_DIR == resolved.parent or LIVE_DATA_DIR in resolved.parents:
        sys.exit(f"Refusing to write fake devices into {resolved}: it is the live data folder.")
    if not resolved.is_file():
        sys.exit(f"{resolved} does not exist: create the schema first (omnia_backend_rust reset-admin --list-users --db-path ...).")


def fmt(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts).isoformat()


def weighted_types(rng: random.Random, n: int) -> list:
    names, weights = zip(*DEVICE_TYPES)
    return rng.choices(names, weights=weights, k=n)


def insert_devices(conn, rng, n, now):
    aps = [(f"AP-FAKE-{k:04d}", f"Fake AP {k}", rng.choice(DEPARTMENTS), "Online", "s9 fake") for k in range(max(1, n // ACCESS_POINT_EVERY))]
    conn.executemany("INSERT OR IGNORE INTO Access_Points (MAC_AP, Nome_Fisico, Zona, Stato, Note) VALUES (?,?,?,?,?)", aps)
    types = weighted_types(rng, n)
    rows = []
    for i in range(n):
        kind = types[i]
        state = "Dismesso" if i % DECOMMISSIONED_EVERY == DECOMMISSIONED_EVERY - 1 else "Operativo"
        created = now - rng.uniform(1, 365) * 86_400
        rows.append((f"{kind.split()[0].upper()}-{i:05d}", kind, rng.choice(DEPARTMENTS), device_mac(i), device_ip(i), state,
                     "Connesso", rng.choice(aps)[0], rng.randint(-85, -40), iso(now - rng.uniform(0, 60)), fmt(created),
                     iso(now - rng.uniform(60, 86_400)), rng.randint(0, 20), round(rng.uniform(0.2, 30), 1)))
    conn.executemany(
        "INSERT INTO Asset_Hardware (Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Stato_Manutenzione, Stato_Connessione, "
        "Ultimo_MAC_AP, Ultimo_RSSI, Ultimo_Ping, created_at, Connesso_Da, Conteggio_Disconnessioni, Latenza_ms) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
    return [(r[0], r[1], r[2], r[3], r[4], r[7]) for r in rows], aps


def insert_history(conn, rng, devices, days, now):
    span = days * 86_400
    alarms, conn_log, discs = [], [], []
    for name, _kind, dept, mac, ip, ap in devices:
        for _ in range(ALARMS_PER_DEVICE):
            alarm = rng.choice(ALARM_TYPES)
            alarms.append((mac, name, dept, alarm, rng.choice(["Warning", "Critical"]), f"DEVICE ALERT: {name} {alarm}",
                           f"Device '{name}' ({dept}): {alarm}.", fmt(now - rng.uniform(0, span)), int(rng.random() < 0.8)))
        for _ in range(CONNECTION_LOG_PER_DEVICE):
            conn_log.append((mac, ap, rng.randint(-95, -40), fmt(now - rng.uniform(0, span)), rng.choice(["Connesso", "Disconnesso"])))
        for _ in range(DISCONNECTIONS_PER_DEVICE):
            end = now - rng.uniform(0, span)
            online = rng.randint(60, 86_400)
            discs.append((mac, name, dept, ip, ap, ap, iso(end - online), iso(end), online, f"{online // 60}m {online % 60}s", 1,
                          "ICMP Ping Timeout"))
    conn.executemany("INSERT INTO Allarmi_Rete (MAC_Address, Asset_Nome, Reparto, Tipo_Allarme, Severita, Messaggio, Dettagli, Timestamp, Risolto) "
                     "VALUES (?,?,?,?,?,?,?,?,?)", alarms)
    conn.executemany("INSERT INTO Log_Rete_Terminali (MAC_Address, MAC_AP, Potenza_Segnale, Timestamp, Stato) VALUES (?,?,?,?,?)", conn_log)
    conn.executemany("INSERT INTO Log_Disconnessioni_Muletti (MAC_Address, Nome_Mezzo, Reparto_Corsia, IP_Address, MAC_AP, Nome_AP, "
                     "Data_Inizio_Online, Data_Disconnessione, Durata_Online_Secondi, Durata_Online_Formattata, Numero_Disconnessioni_Totali, "
                     "Causa_Rilevata) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", discs)
    threats = []
    for k in range(max(1, len(devices) // THREAT_EVERY)):
        name, _kind, _dept, mac, ip, _ap = rng.choice(devices)
        at = fmt(now - rng.uniform(0, span))
        threats.append((rng.choice(THREAT_TYPES), ip, mac, name, "Fake vendor", "HIGH", f"s9 fake threat {k}",
                        rng.choice(["active", "dismissed", "resolved"]), at, at))
    conn.executemany("INSERT INTO Network_Threats (threat_type, source_ip, source_mac, hostname, vendor, severity, details, status, "
                     "created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)", threats)
    return len(alarms) + len(conn_log) + len(discs) + len(threats)


def scan_entry(name, kind, dept, mac, ip, device_id) -> dict:
    # the shape network_scanner.rs writes into devices_json
    return {"ip_address": ip, "mac_address": mac, "ip": ip, "mac": mac, "hostname": name.lower(), "vendor": "Fake vendor",
            "is_registered": True, "is_host_server": False, "is_default_gateway": False, "is_system_protected": False,
            "is_manual_exception": False, "is_exception": False, "exception_reason": None, "registered_id": device_id,
            "registered_name": name, "registered_dept": dept, "registered_type": kind, "suggested_type": kind,
            "suggested_name": name, "is_local_host": False,
            "open_services": {"raw_printer_port_9100": False, "web_management_port_80": False}, "status": "Online"}


def insert_scans(conn, devices, days, now):
    """One scan per /24 per day (the daily scheduled scan), plus the calendar's result rows."""
    first_id = conn.execute("SELECT COALESCE(MIN(ID), 1) FROM Asset_Hardware WHERE MAC_Address LIKE ?", (MAC_PREFIX + "%",)).fetchone()[0]
    subnets = {}
    for offset, dev in enumerate(devices):
        subnets.setdefault(dev[4].rsplit(".", 1)[0], []).append(scan_entry(dev[0], dev[1], dev[2], dev[3], dev[4], first_id + offset))
    rows, results = 0, []
    for prefix, entries in subnets.items():
        payload = json.dumps(entries)
        batch = [(fmt(now - day * 86_400), "scheduled", "Omnia Auto-Scheduler", f"{prefix}.0/24", "standard", len(entries), 0,
                  len(entries), 0, 6.0, payload) for day in range(days)]
        conn.executemany("INSERT INTO lan_scan_history (timestamp, trigger_type, triggered_by, subnet, scan_mode, total_hosts, new_hosts, "
                         "registered_hosts, protected_hosts, duration_seconds, devices_json) VALUES (?,?,?,?,?,?,?,?,?,?,?)", batch)
        rows += len(batch)
        results.append((fmt(now - 86_400), f"s9 fake scan {prefix}", "globale", prefix, len(entries), f"s9 fake: {len(entries)} devices", payload))
    conn.executemany("INSERT INTO scheduled_scan_results (execution_timestamp, scan_title, scan_type, target, total_devices, summary, devices_json) "
                     "VALUES (?,?,?,?,?,?,?)", results)
    return rows + len(results)


def insert_metrics(conn, rng, n_targets, now):
    """Ping metrics as metrics_jobs writes them, at most the cap the compaction job keeps per table."""
    total = 0
    for table, cap in METRIC_CAPS.items():
        step, span = METRIC_STEP[table], METRIC_SPAN[table]
        per_target = max(1, min(span // step, cap // (2 * n_targets)))
        end = int(now) // step * step
        batch = []
        for i in range(n_targets):
            target = f"ip:{device_ip(i)}"
            for b in range(per_target):
                bucket = end - b * step
                rtt = round(rng.uniform(0.2, 20), 1)
                batch.append((target, "ping.rtt_ms", bucket, "ping", i + 1, rtt, rtt, rtt, 1))
                batch.append((target, "ping.up", bucket, "ping", i + 1, 1.0, 1.0, 1.0, 1))
            if len(batch) > 50_000:
                conn.executemany(f"INSERT OR IGNORE INTO {table} (target, metric, bucket, source, device_id, sum, min, max, count) "
                                 "VALUES (?,?,?,?,?,?,?,?,?)", batch)
                total += len(batch)
                batch = []
        conn.executemany(f"INSERT OR IGNORE INTO {table} (target, metric, bucket, source, device_id, sum, min, max, count) "
                         "VALUES (?,?,?,?,?,?,?,?,?)", batch)
        total += len(batch)
    return total


def insert_logs_and_automation(conn, rng, devices, days, now):
    span = days * 86_400
    count = min(LOG_EVENTS_CAP, LOG_EVENTS_PER_DEVICE * len(devices))
    events = []
    for _ in range(count):
        name, _kind, _dept, _mac, ip, _ap = rng.choice(devices)
        at = now - rng.uniform(0, span)
        events.append((at, at, "syslog", name.lower(), rng.randint(2, 6), "sshd", rng.choice([None, "linux.ssh.failed"]), ip,
                       "root", f"s9 fake event from {name}"))
    conn.executemany("INSERT INTO log_events (received_at, event_ts, origin, host, severity, app, rule_id, src_ip, user_name, message) "
                     "VALUES (?,?,?,?,?,?,?,?,?,?)", events)
    autos = [(iso(now - rng.uniform(0, span)), "nightly_scan", "run_nightly_scan", device_ip(k), "suggest", "done", "scheduled", "omnia")
             for k in range(max(1, len(devices) // AUTOMATION_EVERY))]
    conn.executemany("INSERT INTO automation_log (created_at, activity, action, target, level, status, reason, actor) VALUES (?,?,?,?,?,?,?,?)", autos)
    return len(events) + len(autos)


def generate(db: Path, n: int, days: int, seed: int) -> dict:
    check_target(db)
    rng, now, started = random.Random(seed), time.time(), time.time()
    conn = sqlite3.connect(db)
    try:
        if conn.execute("SELECT COUNT(*) FROM Asset_Hardware WHERE MAC_Address LIKE ?", (MAC_PREFIX + "%",)).fetchone()[0]:
            sys.exit(f"{db} already holds fake devices: use a fresh copy.")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = OFF")
        conn.executescript(FIRST_USE_TABLES)
        # no background LAN scan of the real network while measuring
        conn.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('scan_auto_enabled', 'false')")
        conn.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES (?, ?)", (MARKER_KEY, json.dumps({"devices": n, "days": days, "seed": seed})))
        devices, _aps = insert_devices(conn, rng, n, now)
        counts = {"devices": n}
        counts["history_rows"] = insert_history(conn, rng, devices, days, now)
        counts["scan_rows"] = insert_scans(conn, devices, days, now)
        counts["metric_rows"] = insert_metrics(conn, rng, n, now)
        counts["log_and_automation_rows"] = insert_logs_and_automation(conn, rng, devices, days, now)
        conn.commit()
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        conn.close()
    counts["seconds"] = round(time.time() - started, 1)
    counts["db_bytes"] = db.stat().st_size
    return counts


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--db", required=True, type=Path, help="throwaway database that already holds Omnia's schema")
    parser.add_argument("--devices", required=True, type=int, help=f"fake devices (1-{MAX_DEVICES})")
    parser.add_argument("--days", type=int, default=14, help="days of history (default 14)")
    parser.add_argument("--seed", type=int, default=9, help="random seed (default 9)")
    args = parser.parse_args(argv)
    if not 1 <= args.devices <= MAX_DEVICES or not 1 <= args.days <= 365:
        parser.error(f"--devices must be 1-{MAX_DEVICES} and --days 1-365")
    print(json.dumps(generate(args.db, args.devices, args.days, args.seed)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
