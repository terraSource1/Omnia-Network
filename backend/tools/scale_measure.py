#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""
Test-only measurement run for docs/S9_SCALE.md: builds a throwaway root with a fresh database,
fills it with N fake devices (scale_fake_fleet.py), starts the release binary on a free
127.0.0.1 port and records

- startup time (process start -> first answer of /api/status),
- RSS idle (after the settle time, background jobs running: network monitor, metrics, anomaly
  detector, calendar scheduler),
- response time of the main list endpoints (median and worst of several calls) and their size,
- RSS after that "UI navigation" and the peak RSS seen during the whole run (sampled every 0.5 s),
- one LAN scan of a fake /24 (127.20.0.0/24, loopback only) through the same code path as the
  nightly/scheduled scan, matched against the N registered devices.

    python3 backend/tools/scale_measure.py --binary backend/target/release/omnia_backend_rust --devices 500 2000 5000

It never uses data/omnia_database.db nor port 8000; listeners that would open host ports (canary
decoys, syslog, SNMP traps, flows) and downloads are switched off, iptables is a no-op stub.
Only the standard library is used. The output is one JSON object per N plus a Markdown table.
"""
import argparse
import hashlib
import http.cookiejar
import json
import os
import secrets
import shutil
import socket
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scale_fake_fleet  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
ADMIN = "s9-scale-admin"
TWO_FACTOR_POLICY_KEY = "admin_2fa_required"
PBKDF2_ITERATIONS = 100_000
ADMIN_AREAS = json.dumps(["monitor-struttura", "scanner-lan", "infrastruttura-rete", "inventario-hardware",
                          "registro-disconnessioni", "directory-scan", "manutenzione", "settings"])
LAN = {"X-Forwarded-For": "192.168.50.84"}
CALLS_PER_ENDPOINT = 5
STARTUP_TIMEOUT = 300.0
REQUEST_TIMEOUT = 300.0
# The lists the UI opens; each one is called CALLS_PER_ENDPOINT times
ENDPOINTS = [
    "/api/status",
    "/api/it-assets/overview",
    "/api/it-assets/devices",
    "/api/it-assets/alarms",
    "/api/it-assets/reliability",
    "/api/it-assets/unregistered-devices",
    "/api/it-assets/scan-history",
    "/api/it-assets/scan-history/latest",
    "/api/fleet/muletti/disconnections",
    "/api/fleet/hardware-discovery-log",
    "/api/security/threats",
    "/api/security/score",
    "/api/automations/log",
    "/api/metrics/targets",
    "/api/metrics/series?target=ip:127.20.0.1&metric=ping.rtt_ms",
    "/api/logs/events",
    "/api/calendar/results",
    "/api/it-assets/export-csv",
]
OFF_SWITCHES = {
    "OMNIA_THREAT_FEEDS": "off", "OMNIA_ROGUE_WATCH": "off", "OMNIA_SYSLOG": "off", "OMNIA_SNMP_TRAPS": "off",
    "OMNIA_FLOWS": "off", "OMNIA_WAZUH": "off", "OMNIA_VULN": "off", "OMNIA_WINRM": "off", "OMNIA_CANARY_PORTS": "",
}


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), PBKDF2_ITERATIONS).hex()
    return f"pbkdf2_sha256${salt}${key}"


def free_port() -> int:
    while True:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        if port != 8000:
            return port


def rss_kb(pid: int) -> int:
    out = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
    return int(out) if out.isdigit() else 0


class RssSampler(threading.Thread):
    def __init__(self, pid: int):
        super().__init__(daemon=True)
        self.pid, self.peak, self.stop = pid, 0, threading.Event()

    def run(self):
        while not self.stop.is_set():
            self.peak = max(self.peak, rss_kb(self.pid))
            self.stop.wait(0.5)


def make_root(base: Path, binary: Path, devices: int, days: int) -> tuple:
    root = base / f"root_{devices}"
    (root / "data").mkdir(parents=True)
    (root / "logs").mkdir()
    # read-only inputs the binary looks up by path under the project root
    (root / "frontend").symlink_to(REPO_ROOT / "frontend")
    (root / "backend").symlink_to(REPO_ROOT / "backend")
    db = root / "data" / "omnia_scale.db"
    subprocess.run([str(binary), "reset-admin", "--list-users", "--db-path", str(db)], check=True, capture_output=True,
                   stdin=subprocess.DEVNULL, timeout=120, env={**os.environ, "OMNIA_PROJECT_ROOT": str(root)})
    password = secrets.token_urlsafe(16)
    with sqlite3.connect(db) as conn:
        conn.execute("INSERT INTO users (username, password, role, scope, assigned_location, allowed_areas, assigned_department, tenant_id) "
                     "VALUES (?, ?, 'Administrator', 'Global', '', ?, 'IT', 'default')", (ADMIN, hash_password(password), ADMIN_AREAS))
        # throwaway admin of a throwaway database: no 2FA enrolment step before the API answers
        conn.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES (?, 'false')", (TWO_FACTOR_POLICY_KEY,))
    counts = scale_fake_fleet.generate(db, devices, days, 9)
    iptables = root / "iptables"
    iptables.write_text("#!/bin/sh\nexit 0\n")
    iptables.chmod(0o755)
    ufw_log = root / "logs" / "ufw.log"
    ufw_log.write_text("")
    return root, db, password, counts, {"OMNIA_IPTABLES": str(iptables), "OMNIA_UFW_LOG": str(ufw_log)}


def opener():
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def call(op, url: str, body=None) -> tuple:
    data = json.dumps(body).encode() if body is not None else None
    headers = {**LAN, **({"Content-Type": "application/json"} if data else {})}
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
    started = time.perf_counter()
    try:
        with op.open(req, timeout=REQUEST_TIMEOUT) as res:
            payload = res.read()
            status = res.status
    except urllib.error.HTTPError as e:
        payload, status = e.read(), e.code
    return status, len(payload), (time.perf_counter() - started) * 1000, payload


def wait_up(base: str, process) -> float:
    started = time.perf_counter()
    while time.perf_counter() - started < STARTUP_TIMEOUT:
        if process.poll() is not None:
            raise RuntimeError(f"server exited: {process.stderr.read().decode(errors='replace')[-2000:]}")
        try:
            with urllib.request.urlopen(base + "/api/status", timeout=2) as res:
                if res.status == 200:
                    return time.perf_counter() - started
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("server did not answer in time")


def measure(binary: Path, base_dir: Path, devices: int, days: int, settle: float, lite: bool) -> dict:
    root, db, password, counts, extra_env = make_root(base_dir, binary, devices, days)
    port = free_port()
    env = {**os.environ, **OFF_SWITCHES, **extra_env, "OMNIA_PROJECT_ROOT": str(root), "DB_PATH": str(db),
           "OMNIA_GATEWAY_ADDR": f"127.0.0.1:{port}", "RUST_LOG": "warn"}
    if lite:
        env["OMNIA_PROFILE"] = "lite"
    base = f"http://127.0.0.1:{port}"
    process = subprocess.Popen([str(binary)], env=env, cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    sampler = RssSampler(process.pid)
    sampler.start()
    result = {"devices": devices, "days": days, "lite": lite, "db_mb": round(counts["db_bytes"] / 2**20, 1), "generated": counts}
    try:
        result["startup_s"] = round(wait_up(base, process), 2)
        time.sleep(settle)
        result["rss_idle_mb"] = round(rss_kb(process.pid) / 1024, 1)
        op = opener()
        status, _, _, payload = call(op, base + "/api/login", {"username": ADMIN, "password": password})
        if status != 200:
            raise RuntimeError(f"login failed: {status} {payload[:200]!r}")
        timings = {}
        for path in ENDPOINTS:
            runs = [call(op, base + path) for _ in range(CALLS_PER_ENDPOINT)]
            ms = [r[2] for r in runs]
            timings[path] = {"status": runs[-1][0], "kb": round(runs[-1][1] / 1024, 1),
                             "median_ms": round(statistics.median(ms), 1), "max_ms": round(max(ms), 1)}
        result["endpoints"] = timings
        result["rss_after_ui_mb"] = round(rss_kb(process.pid) / 1024, 1)
        status, size, ms, payload = call(op, base + "/api/it-assets/scan-network", {"subnet": "127.20.0.0/24", "mode": "standard"})
        scan = json.loads(payload) if status == 200 else {}
        result["scan"] = {"status": status, "seconds": round(ms / 1000, 1), "kb": round(size / 1024, 1),
                          "hosts": scan.get("total_discovered"), "registered": scan.get("registered_count")}
        result["rss_after_scan_mb"] = round(rss_kb(process.pid) / 1024, 1)
        time.sleep(settle)
        result["rss_end_mb"] = round(rss_kb(process.pid) / 1024, 1)
    finally:
        sampler.stop.set()
        sampler.join()
        result["rss_peak_mb"] = round(sampler.peak / 1024, 1)
        process.terminate()
        try:
            process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            process.kill()
    return result


def table(results: list) -> str:
    lines = ["| N | DB MB | start s | RSS idle MB | RSS after UI MB | RSS after scan MB | RSS peak MB | scan /24 s |",
             "|---|---|---|---|---|---|---|---|"]
    for r in results:
        lines.append(f"| {r['devices']}{' (lite)' if r['lite'] else ''} | {r['db_mb']} | {r.get('startup_s')} | {r.get('rss_idle_mb')} | "
                     f"{r.get('rss_after_ui_mb')} | {r.get('rss_after_scan_mb')} | {r.get('rss_peak_mb')} | {r.get('scan', {}).get('seconds')} |")
    lines += ["", "| endpoint | " + " | ".join(f"N={r['devices']}{' lite' if r['lite'] else ''} median / max ms (KB)" for r in results) + " |",
              "|---|" + "---|" * len(results)]
    for path in ENDPOINTS:
        cells = []
        for r in results:
            t = r.get("endpoints", {}).get(path)
            cells.append(f"{t['median_ms']} / {t['max_ms']} ({t['kb']})" + ("" if t["status"] == 200 else f" HTTP {t['status']}") if t else "-")
        lines.append(f"| `{path}` | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--binary", required=True, type=Path, help="release build of omnia_backend_rust")
    parser.add_argument("--devices", type=int, nargs="+", default=[500, 2000, 5000])
    parser.add_argument("--days", type=int, default=14)
    parser.add_argument("--settle", type=float, default=30.0, help="seconds to let background jobs run before reading RSS")
    parser.add_argument("--lite", action="store_true", help="run with OMNIA_PROFILE=lite")
    parser.add_argument("--keep", action="store_true", help="keep the throwaway roots")
    parser.add_argument("--json-out", type=Path, help="also write the raw results here")
    args = parser.parse_args(argv)
    binary = args.binary.resolve()
    base_dir = Path(tempfile.mkdtemp(prefix="omnia_s9_scale_"))
    results = []
    try:
        for n in args.devices:
            r = measure(binary, base_dir, n, args.days, args.settle, args.lite)
            print(json.dumps(r), flush=True)
            results.append(r)
    finally:
        if not args.keep:
            shutil.rmtree(base_dir, ignore_errors=True)
    if args.json_out:
        args.json_out.write_text(json.dumps(results, indent=1))
    print(table(results))
    return 0


if __name__ == "__main__":
    sys.exit(main())
