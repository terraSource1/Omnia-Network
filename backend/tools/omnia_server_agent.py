#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""
Omnia-Network - Universal Remote Server Agent
Deployable standalone client for remote server telemetry & health supervision.
Compatible with Linux, macOS, and Windows. Requires Python 3.6+ and psutil.
"""

import os
import sys
import time
import json
import socket
import argparse
import platform
import urllib.request
import urllib.error

try:
    import psutil
except ImportError:
    # never installed from here: installing software on the server is the operator's choice
    psutil = None

PSUTIL_MISSING = (
    "[Omnia Agent] psutil is missing, the agent stops. Install it, then start the agent again:\n"
    "  Debian/Ubuntu: sudo apt install python3-psutil\n"
    "  RHEL/Rocky/Alma/Fedora: sudo dnf install python3-psutil\n"
    "  Alpine: sudo apk add py3-psutil\n"
    "  other systems: python3 -m pip install --user psutil"
)


# (process-name keywords, label) of the services looked for in the process list, like the
# Omnia server does for itself (server_monitor_routes.rs)
SERVICE_KEYWORDS = (
    ("Web Server (Nginx / Apache / Caddy)", ("nginx", "apache2", "httpd", "caddy")),
    ("Database (MySQL / MariaDB / PostgreSQL)", ("mysqld", "mariadb", "postgres")),
    ("SSH Remote Daemon (sshd)", ("sshd",)),
)

# the previous network counters, for the transfer rate between two pushes
_previous_net = {}


def network_rate(net_io, now_ts, previous=_previous_net):
    """MB/s sent + received since the previous call; None on the first call or after a counter reset."""
    total = net_io.bytes_sent + net_io.bytes_recv
    before, before_ts = previous.get("total"), previous.get("ts")
    previous.update(total=total, ts=now_ts)
    if before is None or now_ts <= before_ts or total < before:
        return None
    return round((total - before) / (1024 * 1024) / (now_ts - before_ts), 2)


# ---------- Session 20b-srv: partitions, load, disk and network throughput ----------
# Only what psutil reads cheaply, no new dependency. Rates come from two counter samples (the
# previous push), never invented; `metrics` repeats the values with the metric names of the server
# history (backend/src/server_history.rs).

MAX_PARTITIONS = 64
MAX_INTERFACES = 32
MIN_RATE_SECS = 1.0
# pseudo and memory file systems, snaps and container layers (as the Omnia agent leaves out)
SKIP_FS = {"tmpfs", "devtmpfs", "devfs", "overlay", "squashfs", "proc", "sysfs", "ramfs", "efivarfs", "autofs", "nsfs",
           "cgroup", "cgroup2", "debugfs", "tracefs", "fuse.portal"}
SKIP_MOUNT_PREFIXES = ("/snap/", "/run/", "/proc", "/sys/", "/var/lib/docker/")
# loopback, container and VM bridges: their traffic is counted again on the real interface
SKIP_IF_PREFIXES = ("veth", "docker", "br-", "virbr", "cni", "flannel", "cali", "lxcbr", "loopback")
# the previous disk and interface counters, for the rates between two pushes
_previous_counters = {}


def _gb(n):
    return round(n / (1024 ** 3), 1)


def partition_rows(partitions, usage):
    """Every real partition once: mount, file system, size, used and used % (unreadable ones left out)."""
    rows = []
    for part in partitions:
        fs = str(part.fstype or "").lower()
        mount = str(part.mountpoint or "")[:200]
        if not mount or fs in SKIP_FS or mount.startswith(SKIP_MOUNT_PREFIXES) or any(r["mount"] == mount for r in rows):
            continue
        try:
            u = usage(mount)
        except Exception:
            continue
        if not u.total:
            continue
        rows.append({"mount": mount, "fs": str(part.fstype or "")[:200], "total_gb": _gb(u.total), "used_gb": _gb(u.used),
                     "percent": round(float(u.percent), 1)})
        if len(rows) >= MAX_PARTITIONS:
            break
    return rows


def counter_rates(key, totals, now_ts, previous=_previous_counters):
    """Per-second rates of cumulative counters since the previous call under `key`; None on the
    first call, when the calls are too close, or after a counter reset."""
    before = previous.get(key)
    previous[key] = (now_ts, dict(totals))
    if before is None:
        return None
    before_ts, before_totals = before
    secs = now_ts - before_ts
    if secs < MIN_RATE_SECS or any(totals[k] < before_totals.get(k, float("inf")) for k in totals):
        return None
    return {k: round((totals[k] - before_totals[k]) / secs, 1) for k in totals}


def interface_rates(pernic, now_ts, previous=_previous_counters):
    """Received/sent bytes per second, total and per interface (loopback and bridges left out)."""
    rows = []
    for name in sorted(pernic):
        lowered = name.lower()
        if lowered == "lo" or lowered.startswith(SKIP_IF_PREFIXES):
            continue
        io = pernic[name]
        rate = counter_rates("if:" + name, {"rx_bps": io.bytes_recv, "tx_bps": io.bytes_sent}, now_ts, previous)
        if rate is not None:
            rows.append({"name": name[:200], **rate})
    if not rows:
        return None
    return {"rx_bps": round(sum(r["rx_bps"] for r in rows), 1), "tx_bps": round(sum(r["tx_bps"] for r in rows), 1),
            "interfaces": rows[:MAX_INTERFACES]}


def load_average():
    """1, 5 and 15 minute load (Unix only: psutil emulates it on Windows with a thread, not wanted)."""
    getloadavg = getattr(os, "getloadavg", None)
    if getloadavg is None:
        return None
    try:
        return [round(float(x), 2) for x in getloadavg()]
    except OSError:
        return None


def history_metrics(cpu, mem, partitions, load, net, disk_io, uptime):
    """The values of this push under the server history's metric names, only the measured ones."""
    m = {}
    if cpu is not None:
        m["cpu.percent"] = cpu
    if mem is not None:
        m["mem.percent"] = mem
    if partitions:
        m["disk.percent"] = max(p["percent"] for p in partitions)
        for p in partitions[:16]:
            m[f"disk.{p['mount']}.percent"] = p["percent"]
    if load:
        m["load.1"], m["load.5"], m["load.15"] = load
    if net:
        m["net.rx_bps"], m["net.tx_bps"] = net["rx_bps"], net["tx_bps"]
    if disk_io:
        m["disk.read_bps"], m["disk.write_bps"] = disk_io["read_bps"], disk_io["write_bps"]
    if uptime is not None:
        m["uptime.seconds"] = uptime
    return m


def _disk_io(now_ts):
    try:
        io = psutil.disk_io_counters(perdisk=False)
    except Exception:
        return None
    if io is None:
        return None
    return counter_rates("disk", {"read_bps": io.read_bytes, "write_bps": io.write_bytes}, now_ts)


def _interfaces(now_ts):
    try:
        return interface_rates(psutil.net_io_counters(pernic=True), now_ts)
    except Exception:
        return None


def _partitions():
    try:
        return partition_rows(psutil.disk_partitions(all=False), psutil.disk_usage)
    except Exception:
        return []


def service_rows(processes, total_mem_mb):
    """The services of SERVICE_KEYWORDS found in the process list (name match, as for the Omnia server)."""
    rows = []
    for label, keywords in SERVICE_KEYWORDS:
        matching = [p for p in processes if any(k in str(p.get("name", "")).lower() for k in keywords)]
        running = bool(matching)
        rows.append({
            "service": label,
            "running": running,
            "status": "active (running)" if running else "inactive (stopped)",
            "pids": [p["pid"] for p in matching[:5]],
            "pid_count": len(matching),
            "cpu_percent": round(sum(p.get("cpu_percent") or 0.0 for p in matching), 1),
            "memory_mb": round(sum(p.get("memory_percent") or 0.0 for p in matching) * total_mem_mb / 100.0, 1),
        })
    return rows


def os_label():
    """System and kernel, with the distribution when /etc/os-release names it ("Linux 6.8.0 (ubuntu 24.04)")."""
    label = f"{platform.system()} {platform.release()}".strip() or sys.platform
    release = read_os_release()
    distro = " ".join(v for v in (release["id"], release["version_id"]) if v)
    return f"{label} ({distro})" if distro else label


def collect_telemetry(server_id: str, server_name: str, site_name: str) -> dict:
    now_ts = time.time()
    
    # 1. CPU
    cpu_overall = psutil.cpu_percent(interval=None)
    cpu_cores = psutil.cpu_percent(interval=None, percpu=True)
    cpu_times = psutil.cpu_times_percent(interval=None)
    kernel_cpu = getattr(cpu_times, 'system', 0.0)
    cpu_freq = psutil.cpu_freq()
    
    # CPU Temp
    cpu_temp = None
    try:
        temps = psutil.sensors_temperatures()
        if temps:
            for key in ("coretemp", "thinkpad", "k10temp", "cpu_thermal", "acpitz"):
                if key in temps and temps[key]:
                    for t in temps[key]:
                        if t.current and t.current > 0:
                            cpu_temp = round(t.current, 1)
                            break
    except Exception:
        pass

    # 2. Memory
    vmem = psutil.virtual_memory()
    total_mem_mb = round(vmem.total / (1024 * 1024), 1)
    used_mem_mb = round(vmem.used / (1024 * 1024), 1)
    free_mem_mb = round(vmem.available / (1024 * 1024), 1)
    cached_mem_mb = round(getattr(vmem, 'cached', 0) / (1024 * 1024), 1)
    buffers_mem_mb = round(getattr(vmem, 'buffers', 0) / (1024 * 1024), 1)
    swap = psutil.swap_memory()

    # 3. Disk
    disk_usage = psutil.disk_usage('/')
    disk_total_gb = round(disk_usage.total / (1024 ** 3), 1)
    disk_used_gb = round(disk_usage.used / (1024 ** 3), 1)
    disk_free_gb = round(disk_usage.free / (1024 ** 3), 1)
    disk_pct = disk_usage.percent

    # 4. Network
    net_io = psutil.net_io_counters()
    net_rate = network_rate(net_io, now_ts)
    # session 20b-srv: every partition, load, disk and per-interface throughput
    partitions = _partitions()
    load = load_average()
    disk_io = _disk_io(now_ts)
    interfaces = _interfaces(now_ts)
    
    # 5. Processes
    total_processes = len(psutil.pids())
    total_threads = 0
    total_handles = 0
    proc_list = []
    # unrounded (pid, name, cpu %, memory %) for the services: a small daemon rounds to 0.0 %
    raw_procs = []
    try:
        for p in psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_percent', 'num_threads', 'num_fds', 'status', 'username']):
            try:
                threads = p.info.get('num_threads') or 0
                fds = p.info.get('num_fds') or 0
                total_threads += threads
                total_handles += fds
                raw_procs.append({"pid": p.info['pid'], "name": p.info.get('name') or '',
                                  "cpu_percent": p.info.get('cpu_percent') or 0.0, "memory_percent": p.info.get('memory_percent') or 0.0})
                proc_list.append({
                    "pid": p.info['pid'],
                    "name": p.info.get('name') or 'unknown',
                    "cpu_percent": round(p.info.get('cpu_percent') or 0.0, 1),
                    "memory_percent": round(p.info.get('memory_percent') or 0.0, 1),
                    "threads": threads,
                    "handles": fds,
                    "status": p.info.get('status') or '',
                    "user": p.info.get('username') or ''
                })
            except Exception:
                continue
        proc_list.sort(key=lambda x: (x['cpu_percent'], x['memory_percent']), reverse=True)
    except Exception:
        pass

    # 6. Uptime
    boot_time = psutil.boot_time()
    uptime_sec = int(now_ts - boot_time)
    days, rem = divmod(uptime_sec, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, seconds = divmod(rem, 60)
    uptime_str = f"{days}d {hours}h {minutes}m {seconds}s"

    def stat(value):
        # Omnia keeps min, max and average between pushes
        return {"current": value}

    # Assemble payload. Disk throughput, IOPS, SMART, the database, the TLS certificate and the
    # backups of this server are not read: they are left out, never invented.
    stats = {
        "cpu_usage": stat(cpu_overall),
        "kernel_cpu": stat(kernel_cpu),
        "memory_usage": stat(vmem.percent),
        "free_memory": stat(free_mem_mb),
        "used_memory": stat(used_mem_mb),
        "memory_cache": stat(cached_mem_mb),
        "total_processes": stat(total_processes),
        "total_threads": stat(total_threads),
        "total_handles": stat(total_handles),
    }
    if net_rate is not None:
        stats["network_transfer"] = stat(net_rate)
    return {
        "server_id": server_id,
        "server_name": server_name,
        "site_name": site_name,
        "timestamp": time.time(),
        "ip": socket.gethostbyname(socket.gethostname()) if hasattr(socket, 'gethostbyname') else 'Remote IP',
        "server_info": {
            "hostname": socket.gethostname(),
            "os": os_label(),
            "python_version": sys.version.split()[0],
            "uptime_seconds": uptime_sec,
            "uptime_formatted": uptime_str,
            "cpu_count": psutil.cpu_count(logical=True),
            "cpu_physical_count": psutil.cpu_count(logical=False) or psutil.cpu_count(logical=True),
            "cpu_frequency_mhz": round(cpu_freq.current, 1) if cpu_freq else 0.0,
            "cpu_temperature_c": cpu_temp
        },
        "stats": stats,
        "hardware": {
            "cpu_overall_pct": cpu_overall,
            "cpu_kernel_pct": kernel_cpu,
            "cpu_cores_pct": cpu_cores,
            "memory": {
                "total_mb": total_mem_mb,
                "used_mb": used_mem_mb,
                "free_mb": free_mem_mb,
                "cached_mb": cached_mem_mb,
                "buffers_mb": buffers_mem_mb,
                "percent": vmem.percent,
                "swap_percent": swap.percent
            },
            "disk": {
                "total_gb": disk_total_gb,
                "used_gb": disk_used_gb,
                "free_gb": disk_free_gb,
                "percent": disk_pct,
                "transfer_mb_s": None,
                "iops_rate": None,
                "smart_status": None,
                "read_bps": disk_io["read_bps"] if disk_io else None,
                "write_bps": disk_io["write_bps"] if disk_io else None
            },
            "partitions": partitions,
            "load_avg": load,
            "network": {
                "transfer_mb_s": net_rate,
                "total_sent_mb": round(net_io.bytes_sent / (1024 * 1024), 1),
                "total_recv_mb": round(net_io.bytes_recv / (1024 * 1024), 1),
                "packet_drop_in": net_io.dropin,
                "packet_drop_out": net_io.dropout,
                "packet_err_in": net_io.errin,
                "packet_err_out": net_io.errout,
                "rx_bps": interfaces["rx_bps"] if interfaces else None,
                "tx_bps": interfaces["tx_bps"] if interfaces else None,
                "interfaces": interfaces["interfaces"] if interfaces else []
            }
        },
        "metrics": history_metrics(cpu_overall, vmem.percent, partitions, load, interfaces, disk_io, uptime_sec),
        "processes": {
            "total_count": total_processes,
            "total_threads": total_threads,
            "total_handles": total_handles,
            "top_consumers": proc_list[:12]
        },
        "services": {
            "list": service_rows(raw_procs, total_mem_mb)
        }
    }


# ---------- Session 8: failed logins and file integrity (opt-in) ----------
# Both need an endpoint agent token (--endpoint-token or OMNIA_ENDPOINT_TOKEN), sent as
# X-Omnia-Agent-Token. Only failed-login lines are sent, never whole logs; for files only path,
# SHA-256, size and mtime are sent, never the content. Secret files (/etc/shadow...) are never
# read: only their size and mtime are sent.

AUTH_APPS = ("sshd", "sshd-session", "sudo", "su")
AUTH_MARKERS = ("Failed password", "Invalid user", "authentication failure", "incorrect password attempt")
AUTH_BATCH = 200
AUTH_LOG_FILES = ("/var/log/auth.log", "/var/log/secure")
METADATA_ONLY = {"/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-", "/etc/security/opasswd"}
METADATA_ONLY_FOLDERS = ("/root/.ssh/",)


def is_metadata_only(path, extra=()):
    """Secret files are never read: the listed ones, root's SSH folder, SSH host private keys."""
    path = os.path.normpath(path)
    name = os.path.basename(path)
    return (path in METADATA_ONLY or path in extra
            or any(path.startswith(folder) for folder in METADATA_ONLY_FOLDERS)
            or (os.path.dirname(path) == "/etc/ssh" and name.startswith("ssh_host_") and name.endswith("_key")))
FIM_MAX_HASH_BYTES = 64 * 1024 * 1024
FIM_DEFAULT_MAX_ENTRIES = 2000


def _post_json(url, token, payload, timeout=10):
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-Omnia-Agent-Token": token},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as response:
        return response.status


def _get_json(url, token, timeout=10):
    req = urllib.request.Request(url, headers={"X-Omnia-Agent-Token": token}, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as response:
        return json.loads(response.read(1024 * 1024).decode("utf-8"))


def is_auth_failure(app, message):
    return app in AUTH_APPS and any(marker in message for marker in AUTH_MARKERS)


def parse_auth_line(line):
    """(app, message) of an auth.log line, classic ("Nov  5 10:01:02 host app[pid]: msg") or
    ISO ("2026-11-05T10:01:02+01:00 host app[pid]: msg"); None for anything else."""
    words = line.rstrip("\n").split()
    head = 2 if line[:1].isdigit() else 4
    if len(words) <= head or not words[head].endswith(":"):
        return None
    app = words[head][:-1].split("[", 1)[0]
    return app, " ".join(words[head + 1:])[:1024]


class AuthLogReader:
    """New failed-login lines since the last call: journalctl when present, else auth.log."""

    def __init__(self):
        import shutil
        self.since = time.time()
        self.journal = shutil.which("journalctl") is not None
        self.offsets = {}
        # start at the end of the files: older lines were never asked for
        for path in AUTH_LOG_FILES:
            try:
                self.offsets[path] = os.path.getsize(path)
            except OSError:
                pass

    def _from_journal(self):
        import subprocess
        cmd = ["journalctl", "--no-pager", "-o", "json", "--since=@%d" % int(self.since)]
        for app in AUTH_APPS:
            cmd += ["-t", app]
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout
        events, newest = [], self.since
        for line in out.splitlines():
            try:
                entry = json.loads(line)
                ts = int(entry.get("__REALTIME_TIMESTAMP", "0")) / 1e6
            except (ValueError, TypeError):
                continue
            message = entry.get("MESSAGE")
            app = entry.get("SYSLOG_IDENTIFIER", "")
            if ts <= self.since or not isinstance(message, str):
                continue
            newest = max(newest, ts)
            if is_auth_failure(app, message):
                events.append({"source": app, "time": ts, "message": message[:1024]})
        self.since = newest
        return events

    def _from_files(self):
        events = []
        for path in AUTH_LOG_FILES:
            try:
                size = os.path.getsize(path)
            except OSError:
                continue
            start = self.offsets.get(path, 0)
            if size < start:
                start = 0  # the file was rotated
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                handle.seek(start)
                chunk = handle.read(4 * 1024 * 1024)
                self.offsets[path] = handle.tell()
            for line in chunk.splitlines():
                parsed = parse_auth_line(line)
                if parsed and is_auth_failure(*parsed):
                    events.append({"source": parsed[0], "time": time.time(), "message": parsed[1]})
        return events

    def read(self):
        try:
            events = self._from_journal() if self.journal else self._from_files()
        except Exception as e:  # never stop the telemetry loop
            print(f"\n[Omnia Agent] auth log not read: {str(e)[:80]}")
            return []
        return events[-AUTH_BATCH * 5:]


def send_auth_events(base_url, token, events):
    for i in range(0, len(events), AUTH_BATCH):
        _post_json(f"{base_url}/api/endpoint/logs", token, {"events": events[i:i + AUTH_BATCH]})


def _fim_entry(path, metadata_only):
    import hashlib
    import stat as stat_mod
    st = os.lstat(path)
    if not stat_mod.S_ISREG(st.st_mode):
        return None
    entry = {"path": path, "size": st.st_size, "mtime": st.st_mtime}
    if metadata_only or is_metadata_only(path) or st.st_size > FIM_MAX_HASH_BYTES:
        return entry
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            for block in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(block)
        entry["sha256"] = digest.hexdigest()
    except OSError:
        pass  # unreadable without root: size and mtime only
    return entry


def fim_snapshot(paths, metadata_only, max_entries):
    """path/size/mtime/sha256 of the watched files and of the files below watched folders."""
    import glob
    entries = []
    secret = {os.path.normpath(p) for p in metadata_only}
    for watched in paths:
        if not watched.startswith("/"):
            continue  # Windows paths and @services are for the Windows agent
        for target in (glob.glob(watched) if "*" in watched else [watched]):
            candidates = []
            if os.path.isdir(target) and not os.path.islink(target):
                for root, _dirs, files in os.walk(target, followlinks=False):
                    candidates.extend(os.path.join(root, name) for name in sorted(files))
                    if len(candidates) > max_entries:
                        break
            else:
                candidates.append(target.rstrip("/"))
            for path in candidates:
                if len(entries) >= max_entries:
                    return entries
                path = os.path.normpath(path)  # one spelling before the secret check
                try:
                    entry = _fim_entry(path, is_metadata_only(path, secret))
                except OSError:
                    continue
                if entry:
                    entries.append(entry)
    return entries


def endpoint_token(args, base_url):
    """The endpoint token from --endpoint-token-file, OMNIA_ENDPOINT_TOKEN or --endpoint-token
    (in that order), with a warning when it is exposed: on the command line, or sent unencrypted."""
    import ipaddress
    from urllib.parse import urlparse
    token = ""
    if args.endpoint_token_file:
        try:
            with open(args.endpoint_token_file, "r", encoding="utf-8") as handle:
                token = handle.read().strip()
        except OSError as exc:
            print(f"[Omnia Agent] endpoint token file not read: {exc}")
    token = token or os.environ.get("OMNIA_ENDPOINT_TOKEN", "").strip()
    if not token and args.endpoint_token:
        print("[Omnia Agent] WARNING: --endpoint-token on the command line is visible to every local user (ps); "
              "use OMNIA_ENDPOINT_TOKEN or --endpoint-token-file.")
        token = args.endpoint_token.strip()
    if token:
        url = urlparse(base_url)
        host = (url.hostname or "").strip("[]")
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback = host == "localhost"
        if url.scheme == "http" and not loopback:
            print(f"[Omnia Agent] WARNING: the endpoint token is sent unencrypted over http:// to {host}; use https://.")
    return token


def send_fim(base_url, token):
    """One complete report; returns the seconds until the next one."""
    view = _get_json(f"{base_url}/api/endpoint/fim-paths", token)
    max_entries = int(view.get("max_entries") or FIM_DEFAULT_MAX_ENTRIES)
    entries = fim_snapshot(view.get("paths") or [], view.get("metadata_only") or [], max_entries)
    payload = {"entries": entries, "complete": len(entries) < max_entries}
    _post_json(f"{base_url}/api/endpoint/fim", token, payload, timeout=30)
    return int(view.get("report_minutes") or 15) * 60


# ---- Installed software report (opt-in: --report-software) ----------------------------------
# Lists the installed packages (dpkg, rpm or apk, whichever exists) and the OS id/version from
# /etc/os-release, and sends them to POST /api/endpoint/software with the endpoint agent token
# (header x-omnia-agent-token). Omnia matches them locally against the vulnerability lists.
# The token is never printed. Commands run without a shell, with a timeout and a capped output.

SOFTWARE_MAX_PACKAGES = 5000
SOFTWARE_CMD_TIMEOUT = 60
SOFTWARE_HTTP_TIMEOUT = 30
SOFTWARE_DEFAULT_INTERVAL = 86400
SOFTWARE_MIN_INTERVAL = 3600
SOFTWARE_MAX_OUTPUT = 16 * 1024 * 1024
_SOFTWARE_FIELD_CAPS = {"name": 200, "version": 100, "publisher": 200}

# (tool, argv, parser name): the first tool found on PATH is used
SOFTWARE_LISTERS = (
    ("dpkg-query", ["dpkg-query", "-W", "-f=${Package}\\t${Version}\\t${Maintainer}\\n"], "dpkg"),
    ("rpm", ["rpm", "-qa", "--qf", "%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{VENDOR}\\n"], "rpm"),
    ("apk", ["apk", "info", "-v"], "apk"),
)


def _software_entry(name, version, publisher=""):
    """One package, trimmed and length-capped; None without a name or a version."""
    entry = {"name": name.strip(), "version": version.strip(), "publisher": publisher.strip()}
    if entry["publisher"] == "(none)":
        entry["publisher"] = ""
    if not entry["name"] or not entry["version"]:
        return None
    return {key: value[:_SOFTWARE_FIELD_CAPS[key]] for key, value in entry.items()}


def parse_tab_listing(text):
    """`name<TAB>version<TAB>publisher` lines (the dpkg-query and rpm formats above)."""
    packages = []
    for line in text.splitlines():
        fields = line.split("\t")
        if len(fields) < 2:
            continue
        entry = _software_entry(fields[0], fields[1], fields[2] if len(fields) > 2 else "")
        if entry:
            packages.append(entry)
    return packages


def parse_apk_listing(text):
    """`apk info -v` lines: `name-version-rN` (the name itself may contain dashes)."""
    packages = []
    for line in text.splitlines():
        parts = line.strip().rsplit("-", 2)
        if len(parts) != 3 or not parts[2].startswith("r"):
            continue
        entry = _software_entry(parts[0], parts[1] + "-" + parts[2])
        if entry:
            packages.append(entry)
    return packages


_SOFTWARE_PARSERS = {"dpkg": parse_tab_listing, "rpm": parse_tab_listing, "apk": parse_apk_listing}


def run_listing(argv, timeout=SOFTWARE_CMD_TIMEOUT):
    """stdout of a package-list command (no shell, capped), or None when it fails or times out."""
    import subprocess
    try:
        done = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    return done.stdout[:SOFTWARE_MAX_OUTPUT].decode("utf-8", errors="replace")


def collect_software(which=None, runner=run_listing):
    """Installed packages of the first package manager found, deduplicated, at most SOFTWARE_MAX_PACKAGES."""
    import shutil
    which = which or shutil.which
    for tool, argv, parser in SOFTWARE_LISTERS:
        if not which(tool):
            continue
        text = runner(argv)
        if text is None:
            continue
        seen, packages = set(), []
        for entry in _SOFTWARE_PARSERS[parser](text):
            key = (entry["name"], entry["version"])
            if key in seen:
                continue
            seen.add(key)
            packages.append(entry)
            if len(packages) >= SOFTWARE_MAX_PACKAGES:
                break
        return packages
    return []


def read_os_release(path="/etc/os-release"):
    """{"id", "version_id"} from os-release ("" when missing)."""
    values = {"id": "", "version_id": ""}
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            lines = handle.read(64 * 1024).splitlines()
    except OSError:
        return values
    for line in lines:
        key, sep, value = line.partition("=")
        key = key.strip().lower()
        if sep and key in values:
            values[key] = value.strip().strip("\"'")[:64]
    return values


def software_payload(which=None, runner=run_listing, os_release="/etc/os-release"):
    """The body of POST /api/endpoint/software: {"software": [...], "os": {"id", "version_id"}}."""
    return {"software": collect_software(which, runner), "os": read_os_release(os_release)}


def send_software(omnia_url, token, payload, timeout=SOFTWARE_HTTP_TIMEOUT):
    """POSTs the report; returns the HTTP status (the token goes only in the header)."""
    req = urllib.request.Request(
        f"{omnia_url.rstrip('/')}/api/endpoint/software",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "x-omnia-agent-token": token},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as response:
        return response.status


def start_software_reporter(args):
    """With --report-software: a daemon thread that reports at start and every --software-interval seconds."""
    if not args.report_software:
        return None
    if not args.agent_token:
        print("[Omnia Agent] --report-software needs an agent token (--agent-token or OMNIA_AGENT_TOKEN): software report disabled.")
        return None
    import threading
    interval = max(SOFTWARE_MIN_INTERVAL, args.software_interval)

    def loop():
        while True:
            try:
                payload = software_payload()
                status = send_software(args.omnia_url, args.agent_token, payload)
                print(f"\n[Omnia Agent] Software report sent: {len(payload['software'])} packages (HTTP {status}).")
            except urllib.error.HTTPError as e:
                print(f"\n[Omnia Agent] Software report refused: HTTP {e.code}.")
            except Exception as e:
                print(f"\n[Omnia Agent] Software report failed: {type(e).__name__}")
            time.sleep(interval)

    thread = threading.Thread(target=loop, name="omnia-software-report", daemon=True)
    thread.start()
    return thread


# ---- Listening ports and connections (opt-in: --report-network) ----------------------------
# psutil.net_connections() reads the system's own socket tables (no packet is sent, no name is
# looked up). Listening TCP ports, unconnected UDP sockets and established TCP connections go to
# POST /api/endpoint/network with the endpoint agent token, with the process name and PID when
# this account can see them (another user's process without root: left empty, never guessed).
# Security updates are not sent from here (the Omnia agent and the SSH inventory send them).

NETWORK_MAX_PORTS = 500
NETWORK_MAX_CONNECTIONS = 2000
NETWORK_FIELD_MAX = 200
NETWORK_INTERVAL = 3600
NETWORK_HTTP_TIMEOUT = 30


def _process_name(pid):
    """The name of process `pid`, or None when it is gone or not visible to this account."""
    try:
        return psutil.Process(pid).name()[:NETWORK_FIELD_MAX] or None
    except Exception:
        return None


def _endpoint(address):
    """(ip, port) of a psutil address, or None for an empty one."""
    if not address:
        return None
    ip, port = address[0], address[1]
    return str(ip)[:64], int(port)


def network_payload(connections, process_name=_process_name, os_release="/etc/os-release", now=None):
    """The body of POST /api/endpoint/network from psutil.net_connections(kind="inet") entries."""
    names = {}
    ports, conns = {}, []
    ports_truncated = conns_truncated = False
    for c in connections:
        tcp = c.type == socket.SOCK_STREAM
        v6 = c.family == socket.AF_INET6
        proto = ("tcp" if tcp else "udp") + ("6" if v6 else "")
        local, remote = _endpoint(c.laddr), _endpoint(c.raddr)
        if local is None:
            continue
        pid = c.pid if isinstance(c.pid, int) and c.pid > 0 else None
        if pid is not None and pid not in names:
            names[pid] = process_name(pid)
        process = names.get(pid)
        listening = (tcp and c.status == "LISTEN") or (not tcp and remote is None)
        if listening:
            key = (proto, local[0], local[1], pid)
            if key in ports:
                continue
            if len(ports) >= NETWORK_MAX_PORTS:
                ports_truncated = True
                continue
            ports[key] = {"proto": proto, "addr": local[0], "port": local[1], "process": process, "pid": pid}
        elif tcp and c.status == "ESTABLISHED" and remote is not None:
            if len(conns) >= NETWORK_MAX_CONNECTIONS:
                conns_truncated = True
                continue
            conns.append({"proto": proto, "local_addr": local[0], "local_port": local[1], "remote_addr": remote[0],
                          "remote_port": remote[1], "state": "ESTABLISHED", "process": process, "pid": pid})
    payload = {
        "ports": sorted(ports.values(), key=lambda p: (p["port"], p["proto"], p["addr"])),
        "ports_truncated": ports_truncated,
        "connections": conns,
        "connections_truncated": conns_truncated,
        "collected_at": time.time() if now is None else now,
    }
    if os.path.exists(os_release):
        payload["os"] = read_os_release(os_release)
    return payload


def send_network(omnia_url, token, payload, timeout=NETWORK_HTTP_TIMEOUT):
    """POSTs the report; returns the HTTP status (the token goes only in the header)."""
    return _post_json(f"{omnia_url.rstrip('/')}/api/endpoint/network", token, payload, timeout=timeout)


def start_network_reporter(args):
    """With --report-network: a daemon thread that reports at start and every hour."""
    if not args.report_network:
        return None
    if not args.agent_token:
        print("[Omnia Agent] --report-network needs an agent token (--agent-token or OMNIA_AGENT_TOKEN): network report disabled.")
        return None
    import threading

    def loop():
        while True:
            try:
                payload = network_payload(psutil.net_connections(kind="inet"))
                status = send_network(args.omnia_url, args.agent_token, payload)
                print(f"\n[Omnia Agent] Network report sent: {len(payload['ports'])} ports, "
                      f"{len(payload['connections'])} connections (HTTP {status}).")
            except urllib.error.HTTPError as e:
                print(f"\n[Omnia Agent] Network report refused: HTTP {e.code}.")
            except Exception as e:
                # macOS lists other processes' sockets only to root (psutil.AccessDenied)
                print(f"\n[Omnia Agent] Network report failed: {type(e).__name__}")
            time.sleep(NETWORK_INTERVAL)

    thread = threading.Thread(target=loop, name="omnia-network-report", daemon=True)
    thread.start()
    return thread


SERVER_TOKEN_MISSING = (
    "[Omnia Agent] No server token: the agent stops. Create a token for this server in Omnia (Server area,\n"
    "  server agent tokens) and give it with OMNIA_SERVER_TOKEN=<token> (environment), --token-file <file>\n"
    "  or --token <token>. The shared AGENT_TOKEN still works for servers Omnia already knows."
)


def omnia_url(raw):
    """The address of Omnia: https:// when no scheme is given; an explicit http:// is kept."""
    raw = raw.strip()
    return raw if "://" in raw else f"https://{raw}"


def server_token(args, environ=os.environ):
    """The X-Server-Token from --token-file, OMNIA_SERVER_TOKEN or --token (in that order); "" when none.
    --token on the command line gets a warning: every local user can read it with ps."""
    token = ""
    if args.token_file:
        try:
            with open(args.token_file, "r", encoding="utf-8") as handle:
                token = handle.read().strip()
        except OSError as exc:
            print(f"[Omnia Agent] server token file not read: {exc}")
    token = token or environ.get("OMNIA_SERVER_TOKEN", "").strip()
    if not token and args.token:
        print("[Omnia Agent] WARNING: --token on the command line is visible to every local user (ps); "
              "use OMNIA_SERVER_TOKEN or --token-file.")
        token = args.token.strip()
    return token


def build_parser():
    """The command line of the agent (the Server area shows a command for it: tests parse that one with this)."""
    parser = argparse.ArgumentParser(description="Omnia-Network Standalone Remote Server Agent")
    parser.add_argument("--omnia-url", default="https://127.0.0.1:8000", type=omnia_url,
                        help="URL of Omnia (e.g. https://192.168.1.100); https:// when no scheme is given. A private CA: SSL_CERT_FILE")
    parser.add_argument("--server-id", default=socket.gethostname(), help="Unique id of this server (default: its host name)")
    parser.add_argument("--server-name", default=socket.gethostname(), help="Name shown in Omnia (default: the host name)")
    parser.add_argument("--site", default="", help="Site of this server (optional)")
    parser.add_argument("--interval", type=int, default=2, help="Intervallo di telemetria in secondi")
    # no built-in secret: the token is this server's own (Server area) or the legacy AGENT_TOKEN
    parser.add_argument("--token", default="",
                        help="Server token (X-Server-Token): this server's own token from Omnia (or the legacy AGENT_TOKEN); prefer OMNIA_SERVER_TOKEN or "
                             "--token-file (a command line is visible to every local user)")
    parser.add_argument("--token-file", default="", help="File holding the server token (readable by this agent only)")
    parser.add_argument("--endpoint-token", default="",
                        help="Endpoint agent token (X-Omnia-Agent-Token), needed by --send-auth-log and --fim; "
                             "prefer OMNIA_ENDPOINT_TOKEN or --endpoint-token-file (a command line is visible to every local user)")
    parser.add_argument("--endpoint-token-file", default="", help="File holding the endpoint agent token (readable by this agent only)")
    parser.add_argument("--send-auth-log", action="store_true", help="Send failed SSH/sudo/su logins (journalctl or auth.log) to Omnia")
    parser.add_argument("--auth-log-interval", type=int, default=60, help="Seconds between failed-login reads")
    parser.add_argument("--fim", action="store_true", help="Send file integrity reports (path, SHA-256, size, mtime) of the paths Omnia asks for")

    # installed software report (opt-in); the token defaults to the endpoint token above
    parser.add_argument("--report-software", action="store_true", help="Send the installed package list (dpkg/rpm/apk) to Omnia for the vulnerability check")
    parser.add_argument("--agent-token", default=os.environ.get("OMNIA_AGENT_TOKEN", ""), help="Endpoint agent token for --report-software and --report-network (default: OMNIA_AGENT_TOKEN, else --endpoint-token)")
    parser.add_argument("--software-interval", type=int, default=SOFTWARE_DEFAULT_INTERVAL, help="Seconds between software reports (minimum 3600)")
    parser.add_argument("--report-network", action="store_true", help="Send listening ports and established connections (with process names) to Omnia every hour")
    return parser


def main():
    args = build_parser().parse_args()
    if psutil is None:
        print(PSUTIL_MISSING)
        sys.exit(2)
    push_url = f"{args.omnia_url.rstrip('/')}/api/server/telemetry-push"
    args.token = server_token(args)
    if not args.token:
        print(SERVER_TOKEN_MISSING)
        sys.exit(2)

    print(f"==================================================")
    print(f"🚀 Omnia Remote Server Agent Avviato")
    print(f"📡 Mini PC Destinazione: {push_url}")
    print(f"🏢 Server ID: {args.server_id} | Sede: {args.site}")
    print(f"⏱️ Intervallo Telemetria: {args.interval}s")
    print(f"==================================================")

    # Initialize psutil counters
    psutil.cpu_percent(interval=None)

    base_url = args.omnia_url.rstrip('/')
    args.endpoint_token = endpoint_token(args, base_url)
    if not args.agent_token:
        args.agent_token = args.endpoint_token
    start_software_reporter(args)
    start_network_reporter(args)
    if (args.send_auth_log or args.fim) and not args.endpoint_token:
        print("[Omnia Agent] --send-auth-log / --fim need --endpoint-token (or OMNIA_ENDPOINT_TOKEN): left off.")
        args.send_auth_log = args.fim = False
    auth_reader = AuthLogReader() if args.send_auth_log else None
    next_auth = time.time() + max(10, args.auth_log_interval)
    next_fim = time.time()

    while True:
        try:
            payload = collect_telemetry(args.server_id, args.server_name, args.site)
            json_bytes = json.dumps(payload).encode('utf-8')

            headers = {'Content-Type': 'application/json', 'X-Server-Token': args.token}
            if args.agent_token:
                # links this server to the ports and software it reports (--report-network/--report-software)
                headers['X-Omnia-Agent-Token'] = args.agent_token
            req = urllib.request.Request(push_url, data=json_bytes, headers=headers, method='POST')
            with urllib.request.urlopen(req, timeout=5) as response:
                if response.status == 200:
                    sys.stdout.write(f"\r[Omnia Agent] {time.strftime('%H:%M:%S')} - Telemetria inviata con successo verso Omnia Mini PC.")
                    sys.stdout.flush()
        except urllib.error.URLError as e:
            sys.stdout.write(f"\r[Omnia Agent] {time.strftime('%H:%M:%S')} - Connessione verso Omnia in attesa... ({e.reason})")
            sys.stdout.flush()
        except Exception as e:
            sys.stdout.write(f"\r[Omnia Agent] {time.strftime('%H:%M:%S')} - Errore: {str(e)[:50]}")
            sys.stdout.flush()

        now = time.time()
        if auth_reader and now >= next_auth:
            next_auth = now + max(10, args.auth_log_interval)
            try:
                send_auth_events(base_url, args.endpoint_token, auth_reader.read())
            except Exception as e:
                print(f"\n[Omnia Agent] failed logins not sent: {str(e)[:80]}")
        if args.fim and now >= next_fim:
            try:
                next_fim = now + send_fim(base_url, args.endpoint_token)
            except Exception as e:
                next_fim = now + 300
                print(f"\n[Omnia Agent] FIM report not sent: {str(e)[:80]}")

        time.sleep(args.interval)


if __name__ == "__main__":
    main()
