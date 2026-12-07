# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""
The telemetry of the Python server agent (backend/tools/omnia_server_agent.py) shown in the Server
area (session 20d): only what it really reads. No invented disk throughput, IOPS, SMART state,
database, TLS certificate, backup or services; the network rate comes from two real counter
samples; the services come from the process list; the default identity is the host name.
"""
import importlib.util
import socket
import sys
import types
from collections import namedtuple
from pathlib import Path

import pytest

AGENT = Path(__file__).resolve().parents[1] / "tools" / "omnia_server_agent.py"
NetIo = namedtuple("snetio", "bytes_sent bytes_recv")
MB = 1024 * 1024


@pytest.fixture(scope="module")
def agent():
    try:
        import psutil  # noqa: F401  the real one when installed (the payload test reads this machine)
    except ImportError:
        sys.modules.setdefault("psutil", types.ModuleType("psutil"))
    spec = importlib.util.spec_from_file_location("omnia_server_agent_telemetry", AGENT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_network_rate_needs_two_samples(agent):
    previous = {}
    assert agent.network_rate(NetIo(0, 0), 100.0, previous) is None, "no rate from one sample"
    assert agent.network_rate(NetIo(3 * MB, 1 * MB), 102.0, previous) == 2.0
    # counters reset (reboot of the interface): no negative rate, the next sample counts again
    assert agent.network_rate(NetIo(0, 0), 104.0, previous) is None
    assert agent.network_rate(NetIo(MB, 0), 105.0, previous) == 1.0


def test_services_come_from_the_process_list(agent):
    processes = [
        {"pid": 10, "name": "nginx", "cpu_percent": 1.5, "memory_percent": 2.0},
        {"pid": 11, "name": "nginx", "cpu_percent": 0.5, "memory_percent": 1.0},
        {"pid": 20, "name": "sshd", "cpu_percent": 0.0, "memory_percent": 0.5},
        {"pid": 30, "name": "bash", "cpu_percent": 9.0, "memory_percent": 9.0},
    ]
    rows = {r["service"]: r for r in agent.service_rows(processes, 1000.0)}
    web = rows["Web Server (Nginx / Apache / Caddy)"]
    assert (web["running"], web["pids"], web["pid_count"], web["cpu_percent"], web["memory_mb"]) == (True, [10, 11], 2, 2.0, 30.0)
    db = rows["Database (MySQL / MariaDB / PostgreSQL)"]
    assert (db["running"], db["status"], db["pids"], db["pid_count"]) == (False, "inactive (stopped)", [], 0)
    assert rows["SSH Remote Daemon (sshd)"]["running"] is True


def test_the_payload_has_no_invented_values(agent):
    if not hasattr(agent.psutil, "virtual_memory"):
        pytest.skip("psutil is not installed (or a stub in this run)")
    payload = agent.collect_telemetry("test-01", "Test server", "")
    assert not {"database", "ssl", "backup", "security"} & set(payload), "blocks the agent does not read are left out"
    assert set(payload["services"]) == {"list"}
    disk = payload["hardware"]["disk"]
    assert (disk["transfer_mb_s"], disk["iops_rate"], disk["smart_status"]) == (None, None, None)
    assert "disk_transfer" not in payload["stats"] and "disk_iops" not in payload["stats"]
    assert all(set(v) == {"current"} for v in payload["stats"].values()), "Omnia keeps min/avg/max"
    assert payload["server_info"]["os"] != f"{sys.platform} (posix)"


def test_the_default_identity_is_the_host_name(agent):
    args = agent.build_parser().parse_args([])
    assert args.server_id == args.server_name == socket.gethostname()
    assert args.site == ""
