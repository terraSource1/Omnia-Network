# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""
Server metrics of the Python server agent (session 20b-srv, part C): every partition, the load
average, disk and network throughput per second from two real counter samples, and the flat
`metrics` block with the metric names of the server history (backend/src/server_history.rs).
Nothing is invented: a value the agent could not read is left out.
"""
import importlib.util
import sys
import types
from collections import namedtuple
from pathlib import Path

import pytest

AGENT = Path(__file__).resolve().parents[1] / "tools" / "omnia_server_agent.py"
Part = namedtuple("sdiskpart", "device mountpoint fstype opts")
Usage = namedtuple("sdiskusage", "total used free percent")
NetIo = namedtuple("snetio", "bytes_sent bytes_recv")
DiskIo = namedtuple("sdiskio", "read_bytes write_bytes")
GB = 1024 ** 3
HISTORY_METRICS = {
    "cpu.percent", "mem.percent", "disk.percent", "load.1", "load.5", "load.15", "net.rx_bps", "net.tx_bps",
    "disk.read_bps", "disk.write_bps", "uptime.seconds",
}


@pytest.fixture(scope="module")
def agent():
    try:
        import psutil  # noqa: F401  the real one when installed (the payload test reads this machine)
    except ImportError:
        sys.modules.setdefault("psutil", types.ModuleType("psutil"))
    spec = importlib.util.spec_from_file_location("omnia_server_agent_metrics", AGENT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_partitions_are_the_real_disks_once(agent):
    parts = [
        Part("/dev/sda2", "/", "ext4", "rw"),
        Part("/dev/sda1", "/boot/efi", "vfat", "rw"),
        Part("tmpfs", "/run", "tmpfs", "rw"),
        Part("/dev/loop3", "/snap/core/1", "squashfs", "ro"),
        Part("/dev/sda2", "/", "ext4", "rw"),
        Part("/dev/sdb1", "/broken", "xfs", "rw"),
    ]
    sizes = {"/": Usage(100 * GB, 64 * GB, 36 * GB, 64.0), "/boot/efi": Usage(GB // 2, GB // 10, GB // 2, 20.0)}

    def usage(mount):
        if mount not in sizes:
            raise PermissionError(mount)
        return sizes[mount]

    rows = agent.partition_rows(parts, usage)
    assert rows == [
        {"mount": "/", "fs": "ext4", "total_gb": 100.0, "used_gb": 64.0, "percent": 64.0},
        {"mount": "/boot/efi", "fs": "vfat", "total_gb": 0.5, "used_gb": 0.1, "percent": 20.0},
    ]
    many = [Part(f"/dev/x{i}", f"/m{i}", "ext4", "rw") for i in range(agent.MAX_PARTITIONS + 10)]
    assert len(agent.partition_rows(many, lambda m: Usage(GB, 0, GB, 0.0))) == agent.MAX_PARTITIONS


def test_rates_need_two_samples_and_survive_resets(agent):
    previous = {}
    assert agent.counter_rates("disk", {"read_bps": 0, "write_bps": 0}, 100.0, previous) is None
    assert agent.counter_rates("disk", {"read_bps": 6000, "write_bps": 600}, 160.0, previous) == {"read_bps": 100.0, "write_bps": 10.0}
    assert agent.counter_rates("disk", {"read_bps": 10, "write_bps": 10}, 220.0, previous) is None, "counter reset"
    assert agent.counter_rates("disk", {"read_bps": 70, "write_bps": 10}, 220.5, previous) is None, "too close"


def test_interfaces_leave_out_loopback_and_bridges(agent):
    previous = {}
    first = {"lo": NetIo(0, 0), "eth0": NetIo(0, 0), "docker0": NetIo(0, 0), "veth1a": NetIo(0, 0)}
    assert agent.interface_rates(first, 100.0, previous) is None
    later = {"lo": NetIo(9e9, 9e9), "eth0": NetIo(1200, 6000), "docker0": NetIo(50, 50), "veth1a": NetIo(5, 5), "wlan0": NetIo(1, 1)}
    net = agent.interface_rates(later, 160.0, previous)
    assert net == {"rx_bps": 100.0, "tx_bps": 20.0, "interfaces": [{"name": "eth0", "rx_bps": 100.0, "tx_bps": 20.0}]}


def test_load_average_only_where_the_os_has_one(agent, monkeypatch):
    monkeypatch.setattr(agent.os, "getloadavg", lambda: (0.123, 1.0, 2.456), raising=False)
    assert agent.load_average() == [0.12, 1.0, 2.46]
    monkeypatch.delattr(agent.os, "getloadavg", raising=False)
    assert agent.load_average() is None


def test_history_metrics_use_the_shared_names(agent):
    partitions = [{"mount": "/", "fs": "ext4", "total_gb": 100.0, "used_gb": 64.0, "percent": 64.0},
                  {"mount": "/data", "fs": "xfs", "total_gb": 10.0, "used_gb": 9.0, "percent": 90.0}]
    m = agent.history_metrics(cpu=12.5, mem=40.0, partitions=partitions, load=[0.5, 0.4, 0.3],
                              net={"rx_bps": 10.0, "tx_bps": 20.0, "interfaces": []}, disk_io=None, uptime=3600)
    assert m == {"cpu.percent": 12.5, "mem.percent": 40.0, "disk.percent": 90.0, "disk./.percent": 64.0,
                 "disk./data.percent": 90.0, "load.1": 0.5, "load.5": 0.4, "load.15": 0.3,
                 "net.rx_bps": 10.0, "net.tx_bps": 20.0, "uptime.seconds": 3600}
    assert agent.history_metrics(cpu=None, mem=None, partitions=[], load=None, net=None, disk_io=None, uptime=None) == {}


def test_the_payload_carries_the_new_fields(agent):
    if not hasattr(agent.psutil, "virtual_memory"):
        pytest.skip("psutil is not installed (or a stub in this run)")
    payload = agent.collect_telemetry("test-01", "Test server", "")
    hw = payload["hardware"]
    assert hw["partitions"] and all(0 <= p["percent"] <= 100 for p in hw["partitions"])
    metrics = payload["metrics"]
    assert set(metrics) - HISTORY_METRICS <= {f"disk.{p['mount']}.percent" for p in hw["partitions"]}
    assert {"cpu.percent", "mem.percent", "disk.percent", "uptime.seconds"} <= set(metrics)
    # the module keeps the previous counters: the first push of this process has no rate yet
    assert all(isinstance(v, (int, float)) for v in metrics.values())
