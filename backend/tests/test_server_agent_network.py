# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""
Listening ports and connections of the Linux server agent (backend/tools/omnia_server_agent.py,
--report-network, session 19f): psutil.net_connections() entries turned into the body of
POST /api/endpoint/network (classification, caps, unknown owners), the x-omnia-agent-token header
sent to a local HTTP server only, and the stop without psutil instead of installing it.
"""
import importlib.util
import json
import socket
import subprocess
import sys
import threading
import types
from collections import namedtuple
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

AGENT = Path(__file__).resolve().parents[1] / "tools" / "omnia_server_agent.py"

Conn = namedtuple("sconn", "fd family type laddr raddr status pid")
Addr = namedtuple("addr", "ip port")
TCP, UDP, V4, V6 = socket.SOCK_STREAM, socket.SOCK_DGRAM, socket.AF_INET, socket.AF_INET6


@pytest.fixture(scope="module")
def agent():
    sys.modules.setdefault("psutil", types.ModuleType("psutil"))
    spec = importlib.util.spec_from_file_location("omnia_server_agent_network", AGENT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CONNECTIONS = [
    Conn(3, V4, TCP, Addr("0.0.0.0", 22), (), "LISTEN", 812),
    Conn(4, V6, TCP, Addr("::", 22), (), "LISTEN", 812),
    Conn(5, V4, TCP, Addr("0.0.0.0", 22), (), "LISTEN", 812),  # the same socket twice
    Conn(-1, V6, TCP, Addr("::", 443), (), "LISTEN", None),  # another user's process
    Conn(6, V4, UDP, Addr("127.0.0.53", 53), (), "NONE", 101),
    Conn(7, V4, UDP, Addr("10.0.0.5", 41000), Addr("8.8.8.8", 53), "NONE", 900),  # connected UDP: skipped
    Conn(8, V4, TCP, Addr("10.0.0.5", 22), Addr("10.0.0.9", 50123), "ESTABLISHED", 4242),
    Conn(9, V4, TCP, Addr("10.0.0.5", 41234), Addr("10.0.0.9", 443), "TIME_WAIT", None),  # skipped
    Conn(10, V4, TCP, (), (), "NONE", 1),  # no address: skipped
]

NAMES = {812: "sshd", 101: "systemd-resolve", 4242: "<b>sshd</b>"}


def test_ports_and_connections_are_classified(agent, tmp_path):
    asked = []

    def name(pid):
        asked.append(pid)
        return NAMES.get(pid)

    payload = agent.network_payload(CONNECTIONS, process_name=name, os_release=str(tmp_path / "missing"), now=42.0)
    assert payload["ports"] == [
        {"proto": "tcp", "addr": "0.0.0.0", "port": 22, "process": "sshd", "pid": 812},
        {"proto": "tcp6", "addr": "::", "port": 22, "process": "sshd", "pid": 812},
        {"proto": "udp", "addr": "127.0.0.53", "port": 53, "process": "systemd-resolve", "pid": 101},
        {"proto": "tcp6", "addr": "::", "port": 443, "process": None, "pid": None},
    ]
    assert payload["connections"] == [
        {"proto": "tcp", "local_addr": "10.0.0.5", "local_port": 22, "remote_addr": "10.0.0.9", "remote_port": 50123,
         "state": "ESTABLISHED", "process": "<b>sshd</b>", "pid": 4242},
    ]
    assert (payload["ports_truncated"], payload["connections_truncated"], payload["collected_at"]) == (False, False, 42.0)
    assert "os" not in payload and "security_updates" not in payload
    assert sorted(asked) == sorted(set(asked)), "each process is looked up once"


def test_caps(agent, tmp_path):
    many = [Conn(i, V4, TCP, Addr("0.0.0.0", i), (), "LISTEN", None) for i in range(1, 600)]
    many += [Conn(i, V4, TCP, Addr("10.0.0.5", 22), Addr("10.0.0.9", i), "ESTABLISHED", None) for i in range(1, 2100)]
    payload = agent.network_payload(many, process_name=lambda pid: None, os_release=str(tmp_path / "missing"))
    assert (len(payload["ports"]), payload["ports_truncated"]) == (agent.NETWORK_MAX_PORTS, True)
    assert (len(payload["connections"]), payload["connections_truncated"]) == (agent.NETWORK_MAX_CONNECTIONS, True)


def test_os_release_goes_with_the_report(agent, tmp_path):
    release = tmp_path / "os-release"
    release.write_text("ID=debian\nVERSION_ID=12\n")
    payload = agent.network_payload([], os_release=str(release))
    assert payload["os"] == {"id": "debian", "version_id": "12"}


class _Receiver(BaseHTTPRequestHandler):
    received = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        _Receiver.received.append((self.path, self.headers.get("x-omnia-agent-token"), json.loads(body)))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"status": "success"}')

    def log_message(self, *args):
        pass


def test_sent_with_the_agent_token(agent, tmp_path):
    payload = agent.network_payload(CONNECTIONS[:1], process_name=lambda pid: "sshd", os_release=str(tmp_path / "missing"), now=1.0)
    server = HTTPServer(("127.0.0.1", 0), _Receiver)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        status = agent.send_network(f"http://127.0.0.1:{server.server_port}/", "tok-456", payload)
    finally:
        server.shutdown()
    assert status == 200
    assert _Receiver.received == [("/api/endpoint/network", "tok-456", payload)]


def test_reporter_is_opt_in_and_needs_a_token(agent, capsys):
    assert agent.start_network_reporter(types.SimpleNamespace(report_network=False, agent_token="t", omnia_url="http://127.0.0.1:9")) is None
    assert agent.start_network_reporter(types.SimpleNamespace(report_network=True, agent_token="", omnia_url="http://127.0.0.1:9")) is None
    assert "network report disabled" in capsys.readouterr().out


def test_without_psutil_the_agent_stops_and_installs_nothing(tmp_path):
    # a psutil that cannot be imported, ahead of any installed one
    (tmp_path / "psutil.py").write_text("raise ImportError('hidden by the test')\n")
    done = subprocess.run([sys.executable, str(AGENT), "--interval", "1"], cwd=tmp_path, env={"PYTHONPATH": str(tmp_path), "PATH": "/usr/bin:/bin"},
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, text=True)
    assert done.returncode == 2
    assert "python3-psutil" in done.stdout
    assert "pip install" not in AGENT.read_text().split("PSUTIL_MISSING")[0], "no automatic installation before the message"
    assert "check_call" not in AGENT.read_text()
