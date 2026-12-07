# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""
Installed software report of the Linux server agent (backend/tools/omnia_server_agent.py,
--report-software): dpkg/rpm/apk listings parsed from fake command output (no package manager
needed), /etc/os-release, caps, the exact body shape and the x-omnia-agent-token header, sent to a
local HTTP server only.
"""
import importlib.util
import json
import sys
import threading
import types
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

AGENT = Path(__file__).resolve().parents[1] / "tools" / "omnia_server_agent.py"


@pytest.fixture(scope="module")
def agent():
    # the agent stops when psutil is missing: a stub lets the helpers load without it
    sys.modules.setdefault("psutil", types.ModuleType("psutil"))
    spec = importlib.util.spec_from_file_location("omnia_server_agent_under_test", AGENT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DPKG = "bash\t5.2.21-2ubuntu4\tUbuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\nopenssl\t3.0.13-0ubuntu3.4\tUbuntu Developers\nbroken-line\n\t1.0\tnobody\nbash\t5.2.21-2ubuntu4\tdup\n"
RPM = "openssl\t3.0.7-27.el9\tRed Hat, Inc.\ngpg-pubkey\t5a6340b3-6229229e\t(none)\n"
APK = "musl-1.2.4-r2\nca-certificates-bundle-20240226-r0\nnot-a-package\n"


def only(tool):
    return lambda name: name == tool


def test_dpkg_listing(agent):
    calls = []

    def runner(argv):
        calls.append(argv)
        return DPKG

    packages = agent.collect_software(which=only("dpkg-query"), runner=runner)
    assert calls[0][0] == "dpkg-query" and calls[0][1] == "-W"
    assert packages == [
        {"name": "bash", "version": "5.2.21-2ubuntu4", "publisher": "Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>"},
        {"name": "openssl", "version": "3.0.13-0ubuntu3.4", "publisher": "Ubuntu Developers"},
    ]


def test_rpm_and_apk_listings(agent):
    rpm = agent.collect_software(which=only("rpm"), runner=lambda argv: RPM)
    assert rpm == [
        {"name": "openssl", "version": "3.0.7-27.el9", "publisher": "Red Hat, Inc."},
        {"name": "gpg-pubkey", "version": "5a6340b3-6229229e", "publisher": ""},
    ]
    apk = agent.collect_software(which=only("apk"), runner=lambda argv: APK)
    assert apk == [
        {"name": "musl", "version": "1.2.4-r2", "publisher": ""},
        {"name": "ca-certificates-bundle", "version": "20240226-r0", "publisher": ""},
    ]


def test_no_package_manager_or_failing_command(agent):
    assert agent.collect_software(which=lambda name: None, runner=lambda argv: DPKG) == []
    # dpkg fails: the next manager found is tried
    out = {"dpkg-query": None, "rpm": RPM}
    assert agent.collect_software(which=lambda name: name in out, runner=lambda argv: out[argv[0]])[0]["name"] == "openssl"


def test_caps(agent):
    many = "".join(f"pkg{i}\t1.{i}\tx\n" for i in range(agent.SOFTWARE_MAX_PACKAGES + 50))
    assert len(agent.collect_software(which=only("dpkg-query"), runner=lambda argv: many)) == agent.SOFTWARE_MAX_PACKAGES
    long = f"{'n' * 500}\t{'1' * 500}\t{'p' * 500}\n"
    entry = agent.collect_software(which=only("dpkg-query"), runner=lambda argv: long)[0]
    assert (len(entry["name"]), len(entry["version"]), len(entry["publisher"])) == (200, 100, 200)


def test_run_listing_uses_no_shell_and_survives_errors(agent):
    assert agent.run_listing([sys.executable, "-c", "print('a\\tb\\tc')"]) == "a\tb\tc\n"
    assert agent.run_listing([sys.executable, "-c", "import sys; sys.exit(3)"]) is None
    assert agent.run_listing(["/definitely/not/a/command"]) is None
    assert agent.run_listing([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.2) is None


def test_os_release(agent, tmp_path):
    release = tmp_path / "os-release"
    release.write_text('NAME="Ubuntu"\nID=ubuntu\nVERSION_ID="24.04"\nID_LIKE=debian\n')
    assert agent.read_os_release(str(release)) == {"id": "ubuntu", "version_id": "24.04"}
    assert agent.read_os_release(str(tmp_path / "missing")) == {"id": "", "version_id": ""}


class _Receiver(BaseHTTPRequestHandler):
    received = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        _Receiver.received.append((self.path, self.headers.get("x-omnia-agent-token"), json.loads(body)))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"ok": true}')

    def log_message(self, *args):
        pass


def test_payload_shape_and_header(agent, tmp_path):
    release = tmp_path / "os-release"
    release.write_text("ID=debian\nVERSION_ID=12\n")
    payload = agent.software_payload(which=only("dpkg-query"), runner=lambda argv: DPKG, os_release=str(release))
    assert set(payload) == {"software", "os"}
    assert payload["os"] == {"id": "debian", "version_id": "12"}
    assert all(set(p) == {"name", "version", "publisher"} for p in payload["software"])

    server = HTTPServer(("127.0.0.1", 0), _Receiver)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        status = agent.send_software(f"http://127.0.0.1:{server.server_port}/", "tok-123", payload)
    finally:
        server.shutdown()
    assert status == 200
    assert _Receiver.received == [("/api/endpoint/software", "tok-123", payload)]


def test_reporter_is_opt_in_and_needs_a_token(agent, capsys):
    off = types.SimpleNamespace(report_software=False, agent_token="secret-token-value", omnia_url="http://127.0.0.1:9", software_interval=3600)
    assert agent.start_software_reporter(off) is None
    no_token = types.SimpleNamespace(report_software=True, agent_token="", omnia_url="http://127.0.0.1:9", software_interval=3600)
    assert agent.start_software_reporter(no_token) is None
    assert "software report disabled" in capsys.readouterr().out
