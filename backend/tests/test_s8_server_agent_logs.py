# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""Session 8 (agent A): the opt-in failed-login and file-integrity helpers of the Linux server
agent (backend/tools/omnia_server_agent.py). No server needed: the helpers are pure."""

import hashlib
import importlib.util
import os
from pathlib import Path

import pytest

AGENT = Path(__file__).resolve().parents[1] / "tools" / "omnia_server_agent.py"


@pytest.fixture(scope="module")
def agent():
    pytest.importorskip("psutil")  # the agent stops without it
    spec = importlib.util.spec_from_file_location("omnia_server_agent_s8", AGENT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_auth_lines_are_parsed_and_only_failures_kept(agent):
    classic = "Nov  5 10:01:02 web01 sshd[4242]: Failed password for root from 203.0.113.9 port 22 ssh2"
    assert agent.parse_auth_line(classic) == ("sshd", "Failed password for root from 203.0.113.9 port 22 ssh2")
    iso = "2026-11-05T10:01:02.123+01:00 web01 sudo: pam_unix(sudo:auth): authentication failure; user=bob"
    assert agent.parse_auth_line(iso) == ("sudo", "pam_unix(sudo:auth): authentication failure; user=bob")
    assert agent.parse_auth_line("garbage") is None
    assert agent.is_auth_failure("sshd", "Failed password for x")
    assert not agent.is_auth_failure("sshd", "Accepted publickey for x")
    assert not agent.is_auth_failure("cron", "Failed password for x")


def test_auth_log_file_is_read_from_the_end(agent, tmp_path, monkeypatch):
    log = tmp_path / "auth.log"
    log.write_text("Nov  5 10:00:00 h sshd[1]: Failed password for old from 10.0.0.1 port 1 ssh2\n")
    monkeypatch.setattr(agent, "AUTH_LOG_FILES", (str(log),))
    reader = agent.AuthLogReader()
    reader.journal = False
    assert reader.read() == []
    with log.open("a") as handle:
        handle.write("Nov  5 10:00:01 h sshd[1]: Failed password for new from 10.0.0.2 port 1 ssh2\n")
        handle.write("Nov  5 10:00:02 h sshd[1]: Accepted password for ok from 10.0.0.3 port 1 ssh2\n")
    events = reader.read()
    assert [e["message"] for e in events] == ["Failed password for new from 10.0.0.2 port 1 ssh2"]
    # rotation: a smaller file is read from the start
    log.write_text("Nov  5 10:00:03 h su[2]: pam_unix(su:auth): authentication failure; user=root\n")
    assert [e["source"] for e in reader.read()] == ["su"]


def test_fim_snapshot_hashes_files_but_never_secret_ones(agent, tmp_path):
    conf = tmp_path / "etc"
    (conf / "sudoers.d").mkdir(parents=True)
    (conf / "passwd").write_text("root:x:0:0\n")
    (conf / "shadow").write_text("root:$6$secret\n")
    (conf / "sudoers.d" / "90-admins").write_text("bob ALL=(ALL) ALL\n")
    os.symlink("/etc/hostname", conf / "sudoers.d" / "link")
    paths = [str(conf / "passwd"), str(conf / "shadow"), str(conf / "sudoers.d") + "/", str(conf / "missing"), r"C:\Windows\x", "@services"]
    entries = agent.fim_snapshot(paths, [str(conf / "shadow")], 100)
    by_path = {e["path"]: e for e in entries}
    assert set(by_path) == {str(conf / "passwd"), str(conf / "shadow"), str(conf / "sudoers.d" / "90-admins")}
    assert by_path[str(conf / "passwd")]["sha256"] == hashlib.sha256(b"root:x:0:0\n").hexdigest()
    assert "sha256" not in by_path[str(conf / "shadow")]
    assert by_path[str(conf / "shadow")]["size"] == len("root:$6$secret\n")
    assert len(agent.fim_snapshot(paths, [], 1)) == 1


def test_secret_paths_are_recognised_in_any_spelling(agent):
    assert agent.is_metadata_only("/etc/./shadow")
    assert agent.is_metadata_only("/etc//gshadow")
    assert agent.is_metadata_only("/etc/ssh/ssh_host_ed25519_key")
    assert agent.is_metadata_only("/root/.ssh/id_rsa")
    assert not agent.is_metadata_only("/etc/ssh/ssh_host_ed25519_key.pub")
    assert not agent.is_metadata_only("/etc/passwd")


def test_endpoint_token_sources_and_warnings(agent, tmp_path, monkeypatch, capsys):
    import types
    monkeypatch.delenv("OMNIA_ENDPOINT_TOKEN", raising=False)
    token_file = tmp_path / "token"
    token_file.write_text("tok-file\n")
    args = types.SimpleNamespace(endpoint_token="tok-cli", endpoint_token_file=str(token_file))
    assert agent.endpoint_token(args, "https://omnia.lan") == "tok-file"
    assert capsys.readouterr().out == ""
    monkeypatch.setenv("OMNIA_ENDPOINT_TOKEN", "tok-env")
    args.endpoint_token_file = ""
    assert agent.endpoint_token(args, "http://127.0.0.1:8000") == "tok-env"
    assert capsys.readouterr().out == ""
    monkeypatch.delenv("OMNIA_ENDPOINT_TOKEN")
    assert agent.endpoint_token(args, "http://192.168.1.10:8000") == "tok-cli"
    out = capsys.readouterr().out
    assert "command line" in out and "unencrypted" in out
