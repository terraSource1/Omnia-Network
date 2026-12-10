# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""
The start command the Server area shows for the remote server agent (frontend/js/views/
server_monitor_actions.js, Omnia.serverAgent) must start backend/tools/omnia_server_agent.py:
parsed with the script's own parser it gives --omnia-url (the address of Omnia, without the
telemetry path the agent adds itself), and the server token in OMNIA_SERVER_TOKEN: the agent has
no built-in token and stops when none is given (session 19l review point 26, session 20d).
"""
import importlib.util
import json
import shlex
import shutil
import subprocess
import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
AGENT = ROOT / "backend" / "tools" / "omnia_server_agent.py"
ACTIONS = ROOT / "frontend" / "js" / "views" / "server_monitor_actions.js"
ORIGIN = "https://omnia.example.test:8443"

# Loads the view file with stubs and prints the two commands it shows.
NODE_SCRIPT = """
const fs = require('fs');
const vm = require('vm');
const context = { window: {}, Omnia: {}, console };
context.window.Omnia = context.Omnia;
vm.createContext(context);
vm.runInContext(fs.readFileSync(process.argv[1], 'utf8'), context);
const agent = context.Omnia.serverAgent;
process.stdout.write(JSON.stringify([agent.downloadCommand(process.argv[2]), agent.startCommand(process.argv[2])]));
"""


@pytest.fixture(scope="module")
def agent():
    sys.modules.setdefault("psutil", types.ModuleType("psutil"))
    spec = importlib.util.spec_from_file_location("omnia_server_agent_command", AGENT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def shown():
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    out = subprocess.run([node, "-e", NODE_SCRIPT, str(ACTIONS), ORIGIN], capture_output=True, text=True, check=True, timeout=30)
    return json.loads(out.stdout)


def test_the_start_command_parses_with_the_agent_parser(agent, shown):
    words = shlex.split(shown[1])
    assert words[:3] == ["OMNIA_SERVER_TOKEN=<TOKEN>", "python3", "omnia_server_agent.py"]
    args = agent.build_parser().parse_args(words[3:])
    assert args.omnia_url == ORIGIN, "the agent appends /api/server/telemetry-push itself"
    assert args.token == "", "the token is not on the command line (ps shows it to every local user)"
    assert agent.server_token(args, {"OMNIA_SERVER_TOKEN": "<TOKEN>"}) == "<TOKEN>", "the placeholder the help text explains"
    assert args.interval == 2


def test_the_agent_has_no_built_in_token_and_stops_without_one(agent, tmp_path, capsys, monkeypatch):
    parser = agent.build_parser()
    assert parser.get_default("token") == "" and "omnia-agent-secret-token" not in AGENT.read_text(encoding="utf-8")
    args = parser.parse_args([])
    assert agent.server_token(args, {}) == ""
    token_file = tmp_path / "server.token"
    token_file.write_text("from-file\n", encoding="utf-8")
    args = parser.parse_args(["--token-file", str(token_file), "--token", "from-argv"])
    assert agent.server_token(args, {"OMNIA_SERVER_TOKEN": "from-env"}) == "from-file"
    args = parser.parse_args(["--token", "from-argv"])
    assert agent.server_token(args, {"OMNIA_SERVER_TOKEN": "from-env"}) == "from-env"
    assert agent.server_token(args, {}) == "from-argv"
    assert "visible to every local user" in capsys.readouterr().out
    monkeypatch.setattr(sys, "argv", ["omnia_server_agent.py"])
    monkeypatch.delenv("OMNIA_SERVER_TOKEN", raising=False)
    monkeypatch.setattr(agent, "psutil", types.ModuleType("psutil"))
    with pytest.raises(SystemExit) as stopped:
        agent.main()
    assert stopped.value.code == 2
    assert "No server token" in capsys.readouterr().out


def test_the_shown_command_has_no_unknown_or_old_option(agent, shown):
    words = shlex.split(shown[1])[1:]
    known = {option for action in agent.build_parser()._actions for option in action.option_strings}
    options = [w for w in words[2:] if w.startswith("--")]
    assert options and set(options) <= known, set(options) - known
    assert "--endpoint" not in options
    assert "server-sede2" not in shown[1]


def test_the_download_command_fetches_the_served_script(shown):
    assert shlex.split(shown[0]) == ["curl", "-sSL", f"{ORIGIN}/api/server/agent/script", "-o", "omnia_server_agent.py"]


def test_the_address_of_omnia_is_https_unless_http_is_written(agent):
    """Threat model 2026-12-10, T-013: the server token no longer travels in clear by default."""
    parser = agent.build_parser()
    assert parser.parse_args([]).omnia_url.startswith("https://")
    assert parser.parse_args(["--omnia-url", "omnia.lan"]).omnia_url == "https://omnia.lan"
    assert parser.parse_args(["--omnia-url", " 192.0.2.10:8443 "]).omnia_url == "https://192.0.2.10:8443"
    assert parser.parse_args(["--omnia-url", "http://192.0.2.10:8000"]).omnia_url == "http://192.0.2.10:8000"
