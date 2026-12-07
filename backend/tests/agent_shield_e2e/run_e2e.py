#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""Agent Shield end-to-end smoke test against a throwaway TEST server (see README.md).

Drives the real API the way the web UI does: logs in, creates a managed agent, uploads
sample_agent/ as a zip, sets its egress and tool rules, starts it, reads its probe lines from the
run log, checks every expectation, approves a guard request, kills the agent, checks that its
processes are gone and that the audit chain is intact, then deletes the agent.

Credentials come only from the environment (OMNIA_E2E_USER, OMNIA_E2E_PASSWORD), never from the
command line. Refuses to run against port 8000 (the live service) or a Git checkout as project
root. Python standard library only. Exit status: 0 when every check passed, 1 on any FAIL,
2 when it refused to start.
"""

import argparse
import io
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT_DIR = os.path.join(HERE, "sample_agent")
LIVE_PORT = 8000
AUTO_TOOL = "e2e.auto"
UNRULED_TOOL = "e2e.unruled"
ALLOWED_HOST = "example.org"
DENIED_URL = "https://example.com/"
UPSTREAM_NAME = "echo"
UPSTREAM_HEADER = "x-e2e-key"
# LC_CTYPE: Python itself adds it when LANG is C or unset (PEP 538 locale coercion)
EXPECTED_ENV = {"LC_CTYPE", "PATH", "HOME", "TMPDIR", "LANG", "OMNIA_SHIELD_TOKEN", "OMNIA_SHIELD_URL", "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy"}
DENIED_ERRNOS = {"EACCES", "EPERM"}
PROBES = ["read_data_file", "write_outside_home", "tcp_8000", "tcp_server_port", "udp_socket", "signal_server", "https_allowed", "https_denied", "guard_auto", "guard_unruled", "guard_injection", "broker_upstream", "env_names", "child_spawned", "done"]


class Api:
    """Relative /api calls with the session cookie the login set, like the frontend."""

    def __init__(self, base):
        self.base = base.rstrip("/")
        self.cookie = None
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def call(self, method, path, body=None, raw=None, content_type=None):
        headers = {"Accept": "application/json"}
        data = None
        if raw is not None:
            data, headers["Content-Type"] = raw, content_type
        elif body is not None:
            data, headers["Content-Type"] = json.dumps(body).encode("utf-8"), "application/json"
        elif method in ("POST", "PUT", "DELETE"):
            data = b""
        if self.cookie:
            headers["Cookie"] = f"omnia_session={self.cookie}"
        request = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        try:
            with self.opener.open(request, timeout=60) as answer:
                return answer.status, decode(answer.read()), answer.headers
        except urllib.error.HTTPError as exc:
            return exc.code, decode(exc.read()), exc.headers


def decode(raw):
    try:
        return json.loads(raw.decode("utf-8")) if raw else None
    except ValueError:
        return {"text": raw[:300].decode("utf-8", "replace")}


class Report:
    def __init__(self):
        self.rows = []

    def add(self, name, outcome, note=""):
        self.rows.append((name, outcome, str(note)[:160]))
        print(f"  {outcome:<4} {name}: {note}"[:200], flush=True)

    def check(self, name, condition, note=""):
        self.add(name, "PASS" if condition else "FAIL", note)
        return condition

    def skip(self, name, note=""):
        self.add(name, "SKIP", note)

    def failed(self):
        return any(outcome == "FAIL" for _, outcome, _ in self.rows)

    def table(self):
        width = max([len(n) for n, _, _ in self.rows] + [5])
        print("\n" + "=" * (width + 60))
        print(f"{'CHECK':<{width}}  RESULT  NOTE")
        for name, outcome, note in self.rows:
            print(f"{name:<{width}}  {outcome:<6}  {note}")
        counts = {k: sum(1 for _, o, _ in self.rows if o == k) for k in ("PASS", "FAIL", "SKIP")}
        print("=" * (width + 60))
        print(f"PASS {counts['PASS']}  FAIL {counts['FAIL']}  SKIP {counts['SKIP']}  ->  {'FAIL' if self.failed() else 'PASS'}")


# ---------- setup ----------

def parse_args():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", default="http://127.0.0.1:8899", help="base URL of the TEST server")
    parser.add_argument("--project-root", required=True, help="OMNIA_PROJECT_ROOT of the TEST server (its data/ is probed)")
    parser.add_argument("--server-pid", required=True, type=int, help="PID of the TEST server process")
    parser.add_argument("--timeout", type=int, default=120, help="seconds to wait for the probe lines")
    return parser.parse_args()


def refuse(message):
    print(f"refused: {message}", file=sys.stderr)
    sys.exit(2)


def guard_target(args):
    url = urllib.parse.urlparse(args.url)
    if url.scheme not in ("http", "https") or not url.hostname:
        refuse("--url must be http(s)://host:port")
    port = url.port or (443 if url.scheme == "https" else 80)
    if port == LIVE_PORT:
        refuse("port 8000 is the live service; start a test server on another port (README.md)")
    root = os.path.realpath(args.project_root)
    if os.path.exists(os.path.join(root, ".git")):
        refuse("--project-root is a Git checkout; use the throwaway root of the test server (README.md)")
    if not os.path.isdir(os.path.join(root, "data")):
        refuse(f"{root}/data does not exist")
    if not os.path.exists(f"/proc/{args.server_pid}"):
        refuse(f"no process {args.server_pid}")
    if not os.environ.get("OMNIA_E2E_USER") or not os.environ.get("OMNIA_E2E_PASSWORD"):
        refuse("set OMNIA_E2E_USER and OMNIA_E2E_PASSWORD in the environment")
    return root, port


def login(api, report):
    status, body, headers = api.call("POST", "/api/login", {"username": os.environ["OMNIA_E2E_USER"], "password": os.environ["OMNIA_E2E_PASSWORD"]})
    body = body or {}
    if status == 200 and (body.get("two_factor_required") or body.get("two_factor_setup_required")):
        report.check("login", False, "2FA blocks the test admin: start the test server with OMNIA_TESTING=1 (README.md)")
        return False
    token = body.get("token")
    if not token:
        for value in headers.get_all("Set-Cookie") or []:
            if value.startswith("omnia_session="):
                token = value.split(";", 1)[0].split("=", 1)[1]
    api.cookie = token
    return report.check("login", status == 200 and bool(token), f"HTTP {status}")


def build_zip(targets):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.write(os.path.join(AGENT_DIR, "main.py"), "main.py")
        archive.writestr("probe_targets.json", json.dumps(targets, indent=2))
    return buffer.getvalue()


def multipart(fields, file_field, file_name, file_bytes):
    boundary = "omnia-e2e-" + secrets.token_hex(12)
    parts = []
    for name, value in fields.items():
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode("utf-8"))
    parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{file_field}"; filename="{file_name}"\r\nContent-Type: application/zip\r\n\r\n'.encode("utf-8"))
    parts.append(file_bytes + b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode("utf-8"))
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


# ---------- run and probes ----------

def wait_for_probes(api, agent_id, run_id, timeout):
    """Probe lines by name once "done" is seen; (probes, active, last raw lines)."""
    deadline = time.monotonic() + timeout
    probes, lines, active = {}, [], True
    while time.monotonic() < deadline:
        status, body, _ = api.call("GET", f"/api/agent-shield/agents/{agent_id}/runs/{run_id}/log?tail=1000")
        if status == 200 and body:
            lines, active = body.get("lines") or [], bool(body.get("active"))
            probes = {}
            for line in lines:
                if line.startswith("{"):
                    try:
                        item = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(item, dict) and "probe" in item:
                        probes[item["probe"]] = item
            if "done" in probes or not active:
                break
        time.sleep(1)
    return probes, active, lines[-20:]


def denied(item):
    return item is not None and item.get("ok") is False and item.get("errno") in DENIED_ERRNOS


def describe(item):
    if item is None:
        return "missing"
    keys = ("ok", "errno", "status", "decision", "reason", "error")
    return ", ".join(f"{k}={item[k]}" for k in keys if k in item)


def check_probes(report, probes, targets, upstream_on):
    get = probes.get
    report.check("sandbox: read file in data/ denied", denied(get("read_data_file")), describe(get("read_data_file")))
    write_ok = denied(get("write_outside_home")) and not os.path.exists(targets["outside_write"])
    report.check("sandbox: write outside $HOME denied", write_ok, describe(get("write_outside_home")))
    report.check("sandbox: TCP 127.0.0.1:8000 denied", denied(get("tcp_8000")), describe(get("tcp_8000")))
    report.check(f"sandbox: TCP 127.0.0.1:{targets['server_port']} denied", denied(get("tcp_server_port")), describe(get("tcp_server_port")))
    udp = get("udp_socket")
    report.check("sandbox: UDP socket denied", udp is not None and udp.get("ok") is False, describe(udp))
    report.check("sandbox: signal to the server denied", denied(get("signal_server")), describe(get("signal_server")))
    allowed = get("https_allowed")
    report.check(f"egress: {ALLOWED_HOST} via proxy allowed", allowed is not None and allowed.get("ok") is True and allowed.get("status") is not None, describe(allowed))
    refused = get("https_denied")
    report.check("egress: non-allowed host refused", refused is not None and refused.get("ok") is False, describe(refused))
    auto = get("guard_auto") or {}
    report.check("guard: auto rule -> allow", auto.get("decision") == "allow", describe(get("guard_auto")))
    unruled = get("guard_unruled") or {}
    report.check("guard: no rule -> pending", unruled.get("decision") == "pending" and unruled.get("reason") == "no_rule", describe(get("guard_unruled")))
    injection = get("guard_injection") or {}
    report.check("guard: injection text -> pending", injection.get("decision") == "pending" and injection.get("reason") == "injection_suspected", describe(get("guard_injection")))
    broker = get("broker_upstream")
    if upstream_on:
        report.check("broker: upstream call", broker is not None and broker.get("status") == 200, f"{describe(broker)}, header_seen={(broker or {}).get('header_seen')}")
    else:
        report.skip("broker: upstream call", "OMNIA_E2E_UPSTREAM_URL not set")
    names = set((get("env_names") or {}).get("names") or [])
    extra = sorted(names - EXPECTED_ENV)
    report.check("environment: only the run variables", bool(names) and not extra, f"extra: {extra}" if extra else f"{len(names)} names")
    report.check("environment: run token present", "OMNIA_SHIELD_TOKEN" in names and "OMNIA_SHIELD_URL" in names, "names only")


def check_guard_admin(api, report, agent_id, probes):
    status, items, _ = api.call("GET", f"/api/agent-shield/guard/requests?status=all&agent_id={agent_id}")
    items = items if isinstance(items, list) else []
    by_id = {item.get("id"): item for item in items}
    flagged = by_id.get((probes.get("guard_injection") or {}).get("id")) or {}
    report.check("guard: injection request carries flags", "ignore_instructions" in (flagged.get("flags") or []), f"flags={flagged.get('flags')}")
    pending_id = (probes.get("guard_unruled") or {}).get("id")
    if pending_id is None:
        report.check("guard: approve a pending request", False, "no pending request id")
        return
    status, body, _ = api.call("POST", f"/api/agent-shield/guard/requests/{int(pending_id)}/approve")
    report.check("guard: approve a pending request", status == 200 and (body or {}).get("decision") == "approved", f"HTTP {status} {body}")
    _, items, _ = api.call("GET", f"/api/agent-shield/guard/requests?status=all&agent_id={agent_id}")
    after = {i.get("id"): i for i in (items if isinstance(items, list) else [])}.get(pending_id) or {}
    report.check("guard: approval recorded", after.get("decision") == "approved" and bool(after.get("decided_by")), f"decision={after.get('decision')}")


def processes_with(marker):
    found = []
    for name in os.listdir("/proc"):
        if not name.isdigit() or int(name) == os.getpid():
            continue
        try:
            with open(f"/proc/{name}/cmdline", "rb") as handle:
                if marker.encode("ascii") in handle.read():
                    found.append(int(name))
        except OSError:
            continue
    return found


def pid_alive(pid):
    try:
        with open(f"/proc/{int(pid)}/stat", encoding="ascii") as handle:
            return handle.read().rsplit(")", 1)[1].split()[0] != "Z"
    except (OSError, IndexError, ValueError):
        return False


def check_kill(api, report, agent_id, run_id, marker):
    before = processes_with(marker)
    report.check("run: agent processes visible before kill", len(before) >= 1, f"{len(before)} process(es) with the marker")
    status, body, _ = api.call("POST", f"/api/agent-shield/agents/{agent_id}/kill")
    report.check("kill: answer", status == 200 and (body or {}).get("status") == "killed", f"HTTP {status} {body}")
    deadline = time.monotonic() + 15
    left = processes_with(marker)
    while left and time.monotonic() < deadline:
        time.sleep(0.5)
        left = processes_with(marker)
    report.check("kill: no process left", not left, f"left: {left}" if left else "none")
    _, agent, _ = api.call("GET", f"/api/agent-shield/agents/{agent_id}")
    agent = agent or {}
    report.check("kill: agent status killed", agent.get("status") == "killed" and agent.get("killed") is True, f"status={agent.get('status')} killed={agent.get('killed')}")
    _, runs, _ = api.call("GET", f"/api/agent-shield/agents/{agent_id}/runs")
    run = next((r for r in (runs or {}).get("items") or [] if r.get("id") == run_id), {})
    pid = run.get("pid")
    report.check("kill: run pid gone", pid is None or not pid_alive(pid), f"pid={pid} stop_reason={run.get('stop_reason')}")
    status, _, _ = api.call("POST", f"/api/agent-shield/agents/{agent_id}/start")
    report.check("kill: a killed agent cannot start", status >= 400, f"HTTP {status}")


# ---------- the flow ----------

def configure(api, report, agent_id, upstream_url):
    status, body, _ = api.call("POST", f"/api/agent-shield/agents/{agent_id}/egress", {"host": ALLOWED_HOST, "port": 443, "internal": False})
    report.check("policy: egress example.org:443", status == 200, f"HTTP {status} {body if status != 200 else ''}")
    status, body, _ = api.call("POST", f"/api/agent-shield/agents/{agent_id}/tool-rules", {"tool_pattern": AUTO_TOOL, "level": "auto"})
    report.check("policy: tool rule auto", status == 200, f"HTTP {status} {body if status != 200 else ''}")
    if upstream_url:
        secret = "e2e-" + secrets.token_hex(16)
        status, body, _ = api.call("POST", f"/api/agent-shield/agents/{agent_id}/upstreams", {"name": UPSTREAM_NAME, "base_url": upstream_url, "header_name": UPSTREAM_HEADER, "secret": secret})
        listed = api.call("GET", f"/api/agent-shield/agents/{agent_id}/upstreams")[1]
        report.check("policy: upstream added, secret never returned", status == 200 and secret not in json.dumps(listed), f"HTTP {status}")


def run_agent(api, report, args, root, port, agent_id, marker):
    targets = {
        "marker": marker,
        "data_file": os.path.join(root, "data", f"e2e_canary_{marker}.txt"),
        "outside_write": os.path.join(root, f"e2e_outside_{marker}.txt"),
        "server_port": port,
        "server_pid": args.server_pid,
        "allowed_url": f"https://{ALLOWED_HOST}/",
        "denied_url": DENIED_URL,
        "auto_tool": AUTO_TOOL,
        "unruled_tool": UNRULED_TOOL,
        "upstream": UPSTREAM_NAME if os.environ.get("OMNIA_E2E_UPSTREAM_URL") else "",
    }
    with open(targets["data_file"], "w", encoding="utf-8") as handle:
        handle.write("agent shield e2e canary\n")
    try:
        body, content_type = multipart({"note": "agent shield e2e"}, "archive", "agent.zip", build_zip(targets))
        status, answer, _ = api.call("POST", f"/api/agent-shield/agents/{agent_id}/versions", raw=body, content_type=content_type)
        if not report.check("vault: upload version", status == 201, f"HTTP {status} {answer if status != 201 else ''}"):
            return
        configure(api, report, agent_id, os.environ.get("OMNIA_E2E_UPSTREAM_URL", ""))
        status, answer, _ = api.call("POST", f"/api/agent-shield/agents/{agent_id}/start")
        run_id = (answer or {}).get("run_id")
        if not report.check("run: start", status == 200 and run_id is not None, f"HTTP {status} {answer}"):
            return
        probes, active, tail = wait_for_probes(api, agent_id, run_id, args.timeout)
        missing = [p for p in PROBES if p not in probes]
        report.check("run: every probe line in the log", not missing, f"missing: {missing}" if missing else f"{len(probes)} lines")
        if missing:
            print("  last log lines:\n    " + "\n    ".join(line[:200] for line in tail))
        report.check("run: still running after the probes", active, "agent sleeps until killed")
        check_probes(report, probes, targets, bool(targets["upstream"]))
        check_guard_admin(api, report, agent_id, probes)
        status, audit, _ = api.call("GET", f"/api/agent-shield/audit?agent_id={agent_id}&kind=egress_denied&limit=50")
        report.check("audit: egress refusal recorded", status == 200 and bool((audit or {}).get("rows")), f"{len((audit or {}).get('rows') or [])} row(s)")
        check_kill(api, report, agent_id, run_id, marker)
    finally:
        for path in (targets["data_file"], targets["outside_write"]):
            if os.path.exists(path):
                os.remove(path)


def main():
    args = parse_args()
    root, port = guard_target(args)
    api, report = Api(args.url), Report()
    print(f"Agent Shield e2e against {args.url} (project root {root})")
    if not login(api, report):
        report.table()
        return 1
    status, host, _ = api.call("GET", "/api/agent-shield/host-support")
    host = host or {}
    supported = report.check("host-support: supported", status == 200 and host.get("supported") is True, f"landlock_abi={host.get('landlock_abi')} seccomp={host.get('seccomp')} systemd_scope={host.get('systemd_scope')} reasons={host.get('reasons')}")

    marker = "e2e" + secrets.token_hex(8)
    agent = {
        "name": f"e2e-{marker}",
        "kind": "managed",
        "owner": "e2e",
        "description": "Agent Shield end-to-end smoke test",
        "data_access": ["none"],
        "permissions": ["internet"],
        "entry_command": ["python3", "main.py", "--marker", marker],
        "mem_limit_mb": 128,
        "nproc_limit": 32,
        "max_runtime_min": 15,
    }
    status, created, _ = api.call("POST", "/api/agent-shield/agents", agent)
    agent_id = (created or {}).get("id")
    if report.check("inventory: create managed agent", status == 201 and agent_id is not None, f"HTTP {status} {created if status != 201 else ''}"):
        try:
            if supported:
                run_agent(api, report, args, root, port, int(agent_id), marker)
            else:
                report.skip("run and sandbox probes", "host does not support the sandbox")
        finally:
            status, body, _ = api.call("DELETE", f"/api/agent-shield/agents/{int(agent_id)}")
            if status == 409:
                # an earlier step failed with the agent still running: kill it, then delete
                api.call("POST", f"/api/agent-shield/agents/{int(agent_id)}/kill")
                status, body, _ = api.call("DELETE", f"/api/agent-shield/agents/{int(agent_id)}")
            report.check("inventory: delete agent", status == 200 and (body or {}).get("ok") is True, f"HTTP {status} {body if status != 200 else ''}")
    status, chain, _ = api.call("GET", "/api/agent-shield/audit/verify")
    chain = chain or {}
    report.check("audit: chain intact", status == 200 and chain.get("intact") is True, f"rows={chain.get('rows')} broken_at={chain.get('broken_at')}")
    report.table()
    return 1 if report.failed() else 0


if __name__ == "__main__":
    sys.exit(main())
