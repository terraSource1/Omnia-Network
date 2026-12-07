# Agent Shield — protection for your own AI agents (session 14)

Agent Shield keeps an inventory of every AI agent the company uses and runs the company's **own** agents
inside a closed Linux sandbox on the Omnia server. It is Admin only (menu **Agent Shield**, area
*settings*). It is not **Omnia Shield**, which is virtual patching of vulnerable devices (`S12_SHIELD.md`).

What Omnia does for a managed agent:

1. **Vault.** Every uploaded version is encrypted at rest and its list of files is signed with Omnia's
   Ed25519 key. You can go back to an older version. A change to the files is detected and stops the run.
2. **Sandbox.** The agent runs under Landlock (files and TCP), seccomp, resource limits and its own process
   group.
3. **Egress.** The agent reaches the network only through Omnia's local proxy, and only the hosts on its
   allow-list.
4. **Secrets broker.** Omnia keeps the agent's API keys and adds them to outgoing calls. The agent never
   sees them.
5. **Guard.** Before using a tool the agent asks Omnia "may I run tool X?". The answer follows the rule
   levels `off` / `suggest` / `confirm` / `auto`; `confirm` waits for an Admin.
6. **Audit and kill switch.** Everything goes into a hash-chained log. Each agent can be stopped or killed,
   and **Stop all agents** kills every run at once.
7. **Inventory.** Managed agents (run here) and external ones (recorded only), each with a rule-based risk
   level and the reasons for it.

## Honest limits

Read these before relying on Agent Shield. The same text is shown on the overview tab.

- **"Nobody can copy the agent" is only partly true.** While an agent runs, its files are unpacked on the
  server. Root, and the OS user Omnia runs as, can read them. The key that encrypts the vault is on the same
  server (`data/keys/secret.key`). What Omnia guarantees is **integrity** (any change to the files is
  detected and stops the run) and **encryption at rest**.
- **The guard only sees the tools an agent asks about.** An agent that does not ask is held back by the
  sandbox and the proxy, not by the guard.
- **An upstream service can echo the key back in its answer.** Omnia keeps the key away from the agent's
  requests, but cannot stop a service from repeating it in a response.

## Host requirements

- **Linux 6.12 or newer** (Landlock ABI 6). With an older kernel the overview says
  `landlock_abi_too_old` and *Start* is refused. Windows and macOS are not supported: agents can still be
  recorded in the inventory, but not run.
- **seccomp** filters (any current distribution kernel).
- **Recommended: a systemd user scope.** When Omnia runs as a systemd user unit and
  `systemd-run --user --scope` works, each run gets its own scope with `MemoryMax`, `TasksMax` and
  `CPUQuota=50%`, outside Omnia's own 384 MB limit. Without it the memory limit is capped at 128 MB and is
  enforced only by Omnia's check every 5 seconds.
- At most **2 runs at once** (1 with `OMNIA_PROFILE=lite`, where the memory limit is 256 MB).

The overview tab shows what this host supports (`GET /api/agent-shield/host-support`).

## Packaging an agent

An agent version is a **zip** of its code plus a **start command** stored on the agent.

The zip:

- at most 50 MB compressed, 200 MB unpacked, 5000 entries;
- relative paths only: no absolute paths, no `..`, no backslashes, no symlinks or special files, no
  duplicates;
- only the executable bit is kept (files become 0444 or 0555, read-only);
- bring every dependency with you (for example a `vendor/` folder). The run has no shell and the app folder
  is read-only.

The start command is a list of arguments, **one per line** in the form. It is run as is, never through a
shell. The first argument is either a file inside the zip (for example `bin/agent`, with the executable bit)
or one of the interpreters `python3`, `node`, `java`, `bun`, `deno` found in `/usr/bin` or `/usr/local/bin`.

```
python3
main.py
--mode=worker
```

```
agent.zip
├── main.py
└── vendor/            # third-party packages, added to sys.path by main.py
```

Inside the sandbox:

- the app folder is read-only; `HOME` and `TMPDIR` point to the run's `work/` folder, the only writable place.
  It is deleted when the run ends;
- stdout and stderr go to the run log (2 MB, rotated once), shown in the agent tab;
- TCP connections are allowed only to Omnia's proxy port. There is no UDP, so no direct DNS: let the proxy
  resolve host names (use `HTTPS_PROXY`, which clients send as `CONNECT host:443`);
- `/proc`, `/home`, the Omnia folder and every other path outside the system libraries are not readable.

Limits per agent: memory 64–2048 MB, processes 4–256, run time in minutes (0 = no limit). Going over a limit
kills the run and raises an `AGENT_LIMIT_EXCEEDED` alert.

## Environment of the agent

The process starts with a clean environment. Nothing of the server is inherited.

| Variable | Value |
|---|---|
| `OMNIA_SHIELD_TOKEN` | 64 hex characters, valid for this run only (revoked on stop or kill) |
| `OMNIA_SHIELD_URL` | `http://127.0.0.1:<port>/_omnia` (guard and secrets broker) |
| `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, `https_proxy` | `http://omnia:<token>@127.0.0.1:<port>` |
| `NO_PROXY`, `no_proxy` | `127.0.0.1,localhost` |
| `PATH` | `/usr/local/bin:/usr/bin:/bin` |
| `HOME`, `TMPDIR` | the run's `work/` folder |
| `LANG` | `C.UTF-8` |

Every request to `OMNIA_SHIELD_URL` carries the token in the `X-Omnia-Shield-Token` header. Through the
proxy, the token travels in `Proxy-Authorization` (the `omnia:<token>@` part of `HTTPS_PROXY`).

Python's `urllib` and `requests` use `HTTPS_PROXY` by themselves. Node's built-in `fetch` does not on every
version: use a proxy-aware client (for example undici's `EnvHttpProxyAgent`). A client that ignores the
proxy simply cannot connect.

## Calling the guard

`POST $OMNIA_SHIELD_URL/guard/check` with `{tool, action?, target?, args?, text?}`:

- `tool`: 1–128 characters of `A-Z a-z 0-9 . _ : / -`;
- `action` at most 128 characters, `target` at most 512;
- `args`: any JSON, at most 16 KB;
- `text`: at most 64 KB, the content the agent is about to act on (an email body, a web page...). Omnia
  checks it, `args` and `target` with fixed injection rules.

The answer is `{id, decision, reason}` with `decision` = `allow`, `deny` or `pending`. While `pending`, ask
`GET $OMNIA_SHIELD_URL/guard/decision/<id>` until it changes. An Admin answers in the **Approvals** tab; with
no answer the request is denied after 15 minutes. At most 60 checks per minute per run, then `deny` with
reason `rate_limited`.

Rule levels (tab *Agent*, *Tool rules*): exact tool name first, then the longest `prefix*`, then `*`.
With no rule the level is `confirm`.

| Level | Answer |
|---|---|
| `off` | deny |
| `suggest` | deny, recorded as *suggested* so the Admin sees what the agent wanted |
| `confirm` | pending until an Admin approves or rejects (15 minutes) |
| `auto` | allow, unless an injection rule matched: then `confirm` |

Python (standard library only):

```python
import json, os, time, urllib.request

BASE = os.environ["OMNIA_SHIELD_URL"]
TOKEN = os.environ["OMNIA_SHIELD_TOKEN"]

def _call(method, path, body=None):
    req = urllib.request.Request(BASE + path, method=method,
                                 data=None if body is None else json.dumps(body).encode(),
                                 headers={"X-Omnia-Shield-Token": TOKEN, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as res:
        return json.load(res)

def may_i(tool, target=None, args=None, text=None):
    answer = _call("POST", "/guard/check", {"tool": tool, "target": target, "args": args, "text": text})
    while answer["decision"] == "pending":
        time.sleep(5)
        answer = _call("GET", f"/guard/decision/{answer['id']}")
    return answer["decision"] == "allow"

if may_i("email.send", target="customer@example.com", text=body_of_the_mail):
    send_the_mail()
```

Node (18 or newer, built-in `fetch`; the calls go to 127.0.0.1, so no proxy is involved):

```js
const BASE = process.env.OMNIA_SHIELD_URL;
const HEADERS = { 'X-Omnia-Shield-Token': process.env.OMNIA_SHIELD_TOKEN, 'Content-Type': 'application/json' };

async function mayI(tool, { target, args, text } = {}) {
    let res = await fetch(`${BASE}/guard/check`, { method: 'POST', headers: HEADERS, body: JSON.stringify({ tool, target, args, text }) });
    let answer = await res.json();
    while (answer.decision === 'pending') {
        await new Promise(r => setTimeout(r, 5000));
        res = await fetch(`${BASE}/guard/decision/${answer.id}`, { headers: HEADERS });
        answer = await res.json();
    }
    return answer.decision === 'allow';
}
```

## Calling an upstream service through the secrets broker

An Admin adds an upstream in the agent tab: a **name** (for example `openai`), an https **base URL**, the
**header** that carries the key (for example `Authorization`) and the **key** itself, as the full header
value (`Bearer sk-...`). The key is write-only: it is never shown again and never written to the audit.

The agent calls `$OMNIA_SHIELD_URL/u/<name>/<rest of the path>`. Omnia removes any `Authorization`,
`Proxy-Authorization`, `X-Api-Key`, `Cookie` and `<header>` the agent sent, adds the key, and forwards the
call to `<base URL>/<rest of the path>`. Methods GET, POST, PUT, PATCH, DELETE; request body at most 10 MB,
answer at most 50 MB, 120 s timeout. Each call is recorded (name, method, path without the query, status,
bytes).

Python:

```python
import json, os, urllib.request

req = urllib.request.Request(
    os.environ["OMNIA_SHIELD_URL"] + "/u/openai/v1/chat/completions",
    method="POST",
    data=json.dumps({"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "Hello"}]}).encode(),
    headers={"X-Omnia-Shield-Token": os.environ["OMNIA_SHIELD_TOKEN"], "Content-Type": "application/json"})
with urllib.request.urlopen(req, timeout=120) as res:
    print(json.load(res))
```

Node:

```js
const res = await fetch(`${process.env.OMNIA_SHIELD_URL}/u/openai/v1/chat/completions`, {
    method: 'POST',
    headers: { 'X-Omnia-Shield-Token': process.env.OMNIA_SHIELD_TOKEN, 'Content-Type': 'application/json' },
    body: JSON.stringify({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: 'Hello' }] }),
});
console.log(await res.json());
```

Most SDKs accept a base URL: point it at `$OMNIA_SHIELD_URL/u/<name>` and give them any placeholder key
plus the `X-Omnia-Shield-Token` header.

## Other network access

Other hosts are reached through the proxy (`HTTPS_PROXY`), and only when they are on the agent's
**allowed network destinations**: a host name or IP with a port, or `*.example.com` for every subdomain.
Whatever the list says, the proxy refuses loopback, this server's own addresses, link-local, multicast,
CGNAT, documentation and broadcast ranges. Private addresses (RFC 1918, `fc00::/7`) are allowed only for an
entry marked **internal network**. Each refusal is recorded and raises an `AGENT_EGRESS_BLOCKED` alert (at
most one per agent per hour).

## In the Omnia interface

- **Overview:** counts, what this host supports, the red **Stop all agents** button and the honest limits.
- **Inventory:** add or edit managed and external agents, with the data they see, what they may do, the
  owner, the next review and the risk with its reasons.
- **Agent:** start, stop, kill, re-enable, live status and the log tail; limits and start command; versions
  (upload, activate an older one, check the files); allowed destinations; upstream keys; tool rules; the
  agent's tool requests.
- **Approvals:** pending tool requests of every agent, with tool, target, arguments and injection flags.
- **Audit log:** the chain with filters and **Verify chain** (intact, or broken at entry N).

Killing an agent (by an Admin, by **Stop all agents** or because its files changed) leaves it **blocked**
until an Admin re-enables it.

Alerts go through the usual threat engine: `AGENT_TAMPERED` (high), `AGENT_SANDBOX_VIOLATION` (high),
`AGENT_INJECTION_SUSPECTED` (medium), `AGENT_EGRESS_BLOCKED` (low), `AGENT_LIMIT_EXCEEDED` (low).

API: `/api/agent-shield/…`, Admin only (routes in `backend/src/agent_shield/routes_*.rs`). UI test:
`node backend/tests/test_agent_shield_ui.js`.
