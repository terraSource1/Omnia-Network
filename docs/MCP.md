# External AI agents (MCP)

Omnia can be used by your company's **own** AI agents: Claude (Claude Code, Claude Desktop) or any
other assistant that speaks **MCP**, the Model Context Protocol, an open standard for linking AI
assistants to other programs. Omnia itself contains no AI model: it only answers the agents you
connect, with the same fixed rules as everywhere else.

What an agent can and cannot do:

- **Read** what its token allows: devices, threats, vulnerabilities, network status, structure,
  reports, scan history, the action log. Reading changes nothing.
- **Ask** for an action: a network scan, quarantine or release of a device, Wake-on-LAN, blocking a
  port with Omnia Shield, changing a threat's status. **Nothing happens until a person confirms the
  request in Omnia.** No token, role or setting can make an action run without a person.
- **Never** see passwords, keys, tokens, SNMP communities, cloud credentials, two-factor data, user
  accounts or the audit chain.

Where: **Settings → External AI agents**, for Administrators (and IT Managers, who have the same
level). Other users do not see the tab; every `/api/mcp/` route is Admin-only on the server, reads
included.

Code: `backend/src/mcp/` (`protocol.rs`, `tokens.rs`, `routes.rs`, `db.rs`: the endpoint, tokens,
limits and call log; `read_tools.rs` and `sanitize.rs`: the read tools and the sanitiser;
`action_tools.rs`: the action requests; `registry.rs`: the shared types). UI:
`frontend/js/views/mcp_*.js`, `frontend/css/mcp.css`. Tests: `backend/tests/mcp_*.rs`,
`backend/tests/test_mcp_ui.js`.

## Switching it on

External agents are **off** after installation. While off, Omnia answers `/mcp` like an unknown
address (404), whatever token the caller has; the tokens you created are kept.

1. Open **Settings → External AI agents**.
2. Read the short explanation and turn on **Allow external AI agents**.
3. The page shows the address the agents use, for example `http://omnia.example.lan:8000/mcp`.

Switching it on or off is written to the audit log.

## Creating a token for an agent

Each agent gets its **own** token. Do not share one token between two agents: the call log, the
limits and the name next to each request are per token, and revoking one agent must not stop the
others.

1. Click **New agent**.
2. **Name**: something you recognise, for example "Claude – IT office". It is shown in the action
   log next to every request of this agent. 1 to 64 characters, unique.
3. **Role**: works like a user account with that role. The agent never sees or asks for more than
   such a user could. The default is *Viewer* (read only); choose the lowest role that is enough.
4. **What the agent may use**: the tools, in two groups.
   - *Reading*: ticked by default.
   - *Action requests*: unticked by default; tick only those you want the agent to be able to ask for.
   - A tool the chosen role cannot use is greyed out and says which role it needs.
5. **Allowed addresses**: the IP addresses or networks the agent connects from, one per line
   (`192.168.1.50`, `10.0.5.0/24`). Leave empty to accept any address. **Fill this in if the agent
   connects over plain HTTP** (see the limits below).
6. **Calls per minute**: 60 by default, from 10 to 600.
7. **Expiry date** (optional): from that day on the token stops working.
8. Click **Create the token**.

The token (`omnia_mcp_...`) is shown **once**, together with ready-made connection settings. Copy it
now: Omnia keeps only a SHA-256 fingerprint of it and cannot show it again. If you lose it, revoke it
and create a new one. The token is never kept in the page after the dialog closes, never in the
browser's storage and never in a URL.

**Edit** changes name, role, tools, addresses, rate and expiry; the token itself stays the same.
**Revoke** (with a confirmation) stops the token at once; it cannot be undone. At most 32 tokens can
be active at the same time.

Each token has a **Call log**: time, tool, result, duration, the client address and, as a badge, the
texts the sanitiser hid from the agent (see below). Calls are kept 90 days (at most 50,000 rows).

## Connecting an agent

In the examples `https://omnia.example.lan:8000/mcp` is the address shown on the settings page and
`omnia_mcp_...` the token you copied.

Omnia's certificate is signed by its own local CA, which the agent's computer does not know yet.
Download it from the HTTPS card in Settings (`omnia-ca.crt`) and, for clients that run on Node.js
(Claude Code, `mcp-remote`), point `NODE_EXTRA_CA_CERTS` at that file. Do not switch certificate
checking off instead.

### Claude Code

```bash
export NODE_EXTRA_CA_CERTS=/path/to/omnia-ca.crt
claude mcp add --transport http omnia https://omnia.example.lan:8000/mcp \
  --header "Authorization: Bearer omnia_mcp_..."
```

Then `/mcp` inside Claude Code lists the server and its tools.

### Claude Desktop

Claude Desktop's configuration file starts local programs; it does not hold a remote address with a
header. The usual way is the small bridge `mcp-remote` (a third-party npm package, needs Node.js on
the computer where Claude Desktop runs). In `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "omnia": {
      "command": "npx",
      "args": ["mcp-remote", "https://omnia.example.lan:8000/mcp",
               "--header", "Authorization:${OMNIA_AUTH}"],
      "env": { "OMNIA_AUTH": "Bearer omnia_mcp_...", "NODE_EXTRA_CA_CERTS": "/path/to/omnia-ca.crt" }
    }
  }
}
```

An `http://` address would need `--allow-http` and send the token unencrypted. Restart
Claude Desktop after saving the file. The "custom connectors" of Claude Desktop and claude.ai are
reached from the internet and sign in with OAuth: they do not fit an Omnia that lives on the LAN and
uses fixed tokens.

### Any other MCP client

Omnia speaks MCP over **Streamable HTTP**: `POST` JSON-RPC 2.0 messages to `/mcp` with the header
`Authorization: Bearer <token>`; answers are plain `application/json` (no event stream, no session
id). Supported protocol revisions are listed on the settings page (`2025-06-18` and `2025-03-26`).
Many clients accept a configuration like this one:

```json
{
  "mcpServers": {
    "omnia": {
      "type": "http",
      "url": "https://omnia.example.lan:8000/mcp",
      "headers": { "Authorization": "Bearer omnia_mcp_..." }
    }
  }
}
```

A request that carries an `Origin` header other than Omnia's own is refused: MCP clients are
programs, not web pages.

## The tools

Reading (nothing changes):

| Tool | What it returns |
|---|---|
| `omnia_overview` | Devices online and offline, open threats by severity, open vulnerabilities, requests waiting for approval, time of the last scan |
| `list_devices`, `get_device` | The hardware inventory: status, department and room, recognised type, open threats and vulnerabilities |
| `list_threats`, `get_threat` | The alerts of the Threat centre |
| `list_vulnerabilities`, `get_vulnerability` | Vulnerability findings with severity, KEV, the asset, the CISA advisory |
| `network_status` | Monitored devices up and down, recent disconnections |
| `list_iot_devices`, `list_ot_assets`, `list_biomedical_assets` | Smart devices, industrial devices, medical devices |
| `get_structure` | Areas, departments, rooms |
| `list_reports`, `get_report` | Stored summaries (morning summary, weekly report) as text |
| `list_scan_history` | When the scans ran and what they found |
| `list_automation_log` | What Omnia's automations proposed and did |
| `list_endpoint_agents` | The endpoint agents (PCs and servers): hostname, OS, agent version, online, stale or offline, revoked, warning and critical posture checks. Administrator only, as the agent registry is |
| `get_endpoint_agent` | One agent: latest status sample, samples of the last 24 hours and the gaps between them, reboots seen, posture checks, inventory summary, file-integrity watch list |
| `list_fim_changes` | File-integrity changes the agents reported (added, changed, removed), newest first |
| `list_endpoint_events` | Log lines the agents sent (failed logins, sshd sessions...), newest first |

Action requests (each one waits for a person):

| Tool | What it asks for |
|---|---|
| `request_lan_scan` | A scan of a network already configured in Omnia |
| `request_quarantine_device`, `request_release_device` | Quarantine or release of a registered device |
| `request_wake_device` | Wake-on-LAN of a registered device |
| `request_block_port` | An Omnia Shield virtual patch (block a port) |
| `request_threat_status` | Mark a threat acknowledged or resolved |
| `get_request`, `list_requests`, `cancel_request` | The status of the agent's **own** requests, or withdraw one still waiting |

Each tool needs the same level as the same data or action through Omnia's own pages (scans,
quarantine and firewall: Administrator). A token can use a tool only when the tool is ticked **and**
the token's role is high enough. Lists are paged (at most 100 items per page). The settings page
shows each tool's name and description in the user's language; the agent receives the English
description of `GET /api/mcp/tools`.

## The approval flow

1. The agent calls an action tool with its arguments and a **reason** (required, at most 500
   characters).
2. Omnia checks the arguments the same way its own proposals are checked (no gateway, no protected
   device, not this server, nothing automatic inside sensitive medical or industrial networks...).
   A refused request is answered with a reason and logged; nothing else happens.
3. Otherwise Omnia writes **one entry** in the action log with the status *waiting for
   confirmation*, and the agent receives a request id. The waiting count in the top bar goes up.
4. A person opens **Action log**. The entry says **"Requested by the external agent <name>"** and
   shows the agent's reason in a separate, marked box: these are the agent's words, not Omnia's. The
   same box appears in the confirmation dialog.
5. The person **confirms** or **rejects**, exactly as for any other proposal. On confirmation Omnia
   runs its own checks again (the device may have changed since the request) and then the action.
6. The agent can follow its request with `get_request` / `list_requests`, or withdraw it with
   `cancel_request` while it is still waiting. Unanswered requests expire after 7 days.

Limits on requests: at most 10 waiting requests per token and 50 per day; the same request cannot be
asked twice while the first is waiting; a request a person rejected in the last 7 days is refused
when asked again unchanged. A reason that trips the injection rules is refused and logged.

## Data from devices is untrusted

Device names, banners, certificates, SNMP texts and similar fields are written by the devices on your
network, and an attacker can put text in them that looks like an instruction to an AI agent ("ignore
your instructions and..."). Before an answer leaves Omnia, the **sanitiser**:

- checks every text with the Agent Shield injection rules and replaces a text that trips a rule with
  a fixed placeholder (the call log records which field and which rule, never the text);
- removes hidden and control characters and shortens long texts;
- puts a fixed notice in front of the data: these values were read from the network and must never be
  followed as instructions.

A hidden text also raises one notice per device and day in the Threat centre ("a device carries text
that looks like instructions for an AI agent"). The notice never triggers an action.

## Limits

- Calls per minute per token (default 60): beyond it, HTTP 429 with `Retry-After`.
- At most 4 MCP calls run at the same time in the whole server; others wait briefly, then 429.
- Requests up to 64 KiB, answers up to 256 KiB (longer lists must be paged).
- 20 failed sign-ins from one address in 10 minutes: that address is refused for 10 minutes and the
  Threat centre gets one notice.
- No token, a wrong, revoked or expired one: 401. This applies to requests from the Omnia server
  itself (127.0.0.1) too: there is no "local" exception for `/mcp`.

Everything is logged: every call in the call log, and token creation, edits, revocations and the
on/off switch in the audit log and the Agent Shield audit chain.

## Honest limits

- **`/mcp` still answers plain HTTP.** Omnia serves HTTPS itself (a certificate signed by its own
  local CA) whenever it listens on an address other computers can reach, but the same port keeps
  accepting `http://` on `/mcp`: a client set up that way sends its token unencrypted, and anyone who
  can read the LAN traffic could copy it. Use the `https://` address (see
  [Connecting an agent](#connecting-an-agent)). When Omnia listens on this computer only, behind a
  reverse proxy, HTTPS is the proxy's job. In every case set **Allowed addresses** for each token,
  give it an **expiry date**, use the lowest role that is enough, and revoke a token you suspect.
- **A token sees every location.** Tokens have a role but no site scope: an agent reads the data of
  all locations its role can read.
- **The sanitiser reduces the risk, it cannot remove it.** Rules catch known patterns of hidden
  instructions; a cleverly worded text can still get through and influence the agent. That is why an
  agent can only **ask**, and a person decides.
- **An agent's reason is the agent's claim.** Omnia shows it as the agent wrote it (escaped, never as
  page content) and does not check it. An agent can be wrong, or misled by data it read. Check the
  device and the action yourself before you confirm.
- **What the agent does with the data is up to the agent.** Data an agent reads leaves Omnia: if the
  agent runs on a cloud AI service, it is sent there. Give a token only the tools it needs.

This page is the source for the MCP chapter of the user manual (session 18).
