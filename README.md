<p align="center">
  <img src="docs/images/banner.webp" alt="Omnia: see every device, server and threat on your network, from one self-hosted dashboard" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img alt="Licence: AGPL-3.0-only" src="https://img.shields.io/badge/licence-AGPL--3.0--only-22d3a6?style=flat-square"></a>
  <img alt="Written in Rust" src="https://img.shields.io/badge/server-Rust-38bdf8?style=flat-square">
  <img alt="Vanilla JavaScript, no framework" src="https://img.shields.io/badge/UI-vanilla%20JS-38bdf8?style=flat-square">
  <img alt="Runs in 2 GB of RAM" src="https://img.shields.io/badge/RAM-2%20GB%20machines-38bdf8?style=flat-square">
  <img alt="Interface in 5 languages" src="https://img.shields.io/badge/UI-EN%20%C2%B7%20IT%20%C2%B7%20DE%20%C2%B7%20FR%20%C2%B7%20ES-93a4b8?style=flat-square">
  <img alt="Status: in development" src="https://img.shields.io/badge/status-in%20development-f59e0b?style=flat-square">
</p>

<p align="center">
  <b>Omnia</b> finds the devices on your network, keeps the inventory, watches servers and PCs,<br>
  spots threats and collects the evidence auditors ask for. On your own hardware, with no cloud and no AI.
</p>

<p align="center">
  <sub>Made by <b>TerraSource</b> · free for everyone, every feature included, under the AGPL-3.0</sub>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#features">Features</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="#contributing">Contributing</a>
</p>

> [!WARNING]
> **Omnia is in active development and has no stable release yet.** Expect breaking changes, run it
> only inside a trusted network and never expose it to the internet. See [SECURITY.md](SECURITY.md).

---

## Why Omnia

|  |  |
|---|---|
| 🧭 **One view of everything** | Network scan, device inventory, servers, PCs, printers, switches, industrial machines, smart devices, cloud accounts and security news: one place instead of five tools. |
| 🏠 **Yours, not a cloud's** | Omnia runs on a machine in your network. There is no telemetry and no account with us; nothing leaves your network unless an administrator turns it on. |
| 🪶 **Light and simple** | One Rust binary and one SQLite file. About 27 MB of RAM at rest, ~75 MB in normal work: it runs on a mini PC with 2 GB of RAM. |
| 📏 **Fixed, readable rules** | No AI model and no black box. Every alert comes from a rule you can read, and Omnia never changes your network by itself: it proposes, an administrator decides. |
| 🌍 **Free for everyone** | Community open source under the AGPL-3.0. Nothing is sold, there are no licence tiers and every installation has every feature. |

## Features

<table>
<tr>
<td width="50%" valign="top">
<h3>🔎 Network and devices</h3>
<ul>
  <li>Subnet scans (ARP, ping, open ports), new and rogue device detection, ARP-spoofing and IP-conflict alerts</li>
  <li>Device inventory by site, building and room, with ready-made layouts for offices, production halls, shops and warehouses</li>
  <li>Online/offline history, disconnection log and Wake-on-LAN</li>
  <li>3D network topology map</li>
</ul>
</td>
<td width="50%" valign="top">
<h3>📡 Monitoring</h3>
<ul>
  <li>SNMP v2c/v3 (read only) and traps for switches, routers, printers and UPS</li>
  <li>NetFlow, IPFIX and sFlow: who talks to whom, top talkers</li>
  <li>Service, port and certificate checks, metrics and charts</li>
  <li>Daily read-only backups of switch, router and firewall configurations, with diffs</li>
</ul>
</td>
</tr>
<tr>
<td valign="top">
<h3>💻 Servers and endpoints</h3>
<ul>
  <li>Omnia agent for Windows and Linux: inventory, health and security posture, <b>read only</b></li>
  <li>No agent needed: Linux over SSH, Windows over WinRM (packages, ports, updates, Defender status)</li>
  <li>Logs, failed logins and file integrity monitoring</li>
  <li>Industrial machines (OT) and smart devices (IoT) recognised with light, read-only checks</li>
</ul>
</td>
<td valign="top">
<h3>🛡️ Security</h3>
<ul>
  <li>Threat center with public advisories (CISA KEV, CERT bulletins) matched against <b>your</b> devices</li>
  <li>Vulnerabilities per device and per installed package</li>
  <li>Malware scanning with YARA rules and hash lists</li>
  <li>Virtual patching proposals and firewall rules that an administrator applies one by one</li>
</ul>
</td>
</tr>
<tr>
<td valign="top">
<h3>📋 Evidence for NIS2, GDPR and ISO 27001</h3>
<ul>
  <li>For each measure: the evidence Omnia holds, found or missing (never a &quot;compliant&quot; stamp)</li>
  <li>NIS2 incident drafts with deadlines; Omnia never sends anything to an authority itself</li>
  <li>PDF reports: inventory, security, NIS2, morning and weekly summaries</li>
</ul>
</td>
<td valign="top">
<h3>🔐 Built to be trusted</h3>
<ul>
  <li>Built-in HTTPS on the same port, with a local certificate authority</li>
  <li>Two-step login for every administrator, rescue key and recovery codes</li>
  <li>Roles per site and department, enforced by the server</li>
  <li>Self-defence: login throttling, audit log, integrity checks; no browser can save an Omnia password</li>
</ul>
</td>
</tr>
</table>

Also inside: a maintenance calendar, rule-based automations ("Autopilot") that always ask before acting, read-only checks of AWS, Azure and GCP accounts, alerts by e-mail, Telegram or webhook, and an optional [MCP](docs/MCP.md) endpoint for your own AI agents.

## Screenshots

All screenshots come from a fresh installation filled with invented demo data (documentation addresses such as `192.0.2.x`). The images follow your GitHub theme: light or dark.

**Structure monitor**: places, rooms and every device in them, online or offline at a glance.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/screenshots/structure-desktop-dark.webp">
  <img alt="Structure monitor with a production plant, its rooms and devices" src="docs/images/screenshots/structure-desktop-light.webp">
</picture>

**Hardware inventory**: every PC, terminal, printer and access point, searchable and exportable.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/screenshots/inventory-desktop-dark.webp">
  <img alt="Hardware inventory table with status, type, room, IP and MAC address" src="docs/images/screenshots/inventory-desktop-light.webp">
</picture>

<details>
<summary><b>More screenshots</b>: 3D topology, compliance evidence, threat center, phone</summary>
<br>

**Network topology in 3D**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/screenshots/topology-desktop-dark.webp">
  <img alt="Interactive 3D map of the network devices" src="docs/images/screenshots/topology-desktop-light.webp">
</picture>

**Evidence for NIS2, GDPR, ISO 27001 and ACN**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/screenshots/compliance-desktop-dark.webp">
  <img alt="Table of NIS2 measures with evidence found or missing" src="docs/images/screenshots/compliance-desktop-light.webp">
</picture>

**Threat center and security news**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/screenshots/threats-desktop-dark.webp">
  <img alt="Threat center with attacks in progress, quarantined devices and security advisories" src="docs/images/screenshots/threats-desktop-light.webp">
</picture>

**On your phone**

<p>
  <img alt="Structure monitor on a phone, light theme" src="docs/images/screenshots/structure-mobile-light.webp" width="24%">
  <img alt="Hardware inventory on a phone, light theme" src="docs/images/screenshots/inventory-mobile-light.webp" width="24%">
  <img alt="Structure monitor on a phone, dark theme" src="docs/images/screenshots/structure-mobile-dark.webp" width="24%">
  <img alt="Hardware inventory on a phone, dark theme" src="docs/images/screenshots/inventory-mobile-dark.webp" width="24%">
</p>

</details>

## How it works

<p align="center">
  <img src="docs/images/architecture.webp" alt="Omnia watches the network through scans, SNMP, flows, agents, SSH/WinRM and cloud APIs; one Rust binary with a web interface, rules, background jobs and SQLite; it gives a dashboard, alerts, PDF reports, compliance evidence and firewall proposals" width="100%">
</p>

| Part | Technology |
|---|---|
| Server | Rust (axum, tokio, sqlx): one binary that serves the API, the WebSocket, the web interface and the background jobs |
| Database | SQLite, one file, created on the first start |
| Web interface | Vanilla JavaScript single-page app, no framework and no build step, in English, Italian, German, French and Spanish |
| Agent | Small Rust program for Windows and Linux (optional) |

## Quick start

You need a Linux or Windows machine in the network you want to watch. Ready-made packages for
Linux and Windows are on the [Releases](https://github.com/terraSource1/Omnia-Network/releases)
page. To build it yourself you need a recent stable [Rust toolchain](https://rustup.rs) and a C
compiler: on Debian or Ubuntu `sudo apt install build-essential git curl`, on Fedora
`sudo dnf install gcc git curl`, on Windows Git and the Visual Studio Build Tools with the
"Desktop development with C++" workload. The build needs about 4 GB of RAM and 5 GB of disk.
Linux is the reference platform.

```bash
git clone https://github.com/terraSource1/Omnia-Network.git
cd Omnia-Network/backend
cargo build --release
cd ..
./backend/target/release/omnia_backend_rust
```

A new installation starts passive and answers only on this computer: open
**`http://127.0.0.1:8000`** in a browser on the same machine. The first start asks for a one-time
setup code that Omnia writes to `data/setup_code.txt` (readable by the owner only).

To reach Omnia from the other PCs of your network, set `OMNIA_GATEWAY_ADDR=0.0.0.0:8000` (or
`gateway_addr` in the configuration file, see [docs/CONFIGURATION.md](docs/CONFIGURATION.md)) and
open **`https://<this-machine>:8000`**. Omnia then turns its built-in HTTPS on and creates its own
certificate authority: accept the browser warning once, or install the certificate from
*Configuration → System → HTTPS* on your PCs and phones.

The first start walks you through five short steps:

1. choose the language;
2. company or private use;
3. create the administrator (no e-mail address needed);
4. set up the two-step login with any authenticator app;
5. save the emergency rescue key.

Omnia starts **empty**: it finds your devices when you run the first scan. Before that scan an
administrator confirms once that the installation may scan this network.

<details>
<summary><b>Other ways to run it</b>: Docker, system service, local only</summary>
<br>

- **Docker** (Linux, host network so that scans reach the LAN):
  ```bash
  docker compose -f backend/deploy/docker-compose.yml up -d
  ```
- **System service and packages**: `.deb`, `.msi` and systemd units, see
  [backend/deploy/README-platforms.md](backend/deploy/README-platforms.md).
- **Small machines**: `OMNIA_PROFILE=lite` in `.env` uses a smaller malware hash list and a
  statistics-only anomaly detector.

</details>

## Requirements

| | |
|---|---|
| Memory | 2 GB for the operating system, a browser and Omnia together. Measured on a release build: ~27 MB idle, ~75 MB in normal work with PDF reports, ~250 MB after a malware scan |
| Systems | Linux (reference platform), Windows 10/11 and Server 2019+ (preview). macOS is not supported. |
| Browser | Any current browser, desktop or phone |
| Network | Run it inside the network you want to watch; it never needs to be reachable from the internet |

## Documentation

| Topic | Read |
|---|---|
| Installing on Linux and Windows | [backend/deploy/README-platforms.md](backend/deploy/README-platforms.md) |
| Omnia agent and how to install it | [docs/AGENT.md](docs/AGENT.md), [docs/AGENT_INSTALL.md](docs/AGENT_INSTALL.md) |
| Servers over SSH, without an agent | [docs/SSH_INVENTORY.md](docs/SSH_INVENTORY.md) |
| Smart devices (IoT) | [docs/IOT.md](docs/IOT.md) |
| Cloud accounts | [docs/CLOUD.md](docs/CLOUD.md) |
| Network configuration backups | [docs/NETCONFIG.md](docs/NETCONFIG.md) |
| Your own AI agents (MCP) | [docs/MCP.md](docs/MCP.md) |
| Updates | [docs/UPDATES.md](docs/UPDATES.md) |
| How Omnia protects itself | [docs/SELF_DEFENSE.md](docs/SELF_DEFENSE.md) |
| Personal data and privacy | [docs/PRIVACY_BY_DESIGN.md](docs/PRIVACY_BY_DESIGN.md) |
| Terms of use | [docs/TERMS_OF_USE.md](docs/TERMS_OF_USE.md) |

## Development

| Folder | What is inside |
|---|---|
| `backend/` | The Rust server (axum): API, WebSocket, background jobs, PDF reports. One binary |
| `backend/deploy/` | Service units, installers, Docker, backup and start scripts, `run_dev.sh` |
| `backend/tools/` | Standalone Python helpers that talk to the API over HTTP (server agent, edge probe, notifiers) |
| `backend/tests/` | Rust integration tests and `pytest` tests that drive the binary |
| `frontend/` | The single-page web app and its five locale files |
| `agent/` | The Omnia agent for Windows and Linux |
| `data/`, `logs/` | Created at run time, never in Git |

```bash
./backend/deploy/run_dev.sh                                   # dev server, rebuilds and restarts on every save
cd backend && cargo test                                      # Rust tests
python -m pytest backend/tests -q -p no:cacheprovider         # end-to-end tests against the binary
npm --prefix backend/tools run check:limits                   # size limit of the JavaScript modules
```

Lost the administrator password? Run `./backend/target/release/omnia_backend_rust reset-admin`
on the server: it asks for the new password.

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) first: talk about big
changes in an issue, keep one topic per pull request, add tests, and write every user-facing text
in all five languages. Before your first pull request is merged you sign the
[Contributor License Agreement](docs/legal/CLA.md) once (the CLA Assistant bot asks for it).

## Security

Found a vulnerability? Please report it **privately**, never in a public issue: see
[SECURITY.md](SECURITY.md).

## Licence

Copyright (C) 2026 Salvatore Lombardo (TerraSource)

Omnia is free software, licensed under the **GNU Affero General Public License v3.0 only** (`AGPL-3.0-only`, full text in [LICENSE](LICENSE)). Every source file carries the header `SPDX-License-Identifier: AGPL-3.0-only`; `node backend/tools/add_spdx_headers.js` adds it to new files and `node backend/tests/test_spdx_headers.js` checks it.

Whoever offers Omnia to users over a network must offer them its source code (AGPL section 13): set the link with `OMNIA_SOURCE_URL` or in Settings → System. Every user sees it under "About Omnia" in the user menu.

Scan only networks and devices you are authorised to scan: before the first scan an Administrator confirms this once for the installation.

Third-party components keep their own licences: see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

The names "Omnia" and "TerraSource" and the Omnia logos are not covered by the AGPL: see [TRADEMARKS.md](TRADEMARKS.md). Omnia is not a medical device.
