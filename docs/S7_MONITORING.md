# Session 7 — Advanced monitoring (Omnia Monitoraggio Avanzato)

Operator notes for the monitoring features added in session 7: SNMP (read only) and SNMP traps,
metrics/triggers/service checks/charts, NetFlow/IPFIX/sFlow and passive OT recognition, and the
real-time watch for unauthorized devices.

Rules that hold for all of them:

- **Off by default.** Each feature is switched on by an Admin in the UI. Until then a receiver or
  poller costs nothing: no socket is bound, no task does work.
- **Read only towards devices.** SNMP uses GET / GETNEXT / GETBULK / WALK only, never SET. Flows,
  traps and the neighbour table are received or read, never sent. Omnia never writes to PLCs or
  other OT devices and never changes network devices or network configuration.
- **No automatic blocking.** Omnia proposes (Autopilot log, threat centre); a person decides.
- **Everything coming from the network is attacker data** (sysDescr, hostnames, vendor strings,
  interface names, trap varbinds, flow fields, banners, certificates): length-capped on input,
  escaped in HTML, never used to choose an action. Decisions use MAC / IP / numbers / fixed enums.
- **Bounded memory.** Every in-memory map has a hard cap and an eviction rule; caps are halved (or
  tighter) under `OMNIA_PROFILE=lite`.

## Ports

The service runs unprivileged, so every listener uses a non-privileged UDP port. A port is bound
only while its feature is enabled, and only Admin-listed source IPs are accepted (others are counted
and dropped).

| Feature | Port | Direction | Notes |
|---|---|---|---|
| SNMP traps (v2c, v3) | **10162/udp** | devices → Omnia | point the devices' trap target at Omnia:10162 (not the standard 162) |
| NetFlow v5 / v9, IPFIX | **2055/udp** | exporters → Omnia | v9/IPFIX templates kept per exporter, capped |
| sFlow v5 | **6343/udp** | agents → Omnia | flow and counter samples |
| SNMP polling | 161/udp (device side) | Omnia → devices | outgoing requests only, rate-limited per device |
| Neighbour table | — | local read | `/proc/net/arp`, `ip -j neigh show`; no packet is sent |

Open the three receive ports on the host firewall only towards the devices that send to them, e.g.
`ufw allow from 192.0.2.0/24 to any port 2055 proto udp`.

## Environment switches

Each feature has an `OMNIA_<NAME>=off` switch (read with `util_parse::switch_is_on`: `off`, `false`,
`0`, `no` switch it off; unset means on). The tests and the smoke server use them; on a production
host they are a hard kill switch above the Admin setting.

| Switch | Feature |
|---|---|
| `OMNIA_ROGUE_WATCH=off` | unauthorized-device watch: the loop is not started at all |
| *(coordinator: SNMP poller / trap receiver, metrics jobs, flow collector — names from parts A, B, C)* | |

## Unauthorized devices in real time (`rogue_watch.rs`, `/api/rogue/*`)

**What it does.** Every 30-60 s (Admin setting, default 30 s, off by default) Omnia reads the
kernel's neighbour table. A MAC that no registry knows and that the watch never saw before raises
"dispositivo non autorizzato" within about a minute:

- a threat `UNAUTHORIZED_DEVICE` in the threat centre with IP, MAC, vendor from the OUI registry
  (`vendors.rs`) and, when the SNMP switch MAC table knows it, the switch and port. Recording the
  threat sends the usual alerts: e-mail, Telegram and webhook (`notifier` →
  `alert_channels::dispatch`, which keeps its own flood cap of 20 alerts per channel per minute);
- two proposals in the Autopilot log, both `awaiting_confirmation`: **register**
  (`new_device_triage` / `register_device`, with the `device_triage` risk low / unknown /
  suspicious) and **quarantine** (`device_quarantine` / `quarantine_device`, firewall drop; the
  handler checks the refusals again — gateway, Omnia's host, safe-list, protected nodes);
- a row in the view "Dispositivi non autorizzati" (menu, network area) where an Admin chooses
  **Registra**, **Ignora** or **Metti in quarantena**. Register and quarantine confirm the proposals
  above through `/api/automations/log/:id/confirm`; ignore marks the MAC (it never alerts again) and
  rejects its open proposals. Nothing is registered or blocked by itself.

**Known MACs (never alerted).** The inventory and IT assets (`Asset_Hardware`), access points,
exceptions (`Network_Exceptions`, by MAC or IP), quarantined devices, the IPs of the remote server
agents, Omnia's own addresses and the default gateway, any triage proposal from a LAN scan and
every registration decision a person took (confirmed, done, undone, **rejected** — the
rejected-registration list). An unreadable inventory skips the cycle instead of alerting on
everything.

**Quiet by design.**

- The first read after the watch is switched on for the first time only learns what is already on
  the network ("presente all'avvio", no alerts); those devices are listed and can still be
  registered or ignored.
- Debounce: a MAC must be present on two reads in a row; after a first sighting the next read comes
  after 15 s, so a new device alerts in 15-60 s.
- A MAC alerts once. It alerts again only after it was absent for **7 days**. Ignored MACs never do.
- Randomised (locally administered) MACs are flagged "MAC casuale"; at most 6 an hour (Lite: 3) are
  pushed, the rest are recorded in the threat centre without push. Multicast, broadcast and all-zero
  MACs are not devices and are skipped. Only complete (`/proc/net/arp` flag 0x2) and live
  (`REACHABLE`, `STALE`, `DELAY`, `PROBE`, `PERMANENT`) entries count.

**Caps.**

| | normal | Lite |
|---|---|---|
| neighbour entries read per cycle | 4096 | 1024 |
| unregistered MACs pending in memory | 1024 | 256 |
| stored rows (`rogue_devices`, oldest `last_seen` removed) | 5000 | 1000 |
| new alerts per cycle (the rest wait for the next cycle) | 10 | 5 |
| pushed alerts for randomised MACs per hour | 6 | 3 |

Neighbour-table text is read up to 1 MB; `ip -j neigh` runs with a 2 s timeout; the last LAN scan
is read for hostnames only up to 2 MB. While switched off the loop does one SQLite read every 30 s.

**Data handling.** Vendor and hostname (from the last LAN scan) are cleaned (control and bidi
characters removed) and cut to 128 characters before they are stored, escaped by the frontend,
and never used for a decision. No reverse DNS or other lookup is made.

**Routes.** `GET /api/rogue/devices` (Read, network area), `GET /api/rogue/settings` (Read,
network area since session 19l, like the SNMP and Traffic settings), `PUT /api/rogue/settings` `{"enabled": bool, "interval_secs": 30..60}` (Admin),
`POST /api/rogue/devices/:mac/ignore` (Admin), `POST /api/rogue/devices/:mac/propose` (Admin:
writes the proposals again when they lapsed after 7 days).

**Switch port.** Filled from part A's `snmp::switch_port_of` (BRIDGE-MIB / Q-BRIDGE-MIB MAC table
read by SNMP): it also reveals the port of silent devices. Without SNMP the port shows as unknown.

**Tests and diagnostics.** `OMNIA_ARP_TABLE_FILE=<file>` makes the watch (and the scanner) read
that file in the `/proc/net/arp` format instead of the kernel table; `ip` is not run then.

## Lite profile (`OMNIA_PROFILE=lite`)

Caps halved or tighter for every feature (see each section). History compression minute → hour →
day keeps half the retention under Lite (part B).

## Security notes

- SNMP communities and v3 auth/priv keys are sealed with `secret_box::seal`, never returned by the
  API (it answers `"set": true`) and never logged.
- Service checks: http/https/tcp only, Admin-set, address resolved once and pinned, loopback /
  link-local / cloud metadata (169.254.169.254, fd00:ec2::254) refused, no redirects to other
  hosts, size and time caps. Private LAN targets are allowed (it is a LAN monitor).
- Flow and trap receivers accept only Admin-listed source IPs; decoders are written in Rust with
  bounded allocations and fuzz-style tests (random bytes never panic).
- Threat-feed hits in flows create a threat entry, never a block.
- Triggers are built from fixed fields only (metric from a list, operator enum, number, duration,
  severity, channels): no free code or expressions.

## RAM

Requirement: the whole machine in 2 GB (OS + browser + server), server under 300 MB peak
(systemd `MemoryHigh=320M`, `MemoryMax=384M`). Before session 7, measured on a release build:
~27 MB idle, ~75 MB in normal work with PDF reports, ~250 MB once the malware engine has compiled
its YARA rules.

*Coordinator: RSS measured on a release build with all receivers enabled and fed by a test
generator goes here.*
