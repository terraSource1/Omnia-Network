# Session 9 — Omnia Scala ridotta: measured scale

Every number below comes from a real run of a release build on the development machine
(8 cores, 31 GB RAM, Linux 6.14), never from an estimate. Dropped by decision of 2026-11-04: the
40,000-device test, load tests with 25/60 users and 25/50/100 sites.

Each part is written by the agent that built it; D owns this file.

## D — Fake devices, real measurements, declared limit

### Declared limit

**Tested up to 5,000 devices** with the server under 300 MB of RAM (2026-11-05, re-measured on the
integrated session 9 build with `MALLOC_ARENA_MAX=2`, now the default in the service unit, Docker and
the start scripts). Shown in Settings → System (`scale.tested_limit`, 5 languages).

| N | DB MB | start s | RSS idle MB | RSS after UI MB | RSS peak MB | scan /24 s |
|---|---|---|---|---|---|---|
| 2000 | 149.4 | 0.27 | 55.2 | 102.3 | 104.3 | 0.4 |
| **5000** | 188.0 | 0.23 | 90.9 | 189.1 | **199.8** | 0.7 |

Without the allocator setting the base build went over budget at 3,000 devices (peak 362 MB, table
below). Still not covered: a running malware scan with the YARA rules loaded (~250 MB on its own).

### Tools (test-only, never shipped as a route)

- `backend/tools/scale_fake_fleet.py --db <throwaway.db> --devices N [--days 14] [--seed 9]` fills a
  database that already holds Omnia's schema with N fake devices and their history. It refuses
  the repository's `data/` folder and a database that already holds fake devices.
- `backend/tools/scale_measure.py --binary <release binary> --devices N... [--settle 30] [--lite]
  [--json-out file]` makes a throwaway root per N (fresh schema via `reset-admin --list-users`,
  a random-password Admin, 2FA policy off), runs the generator, starts the binary on a free
  127.0.0.1 port (never 8000, never `data/omnia_database.db`) and prints JSON plus the tables below.

Fake devices live on loopback `127.20.0.0/16` (MAC `02:53:39:…`, locally administered): the
network monitor pings and the LAN scan of `127.20.0.0/24` only reach this machine, so nothing is
sent to real or OT devices. The run keeps the deployment's background jobs on (network monitor
every 3 s, metrics, anomaly detector, calendar scheduler, digests) and switches off only what
would open host ports or download (canary decoys, syslog, SNMP traps, flows, threat feeds, rogue
watch, vuln, WinRM, Wazuh; iptables is a no-op stub).

Proportions per device (from the live installation's ratios, rounded up, 14 days): 3 alarms
(80 % resolved), 5 connection-log rows, 2 disconnections, 10 log events (table cap 100,000),
one threat per 20 devices, one Autopilot log row per 10, one access point per 50, ~3 %
decommissioned; one LAN scan per /24 per day in the scan history (250 devices per /24, the
`devices_json` shape the scanner writes) and one calendar result per /24; ping metrics
(`ping.rtt_ms`, `ping.up`) filled up to the caps the compaction job keeps (600k/400k/200k rows).

### Method

- RSS with `ps -o rss` of the server process: *idle* after 60 s of background jobs, *after UI*
  after calling each list endpoint below 5 times (one Admin session), *after scan* after one LAN
  scan of `127.20.0.0/24` (same `network_scanner::sweep` path as the nightly/scheduled scan,
  254 hosts found, 250 matched to registered fake devices), *peak* = highest 0.5 s sample of the
  whole run.
- Startup = process start until `/api/status` answers.
- The machine was shared with up to 3 other agents compiling (load average 7–16): times are
  upper bounds, single slow calls (the "max" column) are mostly that load.

### Results (2026-11-05, release build of `claude/s8b-integration` + this branch, default profile)

| N | DB MB | start s | RSS idle MB | RSS after UI MB | RSS after scan MB | RSS peak MB | scan /24 s |
|---|---|---|---|---|---|---|---|
| 500 | 113.0 | 0.08 | 52.9 | 79.8 | 82.9 | 84.2 | 0.5 |
| 1000 | 143.7 | 0.18 | 62.4 | 131.5 | 133.5 | 134.4 | 0.6 |
| **2000** | 149.4 | 0.12 | 83.4 | 229.4 | 233.8 | **235.3** | 0.7 |
| 2000 (lite) | 149.4 | 0.13 | 95.3 | 206.3 | 215.5 | 216.9 | 0.3 |
| 3000 | 161.4 | 0.16 | 109.0 | 358.4 | 360.3 | 361.5 | 0.5 |
| 5000 | 188.0 | 0.17 | 148.2 | 504.7 | 506.2 | 506.2 | 0.8 |

Response times, median / worst of 5 calls in ms, and response size in KB:

| endpoint | N=500 | N=2000 | N=5000 |
|---|---|---|---|
| `/api/status` | 1.8 / 3.9 (0.1) | 2.4 / 5.1 (0.1) | 2.9 / 4.7 (0.1) |
| `/api/it-assets/overview` | 9.1 / 32.8 (184) | 29.8 / 141 (719) | 82.2 / 392 (1794) |
| `/api/it-assets/devices` | 43.7 / 45.8 (316) | 188 / 208 (1266) | 476 / 606 (3170) |
| `/api/it-assets/alarms` | 41.2 / 51.3 (454) | 302 / 1196 (1821) | 807 / 2311 (4559) |
| `/api/it-assets/reliability` | 36.6 / 40.5 (225) | 180 / 194 (904) | 531 / 616 (2264) |
| `/api/it-assets/unregistered-devices` | 169 / 173 (1.2) | 196 / 212 (1.2) | 210 / 220 (1.2) |
| `/api/it-assets/scan-history` | 3.6 / 3.8 (16) | 6.1 / 7.9 (29) | 5.8 / 6.6 (29) |
| `/api/it-assets/scan-history/latest` | 12.8 / 13.2 (154) | 14.7 / 14.8 (154) | 15.1 / 15.4 (155) |
| `/api/fleet/muletti/disconnections` | 29.5 / 32.2 (264) | 121 / 141 (935) | 446 / 1798 (2278) |
| `/api/fleet/hardware-discovery-log` | 1.8 / 2.0 (0.3) | 2.7 / 3.0 (0.3) | 4.2 / 18.0 (0.3) |
| `/api/security/threats` | 7.0 / 10.9 (3.4) | 15.6 / 22.7 (14) | 15.9 / 24.5 (20) |
| `/api/security/score` | 3.9 / 4.4 (0.5) | 8.1 / 14.1 (0.5) | 13.3 / 19.9 (0.5) |
| `/api/automations/log` | 5.3 / 5.5 (15) | 8.2 / 11.2 (15) | 10.3 / 15.8 (15) |
| `/api/metrics/targets` | 1401 / 1591 (30) | 1537 / 2401 (30) | 1738 / 2726 (30) |
| `/api/metrics/series?target=…&metric=ping.rtt_ms` | 4.1 / 5.7 (2.4) | 3.9 / 4.6 (2.4) | 5.0 / 8.7 (2.0) |
| `/api/logs/events` | 4.7 / 62.4 (29) | 7.4 / 127 (29) | 11.1 / 137 (29) |
| `/api/calendar/results` | 3.9 / 5.5 (365) | 17.8 / 20.4 (1464) | 46.5 / 48.8 (3666) |
| `/api/it-assets/export-csv` | 10.3 / 14.8 (60) | 62.4 / 79.5 (242) | 191 / 212 (609) |

### Allocator (`MALLOC_ARENA_MAX=2`, same runs, same binary)

| N | RSS idle MB | RSS after UI MB | RSS after scan MB | RSS peak MB |
|---|---|---|---|---|
| 2000 | 54.8 | 109.6 | 111.1 | 111.6 |
| 5000 | 88.4 | 226.1 | 227.8 | 228.3 |

Response times stayed in the same range (5000 devices: `devices` 609 ms, `alarms` 839 ms median).
Most of the RSS growth is memory glibc keeps in its per-thread arenas after the big JSON answers,
not live data: limiting the arenas halves the RSS. Not applied in this branch (deployment files
are not D's); see open points.

### What the numbers say (for B and C)

- The lists that grow with N and have no limit: `it-assets/devices` (3.2 MB at 5000),
  `it-assets/alarms` (4.6 MB, also the slowest), `it-assets/reliability`, `it-assets/overview`,
  `fleet/muletti/disconnections`, `calendar/results` (`devices_json` of every result, 3.7 MB),
  `it-assets/export-csv`. These answers are what pushes RSS over the budget, so pagination (B)
  is what moves the declared number.
- Already bounded: `scan-history` (list without `devices_json`), `security/threats`,
  `automations/log`, `logs/events`, `metrics/series`.
- `/api/metrics/targets` costs 1.2–1.9 s at every N because it reads the whole capped metric
  tables (≈1.2 M rows): a candidate for an index or a cheaper query (B).
- Startup stays under 0.2 s and the LAN scan of one /24 under 1 s at every N: the scan cost
  depends on the subnet, not on the inventory size.

### Re-run at integration (after B's pagination, A's subnets, C's limits)

From the repository root of the integrated branch:

```bash
cd backend && CARGO_BUILD_JOBS=3 nice -n 10 cargo build --release && cd ..
python3 backend/tools/scale_measure.py --binary backend/target/release/omnia_backend_rust \
    --devices 500 2000 5000 --settle 60 --json-out /tmp/s9_scale.json
python3 backend/tools/scale_measure.py --binary backend/target/release/omnia_backend_rust \
    --devices 2000 --lite --settle 60
MALLOC_ARENA_MAX=2 python3 backend/tools/scale_measure.py \
    --binary backend/target/release/omnia_backend_rust --devices 2000 5000 --settle 60
```

The script calls each endpoint without parameters, i.e. the old response shape; after B's
pagination the default page size decides what is measured. If the largest N within 300 MB
changes, update `scale.tested_limit` in the 5 locale files (and regenerate the JSON with
`node backend/tools/i18n_locales_to_json.js`) and the "Declared limit" above.

### Open points

- Not measured together with the malware engine's compiled YARA rules (~250 MB on their own,
  loaded only during a malware scan and released after 10 idle minutes): a malware scan on a
  2,000-device install can exceed 300 MB for its duration.
- The network monitor pinged loopback addresses, which always answer. On a real LAN offline
  devices cost two 0.8 s timeouts each (150 at a time), so a pinger cycle over thousands of
  offline devices takes far longer than 3 s; its RAM is in the numbers above, its cycle time on a
  real network is not.
- `MALLOC_ARENA_MAX=2` in `backend/deploy/omnia-gateway.service` (and Docker) is a one-line
  candidate for the coordinator; then re-run and raise the declared N if it holds.

## A — Multi-subnet scans

Admin list of IPv4 subnets (/16–/32, max 64 entries; private accepted, public only with Admin confirmation,
reserved and overlapping refused), split into /24 blocks swept one after another under the existing scan lock.
Host cap per run 254–16,256 (default and Lite cap 4,064); a list over the cap is refused on save. Each /24 gets
its own scan-history row. Cancel takes effect before the next /24. Scheduled scans with no explicit target use
the list. Estimated (not measured, one real /24 here): ~1.5–3 min at the default cap, 6–11 min at the hard cap.

## B — DB indexes and paginated lists

**Measured 2026-11-05** on this machine (shared with three other agents building at the same time, load
average ~10: absolute times are pessimistic, the before/after ratio is what counts). Release builds of
`claude/s8b-integration` (before) and `claude/s9-pagination` (after), each started on the same temp DB
copy (temp root, `127.0.0.1`, background jobs off), median of 5 calls per endpoint, RSS from
`/proc/<pid>/status`.

Fake data (agent B's own throwaway generator, before agent D's `backend/tools/scale_fake_fleet.py`
was pushed): 5,000 devices, 100 access points, 50,000 alarms (10 per device, one year, 90 % resolved),
5,000 threats (261 still active), 365 scan-history rows of 254 hosts each, 25,000 disconnection rows,
500 evaluations, metric history for 500 targets × 3 metrics (24 h of minutes + 30 days of hours =
3.2 million samples).

| Endpoint | Before | After |
|---|---|---|
| `GET /api/it-assets/alarms` (no paging, old call) | 1,981 ms, 12.3 MB, **RSS 812 MB → 1,527 MB** | 187 ms, 1.2 MB (newest 5,000), RSS ≤ 244 MB |
| `GET /api/it-assets/alarms?limit=100&offset=0` (UI) | paging ignored: same 12.3 MB | 10 ms, 25 KB |
| `GET /api/it-assets/alarms?limit=100&offset=40000` | — | 13 ms, 25 KB |
| `GET /api/it-assets/alarms?risolto=0&limit=100` | 443 ms, 1.2 MB | 6.7 ms, 25 KB |
| `GET /api/metrics/targets` | **5,862 ms** | 23 ms (same 500 rows) |
| `GET /api/fleet/muletti/disconnections?limit=-1` | 916 ms, 8.0 MB (all 25,000 rows) | 295 ms, 2.5 MB (capped at 1,000) |
| `GET /api/fleet/maintenance/evaluations?limit=100` | paging ignored: 154 KB | 5 ms, 31 KB |
| `GET /api/security/threats` | 8 ms, `total_active` = 50 (capped list length) | 9 ms, `total_active` = 261 (real count) |
| `GET /api/it-assets/scan-history?limit=50&offset=300` | offset ignored | 4.5 ms, the right page + `total` |
| Server RSS peak over the whole run | **1,527 MB** | **296 MB** |

Unchanged and still heavy at 5,000 devices (open points, not paged in this session): the unpaged
device list `GET /api/it-assets/devices` (~500-600 ms, 3.1 MB; already accepts `limit`/`offset`, the
inventory view still loads everything), `GET /api/it-assets/reliability` (~610-640 ms, 2.3 MB),
`GET /api/fleet/muletti/disconnections` (~250-280 ms, 2.2 MB: its `vehicles` part is every device) and
`GET /api/it-assets/overview` (~65 ms, 1.8 MB). Together they take the RSS to ~296 MB at the end of the
run, at the edge of the 300 MB budget: the next step is paging the fleet inventory view.

### Paging contract

`limit`/`offset` query parameters, both optional. **No paging parameter = the old answer**, same keys,
same order (the parity tests stay green), only bounded by a hard cap. With either parameter the answer
is one page and gains `total` (rows matching the filters), `limit` and `offset`. Bad values (`limit`
outside 1..max, negative offset, offset above 1,000,000, not a number) are the usual 422.

| Endpoint | Page default / max | Unpaged (old) call |
|---|---|---|
| `/api/it-assets/alarms` | 100 / 500 | newest 5,000 (was unbounded) |
| `/api/security/threats` | 50 / 200 | newest 50 active, as before; `total_active` is now the real count |
| `/api/it-assets/scan-history` | 50 / 200 (`limit` as before) | `offset` turns paging on; `limit` alone is the old call |
| `/api/fleet/maintenance/evaluations` | 100 / 500 | newest 5,000 (was unbounded) |
| `/api/fleet/muletti/disconnections` | — | `limit` capped at 1,000 (a negative one meant "all rows") |
| `/api/it-assets/devices` | — / 15,000 | unchanged (paged since before session 9) |
| `/api/automations/log`, `/api/logs/events` | cursor `before_id` | unchanged (already paged) |

Frontend: a shared previous/next bar (`frontend/js/list_pager.js`, `css/list_pager.css`, keys
`scale.pager.*` in the 5 languages) on the alarm register (IT assets → history → alarms, 100 per page)
and on the scan-history modal (50 per page, the count shows every stored scan).

### Indexes

Created idempotently at startup (`CREATE INDEX IF NOT EXISTS`, `paging::ensure_indexes`, after the
schema), each for a measured query (same DB, Python `sqlite3`, median of 5 warm runs):

| Index | Query | Before | After |
|---|---|---|---|
| `idx_all_risolto_time ON Allarmi_Rete(Risolto, Timestamp)` | `SELECT COUNT(*) FROM Allarmi_Rete WHERE Risolto = 0` (every alarm list) | 7.2 ms | 0.7 ms |
| same | a page of unresolved alarms (`Risolto = ? ORDER BY Timestamp DESC, ID DESC LIMIT 100`) | 3.7 ms | 0.9 ms |
| `idx_asset_reparto_nome ON Asset_Hardware(Reparto, Nome)` | a device page in list order (`ORDER BY Reparto, Nome LIMIT 100 OFFSET 4000`) | 6.9 ms (temp B-tree sort) | 0.7 ms |

Not added because the existing indexes already serve the query: alarm pages without a filter
(`idx_all_time` gives the order), active threats (`idx_threats_status`), scan history (primary key).
`/api/metrics/targets` needed no index but a different query: the distinct targets are read by jumping
along each metric table's primary key (recursive CTE, one seek per target) instead of grouping 3.2
million samples.

Commands: `python s9B_measure.py <binary> <temp root> <port> 5000` (starts the binary with
`OMNIA_PROJECT_ROOT`/`DB_PATH` on the temp root, `OMNIA_GATEWAY_ADDR=127.0.0.1:<port>`, monitor and
background jobs off, fills the DB on the first run) and `python s9B_plans.py <temp DB>` for the index
timings; both were throwaway scratch scripts of agent B, agent D's `backend/tools/scale_measure.py`
is the reusable tool.

## C — Slow-request and upload limits

Own HTTP/1 accept loop (`backend/src/http_limits.rs`, with upgrades for WebSocket): header read timeout 20 s
(also closes idle keep-alive), 30 s max pause between body chunks, 120 s per body (1 h on the 4 upload routes),
64 connections per client IP (loopback exempt), 1024 in total. Backup upload capped at 1 GiB + 1 MiB form
overhead (streams to disk), scan-uploaded-files at 512 MB + 1 MiB. A declared oversize `Content-Length` gets 413
before any body byte; chunked bodies are cut while streaming. Rejections go to `logs/security_audit.log`
(`SLOW_REQUEST_HEADERS`, `SLOW_REQUEST_BODY`, `CONNECTION_LIMIT`, `UPLOAD_TOO_LARGE`), never with the body.
Env tuning, clamped: `OMNIA_HTTP_HEADER_TIMEOUT_SECS` (5–120), `OMNIA_HTTP_BODY_IDLE_SECS` (5–300),
`OMNIA_HTTP_MAX_CONNS_PER_IP` (8–1024), `OMNIA_BACKUP_UPLOAD_MAX_MB` (64–4096).
