# Session 12 — Omnia Shield (virtual patching, VP1–VP5)

Omnia Shield protects a vulnerable device **until the real update is installed** by reducing who can reach
the vulnerable service. Omnia is not an inline IPS. Hard rules:

- Omnia never changes network configuration by itself and never blocks automatically: every protection is a
  proposal an Admin applies, one by one, with a confirm step.
- The only firewall Omnia may touch is this host's own (`host_firewall.rs`, needs `CAP_NET_ADMIN`, otherwise
  "recorded only", said so). For every other device Omnia produces rules to copy; it never logs in to change them.
- Every applied protection has an expiry (default 14 days, at most 90) and is removed at expiry or when the
  vulnerability is gone; removal restores the previous state.
- The states are honest: Omnia never says a device "is protected" when a rule is only recorded or only copied.

## A — Catalogue and exposure (VP1, VP2)

From PR #252 (`claude/s12-catalogue`). Read-only: nothing here changes network configuration or blocks anything.

- **Shared contract** `backend/src/shield/mod.rs`: `MeasureKind`, `Measure`, `Candidate`, `candidates(pool, scope, lite)`.
- **VP1 catalogue** `backend/rules/shield/` (built into the binary with `include_str!`, no file read by path at
  runtime): `measures.json` (25 measures: `restrict_port`, `block_port`, `disable_feature`, `segment`,
  `monitor_only`, with tcp/udp ports and https references; fallback `generic_monitor`), `cves.json` (32
  KEV-listed CVEs), `products.json` (31 `vendor:product` names from the vulnerability matcher), `services.json`
  (22 services by port). The strict loader (`shield/catalogue.rs`) refuses the whole catalogue on unknown
  fields/kinds, bad ports, duplicates, non-https or credential-bearing references, non-canonical CVE ids, unknown
  measure references or a missing fallback.
- **VP2 exposure and priority** (`shield/findings.rs`, `shield/exposure.rs`): findings from `vuln_findings` plus
  `threat_news_matches` with `via = 'cve'`. Reachability only from data Omnia already stores: LAN scans
  (`lan_scan_history`, tcp/80 and tcp/9100), SNMP devices that answered their last poll, OT assets serving
  Modbus/S7/OPC UA/EtherNet/IP. `reachable` is `true`, `false` (all affected ports checked and closed) or `null`
  (unknown, never "safe"). Priority = KEV 128 + reachable (open 64 / unknown 32 / closed 0) + CVSS x3.
- **Routes**: `GET /api/shield/candidates?limit&offset` (default 200, max 1000; FILTERED by the device address),
  `GET /api/shield/catalogue` (FREE, built-in data). Texts `shield.catalogue.<measure>.title|why|side_effects`.

## B — Proposals, rule packs, apply and expiry (VP3)

From PR #253 (`claude/s12-proposals`).

- **Table `shield_protections`** (`shield/protections.rs`, Rust-only). States `proposed` -> `copied` | `applied` |
  `recorded_only` -> `verified` -> `removed`; `enforcement` is `none`, `copy`, `firewall` or `recorded_only`.
- **Rule packs** (`shield/rules.rs`) built only from validated values (the device's plain IPv4, IPv4/CIDR sources
  without `/0`, at most 32, catalogue ports, protocol enum): `iptables_forward` (a router in front),
  `iptables_input` (on the device), `nftables` (own table `omnia_shield_<id>`), `windows_powershell` and a
  structured `generic` `{action, target, ports, allowed_sources}` worded by the UI. Each text pack ends with its
  removal commands (`# remove:`). Device names, products and feed text never reach a rule.
- **Apply on this host** (`shield/host.rs`, `shield/proposals.rs`): Admin, body `{confirm: true}`, through
  `host_firewall::shield_rule` (argument list, no shell). Chain `INPUT` when the device is this host, otherwise
  `FORWARD -d <ip>` (only traffic routed through this host). Rules that would cut Omnia's own web port are
  refused. Without `CAP_NET_ADMIN` the protection is `recorded_only` and the answer says `traffic_filtered: false`.
- **Expiry**: default 14 days, 1–90 accepted. Job `shield::expiry` (every 10 min, `OMNIA_SHIELD_EXPIRY=off`)
  removes protections whose expiry passed or whose finding is gone, taking their rules out; it re-applies rules
  after a reboot.
- **Autopilot** activity `virtual_patch` (max `confirm`, default `off`): only `block_port` for KEV + reachable
  findings, applied on an Admin's confirm; undo removes it.
- **Routes**: `GET /api/shield/protections` (`?include_removed=1`, FILTERED), `POST /api/shield/proposals`,
  `POST /api/shield/protections/:id/apply`, `POST /api/shield/protections/:id/mark-copied`,
  `DELETE /api/shield/protections/:id` (all writes Admin, audited by id). Errors answer `{detail, code}`.

## C — Exploitation attempts (VP4)

From PR #254 (`claude/s12-watch`). Alert only: nothing is blocked, no configuration is changed.

- **Watched services** (`backend/src/shield_watch/targets.rs`): every protection in force, on its address and
  ports with its allowed sources; plus every open KEV finding without a protection, on the ports of its catalogue
  measures, where any registered device counts as allowed. Refreshed every 5 minutes.
- **Omnia's own data only**: flows (`flow_collector` → `observe_flows`), probes of this host
  (`port_scan_detector` → `observe_local_probe`) and netfilter lines in `log_events` (last 10 minutes, at most
  2,000 rows per pass, only addresses, protocol and port are read).
- **Decision**: a source outside the allowed list reaching the watched port is a row in `shield_attempts`
  (Rust-only) and a threat `SHIELD_EXPLOIT_ATTEMPT`, HIGH, never escalated to CRITICAL (no quarantine proposal
  starts by itself). The safe list (this server, gateway, admin exceptions) never alerts.
- **Dedup and limits**: one row per (source, target, protocol, port, CVE), counted; one alert per (source,
  target, protocol, port), again after 6 h; at most 30 new alerts per hour. At most 2,048 watched keys and 1,024
  pending sightings per minute (the rest counted as `dropped`); retention 30 days and 5,000 rows, halved under
  `OMNIA_PROFILE=lite`. `OMNIA_SHIELD_WATCH=off` keeps it from starting.
- **Route** `GET /api/shield/attempts?limit=` (default 100, max 500), newest first, FILTERED by the target address;
  `watching` and `dropped` are null for a restricted scope. The threat views render the new type through
  `threat_title_shield_exploit_attempt` and `server_msg.shield.*`.
- Open points (from C): the morning summary and weekly report count the type as "other"; no MITRE technique
  mapped; a UFW/decoy probe carries no protocol (TCP tried first, then UDP).

## D — Lifecycle, verification, evidence pack and the "Omnia Shield" view (VP5)

### Lifecycle

Per finding: `non protetto` → `proposta` (`proposed`) → `regola copiata` (`copied`, the Admin says the rules were
put on the device) / `applicata su questo server` (`applied`, the rule is in this host's firewall) / `solo
registrata` (`recorded_only`, the firewall could not be changed: traffic NOT blocked) → `verificata` (a re-check
no longer sees the port reachable) → `rimossa` (`removed`: expired, removed by an Admin, or patched).

### Verification (`backend/src/shield/verify.rs`)

- Hourly job (first run 5 minutes after start, `OMNIA_SHIELD_VERIFY=off` stops it, off in pytest). Re-checks
  every protection an Admin acted on (`copied`, `applied`, `recorded_only`, `verified`) against the latest scan
  data through the shared exposure `shield::candidates()` (VP2), for all sites.
- Reachable no more → `shield::protections::mark_verified` (state `verified`, `verified_at` = now). Still
  reachable → a verified row goes back to the state of its enforcement and `verified_at` is cleared (a past
  verification is never shown as current). No port data → `unknown`, never "safe". Finding gone → left to the
  expiry job, which removes the protection.
- Omnia's own scans cannot prove a rule on this host's own firewall (`enforcement = firewall`: Omnia's scan does
  not cross it) nor a rule that lets one of Omnia's addresses through (Omnia is an allowed source): both stay
  `unknown`.
- The last result per protection is stored in `shield_checks(protection_id, result, checked_at)` (Rust-only).
  `GET /api/shield/checks` (FILTERED by the device address) lists them; `POST /api/shield/verify` (Admin,
  audited `SHIELD_VERIFY`) re-checks now and answers `{checked, verified, still_reachable, unknown, gone}`. It
  only reads and records, it changes no firewall.

### Expiry reminders (`backend/src/shield/reminders.rs`)

Run by the verification job. A protection an Admin acted on with at most 3 days left gets one alert
(`SHIELD_PROTECTION_EXPIRING`, MEDIUM) through the existing channels (e-mail, webhook, Telegram); once per expiry
value (a renewed protection is reminded again), at most 10 per pass. The text names the protection id, the CVE
and the date, never the device. Sent reminders are kept in `shield_reminders` (Rust-only).

### Evidence pack (session 8 ACN/NIS2)

The ACN inspection pack (`GET /api/compliance/report/acn/pdf`) gets a section "Protezioni temporanee" listing
every protection not removed and those removed in the last 180 days (at most 60, newest first) with CVE,
device, measure, honest state, start date, verification date, expiry or removal date. Proposals that were never
applied are not listed. An empty list says so. The section notes that temporary measures do not replace the fix.

### View "Omnia Shield" (security menu, route `omnia-shield`)

- `frontend/js/views/shield_view.js`: "Da proteggere" list (priority badges: already exploited, reachable /
  not reachable / reachability unknown, CVSS; session 9 pager), current lifecycle state per finding.
- `frontend/js/views/shield_proposal.js`: proposal panel. Measure (catalogue text and side effects, https
  references only), allowed sources (IPv4 or IPv4/CIDR, at most 32, `/0` refused; checked in the browser and
  again by the server), duration 1–90 days. The server builds the rule packs from validated values; `frontend/js/views/shield_packs.js`
  shows each with a copy button and its removal commands apart (own copy button), and words the `generic` pack
  in the user's language. Server refusals are shown through `shield.error.<code>`. "Ho applicato le
  regole copiate" marks the protection as copied. "Applica su questo server" appears only when the server says
  it is available, after a confirm dialog; the answer shows honestly whether the rule is in the firewall or only
  recorded (traffic not blocked).
- `frontend/js/views/shield_lists.js`: protections with state and what it means for the traffic, written in
  the row (copied: Omnia cannot see the rules; recorded only: no traffic is filtered; applied on `FORWARD`: only
  traffic routed through this server is filtered), verification, allowed sources, expiry (reminder
  badge in the last 3 days) and remove (Admin, confirm); "Verifica ora" (Admin); exploitation attempts panel
  (last 50 from `GET /api/shield/attempts`: time, source with count and how it was seen, target, port, CVE, why
  it matters — outside the allowed sources of a protection or an exploited vulnerability; a switched-off watch
  is said, not hidden).
- Every device name, CVE, reference and rule text is escaped. Texts under `shield.*` in IT/DE/EN/FR/ES.
- Test: `node backend/tests/test_shield_ui.js` (source validation, escaping, rule packs and removal commands,
  honest states, server error texts, apply only when available and only after confirm).

### Open points

- The exposure (VP2) merges the last LAN scans without their time, so "still reachable" may come from a scan
  older than the protection. VP2 should expose when each port was seen.
- A rule in this host's own firewall cannot be verified from Omnia's own scans (`unknown`).
- When a protection is reopened from the list, whether "Apply on this server" is available is not known (the
  create answer carries it): the panel says so instead of guessing.
