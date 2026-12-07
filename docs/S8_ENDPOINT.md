# Session 8 — Endpoint security and compliance

Shared document of session 8. Each part has its own heading; every agent edits only its own.

## A — Logs, file integrity (FIM), Wazuh connector

Code: `backend/src/log_collector/`. Views: `frontend/js/views/logs_view.js` (menu "Logs and
integrity", route `registro-log`), `logs_settings.js`, `fim_panel.js`, `wazuh_settings.js`.

**Logs never leave the company.** Omnia receives syslog, the agents' failed logins / Windows events
and FIM reports, and (optionally) reads alerts from your own Wazuh indexer. Nothing is sent anywhere.

### Switches and ports

| Switch | Default | Effect when `off` |
|---|---|---|
| `OMNIA_LOGS` | on | the whole module: ingest routes answer 503 `logs_off`, no receiver, no connector, no retention job |
| `OMNIA_SYSLOG` | on | the syslog receiver never binds |
| `OMNIA_WAZUH` | on | the Wazuh connector never runs; its test button answers 503 |

The pytest conftest sets all three to `off`. Even when on, nothing runs until an Admin switches the
receiver / the connector on in the UI.

| Feature | Port | Direction | Notes |
|---|---|---|---|
| Syslog (RFC 3164 and 5424) | **10514/udp** (`OMNIA_SYSLOG_ADDR` overrides `0.0.0.0:10514`) | devices → Omnia | only Admin-listed IPs/CIDRs (max 64); others counted and dropped. TCP syslog is not offered. |
| Wazuh indexer | the indexer's HTTPS port (default 9200) | Omnia → indexer | `POST /wazuh-alerts-*/_search`, HTTP Basic, read-only user recommended |

### Agent routes (agent token `X-Omnia-Agent-Token`, never a user session)

Each handler calls `endpoint_agents::authenticate` first, so the endpoint agents must be switched on
too (`OMNIA_ENDPOINT_AGENTS` and the Admin switch); revoked agents get 403.

- `POST /api/endpoint/logs` `{"events": [{source, event_id, time, message, fields}]}` (Windows
  agent and Linux server agent alike; `time` Unix seconds or RFC 3339; from `fields` only
  `IpAddress`/`src_ip` and `TargetUserName`/`user` are read): at most 500 events (250 Lite),
  512 KiB body, 30 requests/minute per agent.
- `POST /api/endpoint/fim` `{"entries": [{path, sha256, size, mtime}], "complete": bool}`:
  at most 2000 entries (1000 Lite); paths outside the agent's watched list are skipped.
- `GET /api/endpoint/fim-paths`: what the agent must watch (`paths`, `metadata_only`, `report_minutes`).
- `POST /api/endpoint/network` (session 19f, `backend/src/host_inventory/agent.rs`) `{os, ports:
  [{proto, addr, port, process, pid}], ports_truncated, connections: [{proto, local_addr, local_port,
  remote_addr, remote_port, state, process, pid}], connections_truncated, security_updates: [{package,
  installed, available, origin}] | null, security_updates_truncated, collected_at}`: 1 MiB body,
  6 requests/minute per agent. Text is cleaned and cut, bad items skipped, lists cut at 500 / 2000 /
  1000 (half in lite) and marked truncated. Stored as the agent's latest snapshot in the server
  inventory (`source_kind = "agent"`); `security_updates: null` keeps the stored list, an array
  replaces it; an older report than the stored one is not stored. Details: [AGENT.md](AGENT.md).

The Linux server agent sends them with `--send-auth-log --fim` (both opt-in; failed SSH/sudo/su
lines from `journalctl` or `/var/log/auth.log`, never whole logs). The token comes from
`--endpoint-token-file`, `OMNIA_ENDPOINT_TOKEN` or (with a warning: visible in `ps`)
`--endpoint-token`; the agent also warns when it would send the token over `http://` to a host that
is not loopback. With `--report-network` (opt-in, session 19f) it also sends its listening ports and
connections every hour (`psutil.net_connections()`, no security updates). It never installs
`psutil` itself: when it is missing the agent prints how to install it and stops (exit code 2).

### Fixed rules

| Rule id | Match | Counts as failed login |
|---|---|---|
| `linux.ssh_failed_password` | app `sshd`/`sshd-session`, "Failed password for" | yes |
| `linux.ssh_invalid_user` | app `sshd`/`sshd-session`, "Invalid user " | no |
| `linux.sudo_auth_failure` | app `sudo`, "authentication failure" | yes |
| `linux.sudo_incorrect_password` | app `sudo`, "incorrect password attempt" | no |
| `linux.su_auth_failure` | app `su`, "authentication failure" | yes |
| `win.failed_logon` | Windows event 4625 | yes |
| `win.account_created` | 4720 | no |
| `win.added_to_group` | 4732 | no |
| `win.log_cleared` | 1102 | no |
| `win.service_installed` | 7045 | no |
| `fim.baseline` / `fim.added` / `fim.changed` / `fim.removed` / `fim.truncated` | FIM reports | no |
| `wazuh.<n>` | Wazuh rule number of an imported alert | no |

**Brute force:** N counted failures (Admin: 3-100, default 5) from one parsed IP address within M
minutes (1-60, default 5) record a `LOG_BRUTE_FORCE` threat at **HIGH** severity. Not CRITICAL on
purpose: anyone who can write a log line can forge one, so it must never start an Autopilot
quarantine proposal. A person decides. Loopback/unspecified sources are not counted. Log text is
attacker data: the rules only give a rule id; the source address is used only after it parses as an IP,
and only from the end of an sshd line (`from <ip> port <n>`) or from PAM's `rhost=` before `user=`,
so a user name such as `x from 1.2.3.4 port 22` cannot frame another address. A CTI match on the
address is shown but never raises the threat to CRITICAL (`NewThreat::no_cti_escalation`). The
whole Log page and every `/api/logs/` route are in the settings area (session 19l): the stored lines
hold user names of failed logins, which are often mistyped passwords.

### FIM

Defaults when the Admin chose nothing — Linux: `/etc/passwd`, `/etc/shadow`, `/etc/group`,
`/etc/gshadow`, `/etc/sudoers`, `/etc/sudoers.d/`, `/etc/ssh/sshd_config`, `/etc/systemd/system/`,
`/etc/crontab`, `/etc/hosts`. Windows: the hosts file, the all-users and per-user Startup folders
(`C:\Users\*\…`), `@services` (the Windows agent reports each service as `service:<name>`).
Secret files (`/etc/shadow`, `/etc/gshadow`, `/etc/security/opasswd`, SSH host private keys
`/etc/ssh/ssh_host_*_key`, everything below `/root/.ssh/`, the SAM/SECURITY/SYSTEM hives) are
**metadata only**: agents are told not to hash them and a hash sent anyway is dropped. Reported
paths are taken in one spelling only (no empty, `.` or `..` segments; Windows `/` becomes `\` and
lower case) before the watched-list and secret checks.
The first report is the baseline; later reports give added / changed / removed events (removed only
from a complete report). One agent's baseline holds at most 2000 paths (1000 Lite): new paths beyond
that are not stored and one `fim.truncated` event says how many. The Admin can reset the baseline.

### Wazuh connector

Admin settings: URL (`https://host:port`, no path), user, password (sealed with `secret_box`, never
returned: `{"set": true}`; when the URL moves to another host or port the stored password and
fingerprint are dropped unless the same change gives new ones), optional SHA-256 fingerprint of the indexer certificate (pinned: only
that certificate is accepted, handshake signatures still checked; without it the public roots
apply), interval 1-60 min. SSRF guard as `service_checks` (one resolution, loopback / link-local /
metadata / multicast refused, connection pinned, no proxy, no redirects, 15 s). First run reads the
last hour; the cursor then follows the newest imported alert. Errors are fixed codes shown translated
(`wazuh.status.*`): DNS, refused target, fingerprint mismatch, TLS, timeout, refused connection,
401/403, missing index, bad answer, too large.

### Memory and disk caps

| What | Full | Lite |
|---|---|---|
| `log_events` rows (oldest dropped) | 100 000 | 25 000 |
| Retention | Admin 1-365 days (default 30) | same |
| Message length | 1024 chars | 512 chars |
| Syslog queue | 1024 lines | 512 |
| Brute-force tracked sources | 4096 | 2048 |
| Agent rate-limit table | 2048 entries | same |
| Events per agent batch | 500 | 250 |
| FIM entries per report | 2000 | 1000 |
| Wazuh answer / alerts per run | 1 MiB / 200 | 512 KiB / 100 |

## Vulnerabilities and compliance (B)

## C — Windows endpoint (WinRM without agent, Omnia agent)

> **Session 13b:** the agent now runs on Windows, macOS and Linux (Raspberry Pi included) and also
> sends inventory, status and security posture. Install, enrolment, packages, mass deployment, offline
> behaviour, what is collected and uninstall: **[docs/AGENT.md](AGENT.md)**. The Windows paths, the
> `OmniaAgent` service and the session-8 behaviour below are unchanged.

**Switches** (both off by default in the tests; in production they follow the Admin setting):
`OMNIA_WINRM=off` disables the agentless WinRM checks, `OMNIA_ENDPOINT_AGENTS=off` makes the server
refuse every agent call (503 `endpoint_agents_disabled`).

**WinRM without agent** (`backend/src/winrm/`): WS-Management over HTTPS, outbound to the PC on TCP 5986,
Basic authentication over TLS with a dedicated **local** account (NTLM/Kerberos are not implemented:
domain PCs use a local account or the agent). Trust: public roots, or a pinned SHA-256 fingerprint of
the PC's self-signed certificate (on failure the presented fingerprint is shown so an Admin can compare
and pin it). Fixed command allow-list, nothing else is ever sent: `Get-MpComputerStatus` (incl.
`AMRunningMode`), `Get-MpThreatDetection`/`Get-MpThreat`, `Get-CimInstance root/SecurityCenter2
AntiVirusProduct` (workstations; on Server "not available"), `Start-MpScan -ScanType QuickScan|FullScan`.
Alarms: no antivirus enabled, Defender real-time off, Defender signatures older than 3 days (or of
unknown age), the active third-party antivirus out of date, Defender detections. A PC protected by
another antivirus shows "protected by X, Defender passive"; Omnia cannot read third-party detections.
Errors are fixed codes translated in the UI (`winrm.error.*`), never a false "OK".
Limits: 500 PCs (250 in lite), 200 stored detections per PC and 20 000 in total, 4 Defender scans at
once, automatic check every 15–1440 minutes (default 60), 10 PCs per minute, responses capped at 2 MB.
Passwords sealed with `secret_box`, never returned (`password_set: true`).

**Linux servers without agent** (session 19f, `backend/src/host_inventory/`): read over SSH with the
system `ssh` client, a dedicated read-only account and Omnia's own Ed25519 key (or a sealed password),
the host key pinned per server after an Admin accepts its fingerprint, fixed read-only commands only
(`os-release`, the package list, `ss`, the simulated upgrade). Packages, listening ports, connections
per process and security updates fill the **server inventory**, shared with the agents, and the
packages are matched in Vulnerabilities (`asset_kind = "ssh"`). Setup, commands, limits and the
Debian/Ubuntu choice: **[docs/SSH_INVENTORY.md](SSH_INVENTORY.md)**. `OMNIA_SSH_INVENTORY=off` disables
the scheduled collection.

**Agent registry** (`backend/src/endpoint_agents.rs`): one-time enrolment codes (24 h, at most 20
pending, Admin only), agent tokens stored as SHA-256 only, 2000 agents (1000 in lite), per-agent rate
limits, heartbeat with the agent's own health (version, rule bundle version and signature state, RAM,
CPU, queue length, last error as a fixed code) shown on the agents page (Admin only). Without a user
session only these (method, path) pairs are accepted, with a non-empty `X-Omnia-Agent-Token`, and only
while the agents are switched on: `POST enrol` (one-time code), `POST heartbeat`, `GET rules`,
`GET fim-paths`, `POST scan-results`, `POST logs`, `POST fim`, `POST software`, `POST network` (listening
ports, connections and security updates, session 19f) under `/api/endpoint/`.
Handlers take `AgentIdentity` (an extractor that runs `authenticate`). Failed enrolments: 5 per source
address and minute, 120 attempts per minute in total.

**Signed rules** (`backend/src/endpoint_signing.rs`, `endpoint_rules.rs`): Ed25519 key created on first use
in `data/keys/omnia_signing_ed25519.key` (mode 600, not in Git, not in backups). The bundle holds Omnia's
own YARA rules (`backend/rules/yara/omnia/`) and the newest malware hashes (50 000, 20 000 in lite), not
the large third-party YARA set (it needs ~250 MB to compile). `omnia_backend_rust sign <file>` writes
`<file>.sig` and prints the file's SHA-256 and the public key (the installer compares both before it
runs the .exe); `sign --verify <file>` and `sign --public-key` check and print. The bundle's `created_at`
is the newest modification time of its inputs: an agent refuses a signed bundle older than the one it
has (no replayed downgrade). The agent trusts only the public key the Admin gives at enrolment.

**Omnia Windows agent** (`agent/omnia-agent/`, own crate, not part of the backend build; other systems and packages: `docs/AGENT.md`): Windows service
`OmniaAgent` (LocalSystem). Scans Admin-chosen folders with YARA (`yara-x`) and SHA-256, reads the chosen
Event Log ids (default 4625, 4720, 4732, 1102, 7045), FIM on chosen paths, installed software from the
Uninstall registry keys. Never uploads a file, never deletes or quarantines. Results wait in an on-disk
queue while the server is unreachable. Declared limits: RAM ≤ 15 MB idle and ≤ 60 MB while scanning, CPU
≤ 25 % of one core while scanning (to be measured on Windows). The agent talks to Omnia over HTTPS; with
`server_cert_sha256` (installer `-CertSha256`) only that certificate is accepted (Omnia's self-signed
one), without it the public CA check applies. Plain `http://` only with `allow_http: true` (test server).
Scan and FIM paths, local and server-sent, must be local absolute paths (`C:\...`): shares, `\\?\`,
`\\.\`, `..` and alternate data streams are refused. The data folder `C:\ProgramData\Omnia` (token,
`agent.json`, queue) is created by `install_agent.ps1` with access for SYSTEM and Administrators only
(an existing folder owned by someone else is refused) and the agent refuses to start if its owner or
access list is anything else. The token is protected by that access list, not by DPAPI. The installer
checks the .exe hash and `.sig`, then the agent's own Ed25519 check (`verify-file --public-key`, files up
to 256 MiB), all before enrolment. Service recovery: restart after 1 minute, twice, counter reset after a
day; a stop request ends a running scan before the next file (a partial scan is not reported). The
Windows-only code is **not compiled yet** (no Windows compiler on the build machine); the
platform-independent core is tested on Linux.

**Windows tests**: `backend/deploy/windows_vm/` (VM creation, WinRM setup/undo for a VM or a real PC,
agent build/install/uninstall, diagnostics, e2e suite, `E2E_TESTS.md`). Not run yet. The WinRM setup
script is for test VMs and test PCs only (local Administrator account, `LocalAccountTokenFilterPolicy=1`);
a least-privilege JEA endpoint is open (it needs the PowerShell remoting protocol in the client).

| Crate | Licence | Used by |
|---|---|---|
| `ed25519-dalek` 2 | BSD-3-Clause | backend, agent |
| `ureq` 2 | MIT OR Apache-2.0 | agent |
| `rustls` 0.23 (already inside `ureq`) | Apache-2.0 OR ISC OR MIT | agent (certificate pin) |
| `yara-x` 1 | BSD-3-Clause | agent (feature `yara`) |
| `windows-service` 0.7 | MIT OR Apache-2.0 | agent (Windows) |
| `windows-sys` 0.59 | MIT OR Apache-2.0 | agent (Windows) |

## Deep file analysis (D)

Crate `crates/file_inspect/` (pure Rust, path dependency of the backend; the Windows agent can use
it later). It reads the bytes of a file and reports suspicious content. **A file is never opened by
another program nor run**: everything is parsing of a byte slice under hard limits.

### Where it runs

- Every malware scan that goes through `malware_engine::Session` (directory scan, uploaded files,
  calendar `malware_scan`, URL payloads): after the hash list and the YARA rules, each file is
  inspected and its findings are added as scanner findings
  (`threat_type: MALWARE_FILE_DETECTED`, `rule: fileinspect:<id>`, `severity`, `detail` = English
  title + evidence, `explanation_key: fileinspect.<id>`). They become threats through the existing
  `scan_alerts` pipeline like YARA/hash hits.
- Only findings of severity MEDIUM and above are reported (a LOW finding alone would raise a threat
  for an ordinary file).
- The directory scan also reports the Lua malware trio per folder: `luajit.exe` / `lua51.dll` /
  `lua5.1.dll` / `luajit.dll` next to a Lua file with an encoded-load, obfuscation or bytecode
  finding (finding `lua_malware_trio`, CRITICAL, on the script).
- The scan view (`directory_scan_actions.js`) shows the translated explanation under each finding.
- Switch: `OMNIA_FILE_INSPECT=off` disables it (on by default: it only adds findings to scans a
  user starts). The pytest `conftest.py` sets it off, because the recorded answers of the old
  backend predate it.

### Detectors and finding ids

| Area | Ids |
|------|-----|
| PDF | `pdf_javascript`, `pdf_auto_action` (/OpenAction, /AA), `pdf_launch`, `pdf_embedded_file`, `pdf_embedded_executable`, `pdf_uri_raw_ip`, `pdf_obfuscated_name` (#xx escapes) |
| Office OLE2/CFB | `office_vba_macros`, `office_autoexec_macro`, `office_macro_shell`, `office_embedded_package` (Ole10Native with a program/script) |
| Office OOXML | `office_vba_macros` (vbaProject.bin, read as CFB), `office_external_template`, `office_external_object`, `office_protocol_handler` (ms-msdt, search-ms, mhtml), `office_dde` (DDE/DDEAUTO fields, ddeLink, `cmd|` formulas); embedded objects are inspected one level deeper |
| Images (PNG, JPEG, GIF) | `image_trailing_data`, `image_polyglot` (archive/program/PDF/script after the end), `image_metadata_script`; any file: `disguised_extension` (image/document name, Windows program content) |
| Lua | `lua_load_encoded`, `lua_os_execute`, `lua_io_popen`, `lua_ffi`, `lua_network_download`, `lua_obfuscated`, `lua_bytecode`, `lua_luajit_bytecode`, `lua_malware_trio` |
| Scripts | `ps_encoded_command`, `ps_download_execute`, `ps_amsi_bypass`, `ps_hidden_window`, `wsh_shell`, `wsh_download_execute`, `wsh_encoded`, `batch_download`, `batch_run_key`, `shadow_copy_delete`, `py_exec_encoded`, `py_download_execute`, `js_eval_encoded`, `js_child_process_download` |
| Limits | `decompression_bomb` |

Ids are fixed (stored in threats); severities and English titles are in `src/kind.rs`, the
explanations in `frontend/js/locales/` (`fileinspect.<id>`, IT/DE/EN/FR/ES). Scripts are recognised
by extension (`.ps1 .psm1 .psd1 .vbs .vbe .js .jse .wsf .wsh .hta .mjs .cjs .bat .cmd .py .pyw .lua`)
or by a `#!` line; PowerShell and shadow-copy checks run on every script and on VBA macro source.
UTF-16LE text with a BOM is read too.

### Limits (per file)

| Limit | Standard | `OMNIA_PROFILE=lite` |
|-------|----------|----------------------|
| File size (larger: not inspected; the engine already skips files > 8 MiB) | 8 MiB | 8 MiB |
| Total decompressed / copied bytes | 32 MiB | 8 MiB |
| Ratio per stream (past a 1 MiB floor) | 100 | 100 |
| Container depth (OOXML → vbaProject.bin, PDF → embedded file, ...) | 3 | 3 |
| Objects (PDF streams, zip entries, CFB entries, image chunks, ...) | 10 000 | 5 000 |
| Time | 2 s | 2 s |

Peak memory of one inspection is the file plus at most the decompression budget. When a limit
stops the analysis early, the server logs it (`File inspection of ... stopped early`); a ratio
overrun is itself a finding (`decompression_bomb`). Chains in CFB files are bounded by the number of
sectors, so cyclic FATs end.

### Tests

`cargo test -p file_inspect` (run from `backend/`): every detector on fake files built by the tests
(no real malware; the OLE/CFB, zip, VBA and image builders are in the crate's test code), harmless
twins that must give nothing, and fuzz-style tests: 4 000 mutated inputs, random bytes behind every
magic number, PDF and zip bombs, total-budget exhaustion, nesting past the depth, 30 000 PDF
streams, 20 000 PNG chunks, a zero time budget, CFB entries with 4 GiB sizes. None may panic, pass
the decompression budget or run past the time budget. `cargo test --test file_inspect_scan`: the
directory scan through the API, the trio, the threat row, the off switch and the five locales.

### Not covered

PDF filters other than FlateDecode/ASCIIHexDecode (LZW, RunLength, ... streams are skipped), PDF
encryption, Excel 4.0 (XLM) macros, VBA stomping (p-code without source), RTF files, generic zip/7z/rar
archives (only OOXML), BMP/WebP/TIFF images, `.lnk` shortcuts, shell scripts. Detection is by fixed
patterns: an attacker who knows them can avoid them, and a legitimate file can match one (a person
decides; Omnia never deletes or quarantines on its own).

### Crates

`flate2` (MIT OR Apache-2.0) only, already used by the backend. CFB, VBA (MS-OVBA) decompression,
zip, PDF and image parsers are Omnia's own code.

## Omnia Scan: quarantined files and targets (session 19l)

### Quarantined files

"Quarantine" on a scan finding (`POST /api/security/quarantine-file`, Admin) moves the file into
`<project root>/.omnia_quarantine/`, makes it read-only for the server user and records it in the
table `quarantined_files` (original path, stored path, size, SHA-256, detection, Unix mode, date,
user; created lazily by `file_quarantine.rs`). Audit event `file_quarantined`.

The "Quarantined files" panel under the scan (`frontend/js/views/file_quarantine.js`, Admins only)
lists the register:

| Call | What it does |
|---|---|
| `GET /api/security/quarantined-files` | newest 500 rows and `total`; `present` is false when the stored file is gone |
| `POST /api/security/quarantined-files/:id/restore` | puts the file back at its original path, only if that path is free: 409 `restore_target_exists`, 409 `restore_folder_missing`, 403 `restore_protected_path` (a system path), 404 `quarantined_file_missing`; the original permissions come back. Audit `file_restored` |
| `DELETE /api/security/quarantined-files/:id` | erases the file and the row. Audit `file_deleted` |

All three are Admin (`access_control.rs`), area Omnia Scan. Both actions ask for confirmation.
The move back never overwrites a file (a hard link, or a copy with `create_new`). Omnia never
opens or runs a quarantined file. Files quarantined before session 19l (folder relative to the
working directory, no register row) are not listed.

### The SERVER target was removed

Omnia Scan targets are: folder, upload, URL and endpoint (IP). The SERVER target (a malware
`grep` over SSH with a typed password) was removed in session 19l: the SSH inventory
(`docs/SSH_INVENTORY.md`) runs only fixed read-only commands with a dedicated unprivileged account
and never reads files, and a scan of a user-chosen path would break that. To check a Linux server,
use **Endpoint → Linux servers via SSH** (inventory and vulnerabilities) or install the Omnia agent,
which scans with the signed rules locally. `POST /api/security/scan-directory` with
`target_type: "server"` answers 410 `scan_server_target_removed`.
