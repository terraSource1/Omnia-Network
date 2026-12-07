# Privacy by design

What personal data Omnia stores, where it stays, why, for how long and who can see it. For the
organisation that runs Omnia (the controller under the GDPR) and for its data-protection officer.
General guidance, not legal advice.

Omnia runs on the organisation's own machine. It sends no personal data to its authors or to any
cloud service: the only outgoing connections are the ones an Admin turns on (update checks,
vulnerability feeds, e-mail, webhook and Telegram alerts, cloud accounts). There is no telemetry and
no AI model.

## Where the data is

| Place | What |
|---|---|
| `data/omnia_database.db` | The SQLite database: every table named below. |
| `logs/security_audit.log` | The text copy of the security audit trail (one line per event). |
| `logs/` (other files) | The server's own log (`tracing`): errors and events, may contain user names and addresses. |
| `data/backups/` | Backups: full copies of the database and settings (manual, nightly automatic, safety copies before a restore). |
| `data/` (other folders) | Update downloads, rules, quarantined files found by Omnia Scan. |

Access to these folders is access to all the data: protect the machine (disk encryption, operating
system accounts, physical access). Secrets in the database (SMTP, SNMP, SSH, WinRM, cloud and AI
agent credentials, second-factor secrets) are sealed with the installation key (see
`backend/deploy/README-secrets.md`).

## Who can see what

Omnia has five roles: Administrator and IT Manager (Admin level), Manager, Worker, Viewer. Each user
also has the areas they may open and a scope (their location or all locations). Every read below is
filtered by the area and the scope. "Admin" means the Administrator and IT Manager roles only.

## Inventory

Retention: **own rule** is a limit Omnia applied before session 20a; **Privacy** is a rule set in
Settings → Privacy (Admin), applied by the weekly cleanup (Sundays 03:30) and switched off as a whole
there; 0 days keeps a kind for ever. Defaults are generous on purpose: nothing younger than a year is
deleted unless an Admin chooses it.

| Data | Personal data in it | Where | Why | How long (default) | Who can see it |
|---|---|---|---|---|---|
| User accounts | user name, first and last name (asked at setup for the first administrator), role, location, department, areas, interface language; password hash (Argon2id) | `users` | log in, permissions | until an Admin deletes the account or erases the person | Admin |
| Installation | organisation name — for private use it is the person's first and last name; kind of installation (company or private use). No e-mail address is asked | `system_settings` (`organization_name`, `install_kind`) | who the installation belongs to | until changed; **not changed by an erasure** (rename it by hand) | Admin; the public setup status (`GET /api/setup/status`) shows a company's name, never a private user's |
| Sessions | user name, IP address, start and last activity | `user_sessions` | stay logged in | idle timeout if set (Settings → Users); **Privacy `sessions`: 365 days** without activity | the user (their own), Admin |
| Second factor | user name, sealed secret, hashed recovery codes | `user_totp`, `user_totp_recovery` | two-step login | until turned off or the person is erased | nobody (sealed) |
| Login addresses | user name, IP address, last time seen | `login_known_ips` | warn of a login from a new address | own rule: 20 addresses per user; **Privacy `login_addresses`: 365 days** | Admin (Self-defence) |
| Bans and account locks | IP address, user name, times | `login_bans`, `login_account_locks` | brute-force defence | until the ban ends (minutes to days) or an Admin lifts it; a lock made by an Admin until an Admin lifts it | Admin |
| Security audit chain | who (user name), from where (IP), what, when | `security_audit_chain`, `security_audit_anchor` | accountability, NIS2 art. 21 | own rule: newest 200,000 entries; **Privacy `audit_chain`: off** (an age may be set, at least 365 days) | Admin (Self-defence → Audit) |
| Security audit text log | the same lines as text | `logs/security_audit.log` | readable copy, evidence export | **Privacy `audit_text_log`: 730 days** | Admin, operating-system access |
| Agent Shield audit | who acted on an AI agent | `shield_audit` (hash chain) | accountability | kept | Admin |
| Automation log | who decided or undid an automatic action | `automation_log` | accountability | own rule: 180 days, 20,000 rows | Admin |
| External AI agent calls (MCP) | token name, IP address, arguments | `mcp_calls`, `mcp_tokens` | accountability of AI agents | own rule: 90 days, 50,000 rows | Admin |
| Maintenance evaluations | operator's name (empty when anonymous), notes | `Valutazioni_Operative_Hardware` | machine maintenance history | **Privacy `evaluations`: 3,650 days** | users with the area (Read) |
| Maintenance checks | operator's name (empty when anonymous), who recorded and last edited the check, notes | `maintenance_checks` (the old evaluations are copied here once, session 20a-man) | device maintenance history, closing due maintenance | **Privacy `maintenance_checks`: kept** (an age may be set, at least 365 days) | users with the area (Operational); deleting Admin |
| Calendar | creator, e-mail recipient, notes; results of scheduled scans | `scheduled_scans`, `scheduled_scan_results` | planned work and scans | **Privacy `calendar`: 3,650 days** for finished one-time items and results; recurring and planned items stay | users with the area (Read); changes Manager and up |
| NIS2 incidents | who created and handled them, notes | `nis2_incidents`, `nis2_incident_events`, `nis2_drafts` | legal duty to report (NIS2 art. 23) | kept (legal record); own rule: at most 2,000 incidents, the oldest closed one makes room | Admin |
| Suppliers | contact persons | `suppliers` | NIS2 supply-chain register | until deleted | Admin |
| Network scans | device names, addresses (a phone's name can name its owner), who started the scan | `lan_scan_history` | inventory, new-device alerts | **Privacy `scan_history`: 730 days** | users with the area (Read) |
| Threats | source address, device name | `Network_Threats` | security | own rule (housekeeping): closed threats 365 days | users with the area (Read) |
| Network and log telemetry | device names, addresses, user names inside logs | `Log_Rete_Terminali`, `log_events`, `Log_Disconnessioni_Muletti`, `flow_pairs_hour`, `snmp_traps` | monitoring | own rules: 90, 30 (log collector setting), 60 days; flows and traps capped | users with the area (Read) |
| Print log | terminal name and address | `Log_Stampe_Rete` | label printing | **Privacy `print_log`: 365 days** | users with the area (Read) |
| Endpoint agents | PC name, IP, who enrolled it; inventory, logs with user names, network connections, files flagged by scans | `endpoint_agents`, `endpoint_inventory`, `endpoint_posture`, `endpoint_status_samples`, `endpoint_software*`, `endpoint_scan_hits`, `host_*` | endpoint security | samples 7 days; while the agent is enrolled; **Privacy `revoked_agents`: 365 days** after revocation | registry Admin; details users with the area (Read) |
| Server agent | processes with the user running them, connections | sent live, latest state in memory | server monitoring | not stored beyond the latest state | users with the area |
| SSH and WinRM inventory | service account name of each managed server (sealed password), packages, ports, connections | `ssh_hosts`, `winrm_hosts`, `host_*` | server inventory | until the host is removed; data replaced at each collection | hosts Admin; data Operational and up |
| Notifications | e-mail recipients, webhook address, Telegram chat | `system_settings` | alerts | until changed | Admin |
| Who did what on records | user name in `created_by`, `updated_by`, `decided_by`... of rules, assignments, structure, quarantine, tokens, triggers | many tables (`privacy::person::REFERENCES`) | accountability of master data | as long as the record | as the record |
| Employee-monitoring notice | the Admin who confirmed it and when | `system_settings.privacy_monitoring_notice` | proof of the check before installing agents | kept | Admin |
| Backups | everything above | `data/backups/` | recovery | automatic: own rule, newest 7 copies (1–30); **manual backups are never deleted automatically** | Admin |

The retention rules that existed before (threats, logs, telemetry) are unchanged and live in
Settings → Updates → Cleanup and in the log collector settings.

## A person's rights (GDPR art. 15–21)

Settings → Privacy → "One person's data" (Admin):

- **Export** (`POST /api/privacy/person/export`): a JSON file with the account (first and last name included, no password hash),
  sessions, second-factor state, login addresses, menu choices, every record that names the person,
  the audit entries about them, the matching lines of the text audit log, the Agent Shield audit
  entries and the monitoring-notice confirmations. At most 5,000 entries per source (`truncated`
  says so). The export is recorded in the audit chain (`personal_data_exported`).
- **Erasure** (`POST /api/privacy/person/erase`, the name typed twice and a confirmation):
  - deleted: the account (with its first and last name), sessions, second factor, login addresses, account lock, menu choices;
  - pseudonymised (the name becomes `erased-xxxxxxxx`, a random name that cannot be traced back):
    every record that names the person, the security audit chain and the Agent Shield audit
    (`actor`, and the name in the details), the text audit log, the monitoring-notice confirmation;
  - not changed: free-text notes typed by people (NIS2 notes, evaluation and maintenance-check remarks): they are in the
    export, an Admin edits them by hand if needed; IP addresses in the audit trail (kept for
    security, art. 17(3)(e)); backups.
  - refused: the last active Administrator (`last_admin`), one's own account (`cannot_erase_self`),
    names Omnia writes itself (`system`, `anonymous`, `local console`, `omnia_autopilot`,
    `agent:<id>`, pseudonyms), two accounts that differ only in capital letters, and an audit chain
    that is already broken (`audit_chain_broken`: rewriting it would hide the break).

### How the audit chain stays verifiable after an erasure

Each audit row carries the SHA-256 of the previous row's hash plus its own fields, so an edited row
breaks the chain. The erasure therefore:

1. reads the whole chain and checks every row while reading it; if a row does not match, nothing is
   written and the erasure is refused;
2. replaces the name in the rows about the person and recomputes the hash of every row from the
   first changed one, in one transaction (writes to the chain wait meanwhile);
3. appends a `personal_data_erased` row that names only the pseudonym and records how many rows
   were changed and rehashed and the chain's head hash before and after, so a head hash kept
   elsewhere before the erasure is explained;
4. verifies the chain again and shows the result (`audit_chain_verified`).

Pruning old rows (the 200,000-row rule or an age set in Privacy) moves the hash of the last removed
row into `security_audit_anchor`, so the remaining chain still verifies from there.

### Backups

An erasure does not reach into backups: a backup made before it still holds the data. Automatic
backups age out with their rotation (7 copies by default); manual backups stay until an Admin
deletes them. After restoring an older backup, repeat the erasure.

## Employee monitoring

The endpoint agent (PCs) and the server agent collect data about the people who use the machine.
Before the install command or the download is shown, an Admin confirms having checked the local
rules (once per installation and agent kind, recorded in the audit chain):

- Italy: art. 4 of the Statuto dei lavoratori (Law 300/1970): an agreement with the union
  representatives or the authorisation of the labour inspectorate;
- Germany: the works council (Betriebsrat), §87(1) no. 6 BetrVG;
- elsewhere: the local labour and data-protection law;
- the people concerned must be informed (GDPR art. 13).

## Contributors

Contributions to Omnia are signed with CLA Assistant (cla-assistant.io): it stores the contributor's
GitHub user name, e-mail address and the time of signing, on SAP's service, to prove the licence of
each contribution. It is not part of an Omnia installation. See `docs/TERMS_OF_USE.md`.

## For developers

- New personal data needs a line in this document, a retention (an own rule or a kind in
  `backend/src/privacy/retention.rs`) and, when it names a user, an entry in
  `privacy::person::REFERENCES` or `PRIVATE`.
- Automatic deletion is off under the test environment (`threats::is_test_env()`).
