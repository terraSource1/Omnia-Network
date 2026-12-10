# Configuration

Omnia has one configuration, read in this order (the first that is set wins):

1. the environment variable `OMNIA_*`;
2. the configuration file `/etc/omnia/omnia.toml` (or the path in `OMNIA_CONFIG`; on Windows `%ProgramData%\Omnia\omnia.toml`);
3. the compiled default.

A missing file is fine. A file that is not valid TOML, or holds a value that is not a string, number,
boolean or list, stops the start with a message that names the file: you wrote it, so the mistake is shown, not hidden.

## The file

Every key is a variable without the `OMNIA_` prefix, in lower case. Booleans are written as switches.

Only the operator settings of the table below are read from the file. A variable the table marks
test only, development or internal (`testing`, `iptables`, `ip6tables`, any `test_*` and the others)
stops the start with a message (exit code 2): a file never turns a server into a test environment.
Any other key is ignored with a warning on standard error.

On Linux and macOS the file must be owned by root or by the user Omnia runs as, and not writable by
group or others (`chmod 644` or `600`); otherwise the start stops with a message (exit code 2),
because the file can switch protections off.

```toml
# /etc/omnia/omnia.toml
gateway_addr = "0.0.0.0:8000"   # OMNIA_GATEWAY_ADDR: listen on the LAN (HTTPS is then on)
log_format   = "json"           # OMNIA_LOG_FORMAT
threat_feeds = false            # OMNIA_THREAT_FEEDS=off
tls_names    = ["omnia.example.lan", "10.0.0.5"]
```

## Switches

Every on/off variable is read by one rule:

| Value | Meaning |
|---|---|
| `on`, `true`, `1`, `yes` | on |
| `off`, `false`, `0`, `no` | off |
| `rust`, `python`, `both` | on, with one deprecation warning per variable (older units use them; write `on`) |
| empty or not set | the default in the table |
| anything else | a warning, and **off** (the passive value). A typo never stops a running server |

At start the log shows one line, `Effective switches: ...`, with what each switch ended up as.

## Outbound traffic and proxies

`HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` (also in lower case) are honoured by every client that talks to an
internet host. See [OUTBOUND.md](OUTBOUND.md).

## Logs

`OMNIA_LOG_FORMAT=text` (default) or `json`. In both, an event is one line: control characters in values chosen by a
client (User-Agent, path, banner) are written as `\n`, `\u{001b}`. Values that follow a secret-looking name
(`password`, `token`, `secret`, `api_key`, `authorization`, `cookie`, `setup_code`) are replaced by `[redacted]`.
The default level is `info`; `RUST_LOG` overrides it.

## All variables

Test, development and internal variables are marked in the effect column. `docs/CONFIGURATION.md` is checked by a test
(`backend/tests/configuration_table.rs`): a variable read by the code and missing here fails the build.

| Variable | Default | Values | Effect |
|---|---|---|---|
| `OMNIA_CONFIG` | /etc/omnia/omnia.toml | path | Configuration file (see above). Read from the environment only. |
| `OMNIA_GATEWAY_ADDR` | 127.0.0.1:8000 | `host:port` | Listen address of the one server socket. A non-loopback address turns the built-in HTTPS on (same port). |
| `OMNIA_PROJECT_ROOT` | parent of `backend/` | path | Root of `data/`, `logs/`, `.env` and `frontend/`. |
| `OMNIA_PROFILE` | unset | `lite` | Low-memory mode: smaller malware hash list, anomaly detector on statistics only. |
| `OMNIA_LOCAL_CONSOLE` | unset | - | Removed in 0.3.0: ignored with a warning. Recover a lost password with `reset-admin`. |
| `OMNIA_TRUSTED_PROXY` | none | comma list of IPs/networks | Reverse proxies whose `X-Forwarded-For` is believed. |
| `OMNIA_SECRET_KEY` | key file in `data/keys/` | base64 | Key that seals stored secrets; the environment wins over the file. |
| `OMNIA_HTTPS` | by address | switch | Built-in TLS on the main port: `on`, `off`, unset = on for a non-loopback address. |
| `OMNIA_TLS_NAMES` | none | comma list | Extra names or IPs in the server certificate. |
| `OMNIA_HTTP_HEADER_TIMEOUT_SECS` | 20 | 5..120 | Time allowed to send the request headers (slow-client defence). |
| `OMNIA_HTTP_BODY_IDLE_SECS` | 30 | 5..300 | Silence allowed while a request body is sent. |
| `OMNIA_HTTP_MAX_CONNS_PER_IP` | 64 | 8..1024 | Simultaneous connections per client address. |
| `OMNIA_BACKUP_UPLOAD_MAX_MB` | 1024 | 64..4096 | Size cap of a backup upload. |
| `OMNIA_SOURCE_URL` | unset | http(s) URL | AGPL source link shown in About. |
| `OMNIA_UPDATE_REPO` | terraSource1/Omnia-Network | `owner/name` | GitHub repository of the update check. |
| `OMNIA_LOG_FORMAT` | text | `text`, `json` | Log format. `json` is one object per line. Both escape control characters and redact secrets. |
| `OMNIA_UPDATES` | on | switch | Periodic update check (also needs the `egress_update_check` setting). |
| `OMNIA_SELF_UPDATE` | off | switch | Self-replace without a service manager. |
| `OMNIA_THREAT_FEEDS` | on | switch | Feodo Tracker and Spamhaus DROP downloads (also need `egress_threat_feeds`). |
| `OMNIA_THREAT_NEWS` | on | switch | News and CVE feed job and its alerts (also need `egress_threat_news`). |
| `OMNIA_VULN` | on | switch | Allows the CVE list downloads; an Admin must still enable them (also need `egress_vuln_lists`). |
| `OMNIA_ABUSECH_AUTH_KEY` | unset | 16-128 letters/digits | MalwareBazaar hash list; without a key nothing is downloaded. |
| `OMNIA_DIGESTS` | on | switch | Morning, weekly, nightly and malware-hash digest loops. |
| `OMNIA_METRICS` | on | switch | Metric compaction, triggers and service checks. |
| `OMNIA_NETWORK_MONITOR` | on | switch | The pinger loop. |
| `OMNIA_CALENDAR_SCHEDULER` | on | switch | Calendar scheduler. `rust`/`python`/`both` are accepted as on (deprecated). |
| `OMNIA_ANOMALY_DETECTOR` | on | switch | Anomaly detector feed. Legacy values as above. |
| `OMNIA_STARTUP_TASKS` | on | switch | Log rotation, decoy ports, firewall-log follower, login-defence loop. Legacy values as above. |
| `OMNIA_INTEGRITY` | on | switch | Self-integrity hashing. |
| `OMNIA_ROGUE_WATCH` | on | switch | ARP neighbour watch (idle until an Admin setting). |
| `OMNIA_FILE_INSPECT` | on | switch | Deep file analysis during scans. |
| `OMNIA_SHIELD_EXPIRY` | on | switch | Agent Shield protection-expiry loop. |
| `OMNIA_SHIELD_VERIFY` | on | switch | Hourly Agent Shield re-check. |
| `OMNIA_SHIELD_WATCH` | on | switch | Exploit-attempt watch. |
| `OMNIA_SNMP` | on | switch | SNMP poller (idle until an Admin adds devices). |
| `OMNIA_SNMP_TRAPS` | on | switch | Allows the trap receiver; it binds only when an Admin enables it. |
| `OMNIA_IOT_PROBES` | on | switch | Daily IoT re-probe of known devices. |
| `OMNIA_NETCONFIG` | on | switch | Daily device-configuration backups. |
| `OMNIA_SSH_INVENTORY` | on | switch | Server inventory over SSH (needs servers). |
| `OMNIA_WINRM` | on | switch | Defender status over WinRM (needs an Admin setting). |
| `OMNIA_FLOWS` | on | switch | Allows NetFlow/sFlow listeners; closed until an Admin enables them. |
| `OMNIA_LOGS` | on | switch | The whole log module. |
| `OMNIA_SYSLOG` | on | switch | Syslog UDP receiver (also needs `OMNIA_LOGS`); closed until an Admin enables it. |
| `OMNIA_WAZUH` | on | switch | Wazuh connector (also needs `OMNIA_LOGS`). |
| `OMNIA_SERVER_HISTORY` | on | switch | Server offline detection. |
| `OMNIA_NIS2_REMINDERS` | on | switch | NIS2 deadline reminders. |
| `OMNIA_SUPPLIER_REMINDERS` | on | switch | Supplier review reminders. |
| `OMNIA_ENDPOINT_AGENTS` | on | switch | Endpoint agent API. |
| `OMNIA_AUTO_BACKUP` | on | switch | Nightly backup (7 copies). |
| `OMNIA_RESTORE_TEST` | on | switch | Weekly restore test. |
| `OMNIA_HOUSEKEEPING` | on | switch | Weekly housekeeping. |
| `OMNIA_CLOUD` | on | switch | Cloud sync (idle until an account exists). |
| `OMNIA_SYSLOG_ADDR` | 0.0.0.0:10514 | `host:port` | Syslog receiver bind address. |
| `OMNIA_SNMP_TRAP_ADDR` | 0.0.0.0:10162 | `host:port` | Trap receiver bind address. |
| `OMNIA_FLOWS_NETFLOW_ADDR` | 0.0.0.0:2055 | `host:port` | NetFlow bind address. |
| `OMNIA_FLOWS_SFLOW_ADDR` | 0.0.0.0:6343 | `host:port` | sFlow bind address. |
| `OMNIA_SHIELD_PROXY_PORT` | 8790 | port | Agent Shield egress proxy port on 127.0.0.1 (0 or invalid: any free port). |
| `OMNIA_SERVE_STATIC` | - | - | Legacy: only warns when it says `python`/`both`. |
| `OMNIA_UPSTREAM` | - | - | Legacy: ignored with a warning (forwarding to a Python backend was removed). |
| `OMNIA_UFW_LOG` | /var/log/ufw.log | path | Firewall log followed by the port-scan detector. |
| `OMNIA_CANARY_PORTS` | 14 decoy ports | comma list of ports | Test and development only: replaces the decoy port list. Do not set it in production. |
| `OMNIA_ARP_TABLE_FILE` | kernel table | path | Test only: a fake ARP table. |
| `OMNIA_IPTABLES` | iptables | path | Test only: firewall tool override (honoured only in a test environment). |
| `OMNIA_IP6TABLES` | ip6tables | path | Test only: IPv6 firewall tool override, like `OMNIA_IPTABLES`. |
| `OMNIA_NETSH` | netsh | path | Test only: firewall tool override. |
| `OMNIA_PFCTL` | pfctl | path | Test only: firewall tool override. |
| `OMNIA_TESTING` | unset | `1` | Test only: marks a test environment (downloads and background jobs stay off). |
| `OMNIA_TEST_LOOPBACK_PRINTERS` | unset | presence | Test only. |
| `OMNIA_TEST_WEBHOOK_PORT` | unset | port | Test only. |
| `OMNIA_TEST_NETCONFIG_SSH` | unset | path | Test only. |
| `OMNIA_TEST_CHECK_LOOPBACK` | unset | `1` | Test only. |
| `OMNIA_BASELINE_WINDOW_SECS` | default window | integer > 0 | Test only. |
| `OMNIA_BLESS_ROUTE_LEVELS` | unset | presence | Development tool: rewrites the route-level table. |
| `OMNIA_SSH_ASKPASS` | - | - | Internal: set by Omnia for its own `ssh` child. |
| `OMNIA_SSH_PASSWORD` | - | - | Internal: set by Omnia for its own `ssh` child. |
| `OMNIA_NETCONFIG_ASKPASS` | - | - | Internal: a one-time nonce for the device-config `ssh` child. |
| `OMNIA_RELEASE_KEY` | release key folder | path | Release-signing command only. |
| `OMNIA_RELEASE_PASS_STDIN` | unset | `1` | Release-signing command only. |
| `OMNIA_SHIELD_TOKEN` | - | - | Internal: set for a sandboxed agent. |
| `OMNIA_SHIELD_URL` | - | - | Internal: set for a sandboxed agent. |

## Names that look like variables but are not

These strings contain `OMNIA_` in the source and are not read from the environment:
`OMNIA_INTEGRITY_CHANGED`, `OMNIA_SECURITY_UPDATE`, `OMNIA_UPDATE_ROLLED_BACK` (alert types), `OMNIA_19E` (a DICOM
identifier), `OMNIA_A` (a test file name), `OMNIA_PACS`, `OMNIA_PROCESSES`, `OMNIA_TABLES`, `OMNIA_WEB_PORTS` (constants),
`OMNIA_WG_EOF` (a here-document marker), `OMNIA_X` and `OMNIA_NAME` (examples in tests and comments), `OMNIA_URL`
(a placeholder in the agent installers).

The agent installer served by the server (`src/agent_install/install.sh.tmpl`) uses its own variables on the
agent's computer, not on the server: `OMNIA_ENROL_CODE` (the one-time enrolment code), `OMNIA_AGENT_DIR` (the agent's
folder) and `OMNIA_AGENT_INIT` (which init system started the agent). See `docs/AGENT_INSTALL.md`.
