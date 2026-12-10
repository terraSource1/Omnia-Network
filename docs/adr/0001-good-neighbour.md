# ADR 0001: Omnia is a good neighbour (passive by default)

- Status: accepted (2026-12-10), target release 0.3.0
- Inputs: the production-server test of 2026-12-10, which found 12 problems and 9 coexistence requirements; a quick STRIDE threat model of master 6ed3236d (private, not in Git); and runtime measurements of a fresh install.

## Context

Omnia was built for one owner on one LAN. On a company server it behaves like an intruder:
- it opens 14 decoy ports on `0.0.0.0` at every start;
- it downloads threat feeds and news before anyone agreed;
- it inserts `iptables` rules in front of the host firewall;
- it listens on `0.0.0.0:8000` by default;
- it has about 81 `OMNIA_*` switches with three different parsing rules;
- it treats any loopback request as the trusted local console;
- it wakes the CPU every few seconds with nothing to watch.

Company hosts already run a firewall, an IDS/IPS (CrowdSec, fail2ban, Wazuh), file integrity (AIDE) and antivirus (ClamAV). Omnia must add to that stack, never fight it.

## Decision

### 1. A fresh install is passive

A fresh install is one with no completed first-run setup. It:
- listens on `127.0.0.1:8000` (the compiled default; operators choose another address explicitly);
- opens no other socket: decoy ports, syslog, SNMP traps and flows stay off until an admin enables them;
- makes **no outbound connection** until the admin consents in the first-run wizard. The consent lists every destination by name (`docs/OUTBOUND.md`): threat feeds, threat news, the CVE/KEV lists (KEV now follows the vulnerability switch), the update check and `rules_auto`. There is one master switch plus one switch per group;
- writes no firewall rule.

### 2. Upgrades never switch protection off silently

A one-time migration (`good_neighbour_v1`) runs at startup on a database whose setup is already complete. For every new setting it does not have, it writes the value that was **effective before the upgrade**:
- decoy ports on;
- feeds and news on;
- firewall mode `own_chain` if automatic blocking was in use (canary block or login ban on, a quarantine, or an Omnia Shield protection in the host firewall), else `propose`;
- listen default `0.0.0.0:8000` (`listen_default_addr`), with a warning at every start until the operator sets `gateway_addr`; an explicit `OMNIA_GATEWAY_ADDR` (environment, config file or `.env`) always wins.

The migration is idempotent and logged once. A fresh database gets the passive values instead. A read error is never taken for "absent": the migration is tried twice, and when it still fails on an existing install that run keeps the old behaviour (open outbound policy, old listen default).

Rules older versions wrote straight into `INPUT`/`FORWARD` are removed once, and only those the database proves Omnia wrote (quarantines and login bans recorded as in the firewall, Shield rules with their `omnia-shield-<id>` comment); in `own_chain` mode they are put back inside Omnia's chains, otherwise they are shown as not enforced.

### 3. The firewall belongs to the host

`host_firewall` gets three modes:
- `off`;
- `propose`, the default: Omnia shows the exact command for the detected tool, for example `cscli decisions add --ip … --duration 4h`, `fail2ban-client set … banip …`, `ufw deny from …` or `firewall-cmd …`, and the admin runs it;
- `own_chain`: admin opt-in, with a warning. Rules live only in the documented chain `OMNIA-INPUT`, every rule expires (default 24 h), and `omnia_backend_rust firewall clear` removes the chain and the jump.

Omnia never inserts rules into `INPUT` or `FORWARD` directly. An **app-level refusal** of a blocked address (HTTP 403 inside Omnia) is always available and changes nothing on the host. Quarantines expire, except an admin's quarantine without an end from before 0.3.0, which stays until an admin lifts it. Addresses are parsed once, as typed unicast (IPv4 and IPv6). Broadcast, multicast, loopback and unspecified addresses are refused.

### 4. Omnia knows the existing security stack

A read-only module, `security_stack`, detects these tools from binaries, systemd units and running processes, with no privileged command:
- CrowdSec, fail2ban, Wazuh, OSSEC, Suricata, auditd, AIDE, ClamAV;
- ufw, firewalld, nftables and iptables.

The result is shown to the admin. The first-run wizard uses it ("this host already has: …"), the `propose` mode uses it, and alerting uses it to avoid duplicating what the host tool already reports.

### 5. One configuration, one rule for switches

- **Precedence:** environment variable, then the config file, then the compiled default. The config file is `/etc/omnia/omnia.toml`, or the path in `OMNIA_CONFIG`.
- **One parser for every switch:**
  - `on`, `true`, `1` and `yes` mean on;
  - `off`, `false`, `0` and `no` mean off;
  - the legacy values `rust` and `python` mean on, with a deprecation warning (shipped units use them);
  - an empty or absent value means the default;
  - any other value logs a warning and falls back to the **safe** value, which is passive. It is never a crash: a running server must survive a typo.
- **One documented table:** every `OMNIA_*` variable is listed in `docs/CONFIGURATION.md`. A test fails when a variable read by the code is missing from the table.

### 6. Outbound traffic is explicit

All outbound HTTP goes through one client factory:
- it honours `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY`;
- it uses HTTPS only;
- it allows no cross-host redirect;
- it sets timeouts.

`docs/OUTBOUND.md` lists every host, what contacts it and which switch enables it.

### 7. Logs a SIEM can trust

- `OMNIA_LOG_FORMAT=json|text`, with `text` as the default. In JSON every field is escaped. In text mode, control characters in data supplied by an attacker (User-Agent, paths) are escaped, so lines cannot be forged.
- Secret fields are redacted from a deny-list, and a test proves it.
- The default level is `info`.
- `reset-admin` prints the new password only to an interactive terminal; otherwise it writes it to a `0600` file and prints that file's path.

### 8. No implicit trust in loopback

- The first-run setup code is required from every client, loopback included.
- `OMNIA_LOCAL_CONSOLE=trusted`, which made loopback an admin without a session, is removed. The value is ignored with a warning, and recovery is `reset-admin`.

### 9. Quiet when idle

- No ping loop and no lease writes while there are zero monitored assets.
- The anomaly detector and the log tails back off when there is nothing to watch: the 3 s and 200 ms polls become 30 s and 2 s, or event-driven.

The goal is idle CPU close to zero, measured before and after.

### 10. UI follows the same rules

- **First run:** the wizard asks about the existing security stack (pre-filled from section 4) and about outbound consent (section 1).
- **MCP page:** visible in private use too, with an explanation. A new MCP token needs an address list or an explicit "any", has a default expiry of 90 days, and shows a warning when the listener is not loopback.
- **Edition switch:** the private/company switch can be reversed.
- **Escaping:** every server value is escaped before it goes into HTML.

## Out of scope for 0.3.0 (planned)

- An offline release key for agent binaries, separate from the server's config key. It needs the owner's key ceremony.
- Least-privilege service accounts on macOS and Windows. Docker runs as non-root in 0.3.0; the other platforms are documented.
- A per-node token in place of the legacy shared `AGENT_TOKEN`.
- Requiring `Origin` on cookie-authenticated state changes, and retiring legacy password hashes.

## Consequences

- New users must answer two first-run questions before Omnia goes online. In return, Omnia does nothing on a company host that the admin did not choose.
- Existing installs keep their behaviour. They gain the mode switches, but no protection disappears.
- Operators who scripted against `OMNIA_LOCAL_CONSOLE=trusted` must use `reset-admin`.
