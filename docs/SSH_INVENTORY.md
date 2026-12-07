# Server inventory over SSH (no agent)

For every Linux server Omnia shows the **installed packages**, the **listening ports**, the
**open connections per process**, the **security updates** the server's own package manager says
are waiting, and the **vulnerabilities** found for those packages (server → package → version →
CVE). Nothing is installed on the server: Omnia logs in over SSH with a dedicated account and runs
a short list of fixed, read-only commands. Servers that already run the Omnia agent send the same
data themselves ([AGENT.md](AGENT.md)); both appear in the same inventory.

Where: **Endpoint security → Linux servers over SSH** (Admin) and **Endpoint security → Server
inventory** (from the Operational role up). The counts also appear in **Vulnerabilities of PCs
and devices**, and an agent's detail panel has a "Packages, ports and connections" button.

Code: `backend/src/host_inventory/` (`ssh.rs` collection, `parse.rs` parsers, `routes.rs` API,
`db.rs` schema, `agent.rs` the agents' `POST /api/endpoint/network`), `backend/src/vuln/` (matching). UI: `frontend/js/views/ssh_hosts.js`,
`ssh_host_form.js`, `ssh_prepare.js` (preparing a server), `host_inventory_list.js`, `host_inventory_detail.js`, `host_inventory_api.js`
(paths and field names in one place). Tests: `backend/tests/test_host_inventory_ui.js` and the
Rust tests of the module.

## 1. Prepare the server: the ready-to-paste block

In Omnia press **Show Omnia's public key** (or **Prepare** on a server already added), choose the
family (Debian/Ubuntu, RHEL/Rocky/Alma, Alpine) and copy the block into a root shell on the
server (`sudo -i` first). It is plain POSIX `sh` (no bash needed on Alpine), runs in a subshell
with `set -e` (it stops at the first error without closing your shell) and:

- creates the account `omnia-inventory` once, with a home folder and `/bin/sh`, and leaves it with
  no usable password (`*`: password login impossible; `!` would make sshd without PAM, as on
  Alpine, refuse even the key);
- creates `~omnia-inventory/.ssh` with `install -d -m 700`;
- writes Omnia's line with `printf '%s\n' '…'`, so the quotes are right whatever is pasted, and
  replaces the file: the account's `authorized_keys` holds only Omnia's line;
- sets owner and modes (`.ssh` 700, `authorized_keys` 600; `restorecon` on RHEL);
- prints `ssh-keygen -lf` of the file: compare its `SHA256:` with the fingerprint Omnia shows.

Running it again changes nothing. It never adds the account to `sudo`, `wheel` or any group: do
not add it to `sudo`, `wheel`, `adm`, `docker` or any other group that grants more rights. Omnia
never needs root: the package lists, `ss` and the simulated upgrade work for any user. A login
shell is needed because Omnia runs commands; `restrict` (below) still blocks terminals,
forwarding and agents. Then add the server in Omnia with the user `omnia-inventory`.

## 2. Paste Omnia's key with `restrict,from=`

Omnia's own key is recommended: an Ed25519 pair created on first use in
`data/keys/omnia_ssh_ed25519` (mode 600, not in Git, not in backups). In Omnia press **Show
Omnia's public key**: it shows the public key and the line to paste, for example

```text
restrict,from="192.168.1.10" ssh-ed25519 AAAAC3Nza... omnia-inventory
```

Append that line to `~omnia-inventory/.ssh/authorized_keys` (mode 600, owned by the account):

- `restrict` turns off terminals, port, X11 and agent forwarding and `~/.ssh/rc`;
- `from="<omnia ip>"` accepts the key only from Omnia's address.

Omnia **shows** these options; the server **enforces** them. `from=` must be the address the
**server** sees Omnia from: behind NAT, a port forward, a VPN or a tunnel that is not Omnia's LAN
address (a VM behind a forward sees the host's bridge, e.g. `192.168.122.1`). The field **Address
the server sees Omnia from** is prefilled with the detected address; the line and the block follow
it as you type. It takes IPv4/IPv6 addresses and networks (`192.0.2.0/24`, host bits zero),
comma separated, nothing else (no names, wildcards, spaces or quotes: refused with
`invalid_from`). **Save as default** stores it for the installation, **Save for this server** for
one server only.

The form offers two explicit choices: **Omnia's key (recommended)**, nothing stored, and
**Password of the server account**, only if the server does not accept keys. That password is the
account's on the server, never the Omnia password. It is
sealed with `secret_box`, never returned by the API (`password_set: true` only) and given to the
system `ssh` client through `SSH_ASKPASS`, never on the command line. The field in the form is a
masked text field, so no browser offers to save it.

## 3. Test the connection and accept the host key

Omnia never accepts a server's host key silently:

1. **Test connection** reads the key with `ssh-keyscan` (fixed arguments, time limit) and shows
   its SHA-256 fingerprint.
2. Compare it on the server with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`, then press
   **Accept**. Omnia sends back the fingerprint you saw; a key that changed in between is refused.
3. The key is written to `data/ssh_inventory/known_hosts`, and every collection runs with
   `StrictHostKeyChecking=yes` against that file.

When the test fails, it says why, with a hint for each case:

| Code | Meaning | Check |
|---|---|---|
| `port_closed` | connection refused or no answer | address, port, sshd running, firewall, router rule of a forward |
| `no_ssh_banner` | the port accepts but sends no `SSH-` line | a forward or proxy pointing at an old address or another service |
| `auth_refused` | the server refused Omnia's key | `from=`, the line pasted whole with its quotes, `.ssh` 700, file 600, owner, user name |
| `account_locked_or_missing` | the account cannot log in (`nologin`, expired or locked, when ssh says so) | give it `/bin/sh`; a missing account looks like `auth_refused` to the client |

A collection keeps its own codes (`unreachable`, `auth_failed`, `timeout`, ...).

If the key changes later (reinstalled server, or someone in between), the collection stops with
`host_key_changed`, the page shows a warning with the old and the new fingerprint, and **nothing
is collected** until an Admin checks the new one and accepts it.

## 4. What each command reads

Each command is a constant in the code: no part of it comes from user input or from data, each has
a 30 s limit (the update checks 120 s) and its output is capped at 4 MB.

| Command | Reads | Shown as |
|---|---|---|
| `cat /etc/os-release` | distribution id, name and version | System |
| `command -v dpkg-query rpm apk` (fixed) | which package manager exists | — |
| `dpkg-query -W -f=...` / `rpm -qa --qf ...` / `apk info -v` | installed package names and versions | Packages |
| `ss -H -tulpn` | listening TCP/UDP sockets, with the process when visible | Listening ports |
| `ss -H -tnp state established` | established TCP connections, with the process when visible | Connections |
| `apt-get -s -o Debug::NoLocking=1 upgrade` (Debian, Ubuntu) | the simulated upgrade; a line `Inst pkg [old] (new <origin>)` counts as a security update only when its origin contains `-security` | Security updates |
| `dnf -q updateinfo list --security` / `yum -q updateinfo list security` (RHEL family) | packages with a security advisory waiting | Security updates |
| `apk version -l '<'` (Alpine) | packages with a newer version in the repositories | Security updates |
| `sshd -T`, else `/etc/ssh/sshd_config` and `/etc/ssh/sshd_config.d/*.conf` | `PasswordAuthentication`, `PermitRootLogin`, `PubkeyAuthentication`, `Port` (nothing else is kept) | To fix |
| `systemctl is-active` / `is-enabled` of fixed units, `apt-config dump APT::Periodic::Unattended-Upgrade`, `apply_updates` of dnf-automatic, `command -v ufw firewall-cmd` | fail2ban / CrowdSec active, automatic security updates, the firewall front-end | To fix |

`apt-get -s` only simulates: it changes nothing and needs no lock. Without root, `ss` cannot see
the process behind another user's socket: Omnia stores it as missing and shows **"not visible to
this account"**, it never guesses one.

### The "To fix" tab (session 20a-net): a server on the internet

From the two last rows and the listening ports Omnia lists, per server, what to fix, with a
severity and the exact command to run on the server. **Omnia shows the commands and never runs
them.** Keep a second SSH session open before changing SSH settings.

| Item | Severity | Command shown |
|---|---|---|
| `PasswordAuthentication yes` | high | `PasswordAuthentication no` added as the first line of `sshd_config` (the first value wins), `sshd -t`, reload |
| `PermitRootLogin yes` / `prohibit-password` | high / low | `PermitRootLogin no`, same way |
| `PubkeyAuthentication no` | medium | `PubkeyAuthentication yes`, same way |
| neither fail2ban nor CrowdSec active | medium | install and enable fail2ban (apt / dnf, EPEL if needed) |
| no automatic security updates | medium | unattended-upgrades (Debian, Ubuntu) / `dnf-automatic-install.timer` (RHEL family) |
| a port reachable from outside that is not expected | high for databases and remote administration, medium otherwise | `ufw deny`, `firewall-cmd --remove-port` or `iptables ... DROP`, after the firewall found |

Expected ports: TCP 22 (and every SSH port of sshd and of the host), 80, 443; UDP 443 (HTTP/3)
and 51820 (WireGuard) plus the port of every tunnel configured in Omnia; the DHCP clients (UDP 68, 546). Reachable from outside means bound to a
wildcard or a public address: loopback, private (RFC 1918, 100.64/10), link-local and
unique-local addresses are not counted. What cannot be read (on RHEL `sshd_config` is readable by
root only; no systemd) is listed as **not checked**, never as fine. The Omnia agent (Linux) can
send the same facts (`server_checks` in `POST /api/endpoint/network`, shape
`backend/src/host_inventory/server_checks.rs`).

## 5. What is never read

File contents and configuration files (except the sshd settings named above), logs, shell history, home directories, users and passwords,
environment variables, process command lines, network payloads, DNS lookups of the remote
addresses. Omnia never writes to the server, never runs `sudo`, never installs or updates a
package and never sends a command built from data. Everything the server answers is untrusted
text: trimmed, length-capped, stored, shown escaped and never used to decide anything.

## 6. Limits

| What | Limit (`OMNIA_PROFILE=lite`: half) |
|---|---|
| SSH servers | 500 |
| Packages per server | 3000 |
| Listening ports per server | 500 |
| Connections per server | 2000 |
| Security updates per server | 1000 |
| Output per command | 4 MB |
| Time per command | 30 s (updates 120 s) |
| Schedule | every 15–1440 minutes (default 360), at most 4 servers at once and 10 per minute |
| Pages in the UI | 100 packages per page, with search |

A list cut at its limit is marked as such in the detail. Only the **latest** collection of each
server is kept (no history). The schedule is off in the tests and with `OMNIA_SSH_INVENTORY=off`;
**Collect now** (Admin) runs one collection at once.

Errors are fixed codes translated in the UI, never a false "OK": `unreachable`, `auth_failed`,
`host_key_unknown`, `host_key_changed`, `timeout`, `not_supported` (no dpkg, rpm or apk),
`output_too_large`.

## 7. Vulnerabilities on Debian and Ubuntu: the choice and why

Omnia uses **no Debian or Ubuntu vulnerability list** in this version: Omnia ships no list whose
licence is unclear. The Debian Security Tracker and the Ubuntu security data are not added; OSV
Debian states no licence for its data, OSV Ubuntu is about 800 MB unpacked ([THIRD_PARTY_FEEDS.md](../backend/deploy/THIRD_PARTY_FEEDS.md)). Instead there are
two sources, each shown for what it is:

1. **Security updates** (no external list, no false positives): what the server's own package
   manager says is waiting in the security pocket. These are not CVEs: they are listed in their
   own tab and counted apart in the vulnerability view ("Security updates").
2. **CVEs through NVD for about 30 well-known upstream programs** (OpenSSH, nginx, Apache httpd,
   OpenSSL, sudo, BIND, Postfix, Exim, Samba, MariaDB/MySQL, PostgreSQL, Redis, HAProxy, Squid,
   vsftpd, ProFTPD, Dovecot, Tomcat, PHP, Python, Node.js and similar). The Debian version is cut
   back to the upstream one (epoch, Debian revision, `+dfsg`, `~`, `ubuntu`, `deb` removed) and
   matched against NVD. Debian and Ubuntu often fix a CVE by backporting the patch **without**
   changing the upstream version, so every such finding carries the badge **"possible false
   positive: the distribution may already have fixed it"**. Check the distribution's security
   notice before acting; the security updates tab is the reliable signal.

Every other dpkg package stays "not identified" (no source), so a missing result is never read as
"safe". The RHEL family (AlmaLinux, Rocky) and Alpine keep their OSV lists as before, without the
badge.

## 8. API

| Method and path | Level | What |
|---|---|---|
| `GET`, `POST /api/host-inventory/ssh-hosts`; `PUT`, `DELETE .../ssh-hosts/:id` | Admin | the SSH servers (the password is write-only) |
| `POST .../ssh-hosts/:id/test`, `.../accept-key`, `.../collect` | Admin | test and fingerprint, accept the key, collect now |
| `GET /api/host-inventory/ssh-key?from=` | Admin | Omnia's public key, its fingerprint, the `authorized_keys` line and the preparation block per family for `from` (default: the stored one, else the detected address) |
| `GET`, `PUT /api/host-inventory/ssh-settings` | Admin | the schedule and the default `from` |
| `GET /api/host-inventory/hosts` | Operational | every server (SSH and agent) with its counts |
| `GET /api/host-inventory/hosts/:kind/:id?q=&page=` | Operational | meta, a page of packages, ports, connections, security updates, CVE findings |
