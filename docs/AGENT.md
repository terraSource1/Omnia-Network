# Omnia agent (Windows, macOS, Linux)

The Omnia agent is a small program for PCs, laptops, servers and Raspberry Pis. It tells Omnia what
the device is (inventory), how it is doing (status) and whether its basic protections are on
(security posture). It also keeps the session-8 work: a scan of chosen folders with Omnia's signed
rules, failed logins, file integrity (FIM) and the list of installed programs.

**It only reads.** The only action it can ever take is the Defender scan of session 8 (Windows,
started by an Admin in Omnia). It changes no setting, no firewall rule, no update, no file. It
sends its findings only to the Omnia server it was enrolled with, never to anyone else, and never
sends a file.

Code: `agent/omnia-agent/` (its own crate, not part of the backend build). Packages:
`agent/omnia-agent/packaging/`. Server side and the session-8 details: `docs/S8_ENDPOINT.md`
(section C). UI: Omnia > Endpoint > tab "PCs and servers" (`frontend/js/views/endpoint_agents.js`,
detail panel `endpoint_agent_detail.js`). PCs with the agent are listed there, not under "Server" or
"Inventario hardware"; the hardware inventory has a link to this list.

## Where it runs

| System | Architectures | Runs as | Program | Data (token, configuration, queue, log) |
|---|---|---|---|---|
| Windows 10/11, Windows Server | x86_64 | service `OmniaAgent` (LocalSystem) | `%ProgramFiles%\Omnia\omnia-agent.exe` | `%ProgramData%\Omnia\` (SYSTEM and Administrators only) |
| macOS | Apple silicon, Intel | launchd daemon `org.omnia-network.agent` (root) | `/usr/local/bin/omnia-agent` | `/Library/Application Support/Omnia Agent/` (root only) |
| Linux (systemd) | x86_64, aarch64, armv7 | `omnia-agent.service` (root, sandboxed) | `/usr/bin/omnia-agent` | `/etc/omnia-agent/` (configuration, token), `/var/lib/omnia-agent/` (queue, state), both root, mode 700 |

Root/LocalSystem is needed to read the auth log, the firewall state and folders of every user. The
Linux unit keeps the whole system read-only for the agent (`ProtectSystem=strict`, home folders
read-only, only its own folders writable) and caps it (`MemoryMax=128M`, `CPUQuota=25%`, lowest CPU
and disk priority).

## 1. Get the package

Omnia does not publish binaries. Build the agent from this repository on a machine of the target
system (there is no cross-compiler for Windows/macOS on the Omnia server), then sign it on the Omnia
server: `./backend/target/release/omnia_backend_rust sign <file>` writes `<file>.sig` and prints the
file's SHA-256 and Omnia's public key. Check that SHA-256 before deploying the file anywhere.

| System | Build | Result |
|---|---|---|
| Debian, Ubuntu, Raspberry Pi OS | `cargo install cargo-deb` once, then `cd agent/omnia-agent && cargo deb` | `target/debian/omnia-agent_<version>_<arch>.deb` |
| Fedora, RHEL, Rocky, openSUSE | `cargo install cargo-generate-rpm` once, then `cargo build --release && cargo generate-rpm` | `target/generate-rpm/omnia-agent-<version>-1.<arch>.rpm` |
| macOS | `agent/omnia-agent/packaging/macos/build_pkg.sh [universal]` | `target/omnia-agent-<version>.pkg` (unsigned unless `OMNIA_PKG_SIGN` names a Developer ID Installer identity) |
| Windows | `packaging\windows\build_msi.ps1` (Rust, VS Build Tools, WiX Toolset v3) | `target\wix\omnia-agent-<version>-x64.msi` |
| Windows (script, session 8) | `backend/deploy/windows_vm/build_agent.ps1` | `omnia-agent.exe` for `install_agent.ps1` |

Every package **only installs files**: it does not enrol, does not start the agent and does not
touch the firewall or any setting. The Linux unit is installed disabled; the macOS daemon file is
put in `/usr/local/share/omnia-agent/` and loaded only by you after enrolment.
The packages create the agent's folders owned by root with mode 700: the agent refuses to start
from a folder that others can write to. `omnia-agent version` prints the installed version,
`omnia-agent licenses` the licence (AGPL-3.0-only) and the third-party notices built into the program.

## 2. Enrol

In Omnia > Endpoint (Admin): switch "Accept Omnia agents" on, choose the device's system and press
"Create enrolment code". The code is shown once, works once and expires after 24 hours (at most 20
codes wait at the same time). The page also shows the commands below with the server address and
Omnia's public key filled in. `<sha256>` is the SHA-256 of Omnia's TLS certificate (needed for
Omnia's self-signed certificate; leave `--cert-sha256` out only with a certificate from a public CA).

The code goes through the environment, so it never appears in the process list.

**Linux**
```bash
sudo apt install ./omnia-agent_<version>_<arch>.deb        # or: sudo dnf install ./omnia-agent-<version>.rpm
export OMNIA_ENROL_CODE='<code>'
sudo --preserve-env=OMNIA_ENROL_CODE omnia-agent enrol --server https://<omnia>:8000 --public-key <hex> --cert-sha256 <sha256>
sudo systemctl enable --now omnia-agent
```

**macOS**
```bash
sudo installer -pkg omnia-agent-<version>.pkg -target /
export OMNIA_ENROL_CODE='<code>'
sudo --preserve-env=OMNIA_ENROL_CODE omnia-agent enrol --server https://<omnia>:8000 --public-key <hex> --cert-sha256 <sha256>
sudo cp /usr/local/share/omnia-agent/org.omnia-network.agent.plist /Library/LaunchDaemons/
sudo launchctl bootstrap system /Library/LaunchDaemons/org.omnia-network.agent.plist
```
macOS asks the user to allow "Full Disk Access" for programs that read protected folders; without
it the folder scan skips them (the agent never asks for it itself). Grant it by an MDM profile
(PPPC payload for `/usr/local/bin/omnia-agent`) if you want those folders scanned.

**Windows** (elevated PowerShell), either the MSI:
```powershell
msiexec /i omnia-agent-<version>-x64.msi /qn SERVER=https://<omnia>:8000 PUBLICKEY=<hex> CERTSHA256=<sha256> ENROLCODE=<code>
```
or the session-8 script, which also checks the `.exe` hash and `.sig` before running anything:
```powershell
$env:OMNIA_ENROL_CODE = '<code>'
.\install_agent.ps1 -Server https://<omnia>:8000 -PublicKey <hex> -Sha256 <sha256 of the exe> -CertSha256 <sha256>
```
The MSI keeps `ENROLCODE` out of its log (hidden property, hidden command). If enrolment fails
(code used or expired, server not reachable, wrong certificate) the whole install rolls back. An
MSI started without `ENROLCODE` installs the files and the service, not enrolled: run
`"%ProgramFiles%\Omnia\omnia-agent.exe" enrol ...` later, then `sc start OmniaAgent`.

`--allow-http` / `ALLOWHTTP=1` only for a test server reached with `http://` (token and data then
travel in clear).

### Server with a private CA (proxy, Caddy tls internal)

When Omnia is reached through a proxy whose certificate comes from a private CA (Caddy `tls internal`,
a company CA), trust the CA root instead of pinning the certificate: Caddy renews its leaf certificate
every 12 hours, so a `--cert-sha256` pin of it stops working within a day. Copy the root certificate
(PEM) from the proxy; Caddy does not send it, it is `pki/authorities/local/root.crt` in Caddy's data
folder. Check its SHA-256 against the proxy before using it.

`--ca-file` takes a PEM file with one or more certificates. At enrolment the agent copies it to
`ca.pem` next to `agent.token` (same private access) and records it as `server_ca_file` in
`agent.json`. From then on every connection checks the server's chain and name (the host of
`--server`; an IP address works when the certificate has it as an IP SAN, as Caddy's does) against
exactly those roots, never the system's. With `--cert-sha256` as well, both checks must pass. A
missing file, or one without a PEM certificate, stops the enrolment with an error.

**Linux / macOS**
```bash
export OMNIA_ENROL_CODE='<code>'
sudo --preserve-env=OMNIA_ENROL_CODE omnia-agent enrol --server https://<proxy> --public-key <hex> --ca-file ./caddy-root.crt
```

**Windows** (elevated PowerShell)
```powershell
$env:OMNIA_ENROL_CODE = '<code>'
.\install_agent.ps1 -Server https://<proxy> -PublicKey <hex> -Sha256 <sha256 of the exe> -CaFile .\caddy-root.crt
```
The MSI has no CA property: install it without `ENROLCODE`, then run
`"%ProgramFiles%\Omnia\omnia-agent.exe" enrol --server https://<proxy> --public-key <hex> --ca-file <path>`
and `sc start OmniaAgent`.

## 3. Mass deployment

Codes are **one per device** (one-time, 24 h, at most 20 waiting): roll out in batches.

- **Intune (Win32 app) or a GPO startup script:** deploy the MSI with the command line above, one
  code per device (for example a per-device script or Intune assignment). Without `ENROLCODE` the
  MSI can go to every PC first; enrol each device afterwards with its own code.
- **GPO software installation** cannot pass properties: use it to install the MSI without
  enrolment, then enrol with a startup script.
- **Linux fleets** (Ansible, Salt, ...): install the package, then run the enrol command with the
  code in the task's environment (`environment: OMNIA_ENROL_CODE: ...`, `no_log: true`), then
  `systemctl enable --now omnia-agent`.
- **macOS (MDM):** deploy the `.pkg`, then a script with the enrol and `launchctl` commands.

Check in Omnia that every device appears with its last contact.

## 4. What it sends, and how often

| Message | When | Content |
|---|---|---|
| Inventory | at start and every 24 h | system (family, name, version, architecture, kernel), manufacturer, model, serial number, CPU model and cores, RAM, disks (mount, file system, size), MAC addresses, agent version and build target |
| Status | every 5 minutes | CPU %, RAM used/total, disk use per mount, uptime (Windows: since the last real boot, event 12 of `Kernel-General` when readable, else `GetTickCount64`, which Fast Startup does not reset), state of a short fixed list of services (antivirus, firewall, updates, the agent itself) |
| Security posture | every hour (updates once a day) | the fixed checks below, each `ok`, `warning`, `critical` or `unknown` with its value |
| Session 8 | as before | heartbeat (agent health), scan hits (path, rule, SHA-256, never the file), failed logins and selected security events, FIM (path, hash, size, time), installed programs (name, version, publisher; on Windows also the per-user installs of every loaded user profile, marked `user`; duplicates by name and version dropped, at most 2000; Microsoft Store / MSIX apps are not listed) |
| Network (session 19f) | at start and every hour | listening ports (TCP in `LISTEN`, unconnected UDP sockets: protocol, address, port) and established TCP connections (local and remote address and port, state), each with the process name and PID when the agent can see them (otherwise left empty, never guessed); at most 500 ports and 2000 connections per message, the rest cut and marked truncated. Linux: `/proc/net/{tcp,tcp6,udp,udp6}`, the `socket:[inode]` links of `/proc/<pid>/fd` and `/proc/<pid>/comm`, no external tool; Windows: `GetExtendedTcpTable` / `GetExtendedUdpTable` and the process image name; macOS: `lsof -nP +c 0 -iTCP -sTCP:LISTEN`, `-iUDP` and `-iTCP -sTCP:ESTABLISHED` with fixed arguments and field output (`-FpcPtn`). Never payloads, never DNS lookups (addresses stay numbers) |
| Security updates (Linux, session 19f) | found by the daily update check, sent with every hourly network message | the **list** of packages with a security update waiting (package, installed and new version, origin). apt: the `Inst` lines of the same `apt-get -s upgrade` that already counted the pending updates, kept only when an origin contains `-security` (`noble-security`, `Debian-Security:12/stable-security`); dnf: `dnf -q updateinfo list --security` (one more fixed command, 120 s limit; the advisory id is the origin, dnf does not print the installed version). At most 1000. Not read on Alpine (`apk`) or with `yum` only |

Posture checks: antivirus present, enabled, real-time protection, signature age in days, firewall
on, disk encryption (BitLocker / FileVault / LUKS), pending updates, automatic updates, failed
logins in 24 h, screen lock. A check the agent cannot read is `unknown`, never a fake `ok`. In
Omnia, "antivirus off" and "firewall off" are critical and raise one alert per device and check
(a person decides; nothing is blocked); missing disk encryption is a warning.

Values with a meaning of their own (shown with a short explanation in the detail panel):

- **Antivirus present** lists the active products, comma separated. On Windows a product that
  Security Center still lists but that is no longer installed (a leftover) is ignored. Two or more
  active third-party products give `warning` with the value `multiple: <products>`: two realtime
  antivirus conflict, keep one. Real-time protection is credited to an installed product (or
  Defender), never to a leftover.
- **Disk encryption** on Windows Home, which has Device encryption instead of BitLocker:
  `device_encryption_on` (`ok`), `device_encryption_off` (`warning`; turn it on in Settings >
  Privacy & security > Device encryption) or `home_edition` (`unknown`, neither could be read).
- **Screen lock** on Windows reads the machine policy (`InactivityTimeoutSecs`) and then the screen
  saver of every loaded user profile. The value is the longest timeout in seconds (shown as "locks
  after N min") or `false` (no secure lock); `ok` only when every user locks with a password within
  15 minutes, `unknown` only when nothing could be read.

How it reads them: fixed read-only commands with fixed arguments, never a shell, each with a time
limit (30 s; the update check 120 s, once a day). Windows: `Get-MpComputerStatus`,
`Get-NetFirewallProfile`, `Get-BitLockerVolume`, the Windows Update search, event 4625, the
registry. macOS: `system_profiler`, `fdesetup status`, `socketfilterfw --getglobalstate`,
`softwareupdate -l`, `log show`. Linux: `/sys/class/dmi/id/*`, `/proc`, ufw / firewalld / nft
state, `lsblk`, `apt-get -s upgrade` or `dnf -q check-update`, the journal or `auth.log` (failed
logins counted only). On Linux the sandbox keeps the package manager's cache read-only: when
`dnf` cannot refresh its metadata, "pending updates" is `unknown`.

The network data and the security updates fill the same **server inventory** as the Linux
servers Omnia reads over SSH without an agent: Endpoint security → Server inventory, or the
"Packages, ports and connections" button of the agent's detail panel. What the tabs show, the
Debian/Ubuntu choice and the "possible false positive" badge: [SSH_INVENTORY.md](SSH_INVENTORY.md).

The network message is `POST /api/endpoint/network` with `{os, ports, ports_truncated,
connections, connections_truncated, security_updates, security_updates_truncated, collected_at}`
(`os`: `id`, `version_id` and name from `/etc/os-release`, Linux only). `security_updates` is
`null` until the first daily update check has run, or when it failed: Omnia then keeps the list
it has. An array, even an empty one, replaces it. Omnia checks the message like every other one:
at most 1 MiB and 6 messages a minute per agent; text without control characters and cut (names
256 characters, addresses 64); items with an unknown protocol, a port outside 0–65535 or no
package name skipped; lists cut at 500 ports, 2000 connections and 1000 security updates (half in
lite) and marked truncated. Each message replaces the agent's previous snapshot; a message older
than the stored one (a late delivery from the queue) is accepted and not stored. Deleting an agent
in Omnia deletes its snapshot.

**Public-server checks** (session 20a-net, Linux): the network message also carries
`server_checks`, the facts of the read-only checks the SSH inventory runs on a server on the
internet, with the same field names: `family` (`deb`, `rpm`, `apk`), `firewall` (`ufw`,
`firewalld`), `sshd` (`source` `sshd_t` or `files`, `password_authentication`,
`permit_root_login`, `pubkey_authentication`, `ports`), `fail2ban_active`, `crowdsec_active`,
`auto_updates`; `null` for what could not be read. The agent reads `sshd -T` (else
`/etc/ssh/sshd_config` and its `Include`s with the OpenSSH defaults), `systemctl show` of fail2ban,
CrowdSec and the dnf-automatic timers, the apt `Unattended-Upgrade` setting and
`/etc/dnf/automatic.conf`. It sends only facts: Omnia decides what is to fix, how severe it is and
the command that fixes it, the same way for both sources, and shows the "to fix" list on the
server inventory page (Omnia never runs those commands). Listening ports are the message's `ports`.

**File integrity paths** (`fim_paths` in `agent.json`): the agent watches the paths the server
gives (Omnia > Logs > File integrity, per agent) plus the local `fim_paths` of `agent.json`. The
server keeps only the reports of paths its own list covers, so a local path that is not in that
list is dropped: the agent writes one line in `agent.log` per run, naming those paths, and asks
you to add them in Omnia > Logs > File integrity. The agent sends its full list again when the
watched list changes (the server's list, the local paths, the metadata-only files) or when the
Admin presses "Nuovo riferimento" (the server's `baseline_generation` changes).

**Website folder** (session 20a-net): FIM folders are read down to 8 levels (links never
followed, at most 20,000 files on the agent; the server keeps its baseline cap). In Logs → file
integrity, an Admin is offered the website folder of each Linux agent (`/var/www/` by default,
editable); after a confirmation it is added to the agent's watched list.

How far each collector is verified: the Linux collector and every parser are tested on Linux. The
Windows collector is only type-checked (cross-compiled check, never run on Windows yet). The macOS
`lsof` collector is neither compiled nor run on the build machine; only its parser is tested.

The **Python server agent** (`backend/tools/omnia_server_agent.py`) can send the same ports and
connections with `--report-network` (opt-in, every hour, the endpoint agent token as for
`--report-software`), read with `psutil.net_connections()`. It sends no security updates. It no
longer installs anything: without `psutil` it prints how to install it (`python3-psutil`,
`py3-psutil` or `pip install --user psutil`) and stops with exit code 2. With that token it also
sends `X-Omnia-Agent-Token` on its telemetry push: the Server area then links the server to the
ports and software it reports and opens them in its "Ports & software" tab. Its telemetry carries
only what it reads (CPU, RAM, disk use, network counters and rate, processes, services found in the
process list); disk throughput, IOPS, SMART, database, TLS and backups of the server are not sent.
The push needs a server token, sent as `X-Server-Token`: a token of this server's own, created by
an Admin under "Server agent tokens" on the All servers page for one `server_id` (the agent's
`--server-id`, by default its host name; shown once; a token writes no other server, 403). A token
made by an earlier build of 0.3.0 without a server writes nothing: revoke it and create a new one. The legacy shared `AGENT_TOKEN`
of the Omnia server (at least 32 characters; a shorter one switches it off with a warning at
startup) still writes, during the transition, the servers Omnia already knows and that have no
token of their own; each logs one warning and its card shows "legacy token". A new server, or one
bound to its own token, is refused with the shared token (403). `--omnia-url` defaults to
`https://`; an explicit `http://` still works, and a private CA is given with `SSL_CERT_FILE`. The
agent has no built-in token: it reads it from `--token-file <file>`, else `OMNIA_SERVER_TOKEN`,
else `--token` (with a warning, a command line is visible to every local user), and without one it
stops with exit code 2. Its id and name default to the machine hostname and its site is empty.

**Never collected:** file contents, documents, e-mails, browser history, screenshots, keystrokes,
passwords, the content of logs beyond the fixed failed-login and event fields, anything about
what users do. Everything the agent sends is treated by Omnia as untrusted data: checked, capped,
shown escaped, and never used to decide anything (decisions use the agent's numeric id).

## 5. Away from the office (offline)

The agent keeps everything it could not send in an on-disk queue in its data folder and sends it
in order as soon as Omnia is reachable again; the oldest entries are dropped only when the queue is
full (shown as "dropped" in Omnia). Omnia shows each device as **online** (contact in the last 15
minutes), **no recent contact** (within 24 hours) or **offline** (longer), with the time of the last
contact. A laptop that was away shows its queued status samples in its 24-hour history once it is back.

**Reinstalled PC.** Enrolling a device again (new install, new token) creates a new agent. The
earlier agents with the same hostname (case-insensitive) and the same system that have not been
seen for 10 minutes or more are revoked automatically with the reason `replaced by agent <id>`; an
agent seen in the last 10 minutes is never touched. The list shows them as "replaced by #N" (a
link to the new agent) and hides them unless "Show replaced agents" is on; delete them there when
their history is no longer needed.

## 5b. Active response (off by default)

Omnia can propose to block an attacking IP address on this PC after repeated failed logins. Nothing
is blocked until an Admin confirms it in Omnia. The agent blocks only when its own `agent.json` says so:

```json
"response": { "enabled": true, "method": "auto", "never_block": [], "max_blocks": 256 }
```

- `method`: `auto` (CrowdSec when `cscli decisions list` answers, else nftables; Windows Firewall on
  Windows), `nftables`, `crowdsec` or `off`. `enabled: false` (the default) removes everything Omnia
  added. The server cannot switch it on.
- **nftables (Linux):** only Omnia's table `inet omnia_agent` (two timeout sets, drop rules in its
  input and forward chains). Ufw, firewalld and fail2ban tables are never listed, changed or reloaded.
- **CrowdSec:** a decision with the reason `omnia-agent`; the agent deletes only those.
- **Windows Firewall:** rules named `Omnia agent block <ip>`. When every profile is off the agent
  changes nothing (`firewall_off`); it never switches the firewall on or off.
- Protected, never blocked: loopback, LAN and other non-public addresses, the agent's own
  addresses, its gateway and DNS servers, the Omnia server, the peers of current SSH (22) and RDP
  (3389) sessions, and `never_block`. Blocks last at most 30 days; the agent removes them when they expire.
- A firewall or CrowdSec listing that fails is an error (`apply_failed`), not "nothing there": the agent keeps
  its record and retries on the next run. The method changes only after the old method's blocks are removed.
- Windows: the server's "logged in here in the last 24 h" guard needs event 4624, which is not in the default
  `event_ids` (a file server logs thousands). Add `4624` to `event_ids` where logons are few: only remote
  logons are then forwarded: NetworkCleartext (type 8, e.g. an OpenSSH password logon) and RemoteInteractive (type 10, RDP), from a real address.
- Uninstalling the agent removes Omnia's table, CrowdSec decisions and Windows rules.
  Package removal deletes the nftables table. A Windows rule outlives the agent only while the agent is stopped.

## 6. Resources

Target: under 20 MB of RAM in normal work, negligible CPU, the heavier checks spread over time;
up to about 60 MB while a YARA folder scan runs. Measured values are in the session-13b integration
notes. On small devices use the hash-only build (below).

## 7. Raspberry Pi

- 64-bit Raspberry Pi OS (Pi 3/4/5, Zero 2 W): `aarch64` (`aarch64-unknown-linux-gnu`).
  32-bit Raspberry Pi OS: `armv7` (`armv7-unknown-linux-gnueabihf`). Pi 1 / Zero (ARMv6) are not
  supported.
- Simplest: build on the Pi itself (`rustup`, then `cargo deb`); a Pi 4 with 2 GB builds the
  hash-only variant in reasonable time, the YARA variant is slow and needs swap.
- Cross-build from a PC: `rustup target add aarch64-unknown-linux-gnu`, the matching gcc linker
  (`gcc-aarch64-linux-gnu`, set `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER`), then
  `cargo deb --target aarch64-unknown-linux-gnu` (armv7: `armv7-unknown-linux-gnueabihf` and
  `gcc-arm-linux-gnueabihf`).
- Hash-only build (no YARA, much smaller and lighter, recommended on 1 GB boards):
  `cargo deb -- --no-default-features` (cargo-deb passes the arguments after `--` to cargo build).
- A Pi has no BIOS serial number or DMI data: manufacturer, model and serial may stay empty.
- Not verified on real Pi hardware in session 13b.

## 8. Uninstall

| System | Remove | Also delete token, configuration and queue |
|---|---|---|
| Debian family | `sudo apt remove omnia-agent` | `sudo apt purge omnia-agent` |
| RPM family | `sudo dnf remove omnia-agent` | then `sudo rm -rf /etc/omnia-agent /var/lib/omnia-agent` |
| macOS | `sudo /usr/local/share/omnia-agent/uninstall.sh` (removes everything) | — |
| Windows (MSI) | `msiexec /x omnia-agent-<version>-x64.msi /qn` or Apps and features | add `PURGE=1` |
| Windows (script) | `backend/deploy/windows_vm/uninstall_agent.ps1` (removes everything) | — |

Then **revoke and delete the agent in Omnia > Endpoint**: its token stops working at once.

Windows: the default data folder `%ProgramData%\Omnia` is the session-8 one. On a machine that
also runs the Omnia **server** for Windows, that folder holds the server too: never use `PURGE=1`
there (build the MSI with `-DataFolderName` matching the agent's data folder instead).
