# Connect a PC or server with one command

Session 20d. The Rust `omnia-agent` (`agent/omnia-agent/`) is the agent for Windows PCs and Linux
servers; the Python server agent stays only as a fallback. Omnia serves the agent and the script
that installs it, so an Admin connects a device in three steps:

1. **Endpoint > PCs and servers > Connect a PC or server**: choose Windows or Linux. Omnia creates a
   one-time enrolment code (24 hours, one use) and shows ONE command.
2. Paste the command on the device:
   - Windows, in PowerShell **opened as Administrator**:

     ```powershell
     & ([scriptblock]::Create((irm 'http://OMNIA:8000/api/endpoint/install/windows.ps1'))) -Code 'ABCDEF-...'
     ```

   - Linux, in a terminal as root (`su -`) or as a user who may use sudo. The command runs the
     script directly as root and through `sudo` otherwise. It downloads with `curl`, or with
     `wget` where `curl` is missing (a minimal Debian has only `wget`), and stops with a message
     when both, or `sudo`, are missing (a Debian installed with a root password has no `sudo`):

     ```sh
     s=; [ "$(id -u)" = 0 ] || s=sudo; t=; if command -v curl >/dev/null 2>&1; then t=curl; elif command -v wget >/dev/null 2>&1; then t=wget; fi; if [ -z "$t" ]; then echo '... curl and wget are missing ...' >&2; elif [ -n "$s" ] && ! command -v sudo >/dev/null 2>&1; then echo '... Run this command as root (su -)' >&2; else if [ "$t" = curl ]; then curl -fsSL 'http://OMNIA:8000/api/endpoint/install/linux.sh'; else wget -qO- 'http://OMNIA:8000/api/endpoint/install/linux.sh' || echo '... the download from Omnia failed ...' >&2; fi | $s sh -s -- 'ABCDEF-...'; fi
     ```

3. The page waits and turns into **Connected ✓ <device name>** when the agent's first heartbeat
   arrives.

The page also offers **Download and run by hand**: the agent binary and the script as files, the
SHA-256 to compare, and the command that runs the script on the downloaded binary
(`-Package` / `--package`).

**Plain HTTP:** while Omnia runs on `http://`, the command and the enrolment travel in clear. Use it
only on the local network or through the WireGuard tunnel.

**`.local` names:** a `.local` name (mDNS) often does not resolve on other devices (it did not from
a Windows PC in the 2026-11-18 tests). When the page is opened over plain HTTP with such a name, a
name without a dot, `localhost` or a loopback address, the commands (and the manual script link)
use Omnia's LAN IPv4 address instead, with the same port, and the page says so. Omnia tells the
address in the enrolment-code answer (`server_ip`, the address the "Prepare a PC" panel also
offers; null when it cannot tell, and then the page's own address stays). Over HTTPS the name stays:
the certificate is made for it, so open Omnia with a name the devices resolve.

## HTTPS with a private CA (Caddy `tls internal`)

When the page is opened over `https://` (Omnia behind its reverse proxy, which sets
`X-Forwarded-Proto: https`), the devices do not trust the proxy's private CA, and the agent trusts
only the CA file it is given (never the system store). Omnia bootstraps that trust with the CA's
fingerprint, like `kubeadm join --discovery-token-ca-cert-hash`:

1. The Admin places the CA root on the Omnia server once (it is public data):

   ```sh
   backend/deploy/agent_dist.sh --ca-from-caddy        # the easy way with Caddy tls internal
   backend/deploy/agent_dist.sh --ca /path/to/root.crt # any other private CA root
   ```

   `--ca-from-caddy [URL]` reads `root_certificate` from Caddy's local admin API
   (`GET /pki/ca/local`, default `http://127.0.0.1:2019`, loopback addresses only; no sudo needed).
   `--ca FILE` takes the root file (for Caddy: `pki/authorities/local/root.crt` in its data folder).
   Both accept only ONE PEM certificate that is a CA (`CA:TRUE`), self-signed and not expired, write
   it to `<project root>/agent_dist/ca.pem` and print its fingerprint. Caddy's leaf (12 h) and
   intermediate (about weekly) renewals change nothing; only a new root needs this again.
2. The page shows the CA fingerprint: the **SHA-256 of the `ca.pem` file** as served (not of the
   DER certificate). The one command, generated with it:
   - downloads `/api/endpoint/install/ca.pem` WITHOUT checking TLS (the only unchecked step),
     compares its SHA-256 with the fingerprint written in the command and stops on a mismatch,
     before anything runs;
   - downloads the install script checking TLS against exactly that CA (chain and host name) and runs
     it with `--ca-file` / `-CaFile`; the script checks the file against the fingerprint Omnia put
     in it, downloads the package against that CA and enrols with `--ca-file`: the agent copies it
     to `ca.pem` next to its token (same private permissions) and trusts only it from then on.

   Linux (POSIX `sh`, `curl` or `wget`, `sha256sum`; the same root/sudo and curl/wget checks as
   above in front, shortened here to `CHECKS`, and a closing `fi`). With `wget` the steps are the
   same: `wget -q --no-check-certificate` for `ca.pem` (as `curl -k`), the same fingerprint check,
   then `wget -qO- --ca-certificate="$c"` for the script; a failed `wget` download prints one line
   (`wget -q` says nothing by itself). BusyBox `wget` (Alpine) has no `--ca-certificate`: install
   `curl` there (`apk add curl`).

   ```sh
   CHECKS c=$(mktemp) && if [ "$t" = curl ]; then curl -fsSk -o "$c" 'https://OMNIA/api/endpoint/install/ca.pem'; else wget -q --no-check-certificate -O "$c" 'https://OMNIA/api/endpoint/install/ca.pem' || { echo '...' >&2; false; }; fi && if [ "$(sha256sum < "$c" | cut -d' ' -f1)" = 'FINGERPRINT' ]; then if [ "$t" = curl ]; then curl -fsSL --cacert "$c" 'https://OMNIA/api/endpoint/install/linux.sh'; else wget -qO- --ca-certificate="$c" 'https://OMNIA/api/endpoint/install/linux.sh' || echo '...' >&2; fi | $s sh -s -- --ca-file "$c" 'CODE'; else echo 'Omnia CA fingerprint mismatch: nothing was run' >&2; fi; rm -f "$c"; fi
   ```

   Windows (one line, elevated Windows PowerShell 5.1 or PowerShell 7): it compiles a small C#
   helper (`OmniaTls2`, also in `install.ps1.tmpl`) with `Add-Type`. `GetUnverified` is used once,
   for `ca.pem`; `Get(url, caFile)` sets a per-request certificate callback (nothing global changes)
   that refuses a host-name mismatch and accepts only a chain, built with the CA in `ExtraStore`,
   whose root is byte-for-byte that CA (revocation not checked: Caddy's CA has none). A refusal is
   ONE red line saying why (another program's certificate and its issuer, or an address that does
   not match Omnia's certificate), never a .NET/PowerShell stack dump. The class was called
   `OmniaTls` before; a PowerShell window cannot load a changed class under an old name, hence `2`.
3. **HTTPS without `ca.pem`:** the page offers no command and says how to add the CA (step 1).
   A script run over HTTPS without `--ca-file` while Omnia has a CA stops with that hint.

The manual way also offers `omnia-ca.pem` and its SHA-256; its command adds
`--ca-file ./omnia-ca.pem` / `-CaFile "...\omnia-ca.pem"`. A pinned self-signed certificate (no CA)
still uses the manual enrolment ("Other ways" on the same page, or
`backend/deploy/windows_vm/install_agent.ps1`).

## What the scripts do

Both scripts are made from fixed templates (`backend/src/agent_install/install.sh.tmpl`,
`install.ps1.tmpl`). The server fills in only its own URL (from the request's Host header, checked:
a host name or IP address and a port, nothing else), the public Ed25519 key of the agent's rule
bundle and the SHA-256 of the package. The one-time code is never in a served file.

| Step | Linux (`linux.sh`) | Windows (`windows.ps1`) |
|---|---|---|
| Checks | root, Linux x86_64, systemd or OpenRC (neither: one line, nothing installed; `--no-service` skips the service) | Administrator, 64-bit Windows |
| Download | `curl` (or `wget`) from `/api/endpoint/install/package/linux-x86_64` | `Invoke-WebRequest` from `/api/endpoint/install/package/windows-x86_64` |
| SHA-256 | must equal the hash in the script, else nothing is installed | same |
| Install | `/usr/local/lib/omnia-agent/omnia-agent`, linked from `/usr/local/bin/omnia-agent` (+ `uninstall.sh`, root only) | `C:\Program Files\Omnia Agent\omnia-agent.exe` (+ `uninstall.ps1`) |
| Folders | `/etc/omnia-agent`, `/var/lib/omnia-agent` (0700) | `C:\ProgramData\Omnia Agent`: configuration, token, queue, log (SYSTEM and Administrators only) |
| Enrol | `omnia-agent enrol --server URL --public-key KEY [--allow-http] [--ca-file CA]`, code through `OMNIA_ENROL_CODE` | same |
| Service | systemd `omnia-agent.service` (read-only sandbox, 128 MB cap, started after `network-online.target`), enabled and started; without systemd, OpenRC `/etc/init.d/omnia-agent` (supervise-daemon, `need net`, after `net-online`, restarted 60 s after an exit; no sandbox or memory cap), added to the default runlevel and started | Windows service `OmniaAgent` (`omnia-agent install`), automatic start, restarted 1 minute after a crash (twice, counter reset after a day); Event Log source `OmniaAgent` |

Running a script again on the same device replaces the agent: the old service is stopped, the
new one enrols with a new code, and Omnia retires the earlier registration of the same device.

**After a reboot** the service waits for the network (`network-online.target`; OpenRC `need net`,
`after net-online`). If Omnia is still out of reach when the agent starts (agent 0.2.3), the agent
tries again after 5, 10, 20 and 40 seconds before Omnia counts as unreachable; meanwhile it does
nothing else and keeps no `server_unreachable` error, so the first heartbeat that gets through
reports a clean state.

**Removing the Linux agent.** First choice: **Endpoint > Details > Uninstall at the next contact**
(the agent tells Omnia, which revokes it, then removes itself). On the device, as root:

```sh
sh /usr/local/lib/omnia-agent/uninstall.sh
```

It does what the remote uninstall does: stops and removes the service (systemd or OpenRC), the
program (`/usr/local/bin/omnia-agent`, `/usr/local/lib/omnia-agent`) and the folders
`/etc/omnia-agent` and `/var/lib/omnia-agent`. Omnia is not told: the agent then shows as not
reporting, revoke it in Omnia. The install script prints this command at the end (with
`--prefix` no helper is written).

## Windows: simple, fast, tidy (session 20b-w)

- **One command, numbered steps.** The script prints `[1/8]` … `[8/8]` (check this PC, download,
  SHA-256, stop an earlier agent, install, prepare the data folder, enrol, start the service). An
  error is ONE red line, `Omnia agent NOT installed: <why and what to do>`, never a PowerShell
  stack dump; the window stays open. Run with `-File`, the script ends with exit code 1.
- **Run it again = upgrade in place.** With `-Code` the PC enrols again (Omnia retires the old
  registration); without `-Code`, an agent already enrolled in `C:\ProgramData\Omnia Agent` keeps
  its enrolment and only the program is replaced. The service is removed and created again, so its
  path and recovery options are always the current ones.
- **Antivirus with HTTPS scanning (Avast, AVG, Kaspersky, ESET...).** Such a program puts its own
  certificate between the PC and Omnia (Avast: "Avast Web/Mail Shield Untrusted Root"). The command
  and the agent trust only Omnia's CA, so this interception is refused on purpose and the install
  stops with: `The connection to Omnia is intercepted by another program (certificate issued by
  '...'). Add an exception for https://OMNIA/* in that program ... Nothing was installed.` Add an
  exception for `https://OMNIA/*` in the antivirus (Avast: Settings > General > Exceptions > Add
  exception; others: the HTTPS/web scanning exclusions) or in the proxy, then run the command again.
  The connect page shows the same hint for Windows over HTTPS.
- **Two folders, nothing else.** `C:\Program Files\Omnia Agent` (the program and
  `uninstall.ps1`) and `C:\ProgramData\Omnia Agent` (`agent.json`, `agent.token`, `ca.pem`, the
  queue, the rule bundle, cursors, `agent.log`; SYSTEM and Administrators only, checked by the agent
  at every start). Plus the `OmniaAgent` service and its Event Log source. No firewall, network,
  execution-policy or other setting is changed. The download goes to `%TEMP%` and is deleted.
- **Agents installed before** (`C:\Program Files\Omnia`, `C:\ProgramData\Omnia`): the script
  replaces their service and removes only the agent's own files there (`omnia-agent.exe`,
  `agent.json`, `agent.token`, …); the folder goes only when it is then empty, because an Omnia
  server on the same PC uses `C:\ProgramData\Omnia`. An old agent updated WITHOUT the script keeps
  working in its old folder until the script is run again.
- **Event Log.** Event Viewer > Windows Logs > Application, source `OmniaAgent`: 1000 started
  (information), 1001 stopped (information), 1002 not started with the reason (error, e.g. not enrolled
  or the data folder opened to other users). The same lines are in `agent.log`.
- **Logs.** `C:\ProgramData\Omnia Agent\agent.log`, fixed texts and error codes only (never a token),
  rotated at 256 KB into `agent.log.1` (at most about 512 KB on disk).
- **Light.** The service reports Running at once; the agent works in rounds and sleeps in between.
  Its own RAM and CPU are sent with every heartbeat (Endpoint > agent detail).
- **Uninstall.** In PowerShell as Administrator:

  ```powershell
  powershell -ExecutionPolicy Bypass -File 'C:\Program Files\Omnia Agent\uninstall.ps1'
  ```

  It stops and removes the service and the Event Log source and deletes both folders. In Omnia the
  device stays listed as offline until it is retired (Endpoint > PCs and servers).

### Checklist for a first real Windows PC

Before: Omnia with the agents switched on (Endpoint > PCs and servers), the Windows package in
`agent_dist` (`backend/deploy/agent_dist.sh --build` or `--windows FILE`), the test PC on the same
network (or reachable through a VPN).

1. In Omnia: **Endpoint > PCs and servers > Connect a PC or server > Windows**. Copy the command.
2. On the test PC: Start > type `PowerShell` > right-click **Windows PowerShell** > **Run as
   administrator**. Paste the command, Enter.
3. Expected on screen: `[1/8] Checking this PC` … `[8/8] Starting the OmniaAgent service`, then
   `Done: the Omnia agent runs.` in green. Any red line: write it down as it is.
4. Expected in Omnia within a minute: the page turns into **Connected ✓ <PC name>**; Endpoint
   lists the PC online, with Windows version, inventory and the agent's RAM/CPU.
5. On the test PC, check it is tidy:
   - `Get-Service OmniaAgent` → Running; `sc.exe qfailure OmniaAgent` → RESTART 60000 twice;
   - `C:\Program Files\Omnia Agent` holds `omnia-agent.exe` and `uninstall.ps1` only;
   - `icacls 'C:\ProgramData\Omnia Agent'` → only `NT AUTHORITY\SYSTEM` and `BUILTIN\Administrators`;
   - Event Viewer > Windows Logs > Application, source **OmniaAgent**, event 1000 "Omnia agent … started";
   - Task Manager > Services/Details: `omnia-agent.exe` near 0 % CPU when idle.
6. Run the same command again with a NEW code (step 1): the script says the earlier agent is
   stopped and replaced; Omnia shows ONE PC, not two.
7. `Restart-Service OmniaAgent`: event 1001 then 1000 in the Application log; the PC stays
   online in Omnia.
8. Uninstall: `powershell -ExecutionPolicy Bypass -File 'C:\Program Files\Omnia Agent\uninstall.ps1'`
   → `[1/4]` … `[4/4]`, `Done`. Then: no `OmniaAgent` in `Get-Service`, no `C:\Program Files\Omnia Agent`,
   no `C:\ProgramData\Omnia Agent`. In Omnia the PC turns offline; retire it there.

Trial options (no root, no service): `--prefix DIR --no-service` (Linux) and `-Prefix DIR`
(Windows) install below `DIR` and print how to start the agent by hand.

## Routes

| Route | Level | Notes |
|---|---|---|
| `GET /api/endpoint/install/linux.sh` | public while the agents are on | the Linux script |
| `GET /api/endpoint/install/windows.ps1` | public while the agents are on | the Windows script (ASCII, read by Windows PowerShell 5.1) |
| `GET /api/endpoint/install/package/:platform` | public while the agents are on | `linux-x86_64` or `windows-x86_64`, streamed |
| `GET /api/endpoint/install/package/:platform/sha256` | public while the agents are on | `<hex>  <file>` |
| `GET /api/endpoint/install/ca.pem` | public while the agents are on | the private CA root, 404 `agent_ca_not_available` when there is none |
| `GET /api/endpoint/agents/install-packages` | Admin | which packages this server has, with size and SHA-256, and `ca` (available, SHA-256 of `ca.pem`) |

The public routes answer only to GET, only while the endpoint agents are switched on (otherwise
they need a session like any route and the handler answers 503), and at most 20 requests per
minute per source address (300 in total). A package that is not there is a 404
`agent_package_not_available`; a Host that does not pass the check is a 400 `invalid_host`.

## Getting the packages into `agent_dist`

The server serves the files below `<project root>/agent_dist/` (`OMNIA_PROJECT_ROOT`; not in Git):

```
agent_dist/linux-x86_64/omnia-agent
agent_dist/windows-x86_64/omnia-agent.exe
```

`backend/deploy/agent_dist.sh` puts them there:

```sh
backend/deploy/agent_dist.sh --build                 # cargo build (static Linux + Windows cross build) and copy
backend/deploy/agent_dist.sh                         # copy what agent/omnia-agent/target already holds
backend/deploy/agent_dist.sh --root /opt/omnia       # another install's project root
backend/deploy/agent_dist.sh --linux F --windows F   # binaries built elsewhere
backend/deploy/agent_dist.sh --ca-from-caddy         # the CA root (HTTPS with Caddy tls internal), see above
backend/deploy/agent_dist.sh --ca root.crt           # the CA root from a file
```

`--ca` / `--ca-from-caddy` alone place only the CA; add `--build`, `--linux` or `--windows` to copy
packages in the same run.

The Linux package is one static binary (`x86_64-unknown-linux-musl`): it starts on every x86_64
distribution, whatever its C library (old glibc such as Rocky 8 or Debian 12, musl on Alpine). The
build needs `rustup target add x86_64-unknown-linux-musl`; the C parts (ring) are compiled with
`musl-gcc` when installed (`sudo apt install musl-tools`), else with plain `gcc`
(`CC_x86_64_unknown_linux_musl` overrides). `--linux FILE` warns when the file is dynamically linked.

The Windows cross build needs `rustup target add x86_64-pc-windows-gnu` and mingw-w64
(`x86_64-w64-mingw32-gcc`). The server needs no restart: it hashes a package again when its size or
time changes. Until a package is there, the page says so and keeps that button off.

## Agent updates from Omnia

Omnia can update its Rust agents itself (Linux and Windows; macOS agents are left alone). Off by
default: an Admin switches **Automatic updates** on in Endpoint > Updates, or presses
**Update now** for one agent. Each agent asks Omnia every 5 minutes (`POST /api/endpoint/update`
with its token, version and platform); Omnia answers with an offer only when a strictly newer,
signed release of the agent's platform is there and the Admin allowed it. An **Update now** (like a
configuration change, a token renewal or an uninstall) is flagged in the answer to the agent's next
heartbeat (about a minute), and the agent asks at once.

Publish a release with `--sign` (run as the user the Omnia service runs as, `--root` at the install):

```sh
backend/deploy/agent_dist.sh --build --sign                     # version from agent/omnia-agent/Cargo.toml
backend/deploy/agent_dist.sh --linux F --windows F --sign --version 0.3.0
```

Next to each package it writes the manifest `version` (`omnia-agent-release v1`, platform,
version, SHA-256 of the package) and signs the package and the manifest (`omnia-agent.sig`,
`version.sig`) with Omnia's endpoint signing key through `omnia_backend_rust sign` (the key stays in
`data/keys/` and is never printed). A package copied without `--sign` is still served for new
installs but never offered as an update.

**Release signature (threat T-014).** The endpoint key above lives on the server, so a compromised
server could sign code. Each agent binary is therefore also signed offline by the maintainer with the
Omnia release key, the same key as server updates and rules bundles (docs/RELEASING.md, "Agent
binaries"), and placed next to the package with `--release-sig` right after the binary it signs:

```sh
backend/deploy/agent_dist.sh --linux F --release-sig F.release-sig --windows F.exe --release-sig F.exe.release-sig --sign --version V
```

The signature covers the binary, its version and its platform (`sign --agent F --version V
--platform linux-x86_64`), so `--release-sig` needs `--sign` with the same `--version`. It becomes
`agent_dist/<platform>/<file>.release-sig`. Endpoint > Updates shows per package whether the release
signature is valid for the version and platform of its manifest, NOT valid or missing; Omnia passes a
valid one along in the offer (`release_sig`) and the agent checks it again with the release keys
compiled into it (the same public keys as `backend/src/updates/signing.rs`), against the version of
the signed manifest and its own platform. The setting `require_release_signature` (central
configuration, `{"updates": {"require_release_signature": true}}`, global or per agent) decides
what an agent does without one:

- **false (default in 0.3.0):** a release-signed binary is installed; a binary signed by the server
  key only is installed with the warning `not_release_signed` in the update history ("not
  release-signed"). A release signature that is present but not valid is always refused.
  Trust on first release signature: once an agent has installed one release-signed binary it writes
  `release_signature_required` in its data folder by itself and behaves as with `true` from then on,
  so a server that turns hostile later cannot go back to binaries signed with its own key only.
- **true:** only release-signed binaries are installed (`release_signature_required` otherwise).
  It is a ratchet: once an agent has received `true` in a signed configuration it writes
  `release_signature_required` in its data folder and keeps requiring release signatures; a later
  `false` from the server never turns it off (only removing that file on the machine does).

Omnia 0.4.0 makes `true` the default: from then on publish every agent binary with `--release-sig`.

What the agent does with an offer (`agent/omnia-agent/src/update.rs`):

1. checks the manifest signature with the public key of its own configuration, the platform and
   that the version is strictly newer (an older signed release replayed is refused);
2. downloads the package from `/api/endpoint/install/package/<platform>` only, checks its SHA-256
   against the signed manifest, then the release signature (above): a valid one is enough, an
   invalid one is refused; without one the package signature by the server key is accepted with a
   warning unless release signatures are required;
3. writes it next to itself (`omnia-agent.new`), runs `omnia-agent.new version`, which must print the
   new version (a binary that does not start on this machine is never swapped in);
4. renames itself to `omnia-agent.previous` and the new binary into place (rename, never overwrite:
   on Windows a running exe can be renamed but not written);
5. restarts: Linux exits with an error and systemd starts the new binary (`Restart=on-failure`, after
   60 s; under OpenRC supervise-daemon does the same, `respawn_delay=60`); Windows starts a detached helper (`omnia-agent.exe update-restart`) that waits for the
   `OmniaAgent` service to stop and starts it again.

The new binary must reach Omnia within 10 minutes and start at most 3 times without doing so;
otherwise it puts the previous binary back by itself (`omnia-agent.failed` keeps the bad one) and
restarts. Every result (`done`, `failed` with a fixed reason, `rolled_back`) reaches Omnia with the
next check and shows in the agent's update history. A version that failed on an agent is not tried
there again automatically; **Update now** tries again.

On Linux the one-command install puts the binary in `/usr/local/lib/omnia-agent/omnia-agent`
(linked from `/usr/local/bin/omnia-agent`), the only folder under `/usr` the sandboxed service may
write (`ReadWritePaths=-/usr/local/lib/omnia-agent`). An agent installed earlier in
`/usr/local/bin`, or from the `.deb`/`.rpm` package, reports `binary_folder_not_writable`: run the
install command again (it moves the binary) or update the package with the package manager.

| Route | Level | Notes |
|---|---|---|
| `POST /api/endpoint/update` | agent token | `{"version", "platform", "report"?}` → `{"update": null}` or the offer; 6 checks a minute per agent |
| `GET /api/endpoint/agents/updates` | Admin | switch, releases (signed or not, `release_signature`: valid / invalid / missing) and each agent's version, newest version, pending request, last event |
| `PUT /api/endpoint/agents/updates/settings` | Admin | `{"auto": bool}`, audited |
| `POST /api/endpoint/agents/:id/update` | Admin | "update now", audited; 409 `agent_update_not_available` / `agent_up_to_date` |
| `GET /api/endpoint/agents/:id/update-history` | Admin | the last 50 events (requested, offered, done, failed, rolled_back) |
