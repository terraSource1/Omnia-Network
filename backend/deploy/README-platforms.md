# Omnia on Linux, Windows and macOS

One Rust binary (`omnia_backend_rust`) builds and runs on all three systems with free components
only (no Npcap, no driver, no paid library). Linux is the reference platform: its behaviour is
unchanged. Where a feature cannot work on a system Omnia says so with a fixed, translated reason;
it never reports a fake "ok".

The CI workflow `.github/workflows/cross_platform.yml` builds and tests the binary on
`windows-latest` and `macos-latest` (pull requests touching `backend/` and manual runs).

## Install

| System | Package | Service | Project folder (data, logs, `.env`) | Listens on |
|---|---|---|---|---|
| Linux (Debian/Ubuntu) | `cargo deb` in `backend/` → `omnia_*.deb` | systemd `omnia.service` (installed disabled: `sudo systemctl enable --now omnia`) | `/opt/omnia` | 127.0.0.1:8000 |
| Linux (from source) | `backend/deploy/install.sh` (needs Docker already installed) | `omnia-gateway.service` (owner's checkout) | the repository | as configured (the example unit: 127.0.0.1:8000) |
| Windows 10/11, Server 2019+ | `backend\deploy\windows\build_msi.ps1` (cargo-wix + WiX v3) → `.msi` | `install_service.ps1` (as Administrator) registers the `Omnia` service, running as `NT SERVICE\Omnia` | `%ProgramData%\Omnia` | 127.0.0.1:8000 |
| macOS 12+ | `sudo backend/deploy/macos/install.sh` after `cargo build --release` | launchd daemon `org.omnia-network.omnia`, running as `_omnia` | `/Library/Application Support/Omnia` | 127.0.0.1:8000 |

Packaged installs listen on this computer only. To reach Omnia from the network set
`OMNIA_GATEWAY_ADDR` (e.g. `0.0.0.0:8000`; Windows: `install_service.ps1 -Listen 0.0.0.0:8000`) and
open the port in the system firewall yourself: no installer changes firewall or network settings.

Every platform runs the service without administrator rights (Debian `omnia`, macOS `_omnia`, Windows
`NT SERVICE\Omnia`): see [docs/LEAST_PRIVILEGE.md](../../docs/LEAST_PRIVILEGE.md).

## The Debian package runs without root

`omnia.service` runs as the account `omnia`, which the package creates. The system is read-only for
it apart from `/opt/omnia/data`, `/opt/omnia/logs` and `/opt/omnia/.omnia_quarantine`, and it holds
one capability, `CAP_NET_RAW`, for `ping` (network monitor and scans).

- **Logs**: `journalctl -u omnia`. The setup code of a new installation is read with
  `sudo cat /opt/omnia/data/setup_code.txt`.
- **Own settings**: `sudo systemctl edit omnia`. A `/opt/omnia/.env` must be readable by the
  account (`root:omnia`, mode 640).
- **Administrator recovery**:
  `sudo -u omnia env OMNIA_PROJECT_ROOT=/opt/omnia /opt/omnia/bin/omnia_backend_rust reset-admin`
- **File scans on the server** see only what `omnia` may read, never `/home`; files can be moved to
  quarantine only where Omnia may write.

Off unless you add them with `sudo systemctl edit omnia`:

- **Device isolation in the firewall** and the cable test need `CAP_NET_ADMIN`: without it an
  isolation is only recorded ([README-firewall.md](README-firewall.md)).

  ```ini
  [Service]
  AmbientCapabilities=CAP_NET_ADMIN
  CapabilityBoundingSet=CAP_NET_ADMIN
  ```

  With the `iptables-legacy` backend add `ReadWritePaths=/run` too (its lock file).

- **Port scans seen by the UFW firewall** (`/var/log/ufw.log`) need `SupplementaryGroups=adm`,
  which also lets Omnia read the other system logs. The decoy ports work without it.

Upgrading from a package that ran as root: the package hands `data/` and `logs/` to the new
account; restart the service afterwards (`sudo systemctl restart omnia`).

When `OMNIA_PROJECT_ROOT` is not set, a Linux binary that sits next to `frontend/` and
`backend/rules/` (an unzipped release package) uses its own folder; otherwise the binary uses the
repository it was built from (Linux, and development builds on Windows/macOS while that checkout
exists); an installed copy on Windows uses
`%ProgramData%\Omnia`, on macOS `/Library/Application Support/Omnia`. The project folder holds the
application files the binary reads by path (`frontend/`, `backend/rules/`,
`backend/deploy/config/guardrails/`, `backend/tools/omnia_server_agent.py`) and the runtime folders
`data/`, `logs/` and `.env`.

Windows service: `omnia_backend_rust.exe service` is what the Service Control Manager starts (the
scripts register and remove it, the binary never does). Stop/Shutdown ends it like Ctrl-C:
graceful shutdown, the calendar scheduler puts an interrupted item back. Its log is
`logs\omnia_service.log`. `uninstall_service.ps1` removes the service and keeps files and data.

No package is code-signed yet (session 20): Windows SmartScreen and macOS Gatekeeper may warn.

## Secrets and key files

| | Linux / macOS | Windows |
|---|---|---|
| `data/keys/secret.key`, signing key | folder `0700`, file `0600`; a signing key readable by others is refused | sealed with DPAPI (user scope of the service account, the `NT SERVICE\Omnia` account by default, LocalSystem with `-LocalSystem`) behind an `OMNIA-DPAPI1` header; folder and file ACL: owner, SYSTEM, Administrators only |
| setup code `data/setup_code.txt` | `0600` | ACL owner, SYSTEM, Administrators |
| quarantined files | mode `0000` | read-only + ACL owner, SYSTEM, Administrators |

Existing Linux key files load unchanged. A plain key file copied to Windows still loads (its ACL is
tightened and a warning is logged). A DPAPI-sealed file can be opened only by the Windows account
that created it: run `omnia_backend_rust.exe sign <file>` as that account (for a LocalSystem
service: from an elevated `psexec -s` prompt), and move a Windows install to another
machine with `OMNIA_SECRET_KEY` in `.env` or by re-entering the secrets (`README-secrets.md`).

## What works where

| Feature | Linux | Windows | macOS |
|---|---|---|---|
| Web interface, API, database, reports (PDF), backups, alerts | yes | yes | yes |
| Network scan, ping, ARP table, default gateway | yes | yes (IP Helper API, no admin) | yes (`arp`, `route`, `ping`) |
| Cable diagnostics (`/sys/class/net`) | yes | not available on this system | not available on this system |
| Server metrics (CPU, RAM, disks, network, processes) | yes, plus hwmon/thermal/cpufreq extras | yes (`sysinfo`) | yes (`sysinfo`) |
| Quarantine on this host's firewall | iptables | Windows Firewall (`netsh advfirewall`) | `pf` anchor `omnia` (loaded once by the owner) |
| Port-scan detection from the firewall log | UFW/kernel log | `pfirewall.log` (`DROP` lines) | not supported (pflog is binary); canary ports work |
| Windows service / launchd / systemd | systemd | Service Control Manager | launchd |
| Reverse DNS name in the URL/local audit | yes | not shown | yes |

The network, metrics and firewall rows are implemented by the session 13 agents A, B and C; see
`README-firewall.md` for the firewall details per system.
