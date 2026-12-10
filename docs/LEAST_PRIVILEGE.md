# Omnia runs without administrator rights

Omnia is a network monitor, not an administration tool: on every system its service runs as an
account that can write its own data and nothing else. This page lists the account, the folders and
what is switched off because of it. (Threat T-012 of the 2026-12-10 review.)

| System | Service account | May write | Set up by |
|---|---|---|---|
| Debian package | `omnia` (system user) | `/opt/omnia/data`, `/opt/omnia/logs`, `/opt/omnia/.omnia_quarantine` | the package; `linux/omnia.service` |
| macOS | `_omnia` (hidden, no login, no home) | `data/` and `logs/` of `/Library/Application Support/Omnia` | `deploy/macos/install.sh` (creates it with `dscl`); `org.omnia-network.omnia.plist` (`UserName`, `GroupName`, `Umask 027`) |
| Windows | `NT SERVICE\Omnia` (virtual service account, no password) | `data\` and `logs\` of `%ProgramData%\Omnia` (Modify) | `deploy\windows\install_service.ps1` |
| Linux from source (user unit) | your own user | your checkout | `omnia-gateway.service` (hardening below) |

The program, `frontend/`, `backend/rules/` and the other application files are owned by root (macOS)
or by Administrators/SYSTEM (Windows) and are read-only for the service, so a flaw in Omnia cannot
rewrite the program that starts next time.

## macOS

`sudo backend/deploy/macos/install.sh` creates the group and user `_omnia` once (same free id between
200 and 399, `UserShell /usr/bin/false`, `NFSHomeDirectory /var/empty`, `IsHidden 1`, password `*`),
gives it `data/` and `logs/` and starts the daemon with `UserName`/`GroupName` set. Files Omnia
creates are not readable by other users (`Umask` 23, which is 027). Reinstalling over an install that
ran as root hands the old `data/` and `logs/` to `_omnia`.

- Setup code of a new installation: `sudo cat "/Library/Application Support/Omnia/data/setup_code.txt"`.
- Own settings: `/Library/Application Support/Omnia/.env`, owner root, group `_omnia`, mode 640 (the
  installer fixes an existing one).
- `--uninstall` removes the daemon; the data and the account stay.
- **Switched off:** device isolation in the macOS firewall. `pfctl` needs root, so an isolation is
  recorded and shown as not enforced ([README-firewall.md](../backend/deploy/README-firewall.md)). Ping,
  scans and the network monitor work without root.

## Windows

`install_service.ps1` registers the service, gives it an unrestricted service SID, sets
`obj= "NT SERVICE\Omnia"` and then grants that account **Modify** on `data\` and `logs\` only. The
program folder keeps SYSTEM and Administrators (full) and Users (read), so the account cannot
change it. Nothing is granted to the account anywhere else.

- **Switched off:** isolating a device in the Windows Firewall (`netsh advfirewall`) needs
  administrator rights; without them an isolation is only recorded. If you need it, install with
  `install_service.ps1 -LocalSystem`, which keeps the former behaviour.
- **Existing installs** keep running as LocalSystem until you remove the service
  (`uninstall_service.ps1`) and install it again. Secrets sealed with DPAPI by LocalSystem cannot be
  opened by the virtual account: move to it on a new install, or re-enter the secrets
  ([README-secrets.md](../backend/deploy/README-secrets.md)). When in doubt keep `-LocalSystem`.
- The key files' ACL (owner, SYSTEM, Administrators) is unchanged: the owner is now the service account.

## Linux user unit

`backend/deploy/omnia-gateway.service` runs as you, from your checkout. Its `ExecStart`, environment
and paths are unchanged. The sandboxing options a user unit supports (`NoNewPrivileges`,
`ProtectSystem=full`, `PrivateTmp`, `ProtectKernel*`, `ProtectControlGroups`, `ProtectClock`,
`ProtectHostname`, `RestrictRealtime`, `RestrictSUIDSGID`, `LockPersonality`,
`SystemCallArchitectures`, `RestrictAddressFamilies`) are in the file as commented lines, **off by
default**. Reason, measured on a machine where `net.ipv4.ping_group_range` is `1 0`: in a user unit
every one of them implies `NoNewPrivileges`, and the system `ping`, which owns `cap_net_raw` as a file
capability, then fails ("missing cap_net_raw+p capability"), which stops the network monitor and the
scans. Where `cat /proc/sys/net/ipv4/ping_group_range` includes your group (for example
`0 2147483647`) ping works unprivileged: remove the `#` of the lines you want and restart the unit.
The packaged system unit gets the same protection without this trade-off because it grants
`CAP_NET_RAW` as an ambient capability.

## Update guard

`omnia-update-guard.sh` runs before every start. The file `data/updates/state` decides which program
files are put back over the live ones, so the guard now trusts it only when **both** the file and the
folder `data/updates` belong to root or to the user the guard runs as (the service user) **and** are
not writable by group or others. Otherwise it logs, for example,
`omnia-update-guard: refusing data/updates/state: it and data/updates must belong to root or to user omnia and must not be writable by group or others (chmod go-w), nothing restored`
and exits 0: Omnia still starts, nothing is restored, the state file is left for the Administrator
to inspect. Omnia itself writes the folder `0700` and the file `0600`, whatever the umask; the guard
writes its own updates with `umask 077`. A state file left by an older version with looser modes is
refused once: `chmod 600 data/updates/state && chmod 700 data/updates`.

## Docker

Not changed here. See `backend/deploy/Dockerfile` and `docker-compose.yml`.
