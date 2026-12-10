# Firewall permission for device isolation

Documentation only: nothing in this folder installs or changes a capability, a service account
or a firewall configuration. Granting the permission is the owner's decision.

## The firewall belongs to the host (0.3.0, ADR 0001)

Every block (a canary hit, a failed-login ban, an isolation, the re-apply at boot) goes through
one function, `host_firewall::blocks::block`, and the setting `host_firewall_mode`
(Settings → Self-defence → Host firewall, `GET/PUT /api/security/firewall`, Admin only):

| mode        | what a block of `<ip>` does |
|-------------|-----------------------------|
| `off`       | Omnia refuses `<ip>` itself (HTTP 403 `ip_banned`); the host firewall is not touched |
| `propose`   | the default (also when the setting is absent): the refusal, plus the exact command for the tool this host already has (CrowdSec `cscli decisions add`, fail2ban `banip`, `ufw insert 1 deny from`, `firewall-cmd --add-rich-rule`, `nft add rule`, else iptables in `OMNIA-INPUT`). Omnia never runs it |
| `own_chain` | admin opt-in: the refusal, plus `-s <ip> -j DROP` in Omnia's own chain `OMNIA-INPUT` (`ip6tables` for IPv6), with ONE jump `-I INPUT 1 -j OMNIA-INPUT` added when missing |

Omnia never writes a rule into `INPUT` or `FORWARD` directly. Inside its chain a packet is dropped
or returned, so ufw, firewalld or CrowdSec still decide about everything else. Omnia Shield's
protections of routed traffic use the twin chain `OMNIA-FORWARD` the same way (an allowed source is
a `RETURN`, never an `ACCEPT`). Every block, proposal, rule and quarantine expires
(`host_firewall_block_hours`, default 24); a sweep removes expired ones every minute, and at boot
only quarantines still valid are put back. Addresses are parsed once, as unicast IPv4 or IPv6:
broadcast, multicast, loopback, unspecified, link-local and this server's own addresses are refused.

To remove everything Omnia put in the firewall:

```
omnia_backend_rust firewall clear    # jumps, OMNIA-INPUT and OMNIA-FORWARD (iptables and ip6tables), stored rules
```

Switching away from `own_chain` in the UI does the same at once. `GET /api/security/stack` lists
the security tools found on this host (read-only: programs, systemd units, process names).

The rest of this page is about the permission `own_chain` needs.

The binary drives the firewall of the system it was built for (`host_firewall.rs`):

| system  | program                    | what a quarantine of `<ip>` adds |
|---------|----------------------------|----------------------------------|
| Linux   | `iptables` / `ip6tables`   | `-s <ip> -j DROP` in the chain `OMNIA-INPUT` |
| Windows | `netsh advfirewall`        | two block rules named `Omnia quarantine <ip>` (`dir=in` and `dir=out`, `remoteip=<ip>`) |
| macOS   | `pfctl`                    | `<ip>` in the table `omnia_quarantine` of the anchor `omnia` |

Programs run with argument lists (never a shell) and only with a parsed address (Windows and
macOS: IPv4 only).

## What isolation does

`POST /api/security/threats/isolate` (and the remediation, the rule-based copilot quarantine command, the canary
containment and the Autopilot `device_quarantine`) blocks the device on **this server**. On
Linux, in `own_chain` mode:

```
iptables -I OMNIA-INPUT -s <ip> -j DROP   # traffic to Omnia's host
```

Devices that talk to each other on the same switch never pass through this server: Omnia does
not block them. To cut a device off the LAN, block its port on the switch (or its MAC on the
access point).

The answer says what really happened:

| `enforcement`   | meaning |
|-----------------|---------|
| `firewall`      | the rules are in place (`firewall_applied: true`) |
| `recorded_only` | the `Quarantined_Devices` row and Omnia's own refusal only: mode `off` or `propose`, no permission, firewall tool missing or no valid address. Traffic to other services of the host is **not** blocked |

`GET /api/security/enforcement` answers `{"firewall_available": bool, "reason": ...}` (cached
60 s; every probe only reads). `?refresh=1` skips that cache and probes again (at most one new probe
every 2 s). The UI shows a banner while it is false, with a "Check again" button that uses
`?refresh=1`, and the Autopilot refuses to report an isolation it could not enforce.

| `reason`            | system  | meaning |
|---------------------|---------|---------|
| `available`         | all     | Omnia can change this host's firewall (`own_chain` mode) |
| `mode_off`          | all     | the mode is `off`: nothing is probed or changed |
| `mode_propose`      | all     | the mode is `propose`: nothing is probed or changed |
| `no_permission`     | all     | the tool runs but Omnia may not change the firewall |
| `iptables_missing`  | Linux   | `iptables` is not installed |
| `netsh_missing`     | Windows | `netsh` was not found |
| `pf_missing`        | macOS   | `pfctl` was not found |
| `pf_anchor_missing` | macOS   | pf is off, or pf.conf does not hook the `omnia` anchor, or the anchor is not loaded |

At startup Omnia puts the block back for every `Quarantined_Devices` row still valid (iptables
rules and pf table entries live in the kernel only and are gone after a reboot; Windows Firewall
rules persist and are found in place).

## Linux

### Why it fails today

iptables needs `CAP_NET_ADMIN`. The service runs as an unprivileged user (`systemd --user`), and a
user service manager cannot hand out capabilities, so every iptables call ends with
"Permission denied (you must be root)". Probe: `iptables -L INPUT -n`.

### Supported way: system service with an ambient capability

With the Debian package the system service already exists: add the capability with the drop-in in
[README-platforms.md](README-platforms.md#the-debian-package-runs-without-root). For a checkout:

Run the binary as a **system** service (`/etc/systemd/system/`, not `~/.config/systemd/user/`)
under the same unprivileged user, with only these two capabilities (replace `omnia` with the account
that runs Omnia today):

```ini
[Service]
User=omnia
Group=omnia
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
NoNewPrivileges=yes
# ...the Environment=, ExecStart= and other lines of omnia-gateway.service unchanged
```

and `WantedBy=multi-user.target` in `[Install]`. An ambient capability is passed on to the
`iptables` process the binary starts, which is what the rules need. `CAP_NET_RAW` is there for
`ping`: with `NoNewPrivileges=yes` the capability that `/usr/bin/ping` carries on disk is ignored,
so without it every device looks offline (unless `net.ipv4.ping_group_range` allows unprivileged
ping). `CapabilityBoundingSet` keeps every other root power out of reach. Stop and disable the user unit before enabling the
system one (both bind port 8000).

Check afterwards: `curl -s 'http://127.0.0.1:8000/api/security/enforcement?refresh=1'` with a
session, or press "Check again" on the warning banner: it disappears once Omnia may change the
firewall.

Notes:
- With the `iptables-legacy` backend, iptables also wants to write `/run/xtables.lock`; if the
  probe still says `no_permission`, check the service log for a lock-file error. The default
  `iptables-nft` backend (Ubuntu 22.04+) does not need it.
- Granting `CAP_NET_ADMIN` lets the Omnia process change any network setting of the host. Only do
  it on a machine dedicated to Omnia.

### `setcap` on the binary: not enough on its own

```
sudo setcap cap_net_admin+ep backend/target/release/omnia_backend_rust   # NOT sufficient
```

A file capability gives the capability to the Omnia process itself, but it is dropped when that
process starts `iptables` (capabilities are not inherited across `exec` unless they are ambient).
Omnia does not raise an ambient capability itself, so with `setcap` alone the probe keeps answering
`no_permission`. `setcap` would also have to be repeated after every `cargo build`, because a new
binary file carries no capability. Putting `setcap` on the `iptables` binary instead is **not**
recommended: every local user could then change the firewall.

Use the system service above.

## Windows

Omnia uses `netsh advfirewall firewall add|delete|show rule`. A quarantine adds two rules with
the fixed name `Omnia quarantine <ip>`:

```
netsh advfirewall firewall add rule name="Omnia quarantine <ip>" dir=in  remoteip=<ip> action=block enable=yes
netsh advfirewall firewall add rule name="Omnia quarantine <ip>" dir=out remoteip=<ip> action=block enable=yes
```

Both directions, because the Linux `INPUT` drop also drops the device's replies: no traffic
between this host and the device. Windows Firewall filters only this host's own traffic, never
traffic routed through it (there is no `FORWARD`). Unblocking deletes the rules by name; they
persist across reboots. Remove one by hand with
`netsh advfirewall firewall delete rule name="Omnia quarantine <ip>"`.

Permission: adding firewall rules needs an elevated process. The probe checks that `netsh` exists
and that the service runs elevated (`whoami /groups` lists the High or System mandatory level).
Run the Omnia service as `LocalSystem` or as an account in the local Administrators group
(`backend/deploy/windows/` installs it as a service); a process started by a standard user answers
`no_permission`. The Windows Defender Firewall must be on for the rules to have any effect.

Omnia Shield "apply on this server" adds, per protected port, one block rule
`Omnia shield <id> <TCP|UDP> <port>` (`dir=in`, `localport=<port>`) whose `remoteip` is every
address except the allowed sources (Windows block rules win over allow rules). Protections for
another device (the `FORWARD` chain on Linux) cannot be applied on Windows: the answer says
`apply_failed` and the protection stays recorded only.

### Firewall log for the port-scan detector

The detector follows `%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log` and reads its inbound
`DROP` lines (IPv4, TCP/UDP). Windows does not log dropped packets by default; the owner turns it
on once, in an elevated prompt:

```
netsh advfirewall set allprofiles logging droppedconnections enable
netsh advfirewall set allprofiles logging maxfilesize 4096
```

The log is readable by Administrators and SYSTEM only, so the service account must be one of
them. A full log is renamed to `pfirewall.log.old`; the detector then reopens the new file.

## macOS

Omnia uses the pf table `omnia_quarantine` inside the anchor `omnia`:

```
pfctl -a omnia -t omnia_quarantine -T add <ip>      # isolate
pfctl -a omnia -t omnia_quarantine -T delete <ip>   # unblock
pfctl -a omnia -t omnia_quarantine -T show          # check (also used at startup)
```

After an add, Omnia also ends the device's open connections (`pfctl -k <ip>` and
`pfctl -k 0.0.0.0/0 -k <ip>`): pf checks only new connections against the table.

### The anchor the owner loads once

1. Create `/etc/pf.anchors/omnia`:

   ```
   table <omnia_quarantine> persist
   block drop in  quick from <omnia_quarantine> to any
   block drop out quick from any to <omnia_quarantine>
   ```

2. Hook it into `/etc/pf.conf`, after the existing `anchor "com.apple/*"` line:

   ```
   anchor "omnia"
   anchor "omnia/*"
   load anchor "omnia" from "/etc/pf.anchors/omnia"
   ```

   `omnia/*` evaluates the sub-anchors Omnia Shield loads (`omnia/shield-<id>`).

3. Check and enable: `sudo pfctl -nf /etc/pf.conf && sudo pfctl -f /etc/pf.conf && sudo pfctl -E`.
   pf is off by default on macOS; to keep it on after a reboot, a launchd job that runs
   `pfctl -E` is needed (the owner's choice).

The probe answers `pf_anchor_missing` until pf is enabled (`pfctl -s info`), both `anchor` lines
show in `pfctl -s rules` and `pfctl -a omnia -s rules` blocks `<omnia_quarantine>`.

Permission: `/dev/pf` is root-only, so `pfctl` works only when the Omnia service runs as root
(a LaunchDaemon, `backend/deploy/macos/`); otherwise the probe answers `no_permission`.

Omnia Shield "apply on this server" loads one sub-anchor per protection
(`pfctl -a omnia/shield-<id> -f -`): per port the allowed sources (`pass in quick`) before the
block (`block drop in quick`), to `self` for this host or to the device address for traffic
routed through this Mac. Removing it flushes the sub-anchor (`pfctl -a omnia/shield-<id> -F rules`).

### Firewall log: not supported

pf logs to `pflog0`, a binary packet capture, not a text file Omnia could follow without a capture
library. On macOS the port-scan detector uses the decoy ports only; the startup log says so.
