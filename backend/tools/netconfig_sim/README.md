<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 Salvatore Lombardo (TerraSource) -->
# Network configuration simulator

A pretend Cisco IOS switch for trying the **Network configurations** page without a real switch.
It is a normal OpenSSH server (`/usr/sbin/sshd`) started **as your own user** (no root, no sudo) on
`127.0.0.1:8904`, with its own configuration and host keys. Whatever you log in with, the only
program that runs is `fake_ios.sh`, which answers `show running-config` with a realistic IOS
configuration and refuses every configuration command.

## Requirements

- Linux with `openssh-server` installed (only the `/usr/sbin/sshd` binary is used: the system
  SSH service can stay disabled) and `openssh-client` (`ssh-keygen`).
- Port 8904 free on 127.0.0.1. The simulator never listens on another address or port.

## Start it

```bash
./backend/tools/netconfig_sim/run_sim.sh          # foreground, Ctrl+C stops it
```

At start it prints:

- the **host key fingerprints** (SHA-256): Omnia shows the same value in its host key step;
- the path of a **test client key** (`client_key`), already authorised.

Try it from a terminal:

```bash
ssh -i /tmp/omnia-netconfig-sim-$USER/client_key -p 8904 $USER@127.0.0.1 show running-config
```

## Add it in Omnia

In **Network configurations → Add device**:

| Field | Value |
|---|---|
| Address | `127.0.0.1` |
| SSH port | `8904` |
| User name | your Linux user name (`id -un`) |
| Device type | Cisco IOS / IOS-XE |
| Login method | SSH key |
| Private key | the content of `/tmp/omnia-netconfig-sim-$USER/client_key` |

If your Omnia version shows its own public key in the form, you can authorise that key instead and
leave the private key empty:

```bash
./backend/tools/netconfig_sim/run_sim.sh add-key omnia_key.pub
```

Then accept the host key (compare it with the fingerprint printed by `run_sim.sh info`) and press
**Back up now**: the first version appears in the history.

## Make a change

```bash
./backend/tools/netconfig_sim/run_sim.sh use 2    # changed configuration
./backend/tools/netconfig_sim/run_sim.sh use 1    # back to the original
```

Version 2 (`fixtures/running-config-v2.txt`) differs from version 1 in:

- the name of VLAN 20 (`PRODUCTION` → `PRODUCTION-LINE3`);
- the description of `GigabitEthernet0/5` (`unused` → `Camera hall B`);
- the `enable secret` hash (a fake hash);
- the `! Last configuration change` comment line, as on a real switch.

Press **Back up now** again: Omnia saves a second version and the difference view shows these lines
in green and red. The switch takes effect immediately, no restart needed.

## Other commands

```bash
./run_sim.sh info      # fingerprints, client key path, active version
./run_sim.sh log       # every command the simulator received (proof of what Omnia sent)
./run_sim.sh reset     # delete the state: new host keys and client key at the next start
```

The state (host keys, client key, `authorized_keys`, active version, `commands.log`, `sshd.log`)
lives in `/tmp/omnia-netconfig-sim-$USER`, or in `$NETCONFIG_SIM_DIR` if set. The host keys stay
the same between runs, so the key accepted in Omnia stays valid until a reboot or `reset`; after a
`reset` Omnia must refuse the device until the new key is accepted, which is a good test too.

## Password login

Not supported. An `sshd` that does not run as root can only log in the user that started it and
cannot read `/etc/shadow`, so a password login would need root, or would have to use your real Linux
password, which a test tool must not ask for. Use key login, which is also what a real deployment
should use. To test the password form, use a real switch or a lab virtual machine.

## What it answers

| Command | Answer |
|---|---|
| `show running-config`, `show run`, `show running-config view full`, `show startup-config` | the active fixture, with IOS's `Building configuration...` header |
| `show version` | a fake Catalyst 2960 version text |
| `terminal length 0`, `terminal width ...`, `enable` | accepted, no output |
| `configure ...`, `write ...`, `copy ...`, `reload`, `no ...`, ... | refused with a message |
| anything else | `% Invalid input detected at '^' marker.` |

It works both with a single command (`ssh host 'show running-config'`) and with an interactive
session (the `SIM-SW01#` prompt), as network tools use either. The fixtures use documentation
addresses (192.0.2.0/24) and `example.test` names only.
