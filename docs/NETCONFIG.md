# Network configurations — read-only backups of switches, routers and firewalls (session 4e)

**Network configurations** (menu entry in the network section, Admin only: Administrator and IT
Manager) keeps a copy of the running configuration of each registered switch, router and firewall,
every day, with the full history and the differences between versions, in the style of
Oxidized/RANCID. It answers three questions an IT team is asked after every incident or audit:
*what was configured, when did it change, and what exactly changed*.

## What it does

- Logs in to each device over **SSH** with a user you create for Omnia, runs the read command of
  the device type (for example `show running-config`), reads the answer and logs out.
- Once a day at the hour you choose (**Daily backup**), and whenever you press **Back up now**.
- Saves a **new version only when the configuration changed**, with its date, size and SHA-256.
- Shows the **history** of each device: every version, the full text, the differences against the
  previous version or any version you pick (added lines green, removed lines red, line numbers),
  and a **download** of the file exactly as the device sent it.
- Shows for each device whether the last backup worked, failed (with the reason), is waiting for
  the SSH host key to be accepted, or never ran.

## What it does not do

- **It never changes a device.** Omnia sends no configuration command, ever: no `configure`, no
  `write`, no `copy`, no restore and no "push" of an old version. To roll back, an engineer applies
  the change by hand, using the saved text as reference. The page says this at the top.
- No Telnet, no TFTP/SCP pulls, no SNMP writes: SSH only.
- It does not judge the configuration: there are no compliance rules here, and a saved version
  is evidence of what was running, not a statement that it is safe.
- It does not log in with your personal administrator account: create a dedicated **read-only**
  user (below). Even if Omnia itself were attacked, that user cannot change the device.

## Supported device types

| Device type (profile) | Typical devices | Read-only user to create |
|---|---|---|
| Cisco IOS / IOS-XE (`cisco_ios`) | Catalyst, ISR, most IOS switches and routers | privilege level 5 with `show running-config` allowed (below) |
| Cisco NX-OS (`cisco_nxos`) | Nexus | built-in role `network-operator` |
| Cisco ASA (`cisco_asa`) | ASA firewalls | a low privilege level allowed to run `show running-config` |
| HPE ProCurve (`hp_procurve`) | ProCurve / ArubaOS-Switch | an account allowed to read the configuration (on many models only the manager level can) |
| Aruba OS (`aruba_os`) | Aruba controllers and switches | a read-only management user |
| MikroTik RouterOS (`mikrotik`) | MikroTik routers and switches | a group with the `ssh` and `read` policies only |
| Other (`generic`) | any device with an SSH command line | a user that can only read |

The profile decides which read command Omnia sends and which lines that change on every read
(clock, uptime, "configuration built at...") are left out, so they do not create false versions.

## Login: SSH key or password

- **SSH key (recommended).** No password travels or is stored for the device: Omnia proves who it is
  with a private key and the device keeps only the public half. When this Omnia version shows its own
  public key in the form, install that key for the read-only user; otherwise paste a private key
  whose public half is installed on the device.
- **Password.** For devices that cannot use keys. It is the password of the read-only user on the
  device, never an Omnia password.

**Old devices.** Older Cisco IOS releases accept only RSA user keys and old SSH algorithms
(SHA-1 key exchange and signatures). Use an RSA key for them and tick **Allow old SSH algorithms**
for that device only; it weakens the connection, so turn it off once the device is updated.

## SSH host key: compare before accepting

The first time, Omnia reads the device's SSH host key **without logging in** and shows its type and
SHA-256 fingerprint. Compare it with the key of the device before pressing **Accept**:

- from a PC connected directly to the device (not through the network you want to check):
  `ssh-keyscan <address> | ssh-keygen -lf -`;
- or on the device console, if the model shows SHA-256 fingerprints.

If the fingerprints differ, do not accept: something may sit between Omnia and the device. Once
accepted, Omnia refuses to connect if the key changes, and the device shows **Host key to accept**
until an administrator checks and accepts the new key (for example after a device replacement).

## Prepare a Cisco IOS / IOS-XE device

1. Make sure SSH version 2 is on and the device has an RSA host key:

   ```
   configure terminal
    ip domain-name example.local
    crypto key generate rsa modulus 3072
    ip ssh version 2
   ```

2. Create a level-5 user that may read the configuration and nothing else:

   ```
    privilege exec level 5 show running-config
    privilege exec level 5 show startup-config
    file privilege 5
    username omnia-ro privilege 5 secret <a long random password>
   ```

   Level 5 cannot enter configuration mode. Note that IOS shows a lower-level user only the
   parts of `show running-config` that level may configure; `show running-config view full`
   (IOS 12.3(8)T and later) together with `file privilege 5` is what lets that user read the whole
   configuration. If a backup holds only a few lines, check these two commands.

3. Install the SSH key for that user (recommended), pasting the base64 part of the public key in
   lines of at most 72 characters:

   ```
    ip ssh pubkey-chain
     username omnia-ro
      key-string
       AAAAB3NzaC1yc2EAAAADAQABAAABgQC...
       ...
      exit
     exit
    exit
   ```

4. Allow SSH only, from the management network:

   ```
    ip access-list standard MGMT-ONLY
     permit <omnia address>
    line vty 0 15
     access-class MGMT-ONLY in
     transport input ssh
     login local
   end
   write memory
   ```

5. In Omnia: **Network configurations → Add device**, device type *Cisco IOS / IOS-XE*, user
   `omnia-ro`, SSH key, then accept the host key and press **Back up now**.

Other vendors, in short:

- **NX-OS:** `username omnia-ro password <pw> role network-operator` and
  `username omnia-ro sshkey <public key>`.
- **MikroTik:** `/user group add name=omnia-read policy=ssh,read`,
  `/user add name=omnia-ro group=omnia-read password=<pw>`,
  `/user ssh-keys import public-key-file=omnia.pub user=omnia-ro`. Leave out the `sensitive`
  policy: the export then hides the device's own passwords and keys.
- **ASA, ProCurve, Aruba:** create the lowest level that can run `show running-config` on your model
  (see its manual) and restrict SSH to the Omnia address.

## How secrets are protected

- The device password or private key is **write-only**: the form never fills it in again and the
  API only says whether one is stored (`has_secret`). Leaving the field empty while editing keeps
  the stored one.
- It is encrypted before it is stored, with the same sealed storage as Omnia's other secrets, and
  never written to a log, an error text or the action log.
- In the browser the field is a masked text field, never a password field, so no browser offers to
  save it (an Omnia rule for every secret).
- **The saved configurations are sensitive too.** They hold password hashes, SNMP communities and
  VPN pre-shared keys. Only Administrators and IT Managers can open, compare or download them; keep
  the Omnia server and its backups as protected as the devices themselves. On the devices, prefer
  strong hashes (Cisco type 8/9 secrets) and, on MikroTik, an export without sensitive data.
- Every text read from a device (descriptions, banners, names) is shown as plain text: it can never
  run as code in the page, and very long configurations are shown in parts with a download of the
  whole file.

## Using it as NIS2 evidence

NIS2 (Directive (EU) 2022/2555, Art. 21) asks essential and important entities for measures such as
backup management, security in the maintenance of network systems, and policies to assess whether
those measures work. Network configurations helps to **document** them; it does not make anyone
compliant by itself.

- **Backup and recovery:** a dated copy of every network device, with a SHA-256 per version, shows
  that configurations are backed up and gives the text needed to rebuild a replaced device.
- **Change management:** the history shows when each device changed and the difference view shows
  exactly what changed. Compare it with your change tickets: a change nobody can explain is a
  finding.
- **Incident handling:** in an incident report you can state which configuration was running on a
  given day and attach the downloaded file; the SHA-256 lets a third party check it was not altered.
- Keep the evidence together with Omnia's action log (who added a device, who accepted a host key)
  and the NIS2 incident register.

## Try it without a switch

`backend/tools/netconfig_sim/` starts a pretend Cisco IOS switch on `127.0.0.1:8904` as your own
user (no root), with two configurations to switch between. See its `README.md`.
