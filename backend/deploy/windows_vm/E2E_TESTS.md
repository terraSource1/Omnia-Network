# Session 8 – Windows end-to-end tests

Acceptance criteria of guide row 8 (Windows part) mapped to repeatable tests. **Nothing here has been
run yet**: no Windows image was downloaded and no VM was started while writing it.

## Files

| File | Where it runs | What it does |
|---|---|---|
| `create_vm.sh` / `destroy_vm.sh` | Omnia server (KVM/libvirt) | VM from a Microsoft evaluation ISO **you** downloaded (`--kind win11 / win10 / server2022`), unattended install, WinRM set up at first logon |
| `autounattend.xml` | (template) | filled by `create_vm.sh`; no password in the template |
| `setup_winrm_https.ps1` | PC/VM, admin PowerShell — **test VMs and test PCs only** | self-signed cert, HTTPS listener 5986, Basic over HTTPS only, firewall rule limited to the Omnia server and to Private/domain networks (stops on a Public one), local account `omnia-winrm`; records the previous state |
| `undo_winrm_https.ps1` | PC/VM, admin PowerShell | removes listener, firewall rule, cert and account; restores Basic auth, `LocalAccountTokenFilterPolicy` and the WinRM service as they were |
| `build_agent.ps1` | Windows (Rust + VS Build Tools) | builds and tests `agent/omnia-agent`, prints the SHA-256 |
| `install_agent.ps1` / `uninstall_agent.ps1` | PC/VM, admin PowerShell | **checks the .exe before running it** (SHA-256 and key given by the Admin, matching .sig), verifies the Ed25519 signature, creates `C:\ProgramData\Omnia` for SYSTEM/Administrators only, then enrols with the code from `$env:OMNIA_ENROL_CODE` (HTTPS, `-CertSha256` pin), service `OmniaAgent`; clean removal |
| `e2e_pc.ps1` | PC/VM | writes / removes the EICAR test string in `C:\OmniaTest` |
| `collect_diagnostics.ps1` | PC/VM, admin PowerShell | one text file for remote diagnosis (passwords, tokens and codes masked) |
| `e2e_suite.py` | Omnia server | drives the Omnia API, asks for the PC-side steps, prints PASS/FAIL/SKIP per id below |

## Test on a real PC of the LAN (not a VM)

1. Restore point / backup of the PC first.
2. On the PC (admin PowerShell): `setup_winrm_https.ps1 -OmniaServer <Omnia IP>` (Omnia > Endpoint >
   "Prepare a PC" gives the scripts and the exact command; the network must be Private) → copy the
   framed block (name, address, port, account, password shown once, certificate fingerprint).
3. On the Omnia server: `WINRM_HOST=<PC IP> WINRM_USER=omnia-winrm WINRM_PASSWORD=... WINRM_SHA256=...
   OMNIA_URL=... OMNIA_USER=... OMNIA_PASSWORD=... python3 backend/deploy/windows_vm/e2e_suite.py --only W`
   (add `--defender-active` only if Defender is the PC's antivirus).
4. Agent: build it (`build_agent.ps1`), sign it on the server (`omnia_backend_rust sign omnia-agent.exe`),
   then `AGENT_HOSTNAME=<PC name> ... e2e_suite.py --only A`.
5. If anything is unclear: `collect_diagnostics.ps1 -OmniaUrl https://<Omnia IP>` (the file is written next to the script) and send the file.
6. At the end: `uninstall_agent.ps1`, `e2e_pc.ps1 -Action Cleanup`, `undo_winrm_https.ps1`.

## Criteria

Coverage: **PC** = a single non-domain PC (e.g. the home PC) can cover it; **VM** = still needs the VMs.
**D** = needs a PC/VM where **Microsoft Defender is the active antivirus**: on a PC protected by Avast (or
another product) Defender is passive, so these are SKIP there and must be run on a VM.

| Id | Criterion | How | PC | VM needed for |
|---|---|---|---|---|
| W-READ | WinRM reads the antivirus status | add PC with pinned fingerprint, check now | ✅ | Win10, Server 2022 |
| W-OTHER-AV | PC protected by another antivirus: "protected by X, Defender passive", no Defender-off alarm | check on the Avast PC | ✅ (Avast) | – |
| W-EICAR **D** | EICAR detected via Defender and shown in Omnia within 1 minute of the scan | `e2e_pc.ps1 -Action Eicar`, quick scan from Omnia, poll detections | – | Win11/Win10 with Defender active |
| W-DEF-OFF **D** | Defender off (and no other antivirus) → alarm | Group Policy, reboot, check | – | VM |
| W-RT-OFF **D** | real-time protection off → alarm | `Set-MpPreference -DisableRealtimeMonitoring $true` | – | VM |
| W-SIG-OLD **D** | signatures older than 3 days → alarm | VM snapshot + network off | – | VM |
| W-ERR-OFFSVC | WinRM off → "WinRM over HTTPS is off" | `Stop-Service WinRM` | ✅ | – |
| W-ERR-CERT | untrusted certificate → fingerprint shown, "compare and trust" | add without fingerprint | ✅ | – |
| W-ERR-CERTCHG | pinned certificate changed → refused | wrong fingerprint | ✅ | – |
| W-ERR-CRED | wrong password → "wrong credentials (401)" | wrong password | ✅ | – |
| W-ERR-OFF | PC off / no route → "the PC does not answer" | `--off-host` unused address (or PC shut down) | ✅ | – |
| W-ERR-FW | firewall blocking 5986 → "a firewall blocks port 5986" | disable the firewall rule | ✅ | – |
| W-ERR-PORT | nothing on the port → refused/firewall, never "OK" | port 5999 | ✅ | – |
| W-DOMAIN | domain PC (local account on a domain member) and non-domain PC | Server 2022 VM as DC (`Install-ADDSForest`), Win11 VM joined | non-domain ✅ | domain: Server 2022 DC + member |
| A-INSTALL | agent installs cleanly, signature verified before install | `install_agent.ps1` | ✅ | Win10, Server 2022 |
| A-HEALTH | heartbeat health visible in Omnia (version, bundle, RAM, CPU, queue, last error) | agents page | ✅ | – |
| A-SIGNATURE | rule bundle signature valid | health `bundle_status=valid` | ✅ | – |
| A-SIG-REJECT | tampered bundle refused | edit one byte of `rules.bundle.json` | ✅ | – |
| A-EICAR | EICAR found by the agent and shown within 1 minute | `scan-once` on `C:\OmniaTest` | ✅ (add `C:\OmniaTest` to Avast exclusions if Avast deletes it first) | – |
| A-NETLOSS | network loss: results queued and resent | cable out, scan, cable in | ✅ | – |
| A-REBOOT | agent back after reboot | reboot | ✅ | – |
| A-RULE-UPDATE | rule update reaches the agent | change a rule on the server | ✅ | – |
| A-RAM-CPU | RAM ≤ 60 MB while scanning (≤ 15 MB idle), CPU ≤ 25 % | heartbeat health | ✅ | Win10 (older hardware) |
| A-UNINSTALL | clean uninstall | `uninstall_agent.ps1`, revoke | ✅ | – |
| A-DOMAIN | agent on a domain PC | as W-DOMAIN | – | domain VMs |

A single non-domain PC with Avast therefore covers everything except: the **D** tests (Defender
active), the domain PC tests, and Windows 10 / Server 2022. Those stay open until run on the VMs.

## Notes

- **Test setup only.** `setup_winrm_https.ps1` makes `omnia-winrm` a local Administrator and sets
  `LocalAccountTokenFilterPolicy=1` (needed by `Get-MpThreatDetection` over WinRM). That is fine for a test
  VM or a test PC that is put back with `undo_winrm_https.ps1`, not for production PCs. Open for
  production: a JEA endpoint (role capability allowing only the four read commands and `Start-MpScan`,
  virtual account) — it needs the PowerShell remoting protocol (PSRP) in the Omnia client instead of the
  plain WinRM command shell used today.

- `create_vm.sh` writes the VM admin password to `~/omnia-vms/<name>/admin_password` (mode 600); inside
  the VM `C:\omnia_winrm_setup.txt` holds the WinRM test account password: delete it after the test.
- Domain accounts over WinRM need NTLM/Kerberos, which Omnia does not implement: on domain PCs use a
  dedicated **local** account or the agent.
- The agent talks to Omnia over plain HTTP today (Omnia has no HTTPS yet): test only on a trusted LAN.
