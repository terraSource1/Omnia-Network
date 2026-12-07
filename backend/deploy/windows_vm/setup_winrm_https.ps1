<#
Omnia - prepares ONE Windows PC for the agentless WinRM check. FOR TEST PCs AND ISOLATED PCs ONLY: the
account it creates is a local Administrator and LocalAccountTokenFilterPolicy is set to 1; run
undo_winrm_https.ps1 at the end of the test. (A least-privilege JEA endpoint is still open.)
Run in an elevated PowerShell (Run as administrator), from the folder that holds this file:

    powershell -ExecutionPolicy Bypass -File .\setup_winrm_https.ps1 -OmniaServer 192.168.1.10

-OmniaServer is the address the PC sees Omnia from (one IPv4/IPv6 address or network, e.g. 192.168.1.0/24).

Works on Windows 10/11 Home, Pro and Server: no Group Policy, only built-in cmdlets (WSMan provider,
PKI, NetSecurity, NetConnection, NetTCPIP, Microsoft.PowerShell.LocalAccounts), nothing downloaded.

Before changing anything it checks the network profile: if a connection is Public it stops and says
how to make it Private (WinRM must answer only on a home or office network).
What it does (and nothing else):
  1. creates a self-signed certificate for this PC (LocalMachine\My, 5 years);
  2. creates a WinRM HTTPS listener on port 5986 with that certificate (HTTP 5985 is not touched);
  3. allows Basic authentication on the WinRM service (accepted only over HTTPS: AllowUnencrypted stays false);
  4. opens TCP 5986 in Windows Firewall, only from the Omnia server address and only on Private/domain networks;
  5. creates the local account "omnia-winrm" (member of Administrators: Get-MpComputerStatus and
     Get-MpThreatDetection need it; Omnia only runs its fixed read commands and "start a Defender scan").
At the end it prints, in one framed block and in the order of Omnia's "Add PC" form: name, address,
port, account, password and certificate fingerprint.
Every change is recorded in C:\ProgramData\OmniaTest\winrm_setup_state.json so undo_winrm_https.ps1
can put the PC back exactly as it was. The password is shown ONCE on screen and not written to disk by
this script; when its output is redirected (the VM's autounattend.xml writes C:\omnia_winrm_setup.txt)
the file holds it: delete that file after copying the values into Omnia.
#>
[CmdletBinding()]
param(
    # one IPv4/IPv6 address or network: it goes into the firewall rule as is
    [Parameter(Mandatory = $true)][ValidatePattern('^[0-9A-Fa-f:.]+(/[0-9]{1,3})?$')][string]$OmniaServer,
    [string]$Account = 'omnia-winrm',
    [int]$Port = 5986
)
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script in an elevated PowerShell (Run as administrator).'
}

$stateDir = Join-Path $env:ProgramData 'OmniaTest'
$statePath = Join-Path $stateDir 'winrm_setup_state.json'
if (Test-Path $statePath) {
    throw "Already set up ($statePath exists). Run undo_winrm_https.ps1 first."
}

# Network profile, before any change: WinRM must answer only on a Private (or domain) network
$public = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | Where-Object { [string]$_.NetworkCategory -eq 'Public' })
if ($public.Count -gt 0) {
    Write-Host ''
    Write-Host 'STOPPED: this PC has a connection on a Public network. Nothing was changed.' -ForegroundColor Red
    foreach ($p in $public) { Write-Host ("  {0} ({1}): Public" -f $p.InterfaceAlias, $p.Name) }
    Write-Host 'Make it Private (only on your home or office network, never on a public Wi-Fi), then run this script again:'
    Write-Host '  - Settings > Network & Internet > open the connection (Wi-Fi or Ethernet) > Network profile type: Private'
    foreach ($p in $public) { Write-Host ("  - or in this window: Set-NetConnectionProfile -InterfaceIndex {0} -NetworkCategory Private" -f $p.InterfaceIndex) }
    exit 1
}
New-Item -ItemType Directory -Force -Path $stateDir | Out-Null

# What was there before, so the undo restores it
$winrmService = Get-Service WinRM
$state = [ordered]@{
    created_at          = (Get-Date).ToString('o')
    port                = $Port
    account             = $Account
    winrm_was_running   = ($winrmService.Status -eq 'Running')
    winrm_start_type    = [string]$winrmService.StartType
    basic_auth_before   = $null
    firewall_rule       = 'Omnia WinRM HTTPS (test)'
    thumbprint          = $null
    account_created     = $false
    token_policy_before = $null
}

if (-not $state.winrm_was_running) {
    Set-Service WinRM -StartupType Automatic
    Start-Service WinRM
}
$state.basic_auth_before = [string](Get-Item WSMan:\localhost\Service\Auth\Basic).Value

# 1. Certificate (DNS names: computer name and its FQDN)
$names = @($env:COMPUTERNAME)
try { $fqdn = [System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName; if ($fqdn -and $names -notcontains $fqdn) { $names += $fqdn } } catch { }
$cert = New-SelfSignedCertificate -DnsName $names -CertStoreLocation Cert:\LocalMachine\My -NotAfter (Get-Date).AddYears(5) -FriendlyName 'Omnia WinRM test'
$state.thumbprint = $cert.Thumbprint
$state | ConvertTo-Json | Set-Content -Encoding UTF8 $statePath

# 2. HTTPS listener
$existing = Get-ChildItem WSMan:\localhost\Listener | Where-Object { $_.Keys -contains 'Transport=HTTPS' }
if ($existing) { throw 'A WinRM HTTPS listener already exists on this PC: not touched. Remove it yourself or test another PC.' }
New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $cert.Thumbprint -Port $Port -Force | Out-Null

# 3. Basic auth (over HTTPS only)
Set-Item WSMan:\localhost\Service\Auth\Basic -Value $true
Set-Item WSMan:\localhost\Service\AllowUnencrypted -Value $false

# 4. Firewall: only the Omnia server
New-NetFirewallRule -DisplayName $state.firewall_rule -Direction Inbound -Protocol TCP -LocalPort $Port -RemoteAddress $OmniaServer -Action Allow -Profile Domain, Private | Out-Null

# 5. Local account with a random password, easy to read and type: 20 characters (about 116 bits)
#    from letters and digits that cannot be confused (no 0/O, 1/l/I), in groups of five
$alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$byte = New-Object byte[] 1
$picked = ''
while ($picked.Length -lt 20) {
    $rng.GetBytes($byte)
    # 228 = 4 * 57: values above it are skipped so every character is equally likely
    if ($byte[0] -lt 228) { $picked += $alphabet[$byte[0] % $alphabet.Length] }
}
$plain = 'Om-' + (($picked -split '(.{5})' | Where-Object { $_ }) -join '-')
$secure = ConvertTo-SecureString $plain -AsPlainText -Force
if (Get-LocalUser -Name $Account -ErrorAction SilentlyContinue) { throw "The account $Account already exists: not touched." }
New-LocalUser -Name $Account -Password $secure -PasswordNeverExpires -AccountNeverExpires -Description 'Omnia WinRM read-only check (test)' | Out-Null
$state.account_created = $true
$adminGroup = (New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
Add-LocalGroupMember -Group $adminGroup -Member $Account

# Local accounts over the network get a filtered token unless LocalAccountTokenFilterPolicy=1
$policyKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$before = (Get-ItemProperty -Path $policyKey -Name LocalAccountTokenFilterPolicy -ErrorAction SilentlyContinue).LocalAccountTokenFilterPolicy
$state.token_policy_before = if ($null -eq $before) { 'absent' } else { [string]$before }
Set-ItemProperty -Path $policyKey -Name LocalAccountTokenFilterPolicy -Value 1 -Type DWord

$state | ConvertTo-Json | Set-Content -Encoding UTF8 $statePath

$sha256 = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($cert.RawData)).Replace('-', '').ToLower()
$fingerprint = ($sha256 -split '(.{4})' | Where-Object { $_ }) -join ' '

# The PC's own address on the connection that reaches Omnia (the computer name if not found)
$pcAddress = $null
try {
    $pcAddress = (@(Find-NetRoute -RemoteIPAddress ($OmniaServer -split '/')[0] -ErrorAction Stop) | Where-Object { $_.IPAddress } | Select-Object -First 1).IPAddress
} catch { }
if (-not $pcAddress) { $pcAddress = $env:COMPUTERNAME }

$frame = '=' * 80
Write-Host ''
Write-Host 'WinRM over HTTPS is ready.' -ForegroundColor Green
Write-Host $frame -ForegroundColor Green
Write-Host ' COPY THESE INTO OMNIA: Endpoint security > Windows PCs without agent > Add PC' -ForegroundColor Green
Write-Host ' (same order as the fields of the form)'
Write-Host $frame -ForegroundColor Green
Write-Host ("  Name (optional)                 : {0}" -f $env:COMPUTERNAME)
Write-Host ("  PC IP address or name           : {0}" -f $pcAddress)
Write-Host ("  Port                            : {0}" -f $Port)
Write-Host ("  Dedicated local account         : {0}" -f $Account)
Write-Host ("  Password                        : {0}" -f $plain)
Write-Host ("  Certificate SHA-256 fingerprint : {0}" -f $fingerprint)
Write-Host $frame -ForegroundColor Green
Write-Host ' The password is shown only now: this script does not save it anywhere.' -ForegroundColor Yellow
Write-Host ' To put the PC back as it was: undo_winrm_https.ps1 (elevated PowerShell).'
