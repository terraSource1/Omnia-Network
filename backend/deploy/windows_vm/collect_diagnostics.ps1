<#
Omnia - collects ONE text file to send to whoever is helping with the Windows test. Run in an elevated
PowerShell on the PC:

    powershell -ExecutionPolicy Bypass -File .\collect_diagnostics.ps1 -OmniaUrl https://192.168.1.10

Writes omnia_diagnostics_<PC>_<time>.txt next to this script (the kit folder, e.g. the USB stick),
never on the Desktop: on many PCs the Desktop is synced to OneDrive. If that folder is read-only, the
file goes to %TEMP%; the last line always says where. It contains: agent service status and log tail,
WinRM listener / firewall rule / certificate, Defender and Security Center status, Windows version and
edition, reachability of the Omnia server. No personal files, no passwords: tokens, codes and passwords
in the log lines are masked. Read only: nothing is started or changed (WinRM is read only when it is
already running, since reading its settings would ask to start it).
#>
# No positional parameters: a mistyped "- OmniaUrl" must fail loudly instead of being swallowed
[CmdletBinding(PositionalBinding = $false)]
param(
    [ValidatePattern('^(https?://\S+)?$')][string]$OmniaUrl = '',
    [ValidateRange(1, 1000)][int]$LogLines = 80
)
$ErrorActionPreference = 'Continue'
$out = New-Object System.Collections.Generic.List[string]
function Section($title) { $out.Add(''); $out.Add("===== $title =====") }
function Add($text) { if ($null -ne $text) { $out.Add(($text | Out-String).TrimEnd()) } }
function Mask([string]$line) {
    $line = $line -replace 'oat_[0-9a-fA-F]{16,}', 'oat_***'
    $line = $line -replace '(?i)(token|password|passwd|pwd|secret|code)(["'']?\s*[:=]\s*["'']?)[^\s"'',;]+', '$1$2***'
    $line = $line -replace '\b[A-Z2-7]{6}-[A-Z2-7]{6}-[A-Z2-7]{6}-[A-Z2-7]{6}\b', '***-enrol-code-***'
    return $line
}

Section 'Collected'
Add ("{0}  computer={1}" -f (Get-Date).ToString('o'), $env:COMPUTERNAME)

Section 'Windows'
$os = Get-CimInstance Win32_OperatingSystem
Add ("{0} {1} build {2} ({3})" -f $os.Caption, $os.Version, $os.BuildNumber, $os.OSArchitecture)
$cs = Get-CimInstance Win32_ComputerSystem
Add ("domain joined={0} domain/workgroup={1} RAM={2:N1} GB" -f $cs.PartOfDomain, $cs.Domain, ($cs.TotalPhysicalMemory / 1GB))

Section 'Omnia agent service'
$svc = Get-Service OmniaAgent -ErrorAction SilentlyContinue
if ($svc) {
    Add ("status={0} start={1}" -f $svc.Status, $svc.StartType)
    $proc = Get-CimInstance Win32_Service -Filter "Name='OmniaAgent'" | ForEach-Object { Get-Process -Id $_.ProcessId -ErrorAction SilentlyContinue }
    if ($proc) { Add ("pid={0} RAM={1:N1} MB CPU-seconds={2:N1}" -f $proc.Id, ($proc.WorkingSet64 / 1MB), $proc.CPU) }
} else { Add 'not installed' }
$agentDir = Join-Path $env:ProgramData 'Omnia'
if (Test-Path $agentDir) {
    Add (Get-ChildItem $agentDir -File | Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize)
    $config = Join-Path $agentDir 'agent.json'
    if (Test-Path $config) {
        Section 'Agent config (masked)'
        Get-Content $config -TotalCount 60 | ForEach-Object { Add (Mask $_) }
    }
    $log = Get-ChildItem $agentDir -Filter '*.log' -File | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($log) {
        Section ("Agent log tail ({0}, masked)" -f $log.Name)
        Get-Content $log.FullName -Tail $LogLines | ForEach-Object { Add (Mask $_) }
    }
}
# With no OmniaAgent events Get-WinEvent throws ("Falscher Parameter" / "No events were found")
# even with SilentlyContinue, so it is caught: no events is a normal answer.
try {
    Add (Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'OmniaAgent' } -MaxEvents 20 -ErrorAction Stop |
        ForEach-Object { "{0} id={1} {2}" -f $_.TimeCreated.ToString('s'), $_.Id, (Mask $_.Message) })
} catch { Add 'no OmniaAgent events in the Application log' }

Section 'WinRM'
$winrm = Get-Service WinRM
Add ("service={0} start={1}" -f $winrm.Status, $winrm.StartType)
if ($winrm.Status -ne 'Running') {
    # every read of WSMan:\ would ask "start the WinRM service?" (seen 3 times on the test PC)
    Add 'WinRM not running: listener and settings not read'
} else {
Get-ChildItem WSMan:\localhost\Listener -ErrorAction SilentlyContinue | ForEach-Object {
    $items = Get-ChildItem $_.PSPath
    $get = { param($n) ($items | Where-Object Name -eq $n).Value }
    Add ("listener transport={0} port={1} address={2} thumbprint={3}" -f (& $get 'Transport'), (& $get 'Port'), (& $get 'Address'), (& $get 'CertificateThumbprint'))
    $thumb = & $get 'CertificateThumbprint'
    if ($thumb) {
        $cert = Get-Item ("Cert:\LocalMachine\My\" + $thumb) -ErrorAction SilentlyContinue
        if ($cert) {
            $sha = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($cert.RawData)).Replace('-', '').ToLower()
            Add ("  certificate subject={0} expires={1} sha256={2}" -f $cert.Subject, $cert.NotAfter.ToString('s'), $sha)
        } else { Add '  certificate NOT FOUND in LocalMachine\My' }
    }
}
Add ("auth basic={0} allow unencrypted={1}" -f (Get-Item WSMan:\localhost\Service\Auth\Basic).Value, (Get-Item WSMan:\localhost\Service\AllowUnencrypted).Value)
}
Get-NetFirewallRule -DisplayName 'Omnia WinRM HTTPS (test)' -ErrorAction SilentlyContinue | ForEach-Object {
    $addr = ($_ | Get-NetFirewallAddressFilter).RemoteAddress
    Add ("firewall rule enabled={0} action={1} remote={2}" -f $_.Enabled, $_.Action, ($addr -join ','))
}
$account = Get-LocalUser -Name 'omnia-winrm' -ErrorAction SilentlyContinue
if ($account) { Add ("account omnia-winrm enabled={0} (password not shown)" -f $account.Enabled) }

Section 'Antivirus'
try {
    $mp = Get-MpComputerStatus
    Add ("Defender mode={0} AV={1} service={2} realtime={3} signature age={4} days version={5}" -f $mp.AMRunningMode, $mp.AntivirusEnabled, $mp.AMServiceEnabled, $mp.RealTimeProtectionEnabled, $mp.AntivirusSignatureAge, $mp.AntivirusSignatureVersion)
} catch { Add ("Get-MpComputerStatus failed: {0}" -f $_.Exception.Message) }
try {
    Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object {
        $state = [int]$_.productState
        Add ("product={0} enabled={1} up-to-date={2}" -f $_.displayName, ((($state -shr 12) -band 0xF) -eq 1), (($state -band 0x10) -eq 0))
    }
} catch { Add 'Security Center not available (Windows Server)' }

if ($OmniaUrl) {
    Section 'Omnia server reachability'
    try {
        $uri = [Uri]$OmniaUrl
        $tcp = Test-NetConnection -ComputerName $uri.Host -Port $uri.Port -WarningAction SilentlyContinue
        Add ("tcp {0}:{1} reachable={2} source={3}" -f $uri.Host, $uri.Port, $tcp.TcpTestSucceeded, $tcp.SourceAddress.IPAddress)
        $r = Invoke-WebRequest -UseBasicParsing -Uri ($OmniaUrl.TrimEnd('/') + '/api/endpoint/signing-key') -TimeoutSec 10
        Add ("GET /api/endpoint/signing-key -> HTTP {0}" -f $r.StatusCode)
    } catch { Add ("request answered/failed: {0}  (401 = the server answers, that is fine)" -f $_.Exception.Message) }
}

$name = "omnia_diagnostics_{0}_{1}.txt" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd_HHmmss')
$written = $null
foreach ($dir in @($PSScriptRoot, $env:TEMP)) {
    if (-not $dir) { continue }
    $file = Join-Path $dir $name
    try {
        $out | Set-Content -Encoding UTF8 -ErrorAction Stop $file
        $written = $file
        break
    } catch { Write-Host ("Could not write {0}: {1}" -f $file, $_.Exception.Message) -ForegroundColor Yellow }
}
if ($written) { Write-Host "Written: $written" -ForegroundColor Green }
else { Write-Host 'Nothing written: neither the script folder nor %TEMP% is writable.' -ForegroundColor Red; exit 1 }
