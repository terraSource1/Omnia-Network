# Registers Omnia as a Windows service (run once as Administrator, after the MSI or a manual copy).
#   powershell -ExecutionPolicy Bypass -File "$env:ProgramData\Omnia\backend\deploy\windows\install_service.ps1"
# The service runs as the virtual service account NT SERVICE\Omnia (no password, no login, no
# rights beyond what is granted here), not as LocalSystem; it may write data\ and logs\ only.
# -LocalSystem is the old behaviour, needed only for isolating devices in the Windows Firewall
# (see README-platforms.md). The service starts automatically and listens on 127.0.0.1:8000 (this
# computer only). To reach it from the network pass -Listen 0.0.0.0:8000 and open the port in the
# Windows Firewall yourself: this script never changes firewall or network settings.
param(
    [string]$Root = (Join-Path $env:ProgramData 'Omnia'),
    [string]$Listen = '127.0.0.1:8000',
    [switch]$LocalSystem
)
$ErrorActionPreference = 'Stop'
$ServiceName = 'Omnia'   # must match SERVICE_NAME in backend/src/windows_service_mode.rs

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'Run this script as Administrator.' }
if (-not ($Listen -match '^\d{1,3}(\.\d{1,3}){3}:\d{1,5}$')) { throw "Listen must be IPv4:port, got '$Listen'." }

$exe = Join-Path $Root 'bin\omnia_backend_rust.exe'
if (-not (Test-Path $exe)) { throw "$exe not found: install the MSI or copy the files first." }
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) { throw "Service $ServiceName exists: run uninstall_service.ps1 first." }

New-Service -Name $ServiceName -DisplayName 'Omnia-Network' `
    -Description 'Omnia-Network monitoring server (Rust, one binary)' `
    -BinaryPathName "`"$exe`" service" -StartupType Automatic | Out-Null

# The account the service runs as. The virtual account NT SERVICE\Omnia exists once the service is
# registered with an unrestricted service SID; it has no password and no rights of its own.
$account = 'LocalSystem'
$serviceSid = $null
if (-not $LocalSystem) {
    & sc.exe sidtype $ServiceName unrestricted | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'sc.exe sidtype failed' }
    & sc.exe config $ServiceName obj= "NT SERVICE\$ServiceName" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'sc.exe config obj= failed' }
    $account = "NT SERVICE\$ServiceName"
    $serviceSid = $account
}

# Folder access: SYSTEM and Administrators full control, Users read only (they could otherwise
# drop a .env or files into frontend\), so the service account cannot change the program either.
# data\ and logs\: SYSTEM and Administrators, plus Modify for the service account (and nobody else).
# Key files inside data\keys are further sealed with DPAPI by Omnia itself.
foreach ($dir in @('data', 'logs')) { New-Item -ItemType Directory -Force -Path (Join-Path $Root $dir) | Out-Null }
& icacls.exe $Root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' /C /Q | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed on $Root" }
foreach ($dir in @('data', 'logs')) {
    $grants = @('*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F')
    if ($serviceSid) { $grants += "${serviceSid}:(OI)(CI)M" }
    & icacls.exe (Join-Path $Root $dir) /inheritance:r /grant:r @grants /C /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed on $dir" }
}

# The same settings as the Linux systemd unit, read by the service from its registry key
$environment = @(
    "OMNIA_PROJECT_ROOT=$Root",
    "OMNIA_GATEWAY_ADDR=$Listen",
    'RUST_LOG=info',
    'OMNIA_CALENDAR_SCHEDULER=on',
    'OMNIA_NETWORK_MONITOR=on',
    'OMNIA_ANOMALY_DETECTOR=on',
    'OMNIA_STARTUP_TASKS=on'
)
New-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -Name 'Environment' `
    -PropertyType MultiString -Value $environment -Force | Out-Null

# Restart after a crash, like Restart=always (3 s)
& sc.exe failure $ServiceName reset= 86400 actions= restart/3000/restart/3000/restart/3000 | Out-Null

Start-Service -Name $ServiceName
Write-Host "Omnia service started as ${account}: http://$Listen (log: $Root\logs\omnia_service.log)"

# The first-run setup code: Omnia writes it into a file only administrators can read when its
# setup status is first asked. This script runs as Administrator, so it asks (on this computer)
# and shows the code once here. An install that is already set up needs no code.
$codeFile = Join-Path $Root 'data\setup_code.txt'
$statusUrl = "http://127.0.0.1:$($Listen.Split(':')[1])/api/setup/status"
$status = $null
foreach ($i in 1..30) {
    try { $status = Invoke-RestMethod -Uri $statusUrl -UseBasicParsing -TimeoutSec 5; break } catch { Start-Sleep -Seconds 1 }
}
if ($status -and $status.initialized) {
    Write-Host 'Omnia is already set up: log in with your account.'
} elseif ($status -and (Test-Path $codeFile)) {
    $setupCode = (Get-Content $codeFile -Raw).Trim()
    Write-Host ''
    Write-Host "First run: open http://$Listen in a browser and enter this setup code: $setupCode"
    Write-Host "(it is also in $codeFile, readable by administrators only)"
} else {
    Write-Host "Omnia did not answer yet: when it asks for a setup code, read it in $codeFile (as Administrator)."
}
