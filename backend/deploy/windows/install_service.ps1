# Registers Omnia as a Windows service (run once as Administrator, after the MSI or a manual copy).
#   powershell -ExecutionPolicy Bypass -File "$env:ProgramData\Omnia\backend\deploy\windows\install_service.ps1"
# The service runs as LocalSystem, starts automatically and listens on 127.0.0.1:8000 (this
# computer only). To reach it from the network pass -Listen 0.0.0.0:8000 and open the port in the
# Windows Firewall yourself: this script never changes firewall or network settings.
param(
    [string]$Root = (Join-Path $env:ProgramData 'Omnia'),
    [string]$Listen = '127.0.0.1:8000'
)
$ErrorActionPreference = 'Stop'
$ServiceName = 'Omnia'   # must match SERVICE_NAME in backend/src/windows_service_mode.rs

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'Run this script as Administrator.' }
if (-not ($Listen -match '^\d{1,3}(\.\d{1,3}){3}:\d{1,5}$')) { throw "Listen must be IPv4:port, got '$Listen'." }

$exe = Join-Path $Root 'bin\omnia_backend_rust.exe'
if (-not (Test-Path $exe)) { throw "$exe not found: install the MSI or copy the files first." }
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) { throw "Service $ServiceName exists: run uninstall_service.ps1 first." }

# Folder access: SYSTEM and Administrators full control, Users read only (they could otherwise
# drop a .env or files into frontend\); data\ and logs\ for SYSTEM and Administrators only.
# Key files inside data\keys are further sealed with DPAPI by Omnia itself.
foreach ($dir in @('data', 'logs')) { New-Item -ItemType Directory -Force -Path (Join-Path $Root $dir) | Out-Null }
& icacls.exe $Root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' /C /Q | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed on $Root" }
foreach ($dir in @('data', 'logs')) {
    & icacls.exe (Join-Path $Root $dir) /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /C /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed on $dir" }
}

New-Service -Name $ServiceName -DisplayName 'Omnia-Network' `
    -Description 'Omnia-Network monitoring server (Rust, one binary)' `
    -BinaryPathName "`"$exe`" service" -StartupType Automatic | Out-Null

# The same settings as the Linux systemd unit, read by the service from its registry key
$environment = @(
    "OMNIA_PROJECT_ROOT=$Root",
    "OMNIA_GATEWAY_ADDR=$Listen",
    'RUST_LOG=info',
    'OMNIA_CALENDAR_SCHEDULER=rust',
    'OMNIA_NETWORK_MONITOR=on',
    'OMNIA_ANOMALY_DETECTOR=rust',
    'OMNIA_STARTUP_TASKS=rust',
    'OMNIA_SERVE_STATIC=rust'
)
New-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -Name 'Environment' `
    -PropertyType MultiString -Value $environment -Force | Out-Null

# Restart after a crash, like Restart=always (3 s)
& sc.exe failure $ServiceName reset= 86400 actions= restart/3000/restart/3000/restart/3000 | Out-Null

Start-Service -Name $ServiceName
Write-Host "Omnia service started: http://$Listen (log: $Root\logs\omnia_service.log)"
