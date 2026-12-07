# Stops and removes the Omnia Windows service (run as Administrator). The program files and the
# data (%ProgramData%\Omnia\data: database, keys) stay where they are: remove the MSI from
# "Apps and features" for the program, and delete the data folder yourself only when you no longer
# need it (without data\keys the sealed secrets cannot be opened again).
$ErrorActionPreference = 'Stop'
$ServiceName = 'Omnia'

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'Run this script as Administrator.' }

$service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if (-not $service) {
    Write-Host "Service $ServiceName is not installed."
    exit 0
}
if ($service.Status -ne 'Stopped') {
    Stop-Service -Name $ServiceName
    $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
}
& sc.exe delete $ServiceName | Out-Null
if ($LASTEXITCODE -ne 0) { throw "sc.exe delete $ServiceName failed" }
Write-Host "Omnia service removed; files and data kept."
