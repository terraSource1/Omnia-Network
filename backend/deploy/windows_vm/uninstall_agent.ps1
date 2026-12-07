<#
Omnia - removes the agent completely: service, program folder and data folder (config, token, queue,
rules, log). Elevated PowerShell:

    powershell -ExecutionPolicy Bypass -File .\uninstall_agent.ps1

Then revoke and delete the agent in Omnia > Endpoint (its token stops working at once).
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Continue'
$installed = Join-Path $env:ProgramFiles 'Omnia\omnia-agent.exe'
if (Test-Path $installed) { & $installed uninstall }
elseif (Get-Service OmniaAgent -ErrorAction SilentlyContinue) { Stop-Service OmniaAgent -Force; sc.exe delete OmniaAgent | Out-Null }
Start-Sleep -Seconds 2
Remove-Item -Recurse -Force (Join-Path $env:ProgramFiles 'Omnia') -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force (Join-Path $env:ProgramData 'Omnia') -ErrorAction SilentlyContinue
$left = @((Get-Service OmniaAgent -ErrorAction SilentlyContinue), (Test-Path (Join-Path $env:ProgramFiles 'Omnia')), (Test-Path (Join-Path $env:ProgramData 'Omnia')))
if ($left[0] -or $left[1] -or $left[2]) { Write-Host 'Something is left (see above): run again after a reboot.' -ForegroundColor Yellow }
else { Write-Host 'Omnia agent removed. Revoke it in Omnia > Endpoint.' -ForegroundColor Green }
