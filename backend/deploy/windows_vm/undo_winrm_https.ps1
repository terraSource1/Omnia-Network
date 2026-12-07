<#
Omnia - puts the PC back as it was before setup_winrm_https.ps1. Elevated PowerShell:

    powershell -ExecutionPolicy Bypass -File .\undo_winrm_https.ps1

Removes the HTTPS listener, the firewall rule, the certificate and the "omnia-winrm" account, and restores
Basic auth, LocalAccountTokenFilterPolicy and the WinRM service to their previous state (read from
C:\ProgramData\OmniaTest\winrm_setup_state.json). Each step runs even if an earlier one fails.
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Continue'

$statePath = Join-Path $env:ProgramData 'OmniaTest\winrm_setup_state.json'
if (-not (Test-Path $statePath)) { throw "Nothing to undo: $statePath not found." }
$state = Get-Content -Raw $statePath | ConvertFrom-Json
$failed = 0
function Step($name, [scriptblock]$action) {
    try { & $action; Write-Host "ok   $name" } catch { $script:failed++; Write-Host "FAIL $name : $($_.Exception.Message)" -ForegroundColor Red }
}

Step 'HTTPS listener' {
    Get-ChildItem WSMan:\localhost\Listener | Where-Object { $_.Keys -contains 'Transport=HTTPS' } | ForEach-Object {
        $thumb = (Get-ChildItem $_.PSPath | Where-Object Name -eq 'CertificateThumbprint').Value
        if ($thumb -eq $state.thumbprint) { Remove-Item -Path $_.PSPath -Recurse -Force }
    }
}
Step 'firewall rule' { Get-NetFirewallRule -DisplayName $state.firewall_rule -ErrorAction SilentlyContinue | Remove-NetFirewallRule }
Step 'certificate' { if ($state.thumbprint) { Remove-Item -Path ("Cert:\LocalMachine\My\" + $state.thumbprint) -ErrorAction SilentlyContinue } }
Step 'account' { if ($state.account_created) { Remove-LocalUser -Name $state.account -ErrorAction SilentlyContinue } }
Step 'Basic auth' { Set-Item WSMan:\localhost\Service\Auth\Basic -Value ([System.Convert]::ToBoolean($state.basic_auth_before)) }
Step 'LocalAccountTokenFilterPolicy' {
    $key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    if ($state.token_policy_before -eq 'absent') { Remove-ItemProperty -Path $key -Name LocalAccountTokenFilterPolicy -ErrorAction SilentlyContinue }
    else { Set-ItemProperty -Path $key -Name LocalAccountTokenFilterPolicy -Value ([int]$state.token_policy_before) -Type DWord }
}
Step 'WinRM service' {
    if (-not $state.winrm_was_running) { Stop-Service WinRM -Force; Set-Service WinRM -StartupType $state.winrm_start_type }
}

if ($failed -eq 0) {
    Remove-Item $statePath -Force
    Write-Host 'The PC is back as it was before the Omnia WinRM test.' -ForegroundColor Green
} else {
    Write-Host "$failed step(s) failed: the state file is kept, fix the cause and run this script again." -ForegroundColor Yellow
}
