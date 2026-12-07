<#
Omnia - the PC-side steps of e2e_suite.py. Writes ONLY the harmless EICAR antivirus test string
(a standard test file, not malware) into C:\OmniaTest, and removes it again.

    powershell -ExecutionPolicy Bypass -File .\e2e_pc.ps1 -Action Eicar     # C:\OmniaTest\eicar.com
    powershell -ExecutionPolicy Bypass -File .\e2e_pc.ps1 -Action Eicar2    # a second copy (network-loss test)
    powershell -ExecutionPolicy Bypass -File .\e2e_pc.ps1 -Action Cleanup   # removes C:\OmniaTest

With Defender active the file may be removed at once by real-time protection: that is a detection too
(Omnia reads it from Get-MpThreatDetection). For the agent test add C:\OmniaTest to scan_paths in
C:\ProgramData\Omnia\agent.json.
#>
[CmdletBinding()]
param([Parameter(Mandatory = $true)][ValidateSet('Eicar', 'Eicar2', 'Cleanup')][string]$Action)
$ErrorActionPreference = 'Stop'
$dir = 'C:\OmniaTest'
if ($Action -eq 'Cleanup') {
    Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
    Write-Host "$dir removed."
    return
}
New-Item -ItemType Directory -Force -Path $dir | Out-Null
# built from two halves so this script itself is not flagged
$eicar = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$' + 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
$name = if ($Action -eq 'Eicar') { 'eicar.com' } else { 'eicar_{0}.com' -f (Get-Date -Format 'HHmmss') }
[IO.File]::WriteAllText((Join-Path $dir $name), $eicar, [Text.Encoding]::ASCII)
Write-Host ("Written {0}\{1} at {2}" -f $dir, $name, (Get-Date).ToString('T'))
