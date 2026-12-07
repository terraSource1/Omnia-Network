<#
Omnia - installs the signed agent as a Windows service. Elevated PowerShell, in the folder holding
omnia-agent.exe and omnia-agent.exe.sig:

    $env:OMNIA_ENROL_CODE = 'ABCDEF-...'     # one-time code from Omnia > Endpoint (Admin); not on the command line
    powershell -ExecutionPolicy Bypass -File .\install_agent.ps1 -Server https://192.168.1.10:8000 `
        -PublicKey <hex> -Sha256 <hex> -CertSha256 <hex>

    # Omnia behind a proxy with a private CA (Caddy `tls internal`, company CA): trust the CA instead
    powershell -ExecutionPolicy Bypass -File .\install_agent.ps1 -Server https://192.168.1.10 `
        -PublicKey <hex> -Sha256 <hex> -CaFile .\caddy-root.crt

-PublicKey: the Omnia signing key shown on the Endpoint page. -Sha256: the SHA-256 that
`omnia_backend_rust sign omnia-agent.exe` printed on the Omnia server (also the "sha256:" line of the .sig).
-CertSha256 (optional): SHA-256 of Omnia's TLS certificate (Omnia's own self-signed certificate).
-CaFile (optional): PEM file with the root certificate(s) of a private CA, e.g. Caddy's
"Caddy Local Authority" root (Caddy does not send it: copy it from the proxy). The agent copies it to
C:\ProgramData\Omnia\ca.pem and checks the server's chain and name against exactly those roots, so
the short-lived certificates of Caddy `tls internal` (renewed every 12 h) keep working; do NOT pin
those with -CertSha256. Both given: both checks must pass. Neither: only a certificate from a public
CA is accepted. -AllowHttp: only for a test server reached with http:// (token and results then
travel in clear).
All values come from the Admin, never from the downloaded files. The .exe is checked BEFORE it is
run: its SHA-256 must equal -Sha256 and the .sig must name the same key and hash; then the agent
checks the Ed25519 signature itself, still before enrolment. Nothing is enrolled otherwise.

The data folder C:\ProgramData\Omnia (token, configuration, queue) is created with access for
SYSTEM and Administrators only; an existing folder owned by anyone else is refused. The service runs
as LocalSystem (it must read the chosen folders and the Security log; it only reads) and is restarted
by Windows after a crash (1 minute, twice; counter reset after a day).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Server,
    [Parameter(Mandatory = $true)][string]$PublicKey,
    [Parameter(Mandatory = $true)][string]$Sha256,
    [string]$CertSha256 = '',
    [string]$CaFile = '',
    [switch]$AllowHttp,
    [string]$Exe = '.\omnia-agent.exe'
)
$ErrorActionPreference = 'Stop'
if (-not $env:OMNIA_ENROL_CODE) { throw 'Set $env:OMNIA_ENROL_CODE to the one-time enrolment code first.' }
if (Get-Service OmniaAgent -ErrorAction SilentlyContinue) { throw 'The OmniaAgent service already exists: run uninstall_agent.ps1 first.' }
if (-not (Test-Path "$Exe.sig")) { throw "$Exe.sig missing: sign the .exe on the Omnia server first." }
if ($Server -notlike 'https://*' -and -not $AllowHttp) { throw '-Server must be an https:// URL (-AllowHttp only for a test server).' }
if ($CaFile) {
    if (-not (Test-Path -PathType Leaf $CaFile)) { throw "-CaFile $CaFile not found." }
    # full path: the agent reads it from here; it checks the content (PEM certificates) itself
    $CaFile = (Resolve-Path $CaFile).Path
}

# 1. Check the file before running it: hash from the Admin, and the .sig must agree
$expected = $Sha256.Trim().ToLower()
$actual = (Get-FileHash -Algorithm SHA256 $Exe).Hash.ToLower()
if ($actual -ne $expected) { throw "SHA-256 mismatch: the .exe is not the one signed on the Omnia server. Nothing was run." }
$sig = Get-Content "$Exe.sig"
if ($sig[0].Trim() -ne 'omnia-ed25519-signature v1') { throw 'Not an Omnia signature file.' }
$sigKey = ($sig | Where-Object { $_ -like 'public_key:*' }) -replace '^public_key:\s*', ''
$sigHash = ($sig | Where-Object { $_ -like 'sha256:*' }) -replace '^sha256:\s*', ''
if ($sigKey.Trim().ToLower() -ne $PublicKey.Trim().ToLower()) { throw 'The .sig names another key: NOT trusted. Nothing was run.' }
if ($sigHash.Trim().ToLower() -ne $actual) { throw 'The .sig is for another file. Nothing was run.' }

# 2. Install into Program Files (only Administrators can write there) and check the copy again
$target = Join-Path $env:ProgramFiles 'Omnia'
$installed = Join-Path $target 'omnia-agent.exe'
New-Item -ItemType Directory -Force -Path $target | Out-Null
Copy-Item -Force $Exe $installed
Copy-Item -Force "$Exe.sig" "$installed.sig"
if ((Get-FileHash -Algorithm SHA256 $installed).Hash.ToLower() -ne $expected) { Remove-Item -Recurse -Force $target; throw 'Copy changed: not installed.' }

# 3. Ed25519 check by the agent, with the key from the Admin, BEFORE enrolment
& $installed verify-file $installed --public-key $PublicKey
if ($LASTEXITCODE -ne 0) {
    Remove-Item -Recurse -Force $target
    throw 'Ed25519 signature NOT valid: agent not installed, nothing enrolled.'
}

# 4. Data folder: SYSTEM and Administrators only, set BEFORE the token is written
$system = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
$admins = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
$data = Join-Path $env:ProgramData 'Omnia'
if (Test-Path $data) {
    $owner = (Get-Acl $data).GetOwner([System.Security.Principal.SecurityIdentifier])
    if ($owner -ne $system -and $owner -ne $admins) {
        Remove-Item -Recurse -Force $target
        throw "$data exists and is owned by $owner, not by Administrators/SYSTEM: refused. Check who created it, remove it, run again."
    }
} else {
    New-Item -ItemType Directory -Path $data | Out-Null
}
& icacls $data /setowner '*S-1-5-32-544' /T /C /Q | Out-Null
if ($LASTEXITCODE -ne 0) { Remove-Item -Recurse -Force $target; throw "Owner of $data not set." }
# the folder only (with /T the files lost every entry: a re-install made them unreadable), then
# what an earlier agent left inside inherits the folder's permissions again
& icacls $data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /C /Q | Out-Null
if ($LASTEXITCODE -ne 0) { Remove-Item -Recurse -Force $target; throw "Permissions of $data not set." }
if (Get-ChildItem -LiteralPath $data -Force -ErrorAction SilentlyContinue) {
    & icacls (Join-Path $data '*') /reset /T /C /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { Remove-Item -Recurse -Force $target; throw "Permissions of the files in $data not set." }
}
# a file an older installer left with no permission entry and owned by SYSTEM: take it back, reset it
foreach ($f in @(Get-ChildItem -LiteralPath $data -Recurse -File -Force -ErrorAction SilentlyContinue)) {
    try { [IO.File]::OpenRead($f.FullName).Dispose() } catch {
        & takeown.exe /F $f.FullName /A | Out-Null
        & icacls $f.FullName /reset /C /Q | Out-Null
    }
}
# any other explicit entry (from an earlier folder) is a refusal, not something to keep
$others = (Get-Acl $data).Access | Where-Object {
    $sid = $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier])
    $_.AccessControlType -eq 'Allow' -and $sid -ne $system -and $sid -ne $admins
}
if ($others) { Remove-Item -Recurse -Force $target; throw "$data grants access to others ($($others.IdentityReference -join ', ')): refused." }

# 5. Enrol (code read from the environment by the agent), then the service
$enrolArgs = @('enrol', '--server', $Server, '--public-key', $PublicKey)
if ($CertSha256) { $enrolArgs += @('--cert-sha256', $CertSha256) }
if ($CaFile) { $enrolArgs += @('--ca-file', $CaFile) }
if ($AllowHttp) { $enrolArgs += '--allow-http' }
& $installed @enrolArgs
$enrolled = $LASTEXITCODE
Remove-Item Env:\OMNIA_ENROL_CODE
if ($enrolled -ne 0) { Remove-Item -Recurse -Force $target; throw 'Enrolment failed (code expired or already used? server reachable? certificate pin or CA file right?).' }
& $installed install
if ($LASTEXITCODE -ne 0) { throw 'Service not installed.' }
Write-Host "Omnia agent installed and started. Configure scan folders in $data\agent.json (scan_paths, fim_paths: local paths like C:\Users) and restart the service." -ForegroundColor Green
