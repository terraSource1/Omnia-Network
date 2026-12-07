<#
Omnia - builds the Windows agent INSIDE a Windows VM or PC (there is no Windows cross-compiler on the
Omnia server). Prerequisites, installed by you from the official sites: Rust (rustup, target
x86_64-pc-windows-msvc) and the Visual Studio Build Tools "Desktop development with C++".

    powershell -ExecutionPolicy Bypass -File .\build_agent.ps1 -Source C:\omnia\agent\omnia-agent

Prints the path and SHA-256 of omnia-agent.exe. Then copy the .exe to the Omnia server and sign it there:
    ./backend/target/release/omnia_backend_rust sign omnia-agent.exe     (writes omnia-agent.exe.sig,
                                                                          prints its sha256 and the public key)
and bring both files back for install_agent.ps1 (-Sha256 and -PublicKey are the printed values).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Source,
    [switch]$NoYara
)
$ErrorActionPreference = 'Stop'
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) { throw 'cargo not found: install Rust (rustup) first.' }
if (-not (Test-Path (Join-Path $Source 'Cargo.toml'))) { throw "No Cargo.toml in $Source (point -Source at agent\omnia-agent)." }
Push-Location $Source
try {
    $cargoArgs = @('build', '--release', '--locked')
    if ($NoYara) { $cargoArgs += '--no-default-features' }
    & cargo @cargoArgs
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed ($LASTEXITCODE)" }
    & cargo test --release --locked
    if ($LASTEXITCODE -ne 0) { throw "cargo test failed ($LASTEXITCODE)" }
} finally { Pop-Location }
$exe = Join-Path $Source 'target\release\omnia-agent.exe'
$hash = (Get-FileHash -Algorithm SHA256 $exe).Hash.ToLower()
Write-Host "Built: $exe"
Write-Host "SHA-256: $hash  ($([Math]::Round((Get-Item $exe).Length / 1MB, 1)) MB)"
