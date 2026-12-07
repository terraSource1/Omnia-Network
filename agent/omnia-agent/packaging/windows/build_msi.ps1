<#
Omnia - builds the agent MSI on a Windows machine (no Windows cross-compiler on the Omnia server).
Prerequisites, installed by you from the official sites: Rust (rustup, x86_64-pc-windows-msvc), the
Visual Studio Build Tools "Desktop development with C++" and the WiX Toolset v3 (candle.exe and
light.exe on PATH).

    powershell -ExecutionPolicy Bypass -File agent\omnia-agent\packaging\windows\build_msi.ps1

Output: agent\omnia-agent\target\wix\omnia-agent-<version>-x64.msi and its SHA-256. Not code-signed.
Sign it on the Omnia server as well (`omnia_backend_rust sign omnia-agent-<version>-x64.msi`) and
compare the printed SHA-256 before handing the MSI to GPO or Intune.
-DataFolderName / -ProgramFolderName change the folders under %ProgramData% / %ProgramFiles%
(default "Omnia", the session-8 layout; the agent must look in the same place).
#>
[CmdletBinding()]
param(
    [switch]$NoYara,
    [string]$DataFolderName = 'Omnia',
    [string]$ProgramFolderName = 'Omnia'
)
$ErrorActionPreference = 'Stop'
foreach ($tool in 'cargo', 'candle.exe', 'light.exe') {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { throw "$tool not found on PATH." }
}
$crate = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$cargoToml = Get-Content (Join-Path $crate 'Cargo.toml')
$versionLine = $cargoToml | Where-Object { $_ -match '^version\s*=\s*"([^"]+)"' } | Select-Object -First 1
if (-not $versionLine) { throw 'version not found in Cargo.toml' }
$version = [regex]::Match($versionLine, '"([^"]+)"').Groups[1].Value

Push-Location $crate
try {
    $cargoArgs = @('build', '--release', '--locked')
    if ($NoYara) { $cargoArgs += '--no-default-features' }
    & cargo @cargoArgs
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed ($LASTEXITCODE)" }
} finally { Pop-Location }

$exe = Join-Path $crate 'target\release\omnia-agent.exe'
$repoRoot = (Resolve-Path (Join-Path $crate '..\..')).Path
$out = Join-Path $crate 'target\wix'
New-Item -ItemType Directory -Force -Path $out | Out-Null
$obj = Join-Path $out 'agent.wixobj'
$msi = Join-Path $out "omnia-agent-$version-x64.msi"

& candle.exe -nologo -arch x64 -ext WixUtilExtension `
    "-dVersion=$version" "-dAgentExe=$exe" "-dRepoRoot=$repoRoot" "-dDataFolderName=$DataFolderName" "-dProgramFolderName=$ProgramFolderName" `
    -out $obj (Join-Path $PSScriptRoot 'agent.wxs')
if ($LASTEXITCODE -ne 0) { throw 'candle failed' }
& light.exe -nologo -ext WixUtilExtension -out $msi $obj
if ($LASTEXITCODE -ne 0) { throw 'light failed' }

$hash = (Get-FileHash -Algorithm SHA256 $msi).Hash.ToLower()
Write-Host "Built: $msi"
Write-Host "SHA-256: $hash"
