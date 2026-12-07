# Builds the Omnia MSI with cargo-wix (WiX Toolset v3 on PATH: candle, light, heat).
#   cargo install cargo-wix
#   powershell -ExecutionPolicy Bypass -File backend\deploy\windows\build_msi.ps1
# Output: backend\target\wix\omnia_backend_rust-<version>-x86_64.msi (not code-signed).
$ErrorActionPreference = 'Stop'

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$backend = Join-Path $repo 'backend'
$work = Join-Path $backend 'target\wix-harvest'
New-Item -ItemType Directory -Force -Path $work | Out-Null

# heat lists every file of a folder as WiX components (frontend\ and the rules are thousands of files)
function Harvest($source, $group, $dirRef, $var, $out) {
    & heat.exe dir $source -nologo -cg $group -dr $dirRef -gg -g1 -sfrag -srd -sreg -scom `
        -var "var.$var" -out (Join-Path $work $out)
    if ($LASTEXITCODE -ne 0) { throw "heat failed for $source" }
}
Harvest (Join-Path $repo 'frontend') 'FrontendFiles' 'FrontendDir' 'FrontendSrc' 'frontend.wxs'
Harvest (Join-Path $backend 'rules') 'RulesFiles' 'RulesDir' 'RulesSrc' 'rules.wxs'
Harvest (Join-Path $backend 'deploy\config\guardrails') 'GuardrailsFiles' 'GuardrailsDir' 'GuardrailsSrc' 'guardrails.wxs'

Push-Location $backend
try {
    & cargo wix --nocapture `
        --include (Join-Path $PSScriptRoot 'main.wxs') `
        --include (Join-Path $work 'frontend.wxs') `
        --include (Join-Path $work 'rules.wxs') `
        --include (Join-Path $work 'guardrails.wxs') `
        -C "-dRepoRoot=$repo" `
        -C "-dFrontendSrc=$(Join-Path $repo 'frontend')" `
        -C "-dRulesSrc=$(Join-Path $backend 'rules')" `
        -C "-dGuardrailsSrc=$(Join-Path $backend 'deploy\config\guardrails')"
    if ($LASTEXITCODE -ne 0) { throw 'cargo wix failed' }
} finally {
    Pop-Location
}
