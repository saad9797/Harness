<#
.SYNOPSIS
  Single verification command: tests + lint + type checking for Python and Node.
.EXAMPLE
  ./scripts/verify.ps1
#>
$ErrorActionPreference = "Continue"
Set-Location (Split-Path -Parent $PSScriptRoot)

$py = Join-Path (Get-Location) ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) { Write-Error "Missing .venv - run the setup steps in README.md first."; exit 2 }
if (-not (Test-Path "node_modules")) { Write-Error "Missing node_modules - run 'npm install' first."; exit 2 }

$failed = @()
function Invoke-Step([string]$Name, [scriptblock]$Cmd) {
    Write-Host "`n=== $Name ===" -ForegroundColor Cyan
    & $Cmd
    if ($LASTEXITCODE -ne 0) { $script:failed += $Name; Write-Host "FAILED: $Name" -ForegroundColor Red }
}

Invoke-Step "python: ruff lint"      { & $py -m ruff check . }
Invoke-Step "python: ruff format"    { & $py -m ruff format --check . }
Invoke-Step "python: mypy (strict)"  { & $py -m mypy }
Invoke-Step "python: pytest"         { & $py -m pytest }
Invoke-Step "node: eslint"           { npm run --silent lint }
Invoke-Step "node: tsc (checkJs)"    { npm run --silent typecheck }
Invoke-Step "node: tests"            { npm test --silent }
Invoke-Step "models: agents in sync" { & $py -m bbh models sync-agents --check }

Write-Host ""
if ($failed.Count -gt 0) {
    Write-Host ("VERIFY FAILED: " + ($failed -join ", ")) -ForegroundColor Red
    exit 1
}
Write-Host "VERIFY OK" -ForegroundColor Green
exit 0
