$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Push-Location $RepoRoot
try {
    git config --local core.hooksPath .githooks
    if ($LASTEXITCODE -ne 0) { throw "Failed to set core.hooksPath" }
    Write-Host "Installed repo pre-commit hook (.githooks/pre-commit)."
    Write-Host "Verify with: python scripts/check_repo.py --staged"
} finally {
    Pop-Location
}
