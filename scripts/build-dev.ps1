param(
    [switch]$Strip
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$BinDir = Join-Path $RepoRoot "bin"
$OutExe = Join-Path $BinDir "FiberSaver-dev.exe"
$StageExe = Join-Path $BinDir ".FiberSaver-dev-stage.exe"

Push-Location $RepoRoot
try {
    $env:CGO_ENABLED = "0"
    if (Test-Path "D:\go-work\cache") { $env:GOCACHE = "D:\go-work\cache" }
    if (-not (Test-Path $BinDir)) { New-Item -ItemType Directory -Force -Path $BinDir | Out-Null }

    $ldflags = "-H=windowsgui"
    if ($Strip) { $ldflags = "-s -w -H=windowsgui" }

    Write-Host "=== Building isolated FiberSaver-dev.exe (-tags dev) ==="
    Write-Host "Production bin\FiberSaver.exe and running FiberSaver service are untouched."
    go build -tags dev -trimpath -ldflags="$ldflags" -o $StageExe ./cmd/fibersaver
    if ($LASTEXITCODE -ne 0) { throw "dev build failed with exit code $LASTEXITCODE" }
    Move-Item -Path $StageExe -Destination $OutExe -Force

    Write-Host "=== DEV BUILD OK ==="
    Get-Item $OutExe | Select-Object Name, Length, LastWriteTime
    Write-Host ""
    Write-Host "Defaults ON in dev build: debug logs (-debug-log=true), ETW, HVCI read-only check, Tier 2 opt-in (gates remain fail-closed)."
    Write-Host "Note: Windows HVCI (Memory Integrity) is an OS setting requiring reboot and blocks Tier 2 WinDivert 2.2.2 when enabled."
    Write-Host ""
    Write-Host "Isolated dev console run (never touches production DB or port 53):"
    Write-Host "  .\bin\FiberSaver-dev.exe -console -data-dir C:\ProgramData\FiberSaver-dev -pipe \\.\pipe\FiberSaverDev -interval 15s"
    Write-Host "Inspect structured local logs:"
    Write-Host "  .\bin\FiberSaver-dev.exe devlog summary -data-dir C:\ProgramData\FiberSaver-dev"
    Write-Host "  .\bin\FiberSaver-dev.exe devlog tail -n 30 -data-dir C:\ProgramData\FiberSaver-dev"
} finally {
    if (Test-Path $StageExe) { Remove-Item -Path $StageExe -Force -ErrorAction SilentlyContinue }
    Pop-Location
}
