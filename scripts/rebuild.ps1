param(
    [switch]$NoTray,
    [switch]$SkipService
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$BinDir = Join-Path $RepoRoot "bin"
$TargetExe = Join-Path $BinDir "FiberSaver.exe"
$StageExe = Join-Path $BinDir ".FiberSaver-stage.exe"

Push-Location $RepoRoot
try {
    $env:CGO_ENABLED = "0"
    if (Test-Path "D:\go-work\cache") { $env:GOCACHE = "D:\go-work\cache" }
    if (-not (Test-Path $BinDir)) { New-Item -ItemType Directory -Force -Path $BinDir | Out-Null }

    Write-Host "=== [1/5] Build staged binary (does not lock running EXEs) ==="
    go build -trimpath -ldflags="-s -w -H windowsgui" -o $StageExe ./cmd/fibersaver
    if ($LASTEXITCODE -ne 0) { throw "go build failed with exit code $LASTEXITCODE" }

    Write-Host "=== [2/5] Stop running FiberSaver tray & service ==="
    $trayProcs = Get-CimInstance Win32_Process -Filter "Name='FiberSaver.exe'" -ErrorAction SilentlyContinue |
        Where-Object {
            $_.ExecutablePath -and ($_.ExecutablePath -ieq $TargetExe) -and
            $_.CommandLine -notmatch '--?(service|console|recover|uninstall)\b'
        }
    $hadTray = [bool]($trayProcs)
    $stoppedSvc = $false
    foreach ($p in $trayProcs) {
        Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
    }
    if (-not $SkipService) {
        $svc = Get-Service -Name FiberSaver -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -ne "Stopped") {
            Stop-Service -Name FiberSaver -Force -ErrorAction Stop
            $svc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(15))
            $stoppedSvc = $true
        }
    }
    Start-Sleep -Milliseconds 500

    Write-Host "=== [3/5] Clean stale bin/ files and install staged EXE ==="
    foreach ($pat in @("FiberSaver.exe~", "FiberSaver.prev.exe", "*.tmp", "*.bak")) {
        Get-ChildItem -Path $BinDir -Filter $pat -ErrorAction SilentlyContinue |
            Remove-Item -Force -ErrorAction SilentlyContinue
    }
    $swapped = $false
    for ($i = 0; $i -lt 10; $i++) {
        try {
            Move-Item -Path $StageExe -Destination $TargetExe -Force
            $swapped = $true
            break
        } catch {
            Start-Sleep -Milliseconds 500
        }
    }
    if (-not $swapped) {
        throw "Could not replace $TargetExe (file still locked)"
    }

    Write-Host "=== [4/5] Start service ==="
    if (-not $SkipService) {
        $svc = Get-Service -Name FiberSaver -ErrorAction SilentlyContinue
        if ($svc) {
            Start-Service -Name FiberSaver -ErrorAction Stop
            $svc.WaitForStatus("Running", [TimeSpan]::FromSeconds(15))
        }
    }

    Write-Host "=== [5/5] Relaunch tray if previously running ==="
    if ($hadTray -and -not $NoTray) {
        Start-Process -FilePath $TargetExe -WorkingDirectory $RepoRoot
    }

    Write-Host "=== REBUILD OK ==="
    Get-ChildItem -Path $BinDir | Select-Object Name, Length, LastWriteTime
} catch {
    if ($stoppedSvc -and -not $SkipService -and (Test-Path $TargetExe)) {
        Write-Warning "Rebuild failed; attempting to restart previous FiberSaver service..."
        Start-Service -Name FiberSaver -ErrorAction SilentlyContinue
    }
    if ($hadTray -and -not $NoTray -and (Test-Path $TargetExe)) {
        Start-Process -FilePath $TargetExe -WorkingDirectory $RepoRoot -ErrorAction SilentlyContinue
    }
    throw
} finally {
    if (Test-Path $StageExe) { Remove-Item -Path $StageExe -Force -ErrorAction SilentlyContinue }
    Pop-Location
}
