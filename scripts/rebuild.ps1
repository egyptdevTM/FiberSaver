param(
    [switch]$NoTray,
    [switch]$SkipService,
    [switch]$SkipHealthCheck
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$BinDir = Join-Path $RepoRoot "bin"
$TargetExe = Join-Path $BinDir "FiberSaver.exe"
$StageExe = Join-Path $BinDir ".FiberSaver-stage.exe"
$PrevExe = Join-Path $BinDir "FiberSaver.prev.exe"

$origCgoSet = Test-Path Env:CGO_ENABLED
$origCgo = $env:CGO_ENABLED
$origGoCacheSet = Test-Path Env:GOCACHE
$origGoCache = $env:GOCACHE
$hadTray = $false
$stoppedSvc = $false
$startedSvc = $false
$launchedTrayProc = $null
$backedUp = $false
$swapped = $false
$restored = $false

function Test-IsTrayCommandLine {
    param(
        [string]$CommandLine,
        [string]$ExpectedExe
    )
    if ([string]::IsNullOrWhiteSpace($CommandLine) -or [string]::IsNullOrWhiteSpace($ExpectedExe)) {
        return $false
    }
    $trimmed = $CommandLine.Trim()
    $argsPart = $null
    if ($trimmed.StartsWith('"')) {
        $endQuote = $trimmed.IndexOf('"', 1)
        if ($endQuote -lt 0) { return $false }
        $exePart = $trimmed.Substring(1, $endQuote - 1)
        if ($exePart -ine $ExpectedExe) { return $false }
        $argsPart = $trimmed.Substring($endQuote + 1).Trim()
    } elseif ($trimmed.Length -ge $ExpectedExe.Length -and $trimmed.Substring(0, $ExpectedExe.Length) -ieq $ExpectedExe) {
        if ($trimmed.Length -gt $ExpectedExe.Length -and -not [char]::IsWhiteSpace($trimmed[$ExpectedExe.Length])) {
            return $false
        }
        $argsPart = $trimmed.Substring($ExpectedExe.Length).Trim()
    } else {
        return $false
    }
    return ([string]::IsNullOrEmpty($argsPart) -or ($argsPart -match '^--?(show|pipe|no-auto)\b'))
}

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
            (Test-IsTrayCommandLine -CommandLine $_.CommandLine -ExpectedExe $TargetExe)
        }
    $hadTray = [bool]($trayProcs)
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

    Write-Host "=== [3/5] Back up current EXE and install staged EXE ==="
    foreach ($pat in @("FiberSaver.exe~", "*.tmp", "*.bak")) {
        Get-ChildItem -Path $BinDir -Filter $pat -ErrorAction SilentlyContinue |
            Remove-Item -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path $PrevExe) {
        Remove-Item -Path $PrevExe -Force -ErrorAction Stop
    }
    if (Test-Path $TargetExe) {
        for ($i = 0; $i -lt 10; $i++) {
            try {
                Move-Item -Path $TargetExe -Destination $PrevExe -Force -ErrorAction Stop
                $backedUp = $true
                break
            } catch {
                Start-Sleep -Milliseconds 500
            }
        }
        if (-not $backedUp) {
            throw "Could not back up $TargetExe to $PrevExe (file still locked)"
        }
    }
    for ($i = 0; $i -lt 10; $i++) {
        try {
            Move-Item -Path $StageExe -Destination $TargetExe -Force -ErrorAction Stop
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
            $startedSvc = $true
        }
    }

    Write-Host "=== [5/5] Relaunch tray if previously running ==="
    if ($hadTray -and -not $NoTray) {
        $launchedTrayProc = Start-Process -FilePath $TargetExe -WorkingDirectory $RepoRoot -PassThru
    }

    if (-not $SkipService -and -not $SkipHealthCheck) {
        $svc = Get-Service -Name FiberSaver -ErrorAction SilentlyContinue
        if ($svc) {
            Write-Host "=== [Health] Post-swap live diag check ==="
            $diagPath = Join-Path $env:TEMP ("fibersaver-rebuild-diag-{0}.json" -f $PID)
            try {
                $expectedVer = $null
                $engText = Get-Content (Join-Path $RepoRoot "internal\service\engine.go") -Raw -ErrorAction SilentlyContinue
                if ($engText -match 'Version\s*=\s*"(\d+\.\d+\.\d+)"') { $expectedVer = $Matches[1] }

                $healthy = $false
                $lastDiag = $null
                for ($attempt = 0; $attempt -lt 6; $attempt++) {
                    Start-Sleep -Seconds 2
                    Remove-Item $diagPath -Force -ErrorAction SilentlyContinue
                    & $TargetExe diag -out $diagPath | Out-Null
                    if (Test-Path $diagPath) {
                        $raw = [System.IO.File]::ReadAllText($diagPath, [System.Text.Encoding]::UTF8).TrimStart([char]0xFEFF)
                        $lastDiag = $raw | ConvertFrom-Json
                        $st = $lastDiag.service_status
                        if ($st) {
                            $verOk = (-not $expectedVer) -or ($st.version -eq $expectedVer)
                            if ($verOk -and $st.dns_active -and $st.pac_active -and $st.etw_active -and $st.wfp_active -and -not $st.last_error) {
                                $healthy = $true
                                break
                            }
                        }
                    }
                }
                if (-not $healthy) {
                    $st = if ($lastDiag) { $lastDiag.service_status } else { $null }
                    $detail = if ($st) { "version=$($st.version) dns=$($st.dns_active) pac=$($st.pac_active) etw=$($st.etw_active) wfp=$($st.wfp_active) err=$($st.last_error)" } elseif ($lastDiag) { "service_error=$($lastDiag.service_error)" } else { "no diag output" }
                    throw "Post-swap health check failed: $detail"
                }
                Write-Host "HEALTH OK: version=$($lastDiag.service_status.version) dns=true pac=true etw=true wfp=true alloc=$($lastDiag.service_status.service_alloc_mb)MB"
            } finally {
                Remove-Item $diagPath -Force -ErrorAction SilentlyContinue
            }
        }
    }

    if ($backedUp -and (Test-Path $PrevExe)) {
        Remove-Item -Path $PrevExe -Force -ErrorAction SilentlyContinue
    }

    Write-Host "=== REBUILD OK ==="
    Get-ChildItem -Path $BinDir | Select-Object Name, Length, LastWriteTime
} catch {
    if ($backedUp -and (Test-Path $PrevExe)) {
        if ($launchedTrayProc -and -not $launchedTrayProc.HasExited) {
            Stop-Process -Id $launchedTrayProc.Id -Force -ErrorAction SilentlyContinue
            $launchedTrayProc = $null
        }
        if ($startedSvc -and -not $SkipService) {
            $svc = Get-Service -Name FiberSaver -ErrorAction SilentlyContinue
            if ($svc -and $svc.Status -ne "Stopped") {
                Stop-Service -Name FiberSaver -Force -ErrorAction SilentlyContinue
                try { $svc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(15)) } catch {}
            }
            $startedSvc = $false
        }
        Start-Sleep -Milliseconds 500
        $restored = $false
        for ($i = 0; $i -lt 10; $i++) {
            try {
                Move-Item -Path $PrevExe -Destination $TargetExe -Force -ErrorAction Stop
                $restored = $true
                break
            } catch {
                Start-Sleep -Milliseconds 500
            }
        }
        if ($restored) {
            Write-Warning "Rebuild failed; rolled back $TargetExe from $PrevExe."
        } else {
            Write-Warning "Rebuild failed; could not restore $PrevExe over $TargetExe (backup preserved at $PrevExe)."
        }
    }
    $canRestart = (-not $swapped) -or $restored
    if ($canRestart -and $stoppedSvc -and -not $SkipService -and (Test-Path $TargetExe)) {
        Write-Warning "Attempting to restart FiberSaver service..."
        Start-Service -Name FiberSaver -ErrorAction SilentlyContinue
    }
    if ($canRestart -and $hadTray -and -not $NoTray -and (Test-Path $TargetExe)) {
        Start-Process -FilePath $TargetExe -WorkingDirectory $RepoRoot -ErrorAction SilentlyContinue
    }
    throw
} finally {
    if (Test-Path $StageExe) { Remove-Item -Path $StageExe -Force -ErrorAction SilentlyContinue }
    if ($origCgoSet) { $env:CGO_ENABLED = $origCgo } else { Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue }
    if ($origGoCacheSet) { $env:GOCACHE = $origGoCache } else { Remove-Item Env:GOCACHE -ErrorAction SilentlyContinue }
    Pop-Location
}
