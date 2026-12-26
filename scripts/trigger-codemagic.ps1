param(
    [string]$Branch = "main",
    [string]$WorkflowId = "apple-preview-build"
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$Webhook = $env:CODEMAGIC_WEBHOOK_URL

if (-not $Webhook) {
    $envFile = Join-Path $RepoRoot ".env.local"
    if (Test-Path $envFile) {
        foreach ($line in Get-Content $envFile -Encoding UTF8) {
            if ($line -match '^\s*CODEMAGIC_WEBHOOK_URL\s*=\s*(.+?)\s*$') {
                $Webhook = $Matches[1].Trim('"', "'")
                break
            }
        }
    }
}

if (-not $Webhook) {
    throw "CODEMAGIC_WEBHOOK_URL is not set in environment or .env.local."
}

$uri = [Uri]$Webhook
if ($uri.Scheme -ne "https" -or $uri.Host -ne "api.codemagic.io") {
    throw "Refusing to send webhook request to unexpected host: $($uri.Host)"
}

# Codemagic /hooks/<appId> expects a GitHub push webhook payload (not the /builds REST body).
$head = (git -C $RepoRoot rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or -not $head) { throw "git rev-parse HEAD failed" }
$revLine = (git -C $RepoRoot rev-list --parents -n 1 HEAD).Trim()
$revParts = @($revLine -split '\s+' | Where-Object { $_ -ne "" })
if ($revParts.Count -lt 2) {
    $prev = "0000000000000000000000000000000000000000"
    $changed = @("apple/Sources/FiberSaverApp/DashboardView.swift")
} else {
    $prev = $revParts[1]
    $changed = @(git -C $RepoRoot diff --name-only "$prev..$head" | Where-Object { $_.Trim() -ne "" })
    if ($changed.Count -eq 0) {
        $changed = @("apple/Sources/FiberSaverApp/DashboardView.swift")
    }
}
$msg  = (git -C $RepoRoot log -1 --pretty=%s).Trim()

$payload = @{
    ref        = "refs/heads/$Branch"
    before     = $prev
    after      = $head
    repository = @{
        name           = "FiberSaver"
        full_name      = "egyptdevTM/FiberSaver"
        default_branch = "main"
        html_url       = "https://github.com/egyptdevTM/FiberSaver"
        clone_url      = "https://github.com/egyptdevTM/FiberSaver.git"
        ssh_url        = "git@github.com:egyptdevTM/FiberSaver.git"
        private        = $false
        owner          = @{ name = "egyptdevTM"; login = "egyptdevTM" }
    }
    pusher      = @{ name = "egyptdevTM" }
    head_commit = @{ id = $head; message = $msg; added = @(); removed = @(); modified = $changed }
    commits     = @(@{ id = $head; message = $msg; added = @(); removed = @(); modified = $changed })
} | ConvertTo-Json -Depth 6 -Compress

$headers = @{
    "X-GitHub-Event"    = "push"
    "X-GitHub-Delivery" = [Guid]::NewGuid().ToString()
    "User-Agent"        = "GitHub-Hookshot/fibersaver"
}

Write-Host "Sending GitHub push webhook for '$Branch' ($($head.Substring(0, 7))) to Codemagic ($WorkflowId)..."
$bodyBytes = [System.Text.Encoding]::UTF8.GetBytes($payload)
$resp = Invoke-RestMethod -Method Post -Uri $Webhook -Headers $headers -ContentType "application/json; charset=utf-8" -Body $bodyBytes
if ($resp -and $resp.webhookEventId) {
    Write-Host "Webhook accepted: webhookEventId=$($resp.webhookEventId)"
} elseif ($resp -and $resp.buildId) {
    Write-Host "Triggered buildId: $($resp.buildId)"
} else {
    Write-Host "Webhook request accepted."
}
