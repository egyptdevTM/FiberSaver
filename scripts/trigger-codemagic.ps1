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

$body = @{
    branch     = $Branch
    workflowId = $WorkflowId
} | ConvertTo-Json -Compress

Write-Host "Triggering Codemagic workflow '$WorkflowId' on branch '$Branch'..."
$resp = Invoke-RestMethod -Method Post -Uri $Webhook -ContentType "application/json" -Body $body
if ($resp -and $resp.buildId) {
    Write-Host "Triggered buildId: $($resp.buildId)"
} else {
    Write-Host "Webhook request accepted."
}
