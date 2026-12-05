param(
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

$PluginSrc = Split-Path -Parent $MyInvocation.MyCommand.Path
$PluginDest = Join-Path $HOME ".gemini\config\plugins\agent-primitives"

Write-Host "[ap-plugin] Source: $PluginSrc" -ForegroundColor Cyan
Write-Host "[ap-plugin] Target: $PluginDest" -ForegroundColor Cyan

if ($DryRun) {
    Write-Host "[ap-plugin] DryRun: would copy plugin bundle to $PluginDest" -ForegroundColor Yellow
} else {
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $PluginDest) | Out-Null
    if (Test-Path $PluginDest) {
        Remove-Item -Recurse -Force -Path $PluginDest
    }
    Copy-Item -Path $PluginSrc -Destination $PluginDest -Recurse -Force
    Write-Host "[ap-plugin] Installed to $PluginDest" -ForegroundColor Green
}

$AgyCmd = Get-Command agy -ErrorAction SilentlyContinue
if ($AgyCmd) {
    $TargetToValidate = if ($DryRun) { $PluginSrc } else { $PluginDest }
    Write-Host "[ap-plugin] Validating with agy plugin validate --strict ..." -ForegroundColor Cyan
    & $AgyCmd.Source plugin validate $TargetToValidate --strict
    if ($LASTEXITCODE -ne 0) {
        throw "agy plugin validate failed with exit code $LASTEXITCODE"
    }
} else {
    Write-Host "[ap-plugin] 'agy' not found on PATH; skipping strict validation." -ForegroundColor DarkYellow
}
