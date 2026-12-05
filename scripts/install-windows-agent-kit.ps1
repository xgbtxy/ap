<#
.SYNOPSIS
    One-command Windows Agent Kit installer and environment health checker for xgbtxy/ap.
.DESCRIPTION
    Checks Windows developer prerequisites (LongPaths, UTF-8, NO_PROXY, rust-lld),
    installs ap.exe and ap-winjob.exe from GitHub Releases (xgbtxy/ap) or a local
    workspace build, and initializes ~/.config/agent-os/policy.json from
    examples/policy.example.json without overwriting an existing policy file.
.EXAMPLE
    pwsh -NoProfile -File ./scripts/install-windows-agent-kit.ps1 -DryRun -Json
.EXAMPLE
    pwsh -NoProfile -File ./scripts/install-windows-agent-kit.ps1 -InstallDir "$env:USERPROFILE\.local\bin"
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [string]$InstallDir = '',
    [string]$PolicyPath = '',
    [string]$ReleaseRepo = 'xgbtxy/ap',
    [string]$ReleaseTag = 'latest',
    [switch]$BuildFromSource,
    [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptVersion = '1.0.0'
$RepoRoot = Split-Path -Parent $PSScriptRoot

function Resolve-UserHome {
    if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        return $env:USERPROFILE
    }
    if (-not [string]::IsNullOrWhiteSpace($env:HOME)) {
        return $env:HOME
    }
    return [Environment]::GetFolderPath('UserProfile')
}

function Test-LongPathsEnabled {
    $regPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem'
    $enabled = $false
    $rawValue = $null
    try {
        if (Test-Path -LiteralPath $regPath) {
            $props = Get-ItemProperty -LiteralPath $regPath -Name 'LongPathsEnabled' -ErrorAction SilentlyContinue
            if ($null -ne $props -and $null -ne $props.LongPathsEnabled) {
                $rawValue = [int]$props.LongPathsEnabled
                $enabled = ($rawValue -eq 1)
            }
        }
    }
    catch {
        $rawValue = $null
    }

    return [ordered]@{
        name           = 'LongPaths'
        status         = if ($enabled) { 'pass' } else { 'warn' }
        enabled        = $enabled
        registry_value = $rawValue
        recommendation = if ($enabled) { '' } else { 'Set HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem\LongPathsEnabled = 1 (admin)' }
    }
}

function Test-Utf8Environment {
    $consoleCp = 0
    try {
        $consoleCp = [Console]::OutputEncoding.CodePage
    }
    catch {
        $consoleCp = 0
    }
    $pyUtf8 = ($env:PYTHONUTF8 -eq '1')
    $systemAcp = $null
    try {
        $nlsPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Nls\CodePage'
        if (Test-Path -LiteralPath $nlsPath) {
            $props = Get-ItemProperty -LiteralPath $nlsPath -Name 'ACP' -ErrorAction SilentlyContinue
            if ($null -ne $props -and $null -ne $props.ACP) {
                $systemAcp = [string]$props.ACP
            }
        }
    }
    catch {
        $systemAcp = $null
    }

    $utf8Ready = ($consoleCp -eq 65001) -or $pyUtf8 -or ($systemAcp -eq '65001')
    return [ordered]@{
        name             = 'UTF-8'
        status           = if ($utf8Ready) { 'pass' } else { 'warn' }
        console_codepage = $consoleCp
        python_utf8      = $pyUtf8
        system_acp       = $systemAcp
        recommendation   = if ($utf8Ready) { '' } else { 'Enable Windows Beta UTF-8 or set PYTHONUTF8=1 and [Console]::OutputEncoding=[Text.UTF8Encoding]::new()' }
    }
}

function Test-NoProxyLoopback {
    $raw = if (-not [string]::IsNullOrWhiteSpace($env:NO_PROXY)) {
        $env:NO_PROXY
    }
    elseif (-not [string]::IsNullOrWhiteSpace($env:no_proxy)) {
        $env:no_proxy
    }
    else {
        ''
    }

    $tokens = @($raw -split ',' | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ -ne '' })
    $hasLocalhost = $tokens -contains 'localhost'
    $hasLoopback = ($tokens -contains '127.0.0.1') -or ($tokens -contains '127.0.0.0/8')
    $ready = $hasLocalhost -and $hasLoopback

    return [ordered]@{
        name           = 'NO_PROXY'
        status         = if ($ready) { 'pass' } else { 'warn' }
        value          = $raw
        has_localhost  = $hasLocalhost
        has_loopback   = $hasLoopback
        recommendation = if ($ready) { '' } else { 'Set NO_PROXY=localhost,127.0.0.1,::1 to keep local MCP/CDP traffic direct' }
    }
}

function Test-RustLldAvailable {
    $rustLld = Get-Command -Name 'rust-lld' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    $cargo = Get-Command -Name 'cargo' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    $rustc = Get-Command -Name 'rustc' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1

    $hasLld = ($null -ne $rustLld)
    if (-not $hasLld -and $null -ne $rustc) {
        try {
            $sysroot = (& $rustc.Source --print sysroot 2>$null)
            if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($sysroot)) {
                $candidate = Join-Path $sysroot.Trim() 'lib\rustlib\x86_64-pc-windows-msvc\bin\rust-lld.exe'
                if (Test-Path -LiteralPath $candidate) {
                    $hasLld = $true
                    $rustLld = [pscustomobject]@{ Source = $candidate }
                }
            }
        }
        catch {
            $hasLld = $false
        }
    }

    return [ordered]@{
        name           = 'rust-lld'
        status         = if ($hasLld) { 'pass' } else { 'warn' }
        available      = $hasLld
        path           = if ($hasLld) { $rustLld.Source } else { '' }
        cargo_present  = ($null -ne $cargo)
        rustc_present  = ($null -ne $rustc)
        recommendation = if ($hasLld) { '' } else { 'Install Rust MSVC toolchain (rustup default stable-x86_64-pc-windows-msvc) for fast linking' }
    }
}

function Find-PolicyExample {
    $candidates = @(
        (Join-Path $RepoRoot 'examples\policy.example.json'),
        (Join-Path $RepoRoot 'policy.example.json')
    )
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c) {
            return $c
        }
    }
    return ''
}

function Test-DirOnPath {
    param([string]$TargetDir)
    $normTarget = [System.IO.Path]::GetFullPath($TargetDir).TrimEnd('\').ToLowerInvariant()
    $entries = @($env:PATH -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    foreach ($entry in $entries) {
        try {
            $normEntry = [System.IO.Path]::GetFullPath($entry.Trim()).TrimEnd('\').ToLowerInvariant()
            if ($normEntry -eq $normTarget) {
                return $true
            }
        }
        catch {
            continue
        }
    }
    return $false
}

function Install-FromLocalBuild {
    param(
        [string]$TargetInstallDir,
        [string]$TempBuildRoot
    )
    $installed = [System.Collections.Generic.List[string]]::new()
    $cargo = Get-Command -Name 'cargo' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $cargo) {
        throw 'cargo not found on PATH for -BuildFromSource'
    }

    $winjobManifest = Join-Path $RepoRoot 'crates\ap-winjob\Cargo.toml'
    if (-not (Test-Path -LiteralPath $winjobManifest)) {
        $winjobManifest = Join-Path $RepoRoot 'ap-winjob\Cargo.toml'
    }
    $rootManifest = Join-Path $RepoRoot 'Cargo.toml'

    $env:CARGO_TARGET_DIR = $TempBuildRoot
    if (Test-Path -LiteralPath $rootManifest) {
        & $cargo.Source build --release --manifest-path $rootManifest --bin ap
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build failed for $rootManifest"
        }
        $apExe = Join-Path $TempBuildRoot 'release\ap.exe'
        if (Test-Path -LiteralPath $apExe) {
            Copy-Item -LiteralPath $apExe -Destination (Join-Path $TargetInstallDir 'ap.exe') -Force
            $installed.Add('ap.exe')
        }
    }

    if (Test-Path -LiteralPath $winjobManifest) {
        & $cargo.Source build --release --manifest-path $winjobManifest
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build failed for $winjobManifest"
        }
        $winjobExe = Join-Path $TempBuildRoot 'release\ap-winjob.exe'
        if (Test-Path -LiteralPath $winjobExe) {
            Copy-Item -LiteralPath $winjobExe -Destination (Join-Path $TargetInstallDir 'ap-winjob.exe') -Force
            $installed.Add('ap-winjob.exe')
        }
    }
    return @($installed)
}

function Install-FromGitHubRelease {
    param(
        [string]$Repo,
        [string]$Tag,
        [string]$TargetInstallDir
    )
    $apiUrl = if ($Tag -eq 'latest') {
        "https://api.github.com/repos/$Repo/releases/latest"
    }
    else {
        "https://api.github.com/repos/$Repo/releases/tags/$Tag"
    }

    $headers = @{ 'User-Agent' = 'xgbtxy-ap-windows-installer' }
    $release = Invoke-RestMethod -Uri $apiUrl -Headers $headers -Method Get
    $windowsAssets = @($release.assets | Where-Object {
        $_.name -match '(?i)(windows|win64|x86_64-pc-windows)' -and $_.name -match '(?i)\.(zip|exe)$'
    })

    if ($windowsAssets.Count -eq 0) {
        throw "No Windows release assets found in $Repo ($Tag)"
    }

    $installed = [System.Collections.Generic.List[string]]::new()
    $stageTmp = Join-Path ([System.IO.Path]::GetTempPath()) ("ap_install_" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $stageTmp -Force | Out-Null
    try {
        foreach ($asset in $windowsAssets) {
            $dst = Join-Path $stageTmp $asset.name
            Invoke-WebRequest -Uri $asset.browser_download_url -Headers $headers -OutFile $dst
            if ($asset.name -match '(?i)\.zip$') {
                $extractDir = Join-Path $stageTmp ([System.IO.Path]::GetFileNameWithoutExtension($asset.name))
                Expand-Archive -LiteralPath $dst -DestinationPath $extractDir -Force
                foreach ($binName in @('ap.exe', 'ap-winjob.exe')) {
                    $found = Get-ChildItem -Path $extractDir -Filter $binName -Recurse -File | Select-Object -First 1
                    if ($null -ne $found) {
                        Copy-Item -LiteralPath $found.FullName -Destination (Join-Path $TargetInstallDir $binName) -Force
                        if ($installed -notcontains $binName) {
                            $installed.Add($binName)
                        }
                    }
                }
            }
            elseif ($asset.name -match '(?i)(ap|ap-winjob).*\.exe$') {
                $targetName = if ($asset.name -match '(?i)winjob') { 'ap-winjob.exe' } else { 'ap.exe' }
                Copy-Item -LiteralPath $dst -Destination (Join-Path $TargetInstallDir $targetName) -Force
                if ($installed -notcontains $targetName) {
                    $installed.Add($targetName)
                }
            }
        }
    }
    finally {
        Remove-Item -LiteralPath $stageTmp -Recurse -Force -ErrorAction SilentlyContinue
    }

    return @($installed)
}

$UserHome = Resolve-UserHome
$ResolvedInstallDir = if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    Join-Path $UserHome '.local\bin'
}
else {
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($InstallDir)
}

$ResolvedPolicyPath = if ([string]::IsNullOrWhiteSpace($PolicyPath)) {
    Join-Path $UserHome '.config\agent-os\policy.json'
}
else {
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($PolicyPath)
}

$EnvChecks = @(
    (Test-LongPathsEnabled),
    (Test-Utf8Environment),
    (Test-NoProxyLoopback),
    (Test-RustLldAvailable)
)

$Warnings = @($EnvChecks | Where-Object { $_.status -ne 'pass' } | ForEach-Object { "$($_.name): $($_.recommendation)" })
$PolicyExample = Find-PolicyExample
$PolicyExists = Test-Path -LiteralPath $ResolvedPolicyPath
$OnPath = Test-DirOnPath -TargetDir $ResolvedInstallDir

$LocalWinjobPresent = (Test-Path -LiteralPath (Join-Path $RepoRoot 'crates\ap-winjob\Cargo.toml')) -or (Test-Path -LiteralPath (Join-Path $RepoRoot 'ap-winjob\Cargo.toml'))
$LocalRootPresent = Test-Path -LiteralPath (Join-Path $RepoRoot 'Cargo.toml')
$InstallSource = if ($BuildFromSource -or $LocalWinjobPresent -or $LocalRootPresent) {
    'local-source'
}
else {
    "github-release:$ReleaseRepo@$ReleaseTag"
}

$InstalledBinaries = @()
$PolicyAction = if ($PolicyExists) { 'kept-existing' } else { 'would-create' }
$InstallAction = if ($DryRun) { 'dry-run' } else { 'installed' }

if (-not $DryRun) {
    if (-not (Test-Path -LiteralPath $ResolvedInstallDir)) {
        New-Item -ItemType Directory -Path $ResolvedInstallDir -Force | Out-Null
    }

    if ($InstallSource -eq 'local-source' -and ($BuildFromSource -or $LocalRootPresent -or $LocalWinjobPresent)) {
        $tmpTarget = Join-Path ([System.IO.Path]::GetTempPath()) 'xgbtxy_ap_install_target'
        $InstalledBinaries = Install-FromLocalBuild -TargetInstallDir $ResolvedInstallDir -TempBuildRoot $tmpTarget
    }
    else {
        $InstalledBinaries = Install-FromGitHubRelease -Repo $ReleaseRepo -Tag $ReleaseTag -TargetInstallDir $ResolvedInstallDir
    }

    if (-not $PolicyExists) {
        $policyDir = Split-Path -Parent $ResolvedPolicyPath
        if (-not (Test-Path -LiteralPath $policyDir)) {
            New-Item -ItemType Directory -Path $policyDir -Force | Out-Null
        }
        if (-not [string]::IsNullOrWhiteSpace($PolicyExample)) {
            Copy-Item -LiteralPath $PolicyExample -Destination $ResolvedPolicyPath -Force
            $PolicyAction = 'created-from-example'
        }
        else {
            $rawUrl = "https://raw.githubusercontent.com/$ReleaseRepo/main/examples/policy.example.json"
            Invoke-WebRequest -Uri $rawUrl -OutFile $ResolvedPolicyPath
            $PolicyAction = 'downloaded-example'
        }
    }
}

$Summary = [ordered]@{
    ok                 = $true
    script_version     = $ScriptVersion
    dry_run            = [bool]$DryRun
    install_dir        = $ResolvedInstallDir
    install_dir_on_path = $OnPath
    install_source     = $InstallSource
    install_action     = $InstallAction
    planned_binaries   = @('ap.exe', 'ap-winjob.exe')
    installed_binaries = @($InstalledBinaries)
    policy_path        = $ResolvedPolicyPath
    policy_example     = $PolicyExample
    policy_action      = $PolicyAction
    env_checks         = $EnvChecks
    warnings           = $Warnings
}

if ($Json) {
    $Summary | ConvertTo-Json -Depth 6
}
else {
    Write-Output "xgbtxy/ap Windows Agent Kit Installer v$ScriptVersion (dry_run=$($Summary.dry_run))"
    Write-Output "InstallDir : $ResolvedInstallDir (on_path=$OnPath)"
    Write-Output "Source     : $InstallSource ($InstallAction)"
    Write-Output "Policy     : $ResolvedPolicyPath ($PolicyAction)"
    foreach ($chk in $EnvChecks) {
        Write-Output ("  [{0}] {1}" -f $chk.status.ToUpperInvariant(), $chk.name)
    }
}
