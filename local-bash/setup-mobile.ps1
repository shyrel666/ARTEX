<#
.SYNOPSIS
    Idempotently installs the pinned Windows mobile static-analysis toolchain
    (jadx, jadx-headless-mcp, and optional portable Temurin JRE 21) into
    <repo>\data\tools\mobile\.

.DESCRIPTION
    Reads tools/mobile/manifest.json, checks whether the host already provides
    Java 17+ via JAVA_HOME or PATH (installing portable JRE 21 only when missing
    or when -ForcePortableJRE is specified), downloads or loads offline archives,
    enforces strict SHA-256 verification with zero leftover files on failure, and
    performs atomic staging swaps.

.PARAMETER Proxy
    Optional HTTP/HTTPS/SOCKS5 proxy URL (e.g. http://127.0.0.1:7890).
    When omitted, standard proxy environment variables (HTTPS_PROXY, HTTP_PROXY,
    ALL_PROXY and lowercase equivalents) are honored automatically.

.PARAMETER OfflineDir
    Optional directory containing pre-downloaded release archives matching the
    exact filenames in tools/mobile/manifest.json. Never accesses the network
    when specified.

.PARAMETER ForcePortableJRE
    Always install the pinned portable Temurin JRE 21 into data/tools/mobile/jre,
    even if the host already has Java 17+.

.PARAMETER Force
    Re-verify and re-install all selected tools even if already installed.

.PARAMETER ManifestPath
    Optional override for the manifest JSON path (defaults to tools/mobile/manifest.json).

.PARAMETER TargetDir
    Optional override for the installation root (defaults to <repo>/data/tools/mobile).
#>
[CmdletBinding()]
param(
    [string]$Proxy = '',
    [string]$OfflineDir = '',
    [switch]$ForcePortableJRE,
    [switch]$Force,
    [string]$ManifestPath = '',
    [string]$TargetDir = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$runningOnWindows = ($env:OS -eq 'Windows_NT') -or ((Get-Variable -Name IsWindows -ErrorAction SilentlyContinue) -and $IsWindows)
if (-not $runningOnWindows) {
    throw 'local-bash/setup-mobile.ps1 is intended for Windows hosts.'
}

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$projectRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($ManifestPath)) {
    $ManifestPath = Join-Path $projectRoot 'tools\mobile\manifest.json'
}
if ([string]::IsNullOrWhiteSpace($TargetDir)) {
    $TargetDir = Join-Path $projectRoot 'data\tools\mobile'
}

if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) {
    throw "Manifest not found: $ManifestPath"
}

$manifest = Get-Content -Raw -Encoding UTF8 -LiteralPath $ManifestPath | ConvertFrom-Json
if (-not $manifest -or -not $manifest.tools) {
    throw "Invalid manifest format: $ManifestPath"
}

$minJavaMajor = 17
if ($manifest.PSObject.Properties['min_java_major'] -and [int]$manifest.min_java_major -gt 0) {
    $minJavaMajor = [int]$manifest.min_java_major
}

$defaultPort = 18650
if ($manifest.PSObject.Properties['default_mcp_port'] -and [int]$manifest.default_mcp_port -gt 0) {
    $defaultPort = [int]$manifest.default_mcp_port
}

$utf8NoBom = [System.Text.UTF8Encoding]::new($false)

function Resolve-EffectiveProxy {
    param([string]$ExplicitProxy)
    if (-not [string]::IsNullOrWhiteSpace($ExplicitProxy)) {
        return $ExplicitProxy.Trim()
    }
    foreach ($name in @('HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'ALL_PROXY', 'all_proxy')) {
        $val = [System.Environment]::GetEnvironmentVariable($name)
        if (-not [string]::IsNullOrWhiteSpace($val)) {
            return $val.Trim()
        }
    }
    return ''
}

function Get-JavaInfo {
    param([string]$JavaExe)
    if ([string]::IsNullOrWhiteSpace($JavaExe) -or -not (Test-Path -LiteralPath $JavaExe -PathType Leaf)) {
        return $null
    }
    try {
        $psi = [System.Diagnostics.ProcessStartInfo]::new()
        $psi.FileName = $JavaExe
        $psi.Arguments = '-version'
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true

        $proc = [System.Diagnostics.Process]::new()
        $proc.StartInfo = $psi
        if (-not $proc.Start()) {
            return $null
        }
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        if (-not $proc.WaitForExit(10000)) {
            try { $proc.Kill() } catch {}
            return $null
        }
        $combined = ($stderrTask.GetAwaiter().GetResult() + "`n" + $stdoutTask.GetAwaiter().GetResult()).Trim()
        if ($proc.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($combined)) {
            return $null
        }

        $major = 0
        $rawVer = ''
        if ($combined -match 'version\s+"(\d+)(?:\.(\d+))?([^"]*)"') {
            $first = [int]$Matches[1]
            $second = if ($Matches[2]) { [int]$Matches[2] } else { 0 }
            $major = if ($first -eq 1) { $second } else { $first }
            $rawVer = "$($Matches[1])$(if ($Matches[2]) { '.' + $Matches[2] })$($Matches[3])"
        } elseif ($combined -match '(?i)(?:openjdk|java)\s+(\d+)(?:\.(\d+))?') {
            $first = [int]$Matches[1]
            $second = if ($Matches[2]) { [int]$Matches[2] } else { 0 }
            $major = if ($first -eq 1) { $second } else { $first }
            $rawVer = "$($Matches[1])$(if ($Matches[2]) { '.' + $Matches[2] })"
        } else {
            return $null
        }

        return [PSCustomObject]@{
            Path    = $JavaExe
            Major   = $major
            Version = $rawVer
        }
    } catch {
        return $null
    } finally {
        if ($proc) { $proc.Dispose() }
    }
}

function Find-HostJava {
    param([int]$MinMajor)

    # 1. JAVA_HOME
    $javaHome = [System.Environment]::GetEnvironmentVariable('JAVA_HOME')
    if (-not [string]::IsNullOrWhiteSpace($javaHome)) {
        $candidate = Join-Path $javaHome.Trim() 'bin\java.exe'
        $info = Get-JavaInfo -JavaExe $candidate
        if ($info -and $info.Major -ge $MinMajor) {
            return [PSCustomObject]@{
                Source  = 'JAVA_HOME'
                Path    = $info.Path
                Major   = $info.Major
                Version = $info.Version
            }
        }
    }

    # 2. PATH (inspect all matching java.exe entries in PATH order)
    $cmds = @(Get-Command -Name 'java.exe', 'java' -CommandType Application -All -ErrorAction SilentlyContinue)
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($cmd in $cmds) {
        $src = $cmd.Source
        if ([string]::IsNullOrWhiteSpace($src) -or -not $seen.Add($src)) {
            continue
        }
        $info = Get-JavaInfo -JavaExe $src
        if ($info -and $info.Major -ge $MinMajor) {
            return [PSCustomObject]@{
                Source  = 'PATH'
                Path    = $info.Path
                Major   = $info.Major
                Version = $info.Version
            }
        }
    }

    return $null
}

function Test-ToolAlreadyInstalled {
    param(
        [psobject]$Tool,
        [string]$InstallDir
    )
    $markerPath = Join-Path $InstallDir '.installed.json'
    if (-not (Test-Path -LiteralPath $markerPath -PathType Leaf)) {
        return $false
    }
    $verifyPath = Join-Path $InstallDir ($Tool.verify_relpath -replace '/', '\')
    if (-not (Test-Path -LiteralPath $verifyPath -PathType Leaf)) {
        return $false
    }
    try {
        $marker = Get-Content -Raw -Encoding UTF8 -LiteralPath $markerPath | ConvertFrom-Json
    } catch {
        return $false
    }
    if ($null -eq $marker -or -not ($marker -is [pscustomobject])) { return $false }

    $shaProp = $marker.PSObject.Properties['sha256']
    $verProp = $marker.PSObject.Properties['version']
    if ($null -eq $shaProp -or $null -eq $verProp) { return $false }
    if (-not ($shaProp.Value -is [string]) -or -not ($verProp.Value -is [string])) { return $false }

    $expectedSha = ([string]$Tool.sha256).Trim().ToLowerInvariant()
    $markerSha = $shaProp.Value.Trim().ToLowerInvariant()
    $markerVer = $verProp.Value
    if ([string]::IsNullOrWhiteSpace($markerSha) -or [string]::IsNullOrWhiteSpace($markerVer)) { return $false }
    if ($markerVer -ne [string]$Tool.version) { return $false }
    if ($markerSha -ne $expectedSha) { return $false }

    # For direct JAR artifacts, re-verify the on-disk JAR checksum directly.
    if ([string]$Tool.format -eq 'jar') {
        try {
            $actualSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $verifyPath).Hash.ToLowerInvariant()
        } catch {
            return $false
        }
        if ($actualSha -ne $expectedSha) {
            return $false
        }
    }
    return $true
}

function Assert-FileSha256 {
    param(
        [string]$FilePath,
        [string]$ExpectedSha256,
        [string]$Label
    )
    $expected = $ExpectedSha256.Trim().ToLowerInvariant()
    if ($expected -notmatch '^[0-9a-f]{64}$') {
        throw "Invalid expected SHA-256 in manifest for ${Label}: $ExpectedSha256"
    }
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $FilePath).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "SHA-256 verification failed for ${Label}: expected=$expected actual=$actual"
    }
}

function Invoke-ArtifactDownload {
    param(
        [string]$Url,
        [string]$DestinationPath,
        [string]$EffectiveProxy
    )
    $curlCmd = Get-Command -Name 'curl.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($curlCmd) {
        $args = @(
            '-f', '-s', '-S', '-L',
            '--retry', '3',
            '--retry-delay', '2',
            '--connect-timeout', '30',
            '-o', $DestinationPath
        )
        if (-not [string]::IsNullOrWhiteSpace($EffectiveProxy)) {
            $args += @('-x', $EffectiveProxy)
        }
        $args += $Url
        & $curlCmd.Source @args
        if ($LASTEXITCODE -ne 0) {
            throw "curl.exe failed (exit $LASTEXITCODE) while downloading $Url"
        }
        return
    }

    $prevProgress = $ProgressPreference
    $ProgressPreference = 'SilentlyContinue'
    try {
        [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
        $iwrParams = @{
            Uri             = $Url
            OutFile         = $DestinationPath
            UseBasicParsing = $true
        }
        if (-not [string]::IsNullOrWhiteSpace($EffectiveProxy)) {
            $iwrParams['Proxy'] = $EffectiveProxy
        }
        Invoke-WebRequest @iwrParams | Out-Null
    } finally {
        $ProgressPreference = $prevProgress
    }
}

function Expand-ZipSafely {
    param(
        [string]$ZipPath,
        [string]$DestinationDir
    )
    New-Item -ItemType Directory -Force -Path $DestinationDir | Out-Null
    $destFull = [System.IO.Path]::GetFullPath($DestinationDir)
    if (-not $destFull.EndsWith([System.IO.Path]::DirectorySeparatorChar)) {
        $destFull += [System.IO.Path]::DirectorySeparatorChar
    }

    $zip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        foreach ($entry in $zip.Entries) {
            $entryName = $entry.FullName
            if ([string]::IsNullOrEmpty($entryName)) { continue }

            $normalized = $entryName -replace '\\', '/'
            if ($normalized.StartsWith('/') -or $normalized -match '^[A-Za-z]:') {
                throw "Unsafe absolute ZIP entry rejected: $entryName"
            }
            $segments = $normalized.TrimEnd('/').Split('/')
            foreach ($seg in $segments) {
                if ($seg -eq '..') {
                    throw "Unsafe path traversal ZIP entry rejected: $entryName"
                }
            }

            $relWin = ($normalized -replace '/', '\')
            $targetPath = [System.IO.Path]::GetFullPath((Join-Path $destFull $relWin))
            if (-not $targetPath.StartsWith($destFull, [System.StringComparison]::OrdinalIgnoreCase)) {
                throw "ZIP entry escapes target directory: $entryName"
            }

            if ($normalized.EndsWith('/')) {
                New-Item -ItemType Directory -Force -Path $targetPath | Out-Null
            } else {
                $parentDir = Split-Path -Parent $targetPath
                if ($parentDir) {
                    New-Item -ItemType Directory -Force -Path $parentDir | Out-Null
                }
                [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $targetPath, $true)
            }
        }
    } finally {
        $zip.Dispose()
    }
}

function Install-ManifestTool {
    param(
        [psobject]$Tool,
        [string]$RootDir,
        [string]$OfflineSourceDir,
        [string]$EffectiveProxy,
        [switch]$ForceReinstall
    )

    $installDir = Join-Path $RootDir $Tool.install_subdir
    if (-not $ForceReinstall -and (Test-ToolAlreadyInstalled -Tool $Tool -InstallDir $installDir)) {
        Write-Host "[skip] $($Tool.name) v$($Tool.version) already installed and verified ($installDir)"
        return
    }

    $rootExisted = Test-Path -LiteralPath $RootDir
    New-Item -ItemType Directory -Force -Path $RootDir | Out-Null

    $stageId = [System.Guid]::NewGuid().ToString('N')
    $stageRoot = Join-Path $RootDir (".staging-$stageId")
    $stageDownloadDir = Join-Path $stageRoot 'download'
    $stageExtractDir = Join-Path $stageRoot 'extract'
    $stagePayloadDir = Join-Path $stageRoot 'payload'
    $backupDir = Join-Path $RootDir (".backup-$($Tool.install_subdir)-$stageId")
    $movedOld = $false
    $committed = $false
    $restoredOld = $false

    try {
        New-Item -ItemType Directory -Force -Path $stageDownloadDir, $stagePayloadDir | Out-Null

        $artifactPath = Join-Path $stageDownloadDir $Tool.filename
        if (-not [string]::IsNullOrWhiteSpace($OfflineSourceDir)) {
            $offlineCandidate = Join-Path $OfflineSourceDir $Tool.filename
            if (-not (Test-Path -LiteralPath $offlineCandidate -PathType Leaf)) {
                throw "Offline archive missing for $($Tool.name): expected '$offlineCandidate' (sha256=$($Tool.sha256))"
            }
            Write-Host "[offline] $($Tool.name) v$($Tool.version) <- $offlineCandidate (staging copy)"
            Copy-Item -LiteralPath $offlineCandidate -Destination $artifactPath -Force
        } else {
            if ([string]::IsNullOrWhiteSpace($EffectiveProxy)) {
                Write-Host "[download] $($Tool.name) v$($Tool.version) <- $($Tool.url)"
            } else {
                Write-Host "[download] $($Tool.name) v$($Tool.version) <- $($Tool.url) (via proxy)"
            }
            Invoke-ArtifactDownload -Url $Tool.url -DestinationPath $artifactPath -EffectiveProxy $EffectiveProxy
        }

        Write-Host "[verify] SHA-256 $($Tool.filename)..."
        Assert-FileSha256 -FilePath $artifactPath -ExpectedSha256 $Tool.sha256 -Label $Tool.filename

        $verifyRelWin = [string]$Tool.verify_relpath -replace '/', '\'
        switch ([string]$Tool.format) {
            'jar' {
                $destJar = Join-Path $stagePayloadDir $Tool.filename
                Copy-Item -LiteralPath $artifactPath -Destination $destJar -Force
            }
            'zip' {
                Expand-ZipSafely -ZipPath $artifactPath -DestinationDir $stageExtractDir
                $sourceRoot = $stageExtractDir
                $topEntries = @(Get-ChildItem -Force -LiteralPath $stageExtractDir)
                $stripTop = ($Tool.PSObject.Properties['strip_top_dir'] -and [bool]$Tool.strip_top_dir)
                if ($topEntries.Count -eq 1 -and $topEntries[0].PSIsContainer) {
                    $nestedVerify = Join-Path $topEntries[0].FullName $verifyRelWin
                    if ($stripTop -or (-not (Test-Path -LiteralPath (Join-Path $stageExtractDir $verifyRelWin)) -and (Test-Path -LiteralPath $nestedVerify))) {
                        $sourceRoot = $topEntries[0].FullName
                    }
                }
                Get-ChildItem -Force -LiteralPath $sourceRoot | ForEach-Object {
                    Move-Item -LiteralPath $_.FullName -Destination (Join-Path $stagePayloadDir $_.Name)
                }
            }
            default {
                throw "Unsupported tool format in manifest: $($Tool.format)"
            }
        }

        $stagedVerify = Join-Path $stagePayloadDir $verifyRelWin
        if (-not (Test-Path -LiteralPath $stagedVerify -PathType Leaf)) {
            throw "Extracted payload for $($Tool.name) is missing expected file '$($Tool.verify_relpath)'"
        }

        $marker = [ordered]@{
            name         = $Tool.name
            version      = $Tool.version
            filename     = $Tool.filename
            sha256       = ([string]$Tool.sha256).Trim().ToLowerInvariant()
            installed_at = [System.DateTimeOffset]::UtcNow.ToString('o')
        }
        $markerJson = $marker | ConvertTo-Json -Depth 4
        [System.IO.File]::WriteAllText((Join-Path $stagePayloadDir '.installed.json'), $markerJson + "`n", $utf8NoBom)

        if (Test-Path -LiteralPath $installDir) {
            Move-Item -LiteralPath $installDir -Destination $backupDir
            $movedOld = $true
        }
        Move-Item -LiteralPath $stagePayloadDir -Destination $installDir
        $committed = $true
        Write-Host "[ok] $($Tool.name) v$($Tool.version) installed -> $installDir"
    } catch {
        if ($movedOld -and -not $committed -and (Test-Path -LiteralPath $backupDir) -and -not (Test-Path -LiteralPath $installDir)) {
            try {
                Move-Item -LiteralPath $backupDir -Destination $installDir
                $restoredOld = $true
            } catch {
                Write-Warning "[rollback] Failed to restore previous $($Tool.name) installation; backup preserved at: $backupDir ($($_.Exception.Message))"
            }
        }
        throw
    } finally {
        if (Test-Path -LiteralPath $stageRoot) {
            Remove-Item -LiteralPath $stageRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
        # Only remove the previous installation backup once the new install was
        # committed or rollback fully succeeded.
        $canCleanBackup = (-not $movedOld) -or $committed -or $restoredOld
        if ($canCleanBackup -and (Test-Path -LiteralPath $backupDir)) {
            Remove-Item -LiteralPath $backupDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        if (-not $rootExisted -and (Test-Path -LiteralPath $RootDir)) {
            $remaining = @(Get-ChildItem -Force -LiteralPath $RootDir -ErrorAction SilentlyContinue)
            if ($remaining.Count -eq 0) {
                Remove-Item -LiteralPath $RootDir -Force -ErrorAction SilentlyContinue
            }
        }
    }
}

if (-not [string]::IsNullOrWhiteSpace($OfflineDir)) {
    if (-not (Test-Path -LiteralPath $OfflineDir -PathType Container)) {
        throw "OfflineDir does not exist or is not a directory: $OfflineDir"
    }
    $OfflineDir = (Resolve-Path -LiteralPath $OfflineDir).Path
}

$effectiveProxy = Resolve-EffectiveProxy -ExplicitProxy $Proxy

Write-Host "ARTEX Mobile Toolchain Setup"
Write-Host "  Manifest : $ManifestPath"
Write-Host "  Target   : $TargetDir"
if (-not [string]::IsNullOrWhiteSpace($OfflineDir)) {
    Write-Host "  Mode     : Offline ($OfflineDir)"
} elseif (-not [string]::IsNullOrWhiteSpace($effectiveProxy)) {
    Write-Host "  Proxy    : configured"
}

# 1. Decide whether portable JRE 21 is required.
$hostJava = Find-HostJava -MinMajor $minJavaMajor
$needPortableJRE = $false
if ($ForcePortableJRE) {
    $needPortableJRE = $true
    Write-Host "[java] -ForcePortableJRE set -> will install portable Temurin JRE 21"
} elseif ($hostJava) {
    Write-Host "[java] Host Java $($hostJava.Version) (major=$($hostJava.Major) >= $minJavaMajor) detected via $($hostJava.Source): $($hostJava.Path)"
    Write-Host "[java] Skipping portable JRE download (pass -ForcePortableJRE to install anyway)"
} else {
    $needPortableJRE = $true
    Write-Host "[java] No host Java $minJavaMajor+ detected in JAVA_HOME or PATH -> will install portable Temurin JRE 21"
}

# 2. Install required tools + optional portable JRE.
if ($needPortableJRE) {
    Install-ManifestTool `
        -Tool $manifest.tools.jre_windows_x64 `
        -RootDir $TargetDir `
        -OfflineSourceDir $OfflineDir `
        -EffectiveProxy $effectiveProxy `
        -ForceReinstall:$Force
}

Install-ManifestTool `
    -Tool $manifest.tools.jadx `
    -RootDir $TargetDir `
    -OfflineSourceDir $OfflineDir `
    -EffectiveProxy $effectiveProxy `
    -ForceReinstall:$Force

Install-ManifestTool `
    -Tool $manifest.tools.jadx_headless_mcp `
    -RootDir $TargetDir `
    -OfflineSourceDir $OfflineDir `
    -EffectiveProxy $effectiveProxy `
    -ForceReinstall:$Force

$portableJavaPath = Join-Path $TargetDir 'jre\bin\java.exe'
$activeJavaSummary = if (Test-Path -LiteralPath $portableJavaPath -PathType Leaf) {
    "portable JRE ($portableJavaPath)"
} elseif ($hostJava) {
    "host $($hostJava.Source) ($($hostJava.Path))"
} else {
    'not found'
}

Write-Host ''
Write-Host 'Mobile toolchain setup complete:'
Write-Host "  jadx              : $(Join-Path $TargetDir 'jadx\bin\jadx.bat')"
Write-Host "  jadx-headless-mcp : $(Join-Path $TargetDir (Join-Path 'jadx-headless-mcp' $manifest.tools.jadx_headless_mcp.filename))"
Write-Host "  java              : $activeJavaSummary"
Write-Host "  default endpoint  : http://127.0.0.1:$defaultPort/mcp (override via ARTEX_JADX_MCP_PORT)"
Write-Host 'Start .\artex-bash.exe directly; it will prepend local tool paths, manage jadx-headless-mcp, and auto-seed the jadx MCP once.'
