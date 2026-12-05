param(
    [string]$BashPath = 'D:\Git\bin\bash.exe'
)

$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'This local build is intended for Windows.' }
$BashPath = (Resolve-Path -LiteralPath $BashPath).Path
$projectRoot = Split-Path -Parent $PSScriptRoot
$artifactDir = Join-Path $projectRoot 'data\local-bash'
$localNorma = Join-Path $artifactDir 'norma'
$utf8 = [System.Text.UTF8Encoding]::new($false)
New-Item -ItemType Directory -Force -Path $localNorma | Out-Null

# A separate modfile keeps the shared Go module cache and project go.mod unchanged.
function Replace-Once([string]$Source, [string]$Before, [string]$After) {
    $Before = $Before.Replace("`r`n", "`n")
    $After = $After.Replace("`r`n", "`n")
    if ($Source.Split(@($Before), [StringSplitOptions]::None).Count -ne 2) {
        throw 'The Norma source has changed; review the local Bash patch before rebuilding.'
    }
    return $Source.Replace($Before, $After)
}

Push-Location $projectRoot
$previousBash = $env:ARTEX_BASH
$previousGoToolchain = $env:GOTOOLCHAIN
try {
    $goMod = Get-Content -Raw -LiteralPath 'go.mod'
    if ($goMod -notmatch '(?m)^go\s+(\S+)') { throw 'Could not read the Go version from go.mod.' }
    $env:GOTOOLCHAIN = "go$($Matches[1])"
    $goRoot = & go env GOROOT
    if ($LASTEXITCODE -ne 0) { throw "Could not select $env:GOTOOLCHAIN." }

    $moduleDir = & go list -m -f '{{.Dir}}' github.com/Autumn-27/norma
    if ($LASTEXITCODE -ne 0) { throw 'Could not locate the Norma module.' }
    $moduleDir = ([string]$moduleDir).Trim()
    Get-ChildItem -Force -LiteralPath $moduleDir | Copy-Item -Destination $localNorma -Recurse -Force
    Get-ChildItem -File -Force -Recurse -LiteralPath $localNorma | ForEach-Object { $_.IsReadOnly = $false }
    $taskPath = Join-Path $localNorma 'tool\task.go'
    $bashToolPath = Join-Path $localNorma 'tool\bash.go'
    $taskSource = [IO.File]::ReadAllText($taskPath).Replace("`r`n", "`n")
    $bashSource = [IO.File]::ReadAllText($bashToolPath).Replace("`r`n", "`n")
    $defaultBash = ConvertTo-Json -InputObject $BashPath -Compress
    $oldSelection = 'return "powershell", []string{"-NoProfile", "-NonInteractive", "-Command"}'
    $newSelection = @"
bash := strings.TrimSpace(os.Getenv("ARTEX_BASH"))
        if bash == "" {
            bash = $defaultBash
        }
        return bash, []string{"--noprofile", "--norc", "-c"}
"@
    $taskSource = Replace-Once $taskSource $oldSelection $newSelection
    $oldShellComment = @'
// shellCmd returns the platform shell and the argument flags that precede the
// command string. On Windows it uses PowerShell with -NoProfile -NonInteractive
// (the command is passed to -Command) so a user profile can't inject banners or
// prompts and an interactive prompt can't hang an unattended run. Elsewhere it
// uses `bash -c`.
'@
    $taskSource = Replace-Once $taskSource $oldShellComment @'
// shellCmd returns the shell and flags preceding the command string.
// This local Windows build uses Git Bash without startup profiles. ARTEX_BASH
// can select another Bash executable; the build-time path is the default.
// Other platforms retain the SDK's bash -c behavior.
'@
    $taskSource += @'

// artexLocalShellNotice tells the model which shell this local build actually uses.
func artexLocalShellNotice() string {
    if runtime.GOOS != "windows" {
        return ""
    }
    shell, _ := shellCmd()
    return fmt.Sprintf("\n\nExecution environment: Git Bash on Windows (%s), using Bash syntax. Use POSIX commands, pipes, quoting, and heredocs. Windows drives are available as /c/, /d/, etc. PowerShell cmdlets such as Select-String, ForEach-Object, and Out-String are not Bash commands. Native Windows programs (python.exe, curl.exe, etc.) remain available on PATH.", shell)
}
'@
    $bashSource = Replace-Once $bashSource "`tprompt := " "`tdesc += artexLocalShellNotice()`n`tprompt := "
    $bashSource = Replace-Once $bashSource "`tif !BackgroundTasksDisabled() {" "`tprompt += artexLocalShellNotice()`n`tif !BackgroundTasksDisabled() {"

    [IO.File]::WriteAllText($taskPath, $taskSource, $utf8)
    [IO.File]::WriteAllText($bashToolPath, $bashSource, $utf8)
    & (Join-Path $goRoot 'bin\gofmt.exe') -w $taskPath $bashToolPath
    if ($LASTEXITCODE -ne 0) { throw 'Could not format the local patch.' }

    $modFile = Join-Path $artifactDir 'artex.mod'
    Copy-Item -LiteralPath 'go.mod' -Destination $modFile -Force
    Copy-Item -LiteralPath 'go.sum' -Destination (Join-Path $artifactDir 'artex.sum') -Force
    & go mod edit -modfile $modFile "-replace=github.com/Autumn-27/norma=$localNorma"
    if ($LASTEXITCODE -ne 0) { throw 'Could not prepare the local dependency replacement.' }

    $env:ARTEX_BASH = $BashPath
    Write-Host 'Verifying the real Bash tool and background process runner...'
    & go test -modfile $modFile -count=1 -v ./local-bash
    if ($LASTEXITCODE -ne 0) { throw 'Shell verification failed; the installed program was not changed.' }

    if (-not (Test-Path -LiteralPath 'server\webui\dist\index.html')) {
        throw 'The exported frontend is missing from server/webui/dist.'
    }
    Write-Host 'Building artex-bash.exe with the existing embedded frontend...'
    $stagedExe = Join-Path $artifactDir 'artex-bash.build.exe'
    & go build -modfile $modFile -tags embedui -ldflags '-s -w -X main.version=dev-bash -X github.com/Autumn-27/artex/server.localCommandShell=bash' -o $stagedExe ./cmd/artex
    if ($LASTEXITCODE -ne 0) { throw 'Build failed; the installed program was not changed.' }
    $installedExe = Join-Path $projectRoot 'artex-bash.exe'
    if (Test-Path -LiteralPath $installedExe) {
        $backupPath = Join-Path $artifactDir ('artex-bash.{0}.exe.bak' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
        Copy-Item -LiteralPath $installedExe -Destination $backupPath
    }
    Copy-Item -LiteralPath $stagedExe -Destination $installedExe -Force
    Write-Host "Installed: $installedExe"
    Write-Host "Default Bash: $BashPath"
} finally {
    $env:ARTEX_BASH = $previousBash
    $env:GOTOOLCHAIN = $previousGoToolchain
    Pop-Location
}
