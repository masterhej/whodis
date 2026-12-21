[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^v?[0-9A-Za-z][0-9A-Za-z.-]*$')][string]$Version,
    [Parameter(Mandatory)][ValidateSet('amd64', 'arm64')][string]$Arch,
    [string]$OutputDir = 'release-assets',
    [string]$Makensis,
    [switch]$TestInstaller,
    [string]$LegacySetupExe
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$Version = $Version.TrimStart('v')
$root = Split-Path $PSScriptRoot
$OutputDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDir)
if (!$Makensis) { $Makensis = & "$PSScriptRoot/install-nsis.ps1" }

function Invoke-Checked([string]$Tool, [string[]]$Arguments) {
    & $Tool @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Tool exited with code $LASTEXITCODE" }
}

# Git for Windows places its Bash alongside the architecture-specific Git tools.
# Resolving from Git also works with non-default installation locations.
$gitExecPath = Invoke-Checked git.exe @('--exec-path')
$gitRoot = Split-Path (Split-Path (Split-Path $gitExecPath))
$gitBash = Join-Path $gitRoot 'bin\bash.exe'
if (!(Test-Path -LiteralPath $gitBash -PathType Leaf)) { throw "Git Bash missing at $gitBash" }

function Write-UninstallManifest($Payload, $Manifest) {
    foreach ($name in 'python.exe', 'python3.exe', 'py.exe') {
        $commands = @(Get-Command $name -CommandType Application -All -ErrorAction SilentlyContinue)
        foreach ($command in $commands) {
            if (!$command -or !$command.Source) { continue }
            $prefix = @()
            if ($name -eq 'py.exe') { $prefix = @('-3') }
            try {
                & $command.Source @prefix -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>$null
                if ($LASTEXITCODE -ne 0) { continue }
            } catch {
                continue
            }
            Invoke-Checked $command.Source ($prefix + @("$PSScriptRoot/nsis-manifest.py", $Payload, $Manifest))
            return
        }
    }
    throw 'Generating the NSIS manifest requires Python 3.9 or later.'
}

$work = Join-Path ([IO.Path]::GetTempPath()) "whodis-package-$([guid]::NewGuid())"
$build = Join-Path $work 'build'
$stage = Join-Path $work 'stage'
$payload = Join-Path $stage 'bin'
$manifest = Join-Path $work 'uninstall.nsh'
$basename = "whodis-gui_windows_$Arch"
$sbom = Join-Path $work "$basename.sbom.json"
$setup = Join-Path $work "$($basename)_setup.exe"
$portable = Join-Path $work "$($basename)_portable.zip"
$originalGoArch = $env:GOARCH
try {
    $env:GOARCH = $Arch
    $configure = @('-S', "$root/desktop", '-B', $build, '-G', 'Ninja', '-DCMAKE_BUILD_TYPE=Release',
        "-DCMAKE_INSTALL_PREFIX=$stage", "-DWHODIS_VERSION=$Version", '-DWHODIS_REQUIRE_PINNED_NUSKI=ON',
        '-DBUILD_TESTING=ON')
    if ($env:NUSKI_SOURCE_DIR) { $configure += "-DNUSKI_SOURCE_DIR=$env:NUSKI_SOURCE_DIR" }
    Invoke-Checked cmake $configure
    Invoke-Checked cmake @('--build', $build, '--parallel')
    Invoke-Checked ctest @('--test-dir', $build, '--output-on-failure')
    Invoke-Checked cmake @('--install', $build)
    Copy-Item "$root/README.md", "$root/LICENSE", "$root/desktop/packaging/THIRD_PARTY_NOTICES.md",
        "$root/desktop/packaging/Unicode-3.0.txt" -Destination $payload
    Invoke-Checked $gitBash @(("$PSScriptRoot/collect-go-licenses.sh" -replace '\\','/'), ("$payload/Go-Licenses" -replace '\\','/'))
    $requiredFiles = @('whodis-gui.exe', 'whodis-gui-engine.exe', 'README.md', 'LICENSE',
        'THIRD_PARTY_NOTICES.md', 'Unicode-3.0.txt', 'Go-Licenses/MODULES.txt')
    foreach ($required in $requiredFiles) {
        if (!(Test-Path -LiteralPath "$payload/$required" -PathType Leaf) -or
            (Get-Item -LiteralPath "$payload/$required").Length -eq 0) { throw "Missing or empty staged file $required" }
    }
    Invoke-Checked syft @("dir:$payload", '--output', "spdx-json=$sbom")
    $inventory = Get-Content -Raw -LiteralPath $sbom | ConvertFrom-Json
    if ($inventory.packages.Count -lt 10 -or !(Select-String -Quiet -Pattern 'whodis' -LiteralPath $sbom)) {
        throw 'The Windows staged-content SBOM is unexpectedly incomplete.'
    }

    Write-UninstallManifest $payload $manifest
    Invoke-Checked $Makensis @("/DAPP_SOURCE=$payload", "/DUNINSTALL_MANIFEST=$manifest",
        "/DAPP_ICON=$root/desktop/resources/whodis.ico", "/DVERSION=$Version", "/DOUTPUT_FILE=$setup",
        "$root/desktop/packaging/windows/installer.nsi")
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($payload, $portable)
    $archive = [IO.Compression.ZipFile]::OpenRead($portable)
    try {
        $entries = @($archive.Entries | ForEach-Object { $_.FullName -replace '\\', '/' })
        foreach ($required in $requiredFiles) {
            if ($entries -notcontains $required) { throw "Missing portable ZIP entry $required" }
        }
    } finally { $archive.Dispose() }
    if ($TestInstaller -or $LegacySetupExe) {
        & "$PSScriptRoot/test-windows-installer.ps1" -SetupExe $setup -StageDir $payload -Makensis $Makensis -LegacySetupExe $LegacySetupExe
    }
    [IO.Directory]::CreateDirectory($OutputDir) | Out-Null
    Move-Item -LiteralPath $setup, $portable, $sbom -Destination $OutputDir -Force
} finally {
    $env:GOARCH = $originalGoArch
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
}
