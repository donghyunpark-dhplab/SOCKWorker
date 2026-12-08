# Builds the SockWorker Windows release: installer and portable zip.
#
#   Usage:   powershell -NoProfile -ExecutionPolicy Bypass -File installer\build.ps1 [-AllowDirty]
#   Output:  dist\SockWorker-<version>-windows-x64-setup.exe
#            dist\SockWorker-<version>-windows-x64.zip
#            dist\SHA256SUMS.windows   (sha256sum format, the installer and the zip)
#
#   -AllowDirty  build from a working tree with uncommitted changes. For testing the script only:
#                the output must not be published.
#
# Requires: Rust (MSVC toolchain) with cargo, Node.js, git, Inno Setup 6. All must be installed;
# cargo, node and git are looked up on PATH only.
# Steps: clean git tree -> public export checked by check-public -> fetch dependencies
#        (cargo fetch --locked) -> rustflags environment check -> path hiding (--remap-path-prefix,
#        /d1trimfile:) -> release build -> exe import check (no C runtime DLL) -> user path check of
#        the exe -> third-party notices check -> installer -> zip -> SHA256SUMS.windows.
#        Only the fetch uses the network: after it CARGO_NET_OFFLINE=true is set for the rest of the
#        script (also the cargo calls of the notices generator), and the build runs with --frozen
#        (Cargo.lock as committed, no network). The environment variables the script sets are
#        restored when it ends.
[CmdletBinding()]
param([switch]$AllowDirty)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$rustflagsVar = 'CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS'

function Invoke-Native {
    # Runs a program with ErrorActionPreference Continue: in Windows PowerShell 5.1 a program's
    # stderr line becomes an error record when the output is redirected, and with Stop that would
    # end the script although the program succeeded. Check $LASTEXITCODE after it.
    param([string]$Exe, [string[]]$Arguments)
    $eap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { & $Exe @Arguments } finally { $ErrorActionPreference = $eap }
}

function Get-FullPath {
    param([string]$Path)
    return [IO.Path]::GetFullPath($Path).TrimEnd('\')
}

function Get-ShortPath {
    # 8.3 short name of an existing folder, or $null.
    param([string]$Path)
    try {
        $fso = New-Object -ComObject Scripting.FileSystemObject
        return $fso.GetFolder($Path).ShortPath.TrimEnd('\')
    } catch {
        return $null
    }
}

function Resolve-Shipped {
    # A shipped file: an absolute path as it is, a relative one from the repository root.
    param([string]$Path)
    if ([IO.Path]::IsPathRooted($Path)) { return $Path }
    return (Join-Path $root $Path)
}

function Find-UserPath {
    # Counts of each needle in the file's bytes, ASCII and UTF-16LE, case-insensitive. Returns hits.
    param([string]$File, [string[]]$Needles)
    $latin1 = [Text.Encoding]::GetEncoding(28591)
    $text = $latin1.GetString([IO.File]::ReadAllBytes($File))
    $hits = @()
    foreach ($needle in $Needles) {
        $forms = @(
            @{ Encoding = 'ASCII'; Pattern = $needle },
            @{ Encoding = 'UTF-16LE'; Pattern = $latin1.GetString([Text.Encoding]::Unicode.GetBytes($needle)) }
        )
        foreach ($f in $forms) {
            $n = [regex]::Matches($text, [regex]::Escape($f.Pattern), 'IgnoreCase').Count
            if ($n -gt 0) { $hits += ('{0} ({1}): {2}' -f $needle, $f.Encoding, $n) }
        }
    }
    return $hits
}

$saved = @{}
foreach ($var in @($rustflagsVar, 'CFLAGS', 'CARGO_NET_OFFLINE')) {
    $saved[$var] = [Environment]::GetEnvironmentVariable($var, 'Process')
}
try {

function Get-TomlVersion {
    # Returns the first `version = "x.y.z"` that follows the given [section] header.
    param([string]$Path, [string]$Section)
    $inSection = $false
    foreach ($line in Get-Content -Path $Path) {
        if ($line -match '^\s*\[(.+?)\]\s*$') {
            $inSection = ($Matches[1] -eq $Section)
            continue
        }
        if ($inSection -and $line -match '^\s*version\s*=\s*"([^"]+)"') {
            return $Matches[1]
        }
    }
    return $null
}

function Find-Tool {
    param([string]$Name, [string]$Hint)
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $cmd) { throw "$Name was not found on PATH. $Hint" }
    return $cmd.Source
}

# --- Version: crates\app\Cargo.toml, or the workspace Cargo.toml when it inherits ---
$appToml = Join-Path $root 'crates\app\Cargo.toml'
$wsToml = Join-Path $root 'Cargo.toml'
$version = Get-TomlVersion -Path $appToml -Section 'package'
if (-not $version) {
    $inherits = Select-String -Path $appToml -Pattern '^\s*version\.workspace\s*=\s*true' -Quiet
    if (-not $inherits) { throw "No version found in $appToml" }
    $version = Get-TomlVersion -Path $wsToml -Section 'workspace.package'
}
if (-not $version) { throw "No version found in $wsToml ([workspace.package])" }
Write-Host "== SockWorker $version"

# --- Tools ---
$cargo = Find-Tool 'cargo' 'Install Rust (https://rustup.rs) or add its bin folder to PATH.'
$node = Find-Tool 'node' 'Install Node.js or add it to PATH.'
$git = Find-Tool 'git' 'Install Git or add it to PATH.'
if ($AllowDirty) {
    Write-Warning 'TEST BUILD (-AllowDirty): the working tree may hold uncommitted changes. Do not publish the output.'
}

$iscc = $null
$cmd = Get-Command 'ISCC.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($cmd) {
    $iscc = $cmd.Source
} else {
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe')
    )
    foreach ($c in $candidates) {
        if ($c -and (Test-Path $c)) { $iscc = $c; break }
    }
}
if (-not $iscc) {
    throw 'Inno Setup 6 (ISCC.exe) was not found on PATH, in %LOCALAPPDATA%\Programs\Inno Setup 6 or in %ProgramFiles(x86)%\Inno Setup 6.'
}
Write-Host "== ISCC: $iscc"

# --- 0a. A release is built from a commit: clean git tree ---
Write-Host '== git status'
$status = Invoke-Native $git @('status', '--porcelain')
if ($LASTEXITCODE -ne 0) { throw "git status failed (exit code $LASTEXITCODE)" }
if ($status) {
    if (-not $AllowDirty) {
        $status | ForEach-Object { Write-Host "  $_" }
        throw 'The working tree has uncommitted changes. Commit them first (a release is built from a commit).'
    }
    Write-Warning ('TEST BUILD: {0} uncommitted change(s) in the working tree.' -f @($status).Count)
}

# --- 0b. The public tree (scripts\release\export-public.mjs) passes check-public: no personal
# data, private repository address, local path or path dependency. The export goes to a fresh
# folder outside the repository; check-public reads a git working tree, so the folder becomes a
# throwaway repository with its files added to the index. ---
Write-Host '== public export + check-public'
if (-not (Test-Path (Join-Path $root 'scripts\release\export-public.mjs'))) {
    # The public repository has no scripts\release\: its tree is the export, which passed both
    # checks when it was made. Nothing to export here.
    Write-Host '  skipped: this is the public tree (no scripts\release\export-public.mjs)'
} else {
$exportBase = Join-Path ([IO.Path]::GetTempPath()) ('sockworker-export-' + [guid]::NewGuid().ToString('N'))
$exportTree = Join-Path $exportBase 'tree'
New-Item -ItemType Directory -Force $exportBase | Out-Null
try {
    $exportArgs = @('scripts/release/export-public.mjs', '--out', $exportTree)
    if ($AllowDirty) { $exportArgs += '--allow-dirty' }
    Invoke-Native $node $exportArgs | Select-Object -Last 3 | ForEach-Object { Write-Host "  $_" }
    if ($LASTEXITCODE -ne 0) { throw "export-public.mjs found problems (exit code $LASTEXITCODE)" }
    Invoke-Native $git @('-C', $exportTree, 'init', '-q') | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "git init of the export failed (exit code $LASTEXITCODE)" }
    # Track the files in the throwaway repository (index only, no commit), so check-public reads
    # them as tracked files rather than warning about each untracked one.
    Invoke-Native $git @('-C', $exportTree, '-c', 'core.autocrlf=false', 'add', '-A') | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "git add in the export failed (exit code $LASTEXITCODE)" }
    Invoke-Native $node @('scripts/release/check-public.mjs', '--root', $exportTree)
    if ($LASTEXITCODE -ne 0) { throw "check-public.mjs found problems in the public export (exit code $LASTEXITCODE)" }
} finally {
    Remove-Item -Recurse -Force $exportBase -ErrorAction SilentlyContinue
}
}

# --- 1. Dependencies: download once, as Cargo.lock pins them (git dependencies included) ---
Write-Host '== cargo fetch --locked'
& $cargo fetch --locked
if ($LASTEXITCODE -ne 0) { throw "cargo fetch failed (exit code $LASTEXITCODE)" }
$env:CARGO_NET_OFFLINE = 'true'

# --- 2. Rustflags from the environment would replace .cargo\config.toml (+crt-static, ARCHITECTURE §17.1)
# or the path hiding below ---
foreach ($var in @('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', $rustflagsVar)) {
    $value = [Environment]::GetEnvironmentVariable($var)
    if (-not [string]::IsNullOrEmpty($value)) {
        throw "$var is set ('$value'). It replaces the rustflags of .cargo\config.toml (+crt-static) or of this script. Clear it and run again."
    }
}

# --- 2b. Path hiding: no path of this PC (account name) in the exe. Folders: cargo home (registry
# sources), rustup home (std sources), the repository and the target folder (build script output).
# rustc applies the last matching --remap-path-prefix, so the target folder comes after the
# repository. The target-specific variable is used because RUSTFLAGS would replace the +crt-static
# of .cargo\config.toml; +crt-static is repeated here so this variable can never drop it. ---
$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE '.cargo' }
$rustupHome = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { Join-Path $env:USERPROFILE '.rustup' }
$metaJson = (Invoke-Native $cargo @('metadata', '--format-version', '1', '--no-deps', '--frozen')) -join "`n"
if ($LASTEXITCODE -ne 0) { throw "cargo metadata failed (exit code $LASTEXITCODE)" }
$targetDir = ($metaJson | ConvertFrom-Json).target_directory
$remap = [ordered]@{
    (Get-FullPath $cargoHome) = '/cargo'
    (Get-FullPath $rustupHome) = '/rustup'
    (Get-FullPath $root) = '/build'
    (Get-FullPath $targetDir) = '/target'
}
foreach ($p in $remap.Keys) {
    # The variable is split at spaces, so a folder with a space cannot be remapped this way.
    if ($p -match '\s') { throw "Folder path has a space and cannot be hidden with $rustflagsVar : $p" }
}
$rustflags = (@('-C target-feature=+crt-static') +
    ($remap.Keys | ForEach-Object { "--remap-path-prefix=$_=$($remap[$_])" })) -join ' '
[Environment]::SetEnvironmentVariable($rustflagsVar, $rustflags, 'Process')
# C code compiled by MSVC (aws-lc-sys): trim the same folders and the profile folder from __FILE__,
# long and 8.3 short names (a short-name path can reach the compiler).
New-Item -ItemType Directory -Force $targetDir | Out-Null
$trim = @()
foreach ($p in @($env:USERPROFILE) + @($remap.Keys)) {
    $long = Get-FullPath $p
    if ($long -notmatch '\s') { $trim += "/d1trimfile:$long\" }
    $short = Get-ShortPath $long
    if ($short -and $short -ne $long) { $trim += "/d1trimfile:$short\" }
}
$cflags = (@($saved['CFLAGS']) + ($trim | Select-Object -Unique) | Where-Object { $_ }) -join ' '
[Environment]::SetEnvironmentVariable('CFLAGS', $cflags, 'Process')
Write-Host '== path hiding'
$remap.Values | ForEach-Object { Write-Host "  --remap-path-prefix=<...>=$_" }
Write-Host ('  CFLAGS: {0} /d1trimfile: prefixes' -f @($trim | Select-Object -Unique).Count)

# --- 3. Release build (offline: everything was fetched in step 1) ---
Write-Host '== cargo build -p sockworker --release --frozen'
& $cargo build -p sockworker --release --frozen
if ($LASTEXITCODE -ne 0) { throw "cargo build failed (exit code $LASTEXITCODE)" }

# --- 4. The exe must not import the C runtime from DLLs (ARCHITECTURE §17.1) ---
Write-Host '== exe import check'
$exe = Join-Path $targetDir 'release\sockworker.exe'
& (Join-Path $PSScriptRoot 'check-imports.ps1') -Path $exe
if ($LASTEXITCODE -ne 0) { throw "exe import check failed (exit code $LASTEXITCODE)" }

# --- 4b. User path check of the exe: no profile path, account name or AppData folder ---
Write-Host '== user path check'
$needles = @('C:\Users\', 'C:/Users/', '\AppData\', '/AppData/')  # check-public: allow (needles of the user path check)
if ($env:USERNAME) { $needles += $env:USERNAME }
$hits = @(Find-UserPath -File $exe -Needles $needles)
if ($hits.Count -gt 0) {
    $hits | ForEach-Object { Write-Host "  $_" }
    throw "The exe contains a path of this PC ($($hits.Count) kind(s) of hit above)."
}
Write-Host ('  0 hits ({0} needles, ASCII and UTF-16LE)' -f $needles.Count)

# --- 5. Third-party notices must be up to date (its cargo calls are offline: CARGO_NET_OFFLINE) ---
Write-Host '== third-party notices check'
& $node scripts/gen-third-party-notices.mjs --check
if ($LASTEXITCODE -ne 0) { throw "Third-party notices check failed (exit code $LASTEXITCODE)" }

# --- 6. Files that go into the installer and the zip ---
$shipped = @(
    $exe,
    'LICENSE-MIT',
    'LICENSE-APACHE',
    'THIRD-PARTY-NOTICES.txt',
    'README.md'
)
foreach ($rel in $shipped) {
    if (-not (Test-Path (Resolve-Shipped $rel))) { throw "Missing file: $rel" }
}
if ((Get-FullPath $targetDir) -ne (Get-FullPath (Join-Path $root 'target'))) {
    # installer\sockworker.iss takes the exe from target\release.
    throw "CARGO_TARGET_DIR points outside the repository ($targetDir); the installer expects target\release. Unset it."
}

# --- 7. Installer ---
Write-Host '== Inno Setup'
& $iscc "/DAppVersion=$version" 'installer\sockworker.iss'
if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed (exit code $LASTEXITCODE)" }
$setup = Join-Path $root "dist\SockWorker-$version-windows-x64-setup.exe"
if (-not (Test-Path $setup)) { throw "Installer was not created: $setup" }

# --- 8. Portable zip (one top-level folder SockWorker-<version>/ holding the files) ---
# Entries are written with System.IO.Compression so that their names use "/" as the
# separator (Compress-Archive in Windows PowerShell 5.1 can write "\", which breaks
# extraction on other systems).
Write-Host '== zip'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = Join-Path $root "dist\SockWorker-$version-windows-x64.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
$zipFolder = "SockWorker-$version"
$archive = [System.IO.Compression.ZipFile]::Open($zip, [System.IO.Compression.ZipArchiveMode]::Create)
try {
    foreach ($rel in $shipped) {
        $entryName = "$zipFolder/" + (Split-Path -Leaf $rel)
        [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
            $archive, (Resolve-Shipped $rel), $entryName,
            [System.IO.Compression.CompressionLevel]::Optimal) | Out-Null
    }
} finally {
    $archive.Dispose()
}
if (-not (Test-Path $zip)) { throw "Zip was not created: $zip" }

# --- 9. SHA256SUMS.windows (sha256sum format, LF) ---
$sums = Join-Path $root 'dist\SHA256SUMS.windows'
$lines = foreach ($f in @($setup, $zip)) {
    '{0}  {1}' -f (Get-FileHash -Path $f -Algorithm SHA256).Hash.ToLowerInvariant(), (Split-Path -Leaf $f)
}
[IO.File]::WriteAllText($sums, (($lines -join "`n") + "`n"), (New-Object Text.UTF8Encoding($false)))

# --- Summary ---
Write-Host ''
Write-Host '== Done'
foreach ($f in @($setup, $zip)) {
    $item = Get-Item $f
    $hash = (Get-FileHash -Path $f -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host ('{0}' -f $item.FullName)
    Write-Host ('  size:   {0:N0} bytes ({1:N1} MB)' -f $item.Length, ($item.Length / 1MB))
    Write-Host ('  sha256: {0}' -f $hash)
}
Write-Host $sums
if ($AllowDirty) {
    Write-Warning 'TEST BUILD (-AllowDirty): built from a working tree that may hold uncommitted changes. Do not publish the output.'
}
} finally {
    foreach ($var in $saved.Keys) { [Environment]::SetEnvironmentVariable($var, $saved[$var], 'Process') }
}
