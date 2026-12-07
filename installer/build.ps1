# Builds the SockWorker Windows release: installer and portable zip.
#
#   Usage:   powershell -NoProfile -ExecutionPolicy Bypass -File installer\build.ps1
#   Output:  dist\SockWorker-<version>-windows-x64-setup.exe
#            dist\SockWorker-<version>-windows-x64.zip
#
# Requires: Rust (MSVC toolchain) with cargo, Node.js, Inno Setup 6. All must be installed;
# cargo and node are looked up on PATH only.
# Steps: fetch dependencies (cargo fetch --locked) -> rustflags environment check
#        -> release build -> exe import check (no C runtime DLL) -> third-party notices check
#        -> installer -> zip. Only the fetch uses the network: after it CARGO_NET_OFFLINE=true is set
#        for the rest of the script (also the cargo calls of the notices generator), and the build
#        runs with --frozen (Cargo.lock as committed, no network).
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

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

# --- 1. Dependencies: download once, as Cargo.lock pins them (git dependencies included) ---
Write-Host '== cargo fetch --locked'
& $cargo fetch --locked
if ($LASTEXITCODE -ne 0) { throw "cargo fetch failed (exit code $LASTEXITCODE)" }
$env:CARGO_NET_OFFLINE = 'true'

# --- 2. Rustflags from the environment would replace .cargo\config.toml (+crt-static, ARCHITECTURE §17.1) ---
foreach ($var in @('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS')) {
    $value = [Environment]::GetEnvironmentVariable($var)
    if (-not [string]::IsNullOrEmpty($value)) {
        throw "$var is set ('$value'). It replaces the rustflags in .cargo\config.toml (+crt-static). Clear it and run again."
    }
}

# --- 3. Release build (offline: everything was fetched in step 1) ---
Write-Host '== cargo build -p sockworker --release --frozen'
& $cargo build -p sockworker --release --frozen
if ($LASTEXITCODE -ne 0) { throw "cargo build failed (exit code $LASTEXITCODE)" }

# --- 4. The exe must not import the C runtime from DLLs (ARCHITECTURE §17.1) ---
Write-Host '== exe import check'
& (Join-Path $PSScriptRoot 'check-imports.ps1') -Path 'target\release\sockworker.exe'
if ($LASTEXITCODE -ne 0) { throw "exe import check failed (exit code $LASTEXITCODE)" }

# --- 5. Third-party notices must be up to date (its cargo calls are offline: CARGO_NET_OFFLINE) ---
Write-Host '== third-party notices check'
& $node scripts/gen-third-party-notices.mjs --check
if ($LASTEXITCODE -ne 0) { throw "Third-party notices check failed (exit code $LASTEXITCODE)" }

# --- 6. Files that go into the installer and the zip ---
$shipped = @(
    'target\release\sockworker.exe',
    'LICENSE-MIT',
    'LICENSE-APACHE',
    'THIRD-PARTY-NOTICES.txt',
    'README.md'
)
foreach ($rel in $shipped) {
    if (-not (Test-Path (Join-Path $root $rel))) { throw "Missing file: $rel" }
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
            $archive, (Join-Path $root $rel), $entryName,
            [System.IO.Compression.CompressionLevel]::Optimal) | Out-Null
    }
} finally {
    $archive.Dispose()
}
if (-not (Test-Path $zip)) { throw "Zip was not created: $zip" }

# --- Summary ---
Write-Host ''
Write-Host '== Done'
foreach ($f in @($setup, $zip)) {
    $item = Get-Item $f
    $hash = (Get-FileHash -Path $f -Algorithm SHA256).Hash
    Write-Host ('{0}' -f $item.FullName)
    Write-Host ('  size:   {0:N0} bytes ({1:N1} MB)' -f $item.Length, ($item.Length / 1MB))
    Write-Host ('  sha256: {0}' -f $hash)
}
