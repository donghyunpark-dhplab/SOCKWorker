# Checks that a Windows exe does not load the C runtime from DLLs (ARCHITECTURE §17.1).
#
#   Usage:   powershell -NoProfile -ExecutionPolicy Bypass -File installer\check-imports.ps1 -Path <exe>
#
# Reads the DLL names from the PE import directory and the delay-load import directory
# (PE32 and PE32+) and prints them all. Uses Windows PowerShell 5.1 only (no dumpbin).
# Exit codes: 0 = no C runtime DLL, 1 = C runtime DLLs found (their names are printed),
#             2 = error (file missing, not a PE file, or the tables could not be read).
param(
    [Parameter(Mandatory = $true)]
    [string]$Path
)
$ErrorActionPreference = 'Stop'

# Names (case-insensitive, -like patterns) of C runtime DLLs that must not be imported.
$crtPatterns = @(
    'vcruntime*.dll',
    'msvcp*.dll',
    'msvcr*.dll',
    'concrt*.dll',
    'vccorlib*.dll',
    'ucrtbase*.dll',
    'api-ms-win-crt-*.dll'
)

$maxDescriptors = 4096
$maxNameLength = 1024

function Assert-Range {
    param([byte[]]$Bytes, [long]$Offset, [long]$Length, [string]$What)
    if ($Offset -lt 0 -or $Length -lt 0 -or ($Offset + $Length) -gt $Bytes.Length) {
        throw "$What lies outside the file (offset 0x$('{0:X}' -f $Offset), length $Length)."
    }
}

function Read-U16 {
    param([byte[]]$Bytes, [long]$Offset, [string]$What)
    Assert-Range $Bytes $Offset 2 $What
    return [long][BitConverter]::ToUInt16($Bytes, [int]$Offset)
}

function Read-U32 {
    param([byte[]]$Bytes, [long]$Offset, [string]$What)
    Assert-Range $Bytes $Offset 4 $What
    return [long][BitConverter]::ToUInt32($Bytes, [int]$Offset)
}

function Read-U64 {
    param([byte[]]$Bytes, [long]$Offset, [string]$What)
    Assert-Range $Bytes $Offset 8 $What
    return [BitConverter]::ToUInt64($Bytes, [int]$Offset)
}

function Read-AsciiZ {
    param([byte[]]$Bytes, [long]$Offset, [string]$What)
    Assert-Range $Bytes $Offset 1 $What
    $end = $Offset
    while ($end -lt $Bytes.Length -and $Bytes[$end] -ne 0) {
        if (($end - $Offset) -ge $maxNameLength) { throw "$What is not terminated within $maxNameLength bytes." }
        $end++
    }
    if ($end -ge $Bytes.Length) { throw "$What runs past the end of the file." }
    if ($end -eq $Offset) { throw "$What is empty." }
    return [System.Text.Encoding]::ASCII.GetString($Bytes, [int]$Offset, [int]($end - $Offset))
}

function Test-AllZero {
    param([byte[]]$Bytes, [long]$Offset, [int]$Length)
    for ($i = 0; $i -lt $Length; $i++) {
        if ($Bytes[$Offset + $i] -ne 0) { return $false }
    }
    return $true
}

function Read-PeImports {
    # Returns @{ Imports = [string[]]; DelayImports = [string[]] } for the PE file in $Bytes.
    param([byte[]]$Bytes)

    if ($Bytes.Length -lt 64 -or $Bytes[0] -ne 0x4D -or $Bytes[1] -ne 0x5A) {
        throw 'Not a PE file: no MZ header.'
    }
    $pe = Read-U32 $Bytes 0x3C 'e_lfanew'
    Assert-Range $Bytes $pe 24 'PE header'
    if ($Bytes[$pe] -ne 0x50 -or $Bytes[$pe + 1] -ne 0x45 -or $Bytes[$pe + 2] -ne 0 -or $Bytes[$pe + 3] -ne 0) {
        throw 'Not a PE file: no PE signature.'
    }
    $coff = $pe + 4
    $numSections = Read-U16 $Bytes ($coff + 2) 'NumberOfSections'
    $optSize = Read-U16 $Bytes ($coff + 16) 'SizeOfOptionalHeader'
    $opt = $coff + 20
    $magic = Read-U16 $Bytes $opt 'optional header magic'
    switch ($magic) {
        0x10B {
            $imageBase = [uint64](Read-U32 $Bytes ($opt + 28) 'ImageBase')
            $sizeOfHeaders = Read-U32 $Bytes ($opt + 60) 'SizeOfHeaders'
            $numDirsOff = $opt + 92
            $dirs = $opt + 96
        }
        0x20B {
            $imageBase = Read-U64 $Bytes ($opt + 24) 'ImageBase'
            $sizeOfHeaders = Read-U32 $Bytes ($opt + 60) 'SizeOfHeaders'
            $numDirsOff = $opt + 108
            $dirs = $opt + 112
        }
        default { throw ('Unknown optional header magic 0x{0:X} (expected PE32 0x10B or PE32+ 0x20B).' -f $magic) }
    }
    $numDirs = Read-U32 $Bytes $numDirsOff 'NumberOfRvaAndSizes'
    if (($dirs - $opt) + 8 * $numDirs -gt $optSize) {
        throw 'The data directories do not fit in the optional header.'
    }

    $sections = @()
    $secTable = $opt + $optSize
    Assert-Range $Bytes $secTable (40 * $numSections) 'section table'
    for ($i = 0; $i -lt $numSections; $i++) {
        $s = $secTable + 40 * $i
        $vsize = Read-U32 $Bytes ($s + 8) 'VirtualSize'
        $rawSize = Read-U32 $Bytes ($s + 16) 'SizeOfRawData'
        $sections += [pscustomobject]@{
            Va      = Read-U32 $Bytes ($s + 12) 'VirtualAddress'
            Size    = [Math]::Max($vsize, $rawSize)
            RawSize = $rawSize
            RawPtr  = Read-U32 $Bytes ($s + 20) 'PointerToRawData'
        }
    }

    $toOffset = {
        param([long]$Rva, [string]$What)
        if ($Rva -lt $sizeOfHeaders) { return $Rva }
        foreach ($sec in $sections) {
            if ($Rva -ge $sec.Va -and $Rva -lt ($sec.Va + $sec.Size)) {
                $delta = $Rva - $sec.Va
                if ($delta -ge $sec.RawSize) { throw ('{0} (RVA 0x{1:X}) is not backed by file data.' -f $What, $Rva) }
                return $sec.RawPtr + $delta
            }
        }
        throw ('{0} (RVA 0x{1:X}) is not inside any section.' -f $What, $Rva)
    }

    # Import directory (index 1): IMAGE_IMPORT_DESCRIPTOR, 20 bytes, Name RVA at +12.
    $imports = @()
    if ($numDirs -gt 1) {
        $rva = Read-U32 $Bytes ($dirs + 8) 'import directory RVA'
        if ($rva -ne 0) {
            $off = & $toOffset $rva 'import directory'
            $n = 0
            while ($true) {
                Assert-Range $Bytes $off 20 'import descriptor'
                if (Test-AllZero $Bytes $off 20) { break }
                $nameRva = Read-U32 $Bytes ($off + 12) 'import Name'
                if ($nameRva -eq 0) { throw 'An import descriptor has no DLL name.' }
                $imports += Read-AsciiZ $Bytes (& $toOffset $nameRva 'import DLL name') 'import DLL name'
                $off += 20
                $n++
                if ($n -ge $maxDescriptors) { throw "More than $maxDescriptors import descriptors (no terminator)." }
            }
        }
    }

    # Delay-load import directory (index 13): ImgDelayDescr, 32 bytes, DllNameRVA at +4.
    # Attributes bit 0 clear means the old format that stores VAs instead of RVAs.
    $delayImports = @()
    if ($numDirs -gt 13) {
        $rva = Read-U32 $Bytes ($dirs + 8 * 13) 'delay import directory RVA'
        if ($rva -ne 0) {
            $off = & $toOffset $rva 'delay import directory'
            $n = 0
            while ($true) {
                Assert-Range $Bytes $off 32 'delay import descriptor'
                if (Test-AllZero $Bytes $off 32) { break }
                $attrs = Read-U32 $Bytes $off 'delay import Attributes'
                $name = Read-U32 $Bytes ($off + 4) 'delay import DllName'
                if ($name -eq 0) { throw 'A delay import descriptor has no DLL name.' }
                if (($attrs -band 1) -eq 0) {
                    if ([uint64]$name -lt $imageBase) { throw 'A delay import DLL name VA is below the image base.' }
                    $name = [long]([uint64]$name - $imageBase)
                }
                $delayImports += Read-AsciiZ $Bytes (& $toOffset $name 'delay import DLL name') 'delay import DLL name'
                $off += 32
                $n++
                if ($n -ge $maxDescriptors) { throw "More than $maxDescriptors delay import descriptors (no terminator)." }
            }
        }
    }

    return @{ Imports = $imports; DelayImports = $delayImports }
}

try {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "File not found: $Path" }
    $full = (Resolve-Path -LiteralPath $Path).ProviderPath
    $bytes = [System.IO.File]::ReadAllBytes($full)
    $result = Read-PeImports $bytes
} catch {
    [Console]::Error.WriteLine("check-imports: error: $($_.Exception.Message)")
    exit 2
}

Write-Host "== Imports of $full"
Write-Host "  import directory ($($result.Imports.Count)):"
foreach ($dll in $result.Imports) { Write-Host "    $dll" }
Write-Host "  delay-load import directory ($($result.DelayImports.Count)):"
foreach ($dll in $result.DelayImports) { Write-Host "    $dll" }

$found = @()
foreach ($dll in @($result.Imports) + @($result.DelayImports)) {
    foreach ($p in $crtPatterns) {
        if ($dll -like $p) { $found += $dll; break }
    }
}
if ($found.Count -gt 0) {
    Write-Host "  C runtime DLLs found ($($found.Count)):"
    foreach ($dll in $found) { Write-Host "    $dll" }
    Write-Host '  FAIL: the exe needs the Visual C++ runtime. Build with +crt-static (.cargo\config.toml) and no RUSTFLAGS.'
    exit 1
}
Write-Host '  OK: no C runtime DLL'
exit 0
