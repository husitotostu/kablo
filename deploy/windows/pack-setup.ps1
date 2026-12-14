[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$StubPath,
    [Parameter(Mandatory = $true)][string]$PackageDirectory,
    [Parameter(Mandatory = $true)][string]$OutputPath
)

$ErrorActionPreference = 'Stop'

$files = @(
    'kablo.exe',
    'kablo-daemon.exe',
    'kablo-gui.exe',
    'kablo-service.exe',
    'kablo.ico',
    'install.ps1',
    'uninstall.ps1'
)

$rawStream = New-Object System.IO.MemoryStream
try {
    foreach ($name in $files) {
        $fullPath = Join-Path $PackageDirectory $name
        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
            throw "Missing required package file: $fullPath"
        }
        $nameBytes = [Text.Encoding]::UTF8.GetBytes($name)
        $dataBytes = [IO.File]::ReadAllBytes($fullPath)
        $nameLenBytes = [BitConverter]::GetBytes([uint16]$nameBytes.Length)
        $dataLenBytes = [BitConverter]::GetBytes([uint64]$dataBytes.Length)
        $rawStream.Write($nameLenBytes, 0, $nameLenBytes.Length)
        $rawStream.Write($nameBytes, 0, $nameBytes.Length)
        $rawStream.Write($dataLenBytes, 0, $dataLenBytes.Length)
        $rawStream.Write($dataBytes, 0, $dataBytes.Length)
    }
    $rawBytes = $rawStream.ToArray()
}
finally {
    $rawStream.Dispose()
}

$compStream = New-Object System.IO.MemoryStream
try {
    $deflate = New-Object System.IO.Compression.DeflateStream(
        $compStream,
        [System.IO.Compression.CompressionLevel]::Optimal,
        $true
    )
    try {
        $deflate.Write($rawBytes, 0, $rawBytes.Length)
    }
    finally {
        $deflate.Dispose()
    }
    $compressed = $compStream.ToArray()
}
finally {
    $compStream.Dispose()
}

$sha = [Security.Cryptography.SHA256]::Create()
try {
    $digest = $sha.ComputeHash($compressed)
}
finally {
    $sha.Dispose()
}

$stubBytes = [IO.File]::ReadAllBytes($StubPath)
$compLenBytes = [BitConverter]::GetBytes([uint64]$compressed.Length)
$magicBytes = [Text.Encoding]::ASCII.GetBytes('KABLOSFX')

$outParent = Split-Path -Parent ([IO.Path]::GetFullPath($OutputPath))
if (-not [string]::IsNullOrWhiteSpace($outParent)) {
    New-Item -ItemType Directory -Path $outParent -Force | Out-Null
}

$outFile = [IO.File]::Create($OutputPath)
try {
    $outFile.Write($stubBytes, 0, $stubBytes.Length)
    $outFile.Write($compressed, 0, $compressed.Length)
    $outFile.Write($compLenBytes, 0, $compLenBytes.Length)
    $outFile.Write($digest, 0, $digest.Length)
    $outFile.Write($magicBytes, 0, $magicBytes.Length)
}
finally {
    $outFile.Dispose()
}

$totalMiB = [Math]::Round(($stubBytes.Length + $compressed.Length + 48) / 1MB, 2)
Write-Output "Packed $OutputPath ($totalMiB MiB, SHA-256 verified SFX)"
