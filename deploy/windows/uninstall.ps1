[CmdletBinding()]
param(
    [string]$LogPath = '',
    [int]$WaitForPid = 0,
    [switch]$SelfDelete
)

$ErrorActionPreference = 'Stop'

$scExe = Join-Path $env:SystemRoot 'System32\sc.exe'
$systemTempRoot = [IO.Path]::GetFullPath((Join-Path $env:SystemRoot 'Temp'))

function Assert-NotReparsePoint {
    param([string]$Path)
    if (Test-Path -LiteralPath $Path) {
        $attrs = [IO.File]::GetAttributes($Path)
        if (($attrs -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing to operate on symlink or junction: $Path"
        }
    }
}

try {
    if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this uninstaller from an elevated PowerShell session.'
    }

    if ($WaitForPid -gt 0) {
        $caller = Get-Process -Id $WaitForPid -ErrorAction SilentlyContinue
        if ($null -ne $caller) {
            $caller | Wait-Process -Timeout 10 -ErrorAction SilentlyContinue
        }
    }

    $serviceName = 'KabloService'
    $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if ($null -ne $service) {
        if ($service.Status -ne 'Stopped') {
            Stop-Service -Name $serviceName -Force
            $service = Get-Service -Name $serviceName
            $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
        }
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $scOut = & $scExe delete $serviceName 2>&1
            $scExit = $LASTEXITCODE
        }
        finally {
            $ErrorActionPreference = $prevEap
        }
        if ($scExit -ne 0) {
            throw "Failed to remove KabloService (sc exit $scExit): $(($scOut | Out-String).Trim())"
        }
    }

    $running = @(Get-Process -Name 'kablo-gui', 'kablo-daemon', 'kablo' -ErrorAction SilentlyContinue)
    if ($running.Count -gt 0) {
        $running | Stop-Process -Force -ErrorAction SilentlyContinue
        $running | Wait-Process -Timeout 5 -ErrorAction SilentlyContinue
    }

    Get-NetFirewallRule -Name 'KabloDaemonUDP51820' -ErrorAction SilentlyContinue |
        Remove-NetFirewallRule

    $shortcutPath = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Kablo.lnk'
    if (Test-Path -LiteralPath $shortcutPath) {
        Assert-NotReparsePoint -Path $shortcutPath
        Remove-Item -LiteralPath $shortcutPath -Force
    }

    $uninstallRegPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Kablo'
    if (Test-Path -LiteralPath $uninstallRegPath) {
        Remove-Item -LiteralPath $uninstallRegPath -Recurse -Force
    }

    $installDirectory = Join-Path $env:ProgramFiles 'Kablo'
    $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    if (-not [string]::IsNullOrWhiteSpace($machinePath)) {
        $filtered = @($machinePath -split ';' | Where-Object {
            -not [string]::IsNullOrWhiteSpace($_) -and ($_.TrimEnd('\') -ine $installDirectory.TrimEnd('\'))
        })
        [Environment]::SetEnvironmentVariable('Path', ($filtered -join ';'), 'Machine')
    }

    if (Test-Path -LiteralPath $installDirectory) {
        Assert-NotReparsePoint -Path $installDirectory
        Remove-Item -LiteralPath $installDirectory -Recurse -Force
    }

    Write-Output 'Kablo was removed. ProgramData\Kablo was preserved.'
    exit 0
}
catch {
    $errText = ($_ | Out-String).Trim()
    if (-not [string]::IsNullOrWhiteSpace($LogPath)) {
        try {
            $fullLog = [IO.Path]::GetFullPath($LogPath)
            $parentLog = Split-Path -Parent $fullLog
            $prefix = $systemTempRoot.TrimEnd('\') + '\'
            if ($fullLog.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
                Assert-NotReparsePoint -Path $parentLog
                Assert-NotReparsePoint -Path $fullLog
                Set-Content -LiteralPath $fullLog -Value $errText -Encoding UTF8
            }
        }
        catch {
        }
    }
    Write-Error $errText
    exit 1
}
finally {
    if ($SelfDelete -and -not [string]::IsNullOrWhiteSpace($PSCommandPath)) {
        try {
            $prefix = $systemTempRoot.TrimEnd('\') + '\'
            $scriptFull = [IO.Path]::GetFullPath($PSCommandPath)
            if ($scriptFull.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
                Assert-NotReparsePoint -Path $scriptFull
                Remove-Item -LiteralPath $scriptFull -Force -ErrorAction SilentlyContinue
            }
        }
        catch {
        }
    }
}
