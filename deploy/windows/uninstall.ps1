[CmdletBinding()]
param(
    [string]$LogPath = '',
    [int]$WaitForPid = 0,
    [switch]$SelfDelete
)

$ErrorActionPreference = 'Stop'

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
            $scOut = & sc.exe delete $serviceName 2>&1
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
        Remove-Item -LiteralPath $installDirectory -Recurse -Force
    }

    Write-Output 'Kablo was removed. ProgramData\Kablo was preserved.'
    exit 0
}
catch {
    $errText = ($_ | Out-String).Trim()
    if (-not [string]::IsNullOrWhiteSpace($LogPath)) {
        try {
            Set-Content -LiteralPath $LogPath -Value $errText -Encoding UTF8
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
            $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
            $scriptFull = [IO.Path]::GetFullPath($PSCommandPath)
            if ($scriptFull.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase)) {
                Remove-Item -LiteralPath $scriptFull -Force -ErrorAction SilentlyContinue
            }
        }
        catch {
        }
    }
}
