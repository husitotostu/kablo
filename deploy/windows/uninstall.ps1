[CmdletBinding()]
param(
    [string]$LogPath = ''
)

$ErrorActionPreference = 'Stop'

try {
    if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this uninstaller from an elevated PowerShell session.'
    }

    $serviceName = 'KabloService'
    Get-Process -Name 'kablo-gui' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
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

    Get-NetFirewallRule -Name 'KabloDaemonUDP51820' -ErrorAction SilentlyContinue |
        Remove-NetFirewallRule

    $shortcutPath = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Kablo.lnk'
    if (Test-Path -LiteralPath $shortcutPath) {
        Remove-Item -LiteralPath $shortcutPath -Force
    }

    $installDirectory = Join-Path $env:ProgramFiles 'Kablo'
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
