[CmdletBinding()]
param(
    [string]$PackageDirectory = $PSScriptRoot,
    [string]$DesktopUserSid = ''
)

$ErrorActionPreference = 'Stop'

if (-not [Environment]::Is64BitOperatingSystem) {
    throw 'Kablo Windows packaging supports x86_64 only.'
}
if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this installer from an elevated PowerShell session.'
}

$package = (Resolve-Path -LiteralPath $PackageDirectory).Path
$installDirectory = Join-Path $env:ProgramFiles 'Kablo'
$dataDirectory = Join-Path $env:ProgramData 'Kablo'
$installerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$targetSid = $installerSid
if (-not [string]::IsNullOrWhiteSpace($DesktopUserSid)) {
    if ($DesktopUserSid -notmatch '^S-1-[0-9-]+$') {
        throw "Invalid DesktopUserSid format: $DesktopUserSid"
    }
    $targetSid = $DesktopUserSid
}
$serviceName = 'KabloService'
$serviceHostSource = Join-Path $package 'kablo-service.exe'
$daemonSource = Join-Path $package 'kablo-daemon.exe'
$guiSource = Join-Path $package 'kablo-gui.exe'
$cliSource = Join-Path $package 'kablo.exe'
$iconSource = Join-Path $package 'kablo.ico'
$uninstallScriptSource = Join-Path $package 'uninstall.ps1'

foreach ($required in @($serviceHostSource, $daemonSource, $guiSource, $cliSource, $iconSource, $uninstallScriptSource)) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
        throw "Required package file is missing: $required"
    }
}

Get-Process -Name 'kablo-gui' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

$service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($null -ne $service -and $service.Status -ne 'Stopped') {
    Stop-Service -Name $serviceName -Force
    (Get-Service -Name $serviceName).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
}

New-Item -ItemType Directory -Path $installDirectory -Force | Out-Null
& icacls.exe $installDirectory /reset | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw 'Failed to reset the ProgramFiles\Kablo ACL.'
}
& icacls.exe $installDirectory /inheritance:r /setowner '*S-1-5-18' /grant:r `
    '*S-1-5-18:(OI)(CI)(F)' '*S-1-5-32-544:(OI)(CI)(F)' '*S-1-5-32-545:(OI)(CI)(RX)' | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw 'Failed to lock the ProgramFiles\Kablo ACL.'
}
Copy-Item -LiteralPath $serviceHostSource -Destination (Join-Path $installDirectory 'kablo-service.exe') -Force
Copy-Item -LiteralPath $daemonSource -Destination (Join-Path $installDirectory 'kablo-daemon.exe') -Force
Copy-Item -LiteralPath $guiSource -Destination (Join-Path $installDirectory 'kablo-gui.exe') -Force
Copy-Item -LiteralPath $cliSource -Destination (Join-Path $installDirectory 'kablo.exe') -Force
Copy-Item -LiteralPath $iconSource -Destination (Join-Path $installDirectory 'kablo.ico') -Force
Copy-Item -LiteralPath $uninstallScriptSource -Destination (Join-Path $installDirectory 'uninstall.ps1') -Force

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$wintunArchiveHash = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
$wintunDllHash = 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'
$temporaryDirectory = Join-Path ([IO.Path]::GetTempPath()) ("kablo-wintun-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temporaryDirectory | Out-Null
try {
    $archivePath = Join-Path $temporaryDirectory 'wintun.zip'
    Invoke-WebRequest -Uri 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile $archivePath -UseBasicParsing
    if ((Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant() -ne $wintunArchiveHash) {
        throw 'Official Wintun archive SHA-256 verification failed.'
    }
    Expand-Archive -LiteralPath $archivePath -DestinationPath $temporaryDirectory
    $wintunSource = Join-Path $temporaryDirectory 'wintun\bin\amd64\wintun.dll'
    if ((Get-FileHash -LiteralPath $wintunSource -Algorithm SHA256).Hash.ToLowerInvariant() -ne $wintunDllHash) {
        throw 'Wintun x86_64 DLL SHA-256 verification failed.'
    }
    Copy-Item -LiteralPath $wintunSource -Destination (Join-Path $installDirectory 'wintun.dll') -Force
}
finally {
    if (Test-Path -LiteralPath $temporaryDirectory) {
        Remove-Item -LiteralPath $temporaryDirectory -Recurse -Force
    }
}

New-Item -ItemType Directory -Path $dataDirectory -Force | Out-Null
& icacls.exe $dataDirectory /reset | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw 'Failed to reset the ProgramData\Kablo ACL.'
}
& icacls.exe $dataDirectory /inheritance:r /setowner '*S-1-5-18' /grant:r `
    '*S-1-5-18:(OI)(CI)(F)' '*S-1-5-32-544:(OI)(CI)(F)' | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw 'Failed to set the ProgramData\Kablo ACL.'
}
Set-Content -LiteralPath (Join-Path $dataDirectory 'owner.sid') -Value $targetSid -NoNewline -Encoding ascii
$logsDirectory = Join-Path $dataDirectory 'logs'
New-Item -ItemType Directory -Path $logsDirectory -Force | Out-Null
& icacls.exe $logsDirectory /inheritance:r /setowner '*S-1-5-18' /grant:r `
    '*S-1-5-18:(OI)(CI)(F)' '*S-1-5-32-544:(OI)(CI)(F)' "*${targetSid}:(OI)(CI)(RX)" | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw 'Failed to set the ProgramData\Kablo\logs ACL.'
}

$serviceHost = Join-Path $installDirectory 'kablo-service.exe'
$serviceHostCommand = '"' + $serviceHost + '"'
if ($null -eq $service) {
    New-Service -Name $serviceName -DisplayName 'Kablo Service' `
        -BinaryPathName $serviceHostCommand -StartupType Manual | Out-Null
}
else {
    & sc.exe config $serviceName "binPath= \`"$serviceHost\`"" 'start= demand' | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw 'Failed to update KabloService configuration.'
    }
}
Set-Service -Name $serviceName -StartupType Manual

$serviceSddl = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;RPWPLC;;;$targetSid)"
& sc.exe sdset $serviceName $serviceSddl | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw 'Failed to restrict KabloService permissions.'
}

$firewallRuleName = 'KabloDaemonUDP51820'
Get-NetFirewallRule -Name $firewallRuleName -ErrorAction SilentlyContinue |
    Remove-NetFirewallRule
New-NetFirewallRule -Name $firewallRuleName -DisplayName 'Kablo daemon UDP 51820' `
    -Direction Inbound -Action Allow -Protocol UDP -LocalPort 51820 `
    -Program (Join-Path $installDirectory 'kablo-daemon.exe') | Out-Null

$shortcutDirectory = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs'
$shortcutPath = Join-Path $shortcutDirectory 'Kablo.lnk'
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($shortcutPath)
$shortcut.TargetPath = Join-Path $installDirectory 'kablo-gui.exe'
$shortcut.WorkingDirectory = $installDirectory
$shortcut.IconLocation = (Join-Path $installDirectory 'kablo.ico') + ',0'
$shortcut.Save()

Write-Output 'Kablo installed. KabloService is set to Manual and is not started automatically.'
