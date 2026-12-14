[CmdletBinding()]
param(
    [string]$PackageDirectory = '',
    [string]$DesktopUserSid = '',
    [string]$LogPath = ''
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Invoke-CheckedNative {
    param(
        [string]$FilePath,
        [string[]]$Arguments,
        [string]$FailureMessage
    )
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & $FilePath @Arguments 2>&1
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }
    if ($exitCode -ne 0) {
        $detail = ($output | Out-String).Trim()
        throw "$FailureMessage ($FilePath exit $exitCode): $detail"
    }
}

try {
    if (-not [Environment]::Is64BitOperatingSystem) {
        throw 'Kablo Windows packaging supports x86_64 only.'
    }
    if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this installer from an elevated PowerShell session.'
    }

    if ([string]::IsNullOrWhiteSpace($PackageDirectory)) {
        if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
            $PackageDirectory = $PSScriptRoot
        }
        else {
            $PackageDirectory = Split-Path -Parent $MyInvocation.MyCommand.Path
        }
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

    $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if ($null -ne $service -and $service.Status -ne 'Stopped') {
        Stop-Service -Name $serviceName -Force
        (Get-Service -Name $serviceName).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    }

    $running = @(Get-Process -Name 'kablo-gui', 'kablo-daemon', 'kablo' -ErrorAction SilentlyContinue)
    if ($running.Count -gt 0) {
        $running | Stop-Process -Force -ErrorAction SilentlyContinue
        $running | Wait-Process -Timeout 5 -ErrorAction SilentlyContinue
    }

    New-Item -ItemType Directory -Path $installDirectory -Force | Out-Null
    Invoke-CheckedNative -FilePath 'icacls.exe' -Arguments @($installDirectory, '/reset') -FailureMessage 'Failed to reset the ProgramFiles\Kablo ACL'
    Invoke-CheckedNative -FilePath 'icacls.exe' -Arguments @(
        $installDirectory, '/inheritance:r',
        '/grant:r', '*S-1-5-18:(OI)(CI)(F)',
        '/grant:r', '*S-1-5-32-544:(OI)(CI)(F)',
        '/grant:r', '*S-1-5-32-545:(OI)(CI)(RX)'
    ) -FailureMessage 'Failed to lock the ProgramFiles\Kablo ACL'
    Invoke-CheckedNative -FilePath 'icacls.exe' -Arguments @($installDirectory, '/setowner', '*S-1-5-18') -FailureMessage 'Failed to set owner on ProgramFiles\Kablo'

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
    Invoke-CheckedNative -FilePath 'icacls.exe' -Arguments @(
        $dataDirectory, '/inheritance:r',
        '/grant:r', '*S-1-5-18:(OI)(CI)(F)',
        '/grant:r', '*S-1-5-32-544:(OI)(CI)(F)'
    ) -FailureMessage 'Failed to set the ProgramData\Kablo ACL'
    Invoke-CheckedNative -FilePath 'icacls.exe' -Arguments @($dataDirectory, '/setowner', '*S-1-5-18') -FailureMessage 'Failed to set owner on ProgramData\Kablo'

    Set-Content -LiteralPath (Join-Path $dataDirectory 'owner.sid') -Value $targetSid -NoNewline -Encoding ascii
    $logsDirectory = Join-Path $dataDirectory 'logs'
    New-Item -ItemType Directory -Path $logsDirectory -Force | Out-Null
    Invoke-CheckedNative -FilePath 'icacls.exe' -Arguments @(
        $logsDirectory, '/inheritance:r',
        '/grant:r', '*S-1-5-18:(OI)(CI)(F)',
        '/grant:r', '*S-1-5-32-544:(OI)(CI)(F)',
        '/grant:r', "*${targetSid}:(OI)(CI)(RX)"
    ) -FailureMessage 'Failed to set the ProgramData\Kablo\logs ACL'
    Invoke-CheckedNative -FilePath 'icacls.exe' -Arguments @($logsDirectory, '/setowner', '*S-1-5-18') -FailureMessage 'Failed to set owner on ProgramData\Kablo\logs'

    $serviceHost = Join-Path $installDirectory 'kablo-service.exe'
    $serviceHostCommand = '"' + $serviceHost + '"'
    if ($null -eq $service) {
        New-Service -Name $serviceName -DisplayName 'Kablo Service' `
            -BinaryPathName $serviceHostCommand -StartupType Manual | Out-Null
    }
    else {
        $cimService = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'"
        if ($null -eq $cimService) {
            throw "KabloService was found by Get-Service but not by Win32_Service."
        }
        $changeResult = Invoke-CimMethod -InputObject $cimService -MethodName Change -Arguments @{
            DisplayName = 'Kablo Service'
            PathName    = $serviceHostCommand
            StartMode   = 'Manual'
        }
        if ($changeResult.ReturnValue -ne 0) {
            throw "Failed to update KabloService configuration (Win32_Service.Change returned $($changeResult.ReturnValue))."
        }
    }
    Set-Service -Name $serviceName -StartupType Manual

    $serviceSddl = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;RPWPLC;;;$targetSid)"
    Invoke-CheckedNative -FilePath 'sc.exe' -Arguments @('sdset', $serviceName, $serviceSddl) -FailureMessage 'Failed to restrict KabloService permissions'

    $firewallRuleName = 'KabloDaemonUDP51820'
    $existingRule = Get-NetFirewallRule -Name $firewallRuleName -ErrorAction SilentlyContinue
    if ($null -ne $existingRule) {
        $existingRule | Remove-NetFirewallRule
    }
    New-NetFirewallRule -Name $firewallRuleName -DisplayName 'Kablo daemon UDP' `
        -Direction Inbound -Action Allow -Protocol UDP `
        -Program (Join-Path $installDirectory 'kablo-daemon.exe') | Out-Null

    $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $pathEntries = @()
    if (-not [string]::IsNullOrWhiteSpace($machinePath)) {
        $pathEntries = @($machinePath -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    }
    $alreadyInPath = $pathEntries | Where-Object { $_.TrimEnd('\') -ieq $installDirectory.TrimEnd('\') }
    if (-not $alreadyInPath) {
        $newPath = ($pathEntries + $installDirectory) -join ';'
        [Environment]::SetEnvironmentVariable('Path', $newPath, 'Machine')
    }

    $shortcutDirectory = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs'
    $shortcutPath = Join-Path $shortcutDirectory 'Kablo.lnk'
    $shell = New-Object -ComObject WScript.Shell
    $shortcut = $shell.CreateShortcut($shortcutPath)
    $shortcut.TargetPath = Join-Path $installDirectory 'kablo-gui.exe'
    $shortcut.WorkingDirectory = $installDirectory
    $shortcut.IconLocation = (Join-Path $installDirectory 'kablo.ico') + ',0'
    $shortcut.Save()

    $uninstallRegPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Kablo'
    $installedBytes = (Get-ChildItem -LiteralPath $installDirectory -File -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
    $estimatedKb = [int][Math]::Max(1, [Math]::Ceiling(($installedBytes + 0) / 1024))
    New-Item -Path $uninstallRegPath -Force | Out-Null
    Set-ItemProperty -LiteralPath $uninstallRegPath -Name 'DisplayName' -Value 'Kablo'
    Set-ItemProperty -LiteralPath $uninstallRegPath -Name 'DisplayVersion' -Value '0.1.0'
    Set-ItemProperty -LiteralPath $uninstallRegPath -Name 'Publisher' -Value 'Kablo'
    Set-ItemProperty -LiteralPath $uninstallRegPath -Name 'DisplayIcon' -Value (Join-Path $installDirectory 'kablo.ico')
    Set-ItemProperty -LiteralPath $uninstallRegPath -Name 'InstallLocation' -Value $installDirectory
    Set-ItemProperty -LiteralPath $uninstallRegPath -Name 'UninstallString' -Value ('"' + (Join-Path $installDirectory 'kablo.exe') + '" uninstall')
    Set-ItemProperty -LiteralPath $uninstallRegPath -Name 'NoModify' -Type DWord -Value 1
    Set-ItemProperty -LiteralPath $uninstallRegPath -Name 'NoRepair' -Type DWord -Value 1
    Set-ItemProperty -LiteralPath $uninstallRegPath -Name 'EstimatedSize' -Type DWord -Value $estimatedKb

    Write-Output 'Kablo installed. KabloService is set to Manual and is not started automatically.'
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
