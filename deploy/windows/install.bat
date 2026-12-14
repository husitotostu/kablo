@echo off
setlocal
set "KABLO_SCRIPT=%~dp0install.ps1"
set "KABLO_PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"

"%KABLO_PS%" -NoProfile -ExecutionPolicy Bypass -Command "$q = [char]34; $id = [Security.Principal.WindowsIdentity]::GetCurrent(); $sid = $id.User.Value; $isAdmin = ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator); if ($env:KABLO_SCRIPT.Contains($q)) { Write-Error 'Invalid installer script path'; exit 1 }; if ($isAdmin) { & $env:KABLO_SCRIPT -DesktopUserSid $sid; if ($LASTEXITCODE) { exit $LASTEXITCODE } elseif (-not $?) { exit 1 } else { exit 0 } } else { $psArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ($q + $env:KABLO_SCRIPT + $q), '-DesktopUserSid', $sid); try { $p = Start-Process -FilePath $env:KABLO_PS -WorkingDirectory $env:SystemRoot -Verb RunAs -ArgumentList $psArgs -Wait -PassThru; exit $p.ExitCode } catch { Write-Error $_.Exception.Message; exit 1 } }"
set "RC=%errorlevel%"

if not "%RC%"=="0" (
    echo.
    echo Kablo installation FAILED ^(exit code %RC%^).
    if not defined KABLO_NO_PAUSE pause
    exit /b %RC%
)

echo.
echo Kablo installed successfully! You can launch Kablo from the Start Menu.
if not defined KABLO_NO_PAUSE pause
exit /b 0
