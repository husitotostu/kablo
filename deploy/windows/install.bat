@echo off
setlocal
set "KABLO_SCRIPT=%~dp0install.ps1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value; $psArgs = '-NoProfile -ExecutionPolicy Bypass -File ' + [char]34 + $env:KABLO_SCRIPT + [char]34 + ' -DesktopUserSid ' + $sid; $p = Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $psArgs -Wait -PassThru; exit $p.ExitCode"
set "RC=%errorlevel%"
if not "%RC%"=="0" (
    echo.
    echo Kablo installation FAILED ^(exit code %RC%^).
    pause
    exit /b %RC%
)
echo.
echo Kablo installed successfully! You can launch Kablo from the Start Menu.
pause
exit /b 0
