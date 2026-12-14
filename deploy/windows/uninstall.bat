@echo off
setlocal
set "KABLO_SCRIPT=%~dp0uninstall.ps1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$psArgs = '-NoProfile -ExecutionPolicy Bypass -File ' + [char]34 + $env:KABLO_SCRIPT + [char]34; try { $p = Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $psArgs -Wait -PassThru; exit $p.ExitCode } catch { Write-Error $_.Exception.Message; exit 1 }"
set "RC=%errorlevel%"
if not "%RC%"=="0" (
    echo.
    echo Kablo uninstall FAILED ^(exit code %RC%^).
    pause
    exit /b %RC%
)
echo.
echo Kablo uninstalled successfully.
pause
exit /b 0
