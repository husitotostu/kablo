@echo off
setlocal
set "KABLO_SCRIPT=%~dp0uninstall.ps1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$psArgs = '-NoProfile -ExecutionPolicy Bypass -File ' + [char]34 + $env:KABLO_SCRIPT + [char]34; $p = Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $psArgs -Wait -PassThru; exit $p.ExitCode"
exit /b %errorlevel%
