@echo off
setlocal
set "KABLO_SCRIPT=%~dp0uninstall.ps1"
set "KABLO_LOG=%TEMP%\kablo-uninstall-%RANDOM%-%RANDOM%.log"
if exist "%KABLO_LOG%" del /f /q "%KABLO_LOG%" >nul 2>&1

powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$id = [Security.Principal.WindowsIdentity]::GetCurrent(); $isAdmin = ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator); if ($isAdmin) { & $env:KABLO_SCRIPT -LogPath $env:KABLO_LOG; if ($LASTEXITCODE) { exit $LASTEXITCODE } elseif (-not $?) { exit 1 } else { exit 0 } } else { $psArgs = '-NoProfile -ExecutionPolicy Bypass -File ' + [char]34 + $env:KABLO_SCRIPT + [char]34 + ' -LogPath ' + [char]34 + $env:KABLO_LOG + [char]34; try { $p = Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $psArgs -Wait -PassThru; exit $p.ExitCode } catch { Write-Error $_.Exception.Message; exit 1 } }"
set "RC=%errorlevel%"
if not "%RC%"=="0" (
    echo.
    echo Kablo uninstall FAILED ^(exit code %RC%^).
    if exist "%KABLO_LOG%" (
        echo --- Error details ---
        type "%KABLO_LOG%"
        echo ---------------------
        del /f /q "%KABLO_LOG%" >nul 2>&1
    )
    if not defined KABLO_NO_PAUSE pause
    exit /b %RC%
)
if exist "%KABLO_LOG%" del /f /q "%KABLO_LOG%" >nul 2>&1
echo.
echo Kablo uninstalled successfully.
if not defined KABLO_NO_PAUSE pause
exit /b 0
