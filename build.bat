@echo off
setlocal
cd /d "%~dp0"

set "CMD=%~1"
if "%CMD%"=="" set "CMD=fast"

if /i "%CMD%"=="help" goto :usage
if /i "%CMD%"=="-h" goto :usage
if /i "%CMD%"=="--help" goto :usage
if /i "%CMD%"=="clean" goto :cmd_clean

if exist "%USERPROFILE%\.cargo\bin\cargo.exe" set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"

where cargo >nul 2>&1
if errorlevel 1 (
    echo Rust/Cargo not found in PATH. Install Rust ^>= 1.85 from https://rustup.rs 1>&2
    exit /b 1
)

if /i "%CMD%"=="dev" goto :cmd_dev
if /i "%CMD%"=="test" goto :cmd_test
if /i "%CMD%"=="check" goto :cmd_check

set "PROFILE=release-fast"
if /i "%CMD%"=="release" set "PROFILE=release"
if /i not "%CMD%"=="fast" if /i not "%CMD%"=="--fast" if /i not "%CMD%"=="release" (
    echo Unknown command: %CMD% ^(run build.bat --help^) 1>&2
    exit /b 2
)

for %%F in (install.bat uninstall.bat install.ps1 uninstall.ps1 kablo.ico pack-setup.ps1) do (
    if not exist "deploy\windows\%%F" (
        echo Missing Windows packaging asset: deploy\windows\%%F 1>&2
        exit /b 1
    )
)

cargo build --profile "%PROFILE%" --locked --workspace
if errorlevel 1 exit /b %errorlevel%

for %%F in (kablo.exe kablo-daemon.exe kablo-gui.exe kablo-service.exe kablo-setup.exe) do (
    if not exist "target\%PROFILE%\%%F" (
        echo Build output missing: target\%PROFILE%\%%F 1>&2
        exit /b 1
    )
)

if exist release\windows rmdir /s /q release\windows
if errorlevel 1 exit /b 1
mkdir release\windows
if errorlevel 1 exit /b 1
if not exist dist mkdir dist
if errorlevel 1 exit /b 1
for %%F in (kablo.exe kablo-daemon.exe kablo-gui.exe kablo-service.exe) do (
    copy /y "target\%PROFILE%\%%F" "release\windows\%%F" >nul
    if errorlevel 1 exit /b 1
)
copy /y "deploy\windows\install.bat" "release\windows\install.bat" >nul
if errorlevel 1 exit /b 1
copy /y "deploy\windows\uninstall.bat" "release\windows\uninstall.bat" >nul
if errorlevel 1 exit /b 1
copy /y "deploy\windows\install.ps1" "release\windows\install.ps1" >nul
if errorlevel 1 exit /b 1
copy /y "deploy\windows\uninstall.ps1" "release\windows\uninstall.ps1" >nul
if errorlevel 1 exit /b 1
copy /y "deploy\windows\kablo.ico" "release\windows\kablo.ico" >nul
if errorlevel 1 exit /b 1

"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "deploy\windows\pack-setup.ps1" -StubPath "target\%PROFILE%\kablo-setup.exe" -PackageDirectory "release\windows" -OutputPath "dist\kablo-windows-x86_64-setup.exe"
if errorlevel 1 exit /b %errorlevel%

echo Built Windows (%PROFILE%) in release\windows\ (install.bat) + dist\kablo-windows-x86_64-setup.exe
exit /b 0

:cmd_clean
if exist release\windows rmdir /s /q release\windows
if errorlevel 1 exit /b 1
if exist dist\kablo-windows-x86_64-setup.exe del /f /q dist\kablo-windows-x86_64-setup.exe
echo Cleaned release\windows and dist\kablo-windows-x86_64-setup.exe
exit /b 0

:cmd_dev
cargo build --locked --workspace
exit /b %errorlevel%

:cmd_test
cargo test --locked --workspace
exit /b %errorlevel%

:cmd_check
cargo fmt --check
if errorlevel 1 exit /b %errorlevel%
cargo clippy --locked --workspace --all-targets -- -D warnings -W clippy::unwrap_used -W clippy::expect_used -W clippy::panic -W clippy::indexing_slicing
exit /b %errorlevel%

:usage
echo Usage: build.bat [command]
echo   build.bat            Build Windows (fast release-fast) into release\windows\
echo   build.bat release    Full fat-LTO release build into release\windows\
echo   build.bat dev        Fast unoptimized debug build
echo   build.bat test       Run workspace tests
echo   build.bat check      Run rustfmt + strict clippy
echo   build.bat clean      Remove release\windows\
exit /b 0
