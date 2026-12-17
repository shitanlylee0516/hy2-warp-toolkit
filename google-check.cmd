@echo off
setlocal EnableExtensions

cd /d "%~dp0" || exit /b 1

if not exist "%~dp0settings.json" (
    echo ERROR: settings.json not found in "%~dp0".
    if /i not "%~1"=="--no-pause" pause
    exit /b 1
)

set "MODE=auto"
for %%G in (status diagnose ipv4 ipv6 login report auto) do if /i "%~1"=="%%G" set "MODE=%%G"
set "PY_BIN=python"
if defined GOOGLE_WATCH_PYTHON (
    set "PY_BIN=%GOOGLE_WATCH_PYTHON%"
)

"%PY_BIN%" -B "%~dp0google_watch.py" --settings "%~dp0settings.json" --mode %MODE%
set "EXIT_CODE=%ERRORLEVEL%"
if "%EXIT_CODE%"=="0" (echo Check complete.) else (echo Check incomplete. See google_watch.log before retrying.)

if /i not "%~1"=="--no-pause" pause
exit /b %EXIT_CODE%
