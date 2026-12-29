@echo off
chcp 65001 >nul 2>&1
rem VERMILION Windows guard launcher.
rem
rem Usage:
rem   start.bat                    run in foreground (Ctrl-C to stop)
rem   start.bat -addr :9000       extra args are passed to vermilion
rem
rem It only runs vermilion.exe and decides whether to restart it by exit code:
rem   0    normal stop                -> exit loop
rem   75   restart requested (update / rollback) -> run again immediately
rem   other crash                     -> exponential backoff (max 60s)
rem Download, verification and staging are done by vermilion itself (selfupdate).
rem Run the extracted launcher batch for first-run database/config preparation.

setlocal enabledelayedexpansion
cd /d "%~dp0"

set "BIN=vermilion.exe"
if not exist "%BIN%" (
  echo [vermilion] missing executable %BIN%
  exit /b 1
)

set "RESTART_CODE=75"
set "MAX_DELAY=60"
set /a delay=1

:loop
"%BIN%" %*
set "code=!ERRORLEVEL!"

if "!code!"=="0" (
  echo [vermilion] stopped normally
  exit /b 0
)

if "!code!"=="%RESTART_CODE%" (
  echo [vermilion] restart requested - applying update ...
  set /a delay=1
  goto loop
)

echo [vermilion] exited abnormally ^(code=!code!^), restarting in !delay!s ...
set /a pings=!delay!+1
ping -n !pings! 127.0.0.1 >nul 2>&1
set /a delay=!delay!*2
if !delay! gtr %MAX_DELAY% set /a delay=%MAX_DELAY%
goto loop
