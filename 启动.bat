@echo off
setlocal enabledelayedexpansion
chcp 65001 >nul 2>&1
cd /d "%~dp0"

rem Single Windows entry point: prepare local services, then supervise vermilion.exe.
rem Exit codes: 0 = normal stop, 75 = restart immediately (update/rollback), other = backoff restart.

rem Optional local services: defaults are cleared so stale parent-shell values never leak in.
set "VERMILION_MOBSF_URL="
set "VERMILION_MOBSF_API_KEY="
set "VERMILION_MOBSF_ENABLED="
set "VERMILION_MCP_SECRET_GODZILLA_TOKEN="
set "VERMILION_REPLAYD_URL="
set "VERMILION_MCP_SECRET_REPLAYD_TOKEN="

if not exist "windows-bootstrap.ps1" (
  echo [vermilion] windows-bootstrap.ps1 is missing.
  pause
  exit /b 1
)
if not exist "vermilion.exe" (
  echo [vermilion] vermilion.exe is missing.
  pause
  exit /b 1
)

echo [vermilion] preparing database and config ...
powershell -NoProfile -ExecutionPolicy Bypass -File "windows-bootstrap.ps1"
if errorlevel 1 (
  echo [vermilion] startup preparation failed. Read the messages above.
  pause
  exit /b 1
)

if exist "zap\ensure-zap.ps1" (
  echo [vermilion] checking OWASP ZAP MCP ...
  powershell -NoProfile -ExecutionPolicy Bypass -File "zap\ensure-zap.ps1"
  if exist "zap\mcp.key" set /p VERMILION_MCP_SECRET_ZAP_KEY=<"zap\mcp.key"
)

set "SANDBOX_ARGS="
if exist "sandbox\ensure-sandbox.ps1" (
  echo [vermilion] checking sandbox with Docker Desktop ...
  powershell -NoProfile -ExecutionPolicy Bypass -File "sandbox\ensure-sandbox.ps1"
  if exist "sandbox\vermilion.args" for /f "usebackq delims=" %%A in ("sandbox\vermilion.args") do set "SANDBOX_ARGS=%%A"
)

if exist "mobsf\ensure-mobsf.ps1" (
  echo [vermilion] checking MobSF with Docker Desktop ...
  powershell -NoProfile -ExecutionPolicy Bypass -File "mobsf\ensure-mobsf.ps1"
  if not errorlevel 1 (
    if exist "mobsf\api.key" for /f "usebackq delims=" %%A in ("mobsf\api.key") do set "VERMILION_MOBSF_API_KEY=%%A"
    if exist "mobsf\url.txt" for /f "usebackq delims=" %%A in ("mobsf\url.txt") do set "VERMILION_MOBSF_URL=%%A"
    if defined VERMILION_MOBSF_API_KEY if defined VERMILION_MOBSF_URL set "VERMILION_MOBSF_ENABLED=true"
  )
)

if exist "godzilla\ensure-godzilla.ps1" (
  echo [vermilion] checking Godzilla MCP ...
  powershell -NoProfile -ExecutionPolicy Bypass -File "godzilla\ensure-godzilla.ps1"
  if not errorlevel 1 (
    if exist "godzilla\mcp.token" for /f "usebackq delims=" %%A in ("godzilla\mcp.token") do set "VERMILION_MCP_SECRET_GODZILLA_TOKEN=%%A"
  )
)

if exist "minihunt\ensure-minihunt.ps1" (
  echo [vermilion] checking minihunt with Python ...
  powershell -NoProfile -ExecutionPolicy Bypass -File "minihunt\ensure-minihunt.ps1"
)

if exist "webfuzz\ensure-webfuzz.ps1" (
  echo [vermilion] checking WebFuzz replayd sidecar ...
  powershell -NoProfile -ExecutionPolicy Bypass -File "webfuzz\ensure-webfuzz.ps1"
  if not errorlevel 1 (
    if exist "webfuzz\url.txt" set /p VERMILION_REPLAYD_URL=<"webfuzz\url.txt"
    if exist "webfuzz\token.txt" set /p VERMILION_MCP_SECRET_REPLAYD_TOKEN=<"webfuzz\token.txt"
  )
)

set "RESTART_CODE=75"
set "MAX_DELAY=60"
set /a delay=1

:loop
vermilion.exe !SANDBOX_ARGS! %*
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
