@echo off
setlocal enabledelayedexpansion
chcp 65001 >nul 2>&1
cd /d "%~dp0"

rem Optional local services: defaults are cleared so stale parent-shell values never leak in.
set "VERMILION_MOBSF_URL="
set "VERMILION_MOBSF_API_KEY="
set "VERMILION_MOBSF_ENABLED="
set "VERMILION_MCP_SECRET_GODZILLA_TOKEN="

if not exist "start.bat" (
  echo [vermilion] start.bat is missing.
  pause
  exit /b 1
)
if not exist "windows-bootstrap.ps1" (
  echo [vermilion] windows-bootstrap.ps1 is missing.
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

call start.bat !SANDBOX_ARGS! %*
