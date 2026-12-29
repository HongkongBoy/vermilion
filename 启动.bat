@echo off
setlocal enabledelayedexpansion
chcp 65001 >nul 2>&1
cd /d "%~dp0"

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

call start.bat !SANDBOX_ARGS! %*
