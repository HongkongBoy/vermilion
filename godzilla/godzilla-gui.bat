@echo off
rem Open the Godzilla GUI from the bundled jar. The GUI is only needed to add
rem or edit shells; the MCP server itself is started by the main launcher.
setlocal
cd /d "%~dp0"

if exist "ensure-godzilla.ps1" (
  powershell -NoProfile -ExecutionPolicy Bypass -File "ensure-godzilla.ps1" >nul 2>&1
)

where javaw >nul 2>&1
if not errorlevel 1 (
  start "" javaw -jar "godzilla_4.01-mcp-v2.jar"
  exit /b 0
)
where java >nul 2>&1
if errorlevel 1 (
  echo Java was not found. Install Java 8 or newer to open the Godzilla GUI.
  pause
  exit /b 1
)
start "" java -jar "godzilla_4.01-mcp-v2.jar"
