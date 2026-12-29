@echo off
chcp 65001 >nul 2>&1
rem 启动.bat — Windows 便捷启动：确保可选的 ZAP MCP / 沙箱容器，然后交给 start.bat（守护进程 + 一键更新重启）。
rem 本脚本不含任何密钥或数据库密码；数据库连接请复制 config.example.json 为 config.json 后填写。
setlocal enabledelayedexpansion
cd /d "%~dp0"

if not exist "start.bat" (
	echo [vermilion] 缺少 start.bat，无法启动
	exit /b 1
)

if not exist "config.json" (
	echo [vermilion] 未找到 config.json：请先复制 config.example.json 并填写数据库连接
)

if exist "zap\ensure-zap.ps1" (
	echo [vermilion] 检查 OWASP ZAP MCP ...
	powershell -NoProfile -ExecutionPolicy Bypass -File "zap\ensure-zap.ps1"
	if exist "zap\mcp.key" set /p VERMILION_MCP_SECRET_ZAP_KEY=<"zap\mcp.key"
)

set "SANDBOX_ARGS="
if exist "sandbox\ensure-sandbox.ps1" (
	echo [vermilion] 检查沙箱（Docker Desktop）...
	powershell -NoProfile -ExecutionPolicy Bypass -File "sandbox\ensure-sandbox.ps1"
	if exist "sandbox\vermilion.args" set /p SANDBOX_ARGS=<"sandbox\vermilion.args"
)

call start.bat %SANDBOX_ARGS% %*
