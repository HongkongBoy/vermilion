@echo off
setlocal
cd /d "%~dp0"

:: ============================================================
::  Minihunt one-click start (silent launcher)
::  - double-click: the cmd window closes immediately; everything else
::    runs hidden and the browser opens by itself when the service is ready
::  - one UAC prompt is unavoidable: the transparent capture driver
::    (windows-redirector / WinDivert) needs administrator rights
::  - logs: _boot_log.txt / _server_log.txt
::  NOTE: keep this file ASCII-only (no Chinese comments) - cmd parses
::  batch files in the OEM/GBK codepage and UTF-8 Chinese bytes break it.
:: ============================================================

:: ---- 0) hide this console right away, then relaunch itself hidden ----
if "%~1"=="" (
    wscript //nologo "%~dp0_minihunt_launch.vbs" "%~f0"
    exit /b
)

set "ROOT=%~dp0"
set "BOOTLOG=%ROOT%_boot_log.txt"
echo [%date% %time%] boot start (%1) >> "%BOOTLOG%"

:: ---- 1) locate python absolute path (PATH unreliable after elevation) ----
set "PYEXE="
for /f "delims=" %%i in ('where.exe python 2^>nul') do if not defined PYEXE set "PYEXE=%%i"
if not defined PYEXE (
    echo [%date% %time%] ERROR: python.exe not found in PATH >> "%BOOTLOG%"
    exit /b 1
)
echo [%date% %time%] python=%PYEXE% >> "%BOOTLOG%"

:: ---- 2) not admin yet: relaunch elevated, still hidden (single UAC prompt) ----
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [%date% %time%] not admin, relaunch via UAC >> "%BOOTLOG%"
    powershell -NoProfile -WindowStyle Hidden -Command "Start-Process -FilePath '%~f0' -ArgumentList '--elevated' -Verb RunAs -WindowStyle Hidden"
    exit /b
)
echo [%date% %time%] admin ok >> "%BOOTLOG%"

:: ---- 3) stop old service instance (hidden window, may be stale) ----
powershell -NoProfile -WindowStyle Hidden -Command "Get-CimInstance Win32_Process -Filter \"Name='python.exe'\" | Where-Object { $_.CommandLine -match 'webapp_server' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }" >> "%BOOTLOG%" 2>&1
powershell -NoProfile -WindowStyle Hidden -Command "Start-Sleep -Seconds 2"

:: ---- 4) launch WeChat itself (wechat_exe in minihunt_config.json) ----
powershell -NoProfile -WindowStyle Hidden -Command "$ErrorActionPreference='Stop'; try { $cfg = Get-Content -Raw -Encoding UTF8 '%ROOT%minihunt_config.json' | ConvertFrom-Json; $wx = [string]$cfg.wechat_exe; if(-not $wx){ throw 'wechat_exe not set in minihunt_config.json' }; $wx = [Environment]::ExpandEnvironmentVariables($wx); if(-not (Test-Path -LiteralPath $wx)){ throw ('wechat_exe not found: ' + $wx) }; Start-Process -FilePath $wx; Write-Output ('WeChat launched: ' + $wx) } catch { Write-Output ('WeChat launch failed: ' + $_.Exception.Message); exit 1 }" >> "%BOOTLOG%" 2>&1
if %errorlevel% neq 0 (
    echo [%date% %time%] ERROR: WeChat launch failed >> "%BOOTLOG%"
    exit /b 1
)
powershell -NoProfile -WindowStyle Hidden -Command "Start-Sleep -Seconds 3"

:: ---- 5) start the web service hidden (wrapper merges logs into _server_log.txt) ----
powershell -NoProfile -WindowStyle Hidden -Command "Start-Process -FilePath '%ROOT%_run_service.cmd' -ArgumentList '%PYEXE%' -WindowStyle Hidden" >> "%BOOTLOG%" 2>&1

:: ---- 6) wait for ready, auto-start proxy + debug engine, open browser ----
powershell -NoProfile -WindowStyle Hidden -Command "$ok=$false; for($i=0;$i -lt 30;$i++){ try { Invoke-WebRequest 'http://127.0.0.1:8800/api/status' -UseBasicParsing -TimeoutSec 2 | Out-Null; $ok=$true; break } catch { Start-Sleep -Milliseconds 1000 } }; if($ok){ try { Invoke-WebRequest 'http://127.0.0.1:8800/api/proxy/start' -Method POST -ContentType 'application/json' -Body '{\"mode\":\"local\"}' -UseBasicParsing -TimeoutSec 120 | Out-Null } catch {}; try { Invoke-WebRequest 'http://127.0.0.1:8800/api/engine/start' -Method POST -ContentType 'application/json' -Body '{}' -UseBasicParsing -TimeoutSec 60 | Out-Null } catch {}; Start-Process 'http://127.0.0.1:8800'; Write-Output 'ready, browser opened' } else { Write-Output 'service not ready in 30s, check _server_log.txt' }" >> "%BOOTLOG%" 2>&1

exit /b