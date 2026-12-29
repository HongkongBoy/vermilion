@echo off
rem Minihunt web service wrapper: runs hidden, merges stdout+stderr into
rem _server_log.txt (the file the launcher and docs point at).
rem Usage: _run_service.cmd <python.exe>
cd /d "%~dp0"
"%~1" webapp_server.py > "%~dp0_server_log.txt" 2>&1