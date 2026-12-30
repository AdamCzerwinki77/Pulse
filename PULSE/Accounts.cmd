@echo off
setlocal
set "PULSE_DATA="
cd /d "%~dp0" || exit /b 1
where py.exe >nul 2>nul
if errorlevel 1 (python -B accounts.py) else (py -3 -B accounts.py)
pause
