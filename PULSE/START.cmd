@echo off
setlocal
set "PULSE_DATA="
title PULSE 2.18 - close this window to stop
cd /d "%~dp0" || exit /b 1
set "PULSE_TEAMS_WORKFLOW_URL="
set "PULSE_TEAMS_DESTINATION="
REM Optional free NVD API key (faster NVD sync): set "PULSE_NVD_API_KEY=your-key"
REM Optional VulnCheck token (enables VulnCheck KEV): set "PULSE_VULNCHECK_TOKEN=your-token"
set "runner=py -3"
py -3 -B -c "import sys; sys.exit(sys.version_info[:2] < (3,11))" >nul 2>&1
if not errorlevel 1 goto ready
set "runner=python"
python -B -c "import sys; sys.exit(sys.version_info[:2] < (3,11))" >nul 2>&1
if not errorlevel 1 goto ready
echo Python 3.11+ required. Contact IT.
goto failed
:ready
%runner% -B -c "import pulse, sqlite3, tempfile; from pathlib import Path; assert Path('index.html').is_file() and Path('banner.py').is_file() and Path('catalog.json').is_file() and Path('advisories.json').is_file(); tempfile.TemporaryFile(dir='.').close(); print('PULSE environment OK')"
if errorlevel 1 goto failed
%runner% -B -c "import tkinter" >nul 2>&1
if errorlevel 1 echo Warning: tkinter missing. Windows banners unavailable.
if /i "%~1"=="--check" exit /b 0
echo PULSE 2.18 - http://127.0.0.1:8765/
echo Keep this window open or minimized. Close it to stop.
%runner% -B pulse.py
if not errorlevel 1 exit /b 0
:failed
echo Check README.html and confirm that the ZIP was fully extracted.
if /i not "%~1"=="--check" pause
exit /b 1
