@echo off
setlocal
title PULSE 2.23 - aktualizacja
cd /d "%~dp0" || exit /b 1
set "runner=py -3"
py -3 -I -B -c "import sys; sys.exit(sys.version_info[:2] < (3,11))" >nul 2>&1
if not errorlevel 1 goto run
set "runner=python"
python -I -B -c "import sys; sys.exit(sys.version_info[:2] < (3,11))" >nul 2>&1
if not errorlevel 1 goto run
echo Wymagany Python 3.11 lub nowszy.
goto failed
:run
rem One line: a rollback replaces this file while it runs.
%runner% -I -B updater.py %* && exit /b 0
:failed
echo Sprawdz README.html w rozpakowanym folderze PULSE.
pause
exit /b 1
