@echo off
setlocal EnableExtensions
title AB Search - Scan Router / Gateway

cd /d "%~dp0"

echo.
echo  AB SEARCH - scan only your router/gateway
echo.
echo  *** Only type 'i have permission' if you own it or are authorized. ***
echo.

set "BOOTSTRAP_PY="
where python >nul 2>nul
if not errorlevel 1 set "BOOTSTRAP_PY=python"
if not defined BOOTSTRAP_PY (
    where py >nul 2>nul
    if not errorlevel 1 set "BOOTSTRAP_PY=py -3"
)
if not defined BOOTSTRAP_PY goto no_python

if not exist ".venv\Scripts\python.exe" (
    echo Creating private Python environment...
    %BOOTSTRAP_PY% -m venv .venv
    if errorlevel 1 goto error
)

set "VENV_PY=%~dp0.venv\Scripts\python.exe"

"%VENV_PY%" -m pip install -e . --quiet
if errorlevel 1 goto error

echo.
echo Router scan + manual login help
echo.
"%VENV_PY%" -m absearch --router --fast
if errorlevel 1 goto scan_stopped

echo.
pause
endlocal
exit /b 0

:scan_stopped
echo.
echo Router scan stopped. Check any message above.
pause
endlocal
exit /b 1

:no_python
echo.
echo ERROR: Python 3.10+ was not found.
echo Install Python from https://www.python.org/downloads/windows/
echo Check "Add python.exe to PATH".
pause
endlocal
exit /b 1

:error
echo.
echo ERROR: Router helper could not start.
echo Need Nmap? https://nmap.org/download.html
pause
endlocal
exit /b 1
