@echo off
setlocal EnableExtensions
title AB Search

rem Always run relative to this folder, even if double-clicked from Desktop.
cd /d "%~dp0"

rem Find Python. Prefer `python`, fall back to the Windows `py -3` launcher.
set "BOOTSTRAP_PY="
where python >nul 2>nul
if not errorlevel 1 set "BOOTSTRAP_PY=python"
if not defined BOOTSTRAP_PY (
    where py >nul 2>nul
    if not errorlevel 1 set "BOOTSTRAP_PY=py -3"
)
if not defined BOOTSTRAP_PY goto no_python

rem Create a private virtual environment. `.venv` is ignored by Git.
if not exist ".venv\Scripts\python.exe" (
    echo Creating private Python environment in .venv...
    echo.
    %BOOTSTRAP_PY% -m venv .venv
    if errorlevel 1 goto error
)

set "VENV_PY=%~dp0.venv\Scripts\python.exe"

echo Installing/updating AB Search...
"%VENV_PY%" -m pip install -e . --quiet
if errorlevel 1 goto error

rem Nmap is recommended, but ARP/ping fallback discovery can still work.
where nmap.exe >nul 2>nul
if errorlevel 1 (
    echo.
    echo NOTE: Nmap was not found in PATH. Best results need Nmap:
    echo       https://nmap.org/download.html
)

echo.
echo Opening AB Search dashboard...
echo Choose scan type inside the UI. No scan runs until you type:
echo   i have permission
echo.
echo Only scan networks and devices you own or are authorized to test.
echo No passwords are sent, tested, or entered automatically.
echo.

"%VENV_PY%" -m absearch --web-home --local-subnet --fast --no-bluetooth --no-color --output inventory_reports
if errorlevel 1 goto error

echo.
echo AB Search stopped.
pause
endlocal
exit /b 0

:no_python
echo.
echo ERROR: Python 3.10+ was not found.
echo Install Python from https://www.python.org/downloads/windows/
echo Check "Add python.exe to PATH", then run TRY_ME.bat again.
pause
endlocal
exit /b 1

:error
echo.
echo ERROR: AB Search could not start.
echo Check the message above.
echo Need Nmap? https://nmap.org/download.html
pause
endlocal
exit /b 1
