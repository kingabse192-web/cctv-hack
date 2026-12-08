@echo off
setlocal EnableExtensions
title AB Search - Real Local Network Scan

rem Always run relative to this folder, even if double-clicked from Desktop.
cd /d "%~dp0"

echo.
echo  AB SEARCH - authorized local network inventory
echo.
echo  *** Scan only networks and devices you own or are authorized to test. ***
echo.

rem Find Python. Prefer `python`, fall back to the Windows `py -3` launcher.
set "BOOTSTRAP_PY="
where python >nul 2>nul
if not errorlevel 1 set "BOOTSTRAP_PY=python"
if not defined BOOTSTRAP_PY (
    where py >nul 2>nul
    if not errorlevel 1 set "BOOTSTRAP_PY=py -3"
)
if not defined BOOTSTRAP_PY goto no_python

rem Create a private virtual environment so Windows' system pip restrictions
rem cannot break installation. `.venv` is already ignored by Git.
if not exist ".venv\Scripts\python.exe" (
    echo Creating private Python environment in .venv...
    echo.
    %BOOTSTRAP_PY% -m venv .venv
    if errorlevel 1 goto error
)

set "VENV_PY=%~dp0.venv\Scripts\python.exe"

echo Installing/updating AB Search...
echo.
"%VENV_PY%" -m pip install -e . --quiet
if errorlevel 1 goto error

rem Clear friendly check for Nmap. Nmap is recommended, but AB Search has
rem ARP/ping fallbacks; installation help is shown if discovery is incomplete.
where nmap.exe >nul 2>nul
if errorlevel 1 (
    echo NOTE: Nmap was not found in PATH. Best results need Nmap:
    echo       https://nmap.org/download.html
    echo.
)

echo Starting a FAST real scan of your local /24 network...
echo Open this address in your browser: http://127.0.0.1:8765/
echo Press Ctrl+C in this window to stop.
echo.
"%VENV_PY%" -m absearch --local-subnet --yes --fast --web
if errorlevel 1 goto scan_stopped

echo.
echo AB Search stopped normally.
pause
endlocal
exit /b 0

:scan_stopped
echo.
echo AB Search stopped. If there was an error, check the message above.
echo.
echo Need Nmap? Install it from https://nmap.org/download.html
echo Then make sure nmap.exe is in Windows PATH and run TRY_ME.bat again.
pause
endlocal
exit /b 1

:no_python
echo.
echo ERROR: Python 3.10+ was not found.
echo.
echo Install Python from https://www.python.org/downloads/windows/
echo IMPORTANT: Check "Add python.exe to PATH", then run TRY_ME.bat again.
echo.
pause
endlocal
exit /b 1

:error
echo.
echo ERROR: AB Search could not start.
echo Check the message above.
echo.
echo Need Nmap? Install it from https://nmap.org/download.html
echo Need Python? Install Python 3.10+ and add it to PATH.
echo.
pause
endlocal
exit /b 1
