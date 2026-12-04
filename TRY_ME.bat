@echo off
REM AB Search 😊 — real local-network scan launcher for Windows
REM Double-click this file, or run: TRY_ME.bat
cd /d "%~dp0"
where python >nul 2>nul
if %errorlevel%==0 (
  python -c "import absearch" >nul 2>nul
  if errorlevel 1 python -m pip install -e . --quiet
  echo Scanning YOUR real local network (authorized use only)...
  echo Open this address in your browser: http://127.0.0.1:8765/
  python -m absearch --local-subnet --yes --web
) else (
  py -3 -c "import absearch" >nul 2>nul
  if errorlevel 1 py -3 -m pip install -e . --quiet
  echo Scanning YOUR real local network (authorized use only)...
  echo Open this address in your browser: http://127.0.0.1:8765/
  py -3 -m absearch --local-subnet --yes --web
)
pause
