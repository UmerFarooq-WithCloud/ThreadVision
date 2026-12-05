@echo off
REM Double-click this file to open the SOC dashboard in your browser.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Virtual environment not found. Run: python -m venv .venv  and install requirements first.
  pause
  exit /b 1
)
echo Starting SOC dashboard... keep this window open. Close it to stop the dashboard.
".venv\Scripts\python.exe" dashboard\server.py
pause
