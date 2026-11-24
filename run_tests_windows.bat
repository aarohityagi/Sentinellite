@echo off
REM Run the full automated test suite (uses temporary databases only).
cd /d "%~dp0"
if not exist ".venv\Scripts\activate.bat" (
    echo Run setup_windows.bat first.
    exit /b 1
)
call ".venv\Scripts\activate.bat"
python -m pytest
