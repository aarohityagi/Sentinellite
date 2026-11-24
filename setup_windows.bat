@echo off
REM SentinelLite - one-time setup on Windows (no administrator rights needed).
REM Creates a virtual environment in .venv and installs dependencies.
REM If a folder named "wheels" exists next to this file, packages are installed from it
REM with NO internet access (see README "Offline installation").
cd /d "%~dp0"

where py >nul 2>&1
if %errorlevel%==0 ( set "PY=py -3" ) else ( set "PY=python" )

%PY% -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)"
if errorlevel 1 (
    echo ERROR: Python 3.11 or newer is required. Install it from python.org, then run this again.
    exit /b 1
)

if not exist ".venv" (
    %PY% -m venv .venv
    if errorlevel 1 ( echo ERROR: could not create the virtual environment. & exit /b 1 )
)
call ".venv\Scripts\activate.bat"

if exist "wheels" (
    echo Installing from local "wheels" folder ^(offline mode^)...
    python -m pip install --no-index --find-links wheels -r requirements.txt
) else (
    echo Installing from the package index...
    python -m pip install -r requirements.txt
)
if errorlevel 1 ( echo ERROR: dependency installation failed. & exit /b 1 )

echo.
echo Setup complete. Run tests with run_tests_windows.bat, start the app with run_windows.bat
