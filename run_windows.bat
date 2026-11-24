@echo off
REM Start SentinelLite. Bound to 127.0.0.1 only (this computer); usage statistics disabled.
cd /d "%~dp0"
if not exist ".venv\Scripts\activate.bat" (
    echo Run setup_windows.bat first.
    exit /b 1
)
call ".venv\Scripts\activate.bat"
streamlit run app.py --server.address 127.0.0.1 --server.port 8501 --browser.gatherUsageStats false
