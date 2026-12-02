@echo off
setlocal
cd /d "%~dp0"
if not exist "backend\.venv\Scripts\python.exe" (
    echo Python backend is missing. Run 1-SETUP.cmd first.
    pause
    exit /b 1
)
call "%~dp0windows-settings.cmd"
"%~dp0backend\.venv\Scripts\python.exe" "%~dp0backend\setup_suricata_rules.py"
if errorlevel 1 (
    echo.
    echo Check the Suricata engine path and internet connection, then try again.
    pause
    exit /b 1
)
echo.
echo Suricata rules are ready. Start FORENXAI with 3-START.cmd.
pause
exit /b 0
