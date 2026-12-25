@echo off
setlocal
cd /d "%~dp0" || (
    echo Error: Could not enter project directory "%~dp0".
    pause
    exit /b 1
)

if exist ".venv\Scripts\pythonw.exe" (
    start "" ".venv\Scripts\pythonw.exe" "pc.py" ui %*
    exit /b 0
)

if exist ".venv\Scripts\python.exe" (
    start "" ".venv\Scripts\python.exe" "pc.py" ui %*
    exit /b 0
)

where pyw >nul 2>nul
if not errorlevel 1 (
    start "" pyw -3 "pc.py" ui %*
    exit /b 0
)

where pythonw >nul 2>nul
if not errorlevel 1 (
    start "" pythonw "pc.py" ui %*
    exit /b 0
)

where py >nul 2>nul
if not errorlevel 1 (
    start "" py -3 "pc.py" ui %*
    exit /b 0
)

where python >nul 2>nul
if not errorlevel 1 (
    start "" python "pc.py" ui %*
    exit /b 0
)

echo Error: Python 3 was not found. Run setup_windows.ps1 first.
pause
exit /b 1
