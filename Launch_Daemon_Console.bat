@echo off
setlocal
chcp 65001 >nul 2>nul
set "PYTHONUTF8=1"

cd /d "%~dp0" || (
    echo Error: Could not enter project directory "%~dp0".
    pause
    exit /b 1
)

if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" "pc.py" daemon %*
    goto :done
)

where py >nul 2>nul
if not errorlevel 1 (
    py -3 "pc.py" daemon %*
    goto :done
)

where python >nul 2>nul
if not errorlevel 1 (
    python "pc.py" daemon %*
    goto :done
)

echo Error: Python 3 was not found. Run setup_windows.ps1 first.
pause
exit /b 1

:done
set "EXIT_CODE=%ERRORLEVEL%"
if not "%EXIT_CODE%"=="0" (
    echo.
    echo Daemon exited with code %EXIT_CODE%.
)
pause
exit /b %EXIT_CODE%
