@echo off
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" pc.py daemon %*
) else (
    python pc.py daemon --win32 %*
)
pause
