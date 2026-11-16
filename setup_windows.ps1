$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

if (-not (Test-Path ".venv\Scripts\python.exe")) {
    Write-Host "Creating local Windows .venv..."
    python -m venv .venv
}

Write-Host "Installing dependencies into .venv..."
& ".venv\Scripts\python.exe" -m pip install --upgrade pip
& ".venv\Scripts\pip.exe" install -r requirements.txt

Write-Host "`nRunning diagnostics:"
& ".venv\Scripts\python.exe" pc.py doctor

Write-Host "`nSetup complete. Double-click Launch_Prompt_Compiler_Windows.bat or run:"
Write-Host "  .\.venv\Scripts\python.exe pc.py daemon"
