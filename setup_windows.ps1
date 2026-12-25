$ErrorActionPreference = "Stop"

$Root = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
Set-Location -LiteralPath $Root

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)][string]$Exe,
        [string[]]$Arguments = @()
    )
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Command failed with exit code ${LASTEXITCODE}: $Exe $($Arguments -join ' ')"
    }
}

function Resolve-BasePython {
    $candidates = @(
        @{ Exe = "py"; Prefix = @("-3") },
        @{ Exe = "python"; Prefix = @() },
        @{ Exe = "python3"; Prefix = @() }
    )
    foreach ($cand in $candidates) {
        $cmd = Get-Command $cand.Exe -ErrorAction SilentlyContinue
        if (-not $cmd) { continue }
        $probeArgs = @($cand.Prefix + @("-c", "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 2)"))
        & $cand.Exe @probeArgs 2>$null
        if ($LASTEXITCODE -eq 0) {
            return $cand
        }
    }
    throw "Python 3.10+ was not found on PATH. Install Python 3 from https://www.python.org/downloads/ and re-run setup_windows.ps1."
}

$VenvPython = Join-Path $Root ".venv\Scripts\python.exe"
$Requirements = Join-Path $Root "requirements.txt"
$Entrypoint = Join-Path $Root "pc.py"

if (-not (Test-Path -LiteralPath $VenvPython)) {
    $basePy = Resolve-BasePython
    Write-Host "Creating local Windows .venv..."
    Invoke-Checked $basePy.Exe @($basePy.Prefix + @("-m", "venv", ".venv"))
}

Write-Host "Installing dependencies into .venv..."
Invoke-Checked $VenvPython @("-m", "pip", "install", "--upgrade", "pip")
Invoke-Checked $VenvPython @("-m", "pip", "install", "-r", $Requirements)

Write-Host "`nRunning diagnostics:"
Invoke-Checked $VenvPython @($Entrypoint, "doctor")

Write-Host "`nSetup complete."
Write-Host "Launch Prompt Compiler Studio (windowless UI + global hotkeys):"
Write-Host "  Double-click Launch_Prompt_Compiler_Windows.bat or run:"
Write-Host "  .\.venv\Scripts\python.exe pc.py ui"
Write-Host "Launch headless console hotkey daemon:"
Write-Host "  Double-click Launch_Daemon_Console.bat or run:"
Write-Host "  .\.venv\Scripts\python.exe pc.py daemon"
