$ErrorActionPreference = "Stop"

Set-Location $PSScriptRoot

$python = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
$requirements = Join-Path $PSScriptRoot "requirements.txt"

Write-Host "========================================"
Write-Host "      AI NETWORK IDS - WINDOWS SETUP"
Write-Host "========================================"

if (!(Test-Path $requirements)) {
    throw "requirements.txt is missing."
}

if (!(Test-Path $python)) {

    Write-Host "[INFO] Creating virtual environment..."

    if (Get-Command py -ErrorAction SilentlyContinue) {
        & py -3.13 -m venv .venv
    } else {
        & python -c "import sys; sys.exit(0 if sys.version_info[:2] == (3,13) else 1)"

        if ($LASTEXITCODE -ne 0) {
            throw "Python 3.13 is required."
        }

        & python -m venv .venv
    }

    if ($LASTEXITCODE -ne 0) {
        throw "Virtual environment creation failed."
    }

} else {
    Write-Host "[OK] Existing virtual environment found."
}

& $python -c "import sys; sys.exit(0 if sys.version_info[:2] == (3,13) else 1)"

if ($LASTEXITCODE -ne 0) {
    throw "The project requires Python 3.13."
}

& $python --version

Write-Host "[INFO] Installing application dependencies..."

& $python -m pip install --quiet -r $requirements

if ($LASTEXITCODE -ne 0) {
    throw "Dependency installation failed."
}

& $python -m pip check

if ($LASTEXITCODE -ne 0) {
    throw "Dependency verification failed."
}

Write-Host "[INFO] Verifying application modules..."

& $python -B -c "from app.settings import SETTINGS; from app import receiver, inference; from app.runtime import Supervisor; from app.preflight import run_checks; print('[OK] Application imports successful')"

if ($LASTEXITCODE -ne 0) {
    throw "Application verification failed."
}

Write-Host ""
Write-Host "[OK] WINDOWS INSTALLATION COMPLETE" -ForegroundColor Green
Write-Host ""
Write-Host "Configure config/settings.yaml if necessary."
Write-Host "Run check.bat to verify the complete system."
Write-Host "Run start.bat to launch the application."
