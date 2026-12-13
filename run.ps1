# Runs the finding 1 reproduction tests on Windows.
# Usage (PowerShell, from this folder):  .\run.ps1   or   .\run.ps1 -GatewayDir D:\kit\agy-poc-main\gateway
# Creates .venv here, installs the gateway's packages from PyPI (or your pip mirror) plus pytest, then runs the tests.
param([string]$GatewayDir = (Join-Path $PSScriptRoot "..\agy-poc-main\gateway"))
$ErrorActionPreference = "Stop"
$GatewayDir = (Resolve-Path $GatewayDir).Path
$env:AGY_GATEWAY_DIR = $GatewayDir
$venv = Join-Path $PSScriptRoot ".venv"
if (-not (Test-Path $venv)) {
  # Python 3.12 through the py launcher, else any py, else python on PATH
  try { & py -3.12 -m venv $venv 2>$null } catch {}
  if (-not (Test-Path $venv)) { try { & py -m venv $venv 2>$null } catch {} }
  if (-not (Test-Path $venv)) { try { & python -m venv $venv 2>$null } catch {} }
  if (-not (Test-Path $venv)) { throw "Could not create the virtual environment: install Python 3.12 from python.org" }
}
& "$venv\Scripts\python.exe" -m pip install -q -r (Join-Path $GatewayDir "requirements.txt") pytest
if ($LASTEXITCODE -ne 0) { throw "pip install failed (proxy or mirror? see README.md)" }
& "$venv\Scripts\python.exe" -m pytest $PSScriptRoot -v -p no:cacheprovider
exit $LASTEXITCODE
