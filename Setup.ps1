param(
    [string]$PythonPath = "python",
    [string]$VenvPath = "",
    [switch]$Development
)
$ErrorActionPreference = "Stop"
if (-not $VenvPath) { $VenvPath = Join-Path $PSScriptRoot ".venv" }
$VenvPath = [System.IO.Path]::GetFullPath($VenvPath)
& $PythonPath -c 'import sys; assert (3, 12) <= sys.version_info[:2] < (3, 14), "Use Python 3.12 or 3.13"'
if ($LASTEXITCODE -ne 0) { throw "Python 3.12/3.13 is required. Supply -PythonPath with its full path." }
& $PythonPath -m venv $VenvPath
if ($LASTEXITCODE -ne 0) { throw "Virtual environment creation failed." }
$VenvPython = Join-Path $VenvPath "Scripts\python.exe"
$LockFile = if ($Development) { "requirements-dev.lock" } else { "requirements.lock" }
& $VenvPython -m pip install -r (Join-Path $PSScriptRoot $LockFile)
if ($LASTEXITCODE -ne 0) { throw "Dependency installation failed." }
Write-Host "Ready. Python: $VenvPython"
Write-Host "Start both local services with: .\Start-Local.ps1 -PythonPath '$VenvPython'"

