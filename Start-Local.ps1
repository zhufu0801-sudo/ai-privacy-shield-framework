param(
    [string]$PythonPath = "",
    [string]$StateDirectory = "",
    [switch]$Check
)
$ErrorActionPreference = "Stop"
if (-not $PythonPath) {
    $PythonPath = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
}
if (-not (Test-Path -LiteralPath $PythonPath)) { throw "Run Setup.ps1 first, or specify -PythonPath." }
$PythonPath = (Resolve-Path -LiteralPath $PythonPath).Path
if (-not $StateDirectory) { $StateDirectory = Join-Path $PSScriptRoot ".local" }
$StateDirectory = [System.IO.Path]::GetFullPath($StateDirectory)
Push-Location $PSScriptRoot
try {
    & $PythonPath -m shield --state-dir $StateDirectory init
    if ($LASTEXITCODE -ne 0) { throw "Local initialization failed." }
    $SupervisorArguments = @((Join-Path $PSScriptRoot "tools\serve_local.py"), "--state-dir", $StateDirectory)
    if ($Check) { $SupervisorArguments += "--check" }
    & $PythonPath @SupervisorArguments
    if ($LASTEXITCODE -ne 0) { throw "Local services stopped with an error." }
} finally {
    Pop-Location
}

