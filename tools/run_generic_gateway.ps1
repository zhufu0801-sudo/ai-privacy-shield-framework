# AI 隐私盾：通用网关。给能自己填OpenAI 兼容接口地址的 AI 工具用。
#   添加连接： powershell -NoProfile -ExecutionPolicy Bypass -File tools\run_generic_gateway.ps1 -Action add
#   启动：     powershell -NoProfile -ExecutionPolicy Bypass -File tools\run_generic_gateway.ps1
#   列出/停用： -Action list    -Action remove -Name 名字
# 在 AI 工具里填：接口地址 http://127.0.0.1:8792/v1 ，API Key 填连接文件夹里 local-key.txt 的那一行。
param(
    [ValidateSet("run", "add", "list", "remove")][string]$Action = "run",
    [string]$Name = "",
    [string]$Upstream = "",
    [int]$Port = 8792,
    [string]$StateDir = "D:\AI-Privacy-Shield\state\generic-gateway",
    [string]$PythonPath = (Join-Path (Split-Path $PSScriptRoot -Parent) ".venv\Scripts\python.exe")
)
$ErrorActionPreference = "Stop"
$Repo = Split-Path $PSScriptRoot -Parent
if (-not (Test-Path -LiteralPath $PythonPath)) { throw ("找不到 Python：" + $PythonPath) }
$env:PYTHONDONTWRITEBYTECODE = '1'; $env:PYTHONUTF8 = '1'
Push-Location $Repo
try {
    if ($Action -eq "add") {
        if (-not $Name) { $Name = (Read-Host "给这个连接起个名字（小写字母、数字，例如 deepseek）").Trim() }
        if (-not $Upstream) { $Upstream = (Read-Host "模型服务的接口地址（例如 https://api.deepseek.com）").Trim() }
        & $PythonPath -m shield.generic_gateway --state-dir $StateDir add $Name --upstream $Upstream
        exit $LASTEXITCODE
    }
    if ($Action -eq "list") { & $PythonPath -m shield.generic_gateway --state-dir $StateDir list; exit $LASTEXITCODE }
    if ($Action -eq "remove") {
        if (-not $Name) { throw "请用 -Name 指定要停用的连接" }
        & $PythonPath -m shield.generic_gateway --state-dir $StateDir remove $Name
        exit $LASTEXITCODE
    }
    # Exit code 75: restart asked for by a file restart.request in the state folder.
    do {
        & $PythonPath -m shield.generic_gateway --state-dir $StateDir run --port $Port
        $code = $LASTEXITCODE
        if ($code -eq 75) { Write-Host "通用网关按要求重新启动。" }
    } while ($code -eq 75)
    exit $code
} finally {
    Pop-Location
}
