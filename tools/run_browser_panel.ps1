# AI 隐私盾：网页 AI 输入面板的本机服务。配合 browser-extension 文件夹里的浏览器扩展用。
#   启动：          powershell -NoProfile -ExecutionPolicy Bypass -File tools\run_browser_panel.ps1
#   复制本机密钥：  powershell -NoProfile -ExecutionPolicy Bypass -File tools\run_browser_panel.ps1 -Action key
# 保密词典：状态目录里的 dictionary.txt（一行一个词），保存后立即生效。
param(
    [ValidateSet("run", "key")][string]$Action = "run",
    [string]$StateDir = "D:\AI-Privacy-Shield\state\browser-panel",
    [string]$PythonPath = (Join-Path (Split-Path $PSScriptRoot -Parent) ".venv\Scripts\python.exe")
)
$ErrorActionPreference = "Stop"
$Repo = Split-Path $PSScriptRoot -Parent
if ($Action -eq "key") {
    $KeyFile = Join-Path $StateDir "local-key.txt"
    if (-not (Test-Path -LiteralPath $KeyFile)) { throw "还没有本机密钥：请先启动一次本机服务。" }
    # The key goes to the clipboard only; it is not shown.
    Set-Clipboard -Value ((Get-Content -LiteralPath $KeyFile -Raw).Trim())
    Write-Host "本机密钥已复制到剪贴板。请到浏览器的隐私盾面板里粘贴，然后点 [保存]。"
    exit 0
}
if (-not (Test-Path -LiteralPath $PythonPath)) { throw ("找不到 Python：" + $PythonPath) }
$env:PYTHONDONTWRITEBYTECODE = '1'; $env:PYTHONUTF8 = '1'
Push-Location $Repo
try {
    & $PythonPath -m shield.browser_service --state-dir $StateDir --extension-dir (Join-Path $Repo "browser-extension")
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
