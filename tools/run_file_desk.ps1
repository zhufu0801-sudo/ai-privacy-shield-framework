# AI 隐私盾：把文件做成可以给 AI 看的遮盖版。原文件不会被改动，也不要把原文件给 AI。
#   生成遮盖版：  tools\run_file_desk.ps1 文件1 文件2 ...        （结果放在原文件旁边，名字带 .遮盖后）
#   保留金额数字：加 -KeepNumbers
#   换回原文：    tools\run_file_desk.ps1 -Restore 存着AI回答的文本文件
# 支持：Excel（xlsx）、CSV、PDF、Word（docx）、PowerPoint（pptx）、文本、图片（用 Windows 自带的文字识别）。
# 保密词典和代号对照表与浏览器面板共用：D:\AI-Privacy-Shield\state\browser-panel
# Without this, a second file name would be taken for -Restore, a third for -Out.
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$Files = @(),
    [string]$Restore = "",
    [switch]$KeepNumbers,
    [string]$Out = "",
    [string]$StateDir = "D:\AI-Privacy-Shield\state\browser-panel",
    [string]$PythonPath = (Join-Path (Split-Path $PSScriptRoot -Parent) ".venv\Scripts\python.exe")
)
$ErrorActionPreference = "Stop"
$Repo = Split-Path $PSScriptRoot -Parent
if (-not (Test-Path -LiteralPath $PythonPath)) { throw ("找不到 Python：" + $PythonPath) }
$env:PYTHONDONTWRITEBYTECODE = '1'; $env:PYTHONUTF8 = '1'
$Base = @("-m", "shield.file_desk", "--state-dir", $StateDir)
$Full = @($Files | ForEach-Object { (Resolve-Path -LiteralPath $_).ProviderPath })
Push-Location $Repo
try {
    if ($Restore) {
        & $PythonPath @Base restore ((Resolve-Path -LiteralPath $Restore).ProviderPath)
    } elseif ($Full.Count -eq 0) {
        throw "请给出要处理的文件"
    } else {
        $More = @("mask") + $Full
        if ($KeepNumbers) { $More += "--keep-numbers" }
        if ($Out) { $More += @("--out", $Out) }
        & $PythonPath @Base @More
    }
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
