# AI 隐私盾：MCP 工具调用的安全代理。
# AI 工具不直接启动 MCP 服务器，而是启动这个代理；代理再去启动或连接真正的服务器。
#   登记（本机服务器）： tools\run_mcp_proxy.ps1 -Action add -Name files -Command "npx","-y","@modelcontextprotocol/server-filesystem","D:\资料"
#   登记（联网服务器）： tools\run_mcp_proxy.ps1 -Action add -Name search -Url https://example.com/mcp -Bearer
#   查看并批准工具：     tools\run_mcp_proxy.ps1 -Action approve -Name files
#   改某个工具的级别：   tools\run_mcp_proxy.ps1 -Action level -Name files -Tool write_file -Level blocked
#   给 AI 工具的配置：   tools\run_mcp_proxy.ps1 -Action config -Name files
#   列出 / 移除：        -Action list     -Action remove -Name files
param(
    [ValidateSet("add", "approve", "level", "config", "list", "remove")][string]$Action = "list",
    [string]$Name = "",
    [string[]]$Command = @(),
    [string]$Url = "",
    [switch]$Network,
    [switch]$Bearer,
    [switch]$PassResults,
    [switch]$KeepNumbers,
    [string[]]$SecretEnv = @(),
    [string]$Tool = "",
    [ValidateSet("read", "write", "blocked")][string]$Level = "read",
    [string]$StateDir = "D:\AI-Privacy-Shield\state\mcp-proxy",
    [string]$PythonPath = (Join-Path (Split-Path $PSScriptRoot -Parent) ".venv\Scripts\python.exe")
)
$ErrorActionPreference = "Stop"
$Repo = Split-Path $PSScriptRoot -Parent
if (-not (Test-Path -LiteralPath $PythonPath)) { throw ("找不到 Python：" + $PythonPath) }
if ($Action -ne "list" -and -not $Name) { throw "请用 -Name 指定服务器的名字（小写字母、数字、减号）" }
$env:PYTHONDONTWRITEBYTECODE = '1'; $env:PYTHONUTF8 = '1'
$Base = @("-m", "shield.mcp_proxy", "--state-dir", $StateDir)
Push-Location $Repo
try {
    if ($Action -eq "add") {
        $More = @("add", $Name)
        if ($Network) { $More += "--network" }
        if ($PassResults) { $More += "--pass-results" }
        if ($KeepNumbers) { $More += "--keep-numbers" }
        if ($Bearer) { $More += "--bearer" }
        foreach ($Item in $SecretEnv) { $More += @("--secret-env", $Item) }
        if ($Url) { $More += @("--url", $Url) }
        elseif ($Command.Count -gt 0) { $More += "--"; $More += $Command }
        else { throw "请用 -Command 给出服务器的启动命令，或用 -Url 给出它的地址" }
        & $PythonPath @Base @More
    }
    elseif ($Action -eq "level") {
        if (-not $Tool) { throw "请用 -Tool 指定工具名" }
        & $PythonPath @Base level $Name $Tool $Level
    }
    elseif ($Action -eq "list") { & $PythonPath @Base list }
    else { & $PythonPath @Base $Action $Name }
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
