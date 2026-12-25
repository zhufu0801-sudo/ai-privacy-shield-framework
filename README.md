# AI 隐私盾（框架）

放在本机（或自己的服务器）上的网关：内容发给云端 AI 之前先检查，把邮箱、电话、密钥、客户名、金额、保密词换成代号，AI 的回答回来后再换回原文。

这个仓库只有框架：程序、浏览器扩展、测试和说明。不含任何真实数据、保密词典、账本或密钥；测试里的名字、邮箱和 `sk-…` 之类的密钥都是编造的。

## 有哪些入口

| 入口 | 给谁用 | 说明 |
| --- | --- | --- |
| 通用网关 | 能自己填 OpenAI 兼容接口地址的 AI 工具 | [GENERIC_GATEWAY](docs/GENERIC_GATEWAY.md) |
| 浏览器面板 | 网页版 AI | [BROWSER_PANEL](docs/BROWSER_PANEL.md) |
| 文件遮盖 | Excel、PDF、Word、PowerPoint、图片 | [FILE_DESK](docs/FILE_DESK.md) |
| MCP 代理 | AI 工具调用外部工具 | [MCP_PROXY](docs/MCP_PROXY.md) |
| 知筑网关 | [知筑](https://github.com/zhufu0801-sudo/zhizhu-framework)，可装在 Linux 服务器 | [SERVER_GATEWAY](docs/SERVER_GATEWAY.md) |

## 怎么处理内容

- 一般敏感内容：换成代号后发出，回答回来再换回原文。
- 「机密」词：每次都要人确认。「核心」词：不允许发出。
- 检查失败、超时、读不了的内容：不发送，不会改成直接发。
- 每次外发都记账，账本加密保存，不含原文。

保密词典是状态目录里的 `dictionary.txt`，一行一个词；`机密: 词`、`核心: 词` 表示级别。客户和供应商名放 `names.txt`。

## 安装

需要 Python 3.12 或 3.13。

    python -m venv .venv
    .venv\Scripts\pip install -r requirements.lock        # Linux：.venv/bin/pip

先看一遍完整流程（只用本机的模拟接收端，不连任何 AI 服务）：Windows 运行 `Setup.ps1`，再运行 `Start-Local.ps1`。接口见 [API.md](API.md)。

各入口的 Windows 启动脚本在 `tools/`。在 Windows 上，状态目录必须在 D 盘，默认是 `D:\AI-Privacy-Shield\state`；没有 D 盘的电脑要先改代码里的这条限制。

## 测试

    .venv\Scripts\pip install -r requirements-dev.lock
    .venv\Scripts\python -m pytest

部分测试只能在 Windows（状态在 D 盘）上运行，其他系统会自动跳过。

## 做不到的事

- 只用虚构数据验证过，没有在真实业务里用过，也没有做过安全认证。
- 识别靠规则和词典。没登记的名字、换了说法的内容、图片里认错的字都可能漏掉，不能保证完全不泄露。
- 只管经过它的内容。直接在网页里打的字、直接上传的原文件都不经过隐私盾。
- 没有操作系统级别的出口限制。

设计说明见 [SECURITY_DESIGN](docs/SECURITY_DESIGN.md)（包含还没有实现的目标），依赖见 [DEPENDENCIES](docs/DEPENDENCIES.md)。

## 许可证

[GPL-3.0](LICENSE)。可以使用、修改和商用；把修改版发给别人时，要同样按 GPL-3.0 公开源代码。

第三方依赖按各自的许可证，见 [DEPENDENCIES](docs/DEPENDENCIES.md)。
