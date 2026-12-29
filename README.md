# AI 隐私盾

**简体中文** ｜ [日本語](README.ja.md) ｜ [English](README.en.md)

装在自己电脑或服务器上的「中间人」：内容发给云端 AI 之前，先把邮箱、电话、密钥、客户名、金额、保密词换成代号；AI 的回答回来后，再换回原文。

## 先看一眼效果（Windows，约 5 分钟）

1. 装 [Python](https://www.python.org/downloads/) 3.12 或 3.13（已经有的跳过）。
2. 下载 **[ai-privacy-shield-framework-main.zip](https://github.com/zhufu0801-sudo/ai-privacy-shield-framework/archive/refs/heads/main.zip)**，右键点它，选「全部解压缩」。
3. 双击 `start-demo.bat`。第一次要联网装几分钟，然后会把一份编好的日志遮盖前、遮盖后的样子都显示出来。这一步不连任何 AI，内容不会发出去。

第一次双击时，Windows 可能弹出蓝色的提示：点「更多信息」，再点「仍要运行」。这个项目还没有做成安装包，所以 Releases 里没有东西；想接到自己的 AI 工具上，看下面的「有哪些入口」和「安装」。

## 有什么用

- **能用 AI，又少泄露客户信息**：写邮件、做报价、整理文件时，客户名、电话、金额先换成代号，云端 AI 看不到原文。
- **不用自己手动涂改**：遮盖和还原都是自动的，拿到的回答里还是原来的名字和数字。
- **重要的词发不出去**：可以登记保密词，按级别要求人工确认，或者完全禁止发出。
- **事后查得到**：每次外发都有记录，记录里不含原文。

**给谁用**：想用云端 AI，但手里有客户资料、报价、图纸名称等不方便外传内容的公司和个人。

例子（内容是虚构的，公司名和项目名已事先登记）：

```text
原文    見本製作所の山田様（yamada@example.com、090-0000-0000）へ返信文を作ってください。
        新素材プロジェクトの見積は 1,280,000円です。

发出去  [[PS:86bf9800:PARTY:1]]の山田様（[[PS:86bf9800:EMAIL:2]]、[[PS:86bf9800:PHONE:3]]）へ返信文を作ってください。
        [[PS:86bf9800:TERM:4]]の見積は [[PS:86bf9800:PRICE:5]]です。
```

「山田」没有登记，所以没有被换掉。人名和公司名要先登记才认得出。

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

    git clone https://github.com/zhufu0801-sudo/ai-privacy-shield-framework
    cd ai-privacy-shield-framework
    python -m venv .venv
    .venv\Scripts\pip install -r requirements.lock        # Linux：.venv/bin/pip

只看遮盖效果，不启动服务：

    .venv\Scripts\python -m shield scan examples\synthetic.log

走一遍完整流程（遮盖、发出、收回答），用的是本机的模拟接收端，不连任何 AI 服务：

    powershell -ExecutionPolicy Bypass -File Setup.ps1
    powershell -ExecutionPolicy Bypass -File Start-Local.ps1

看到 `Gateway ready` 以后，另开一个窗口运行下面这句，看过预览再输入 `SEND`：

    .venv\Scripts\python -m shield --state-dir .local analyze examples\synthetic.log

接口见 [API.md](API.md)。各入口的 Windows 启动脚本在 `tools/`。在 Windows 上，这些入口的状态目录必须在 D 盘，默认是 `D:\AI-Privacy-Shield\state`；没有 D 盘的电脑要先改代码里的这条限制。上面的试用不受这条限制。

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

## 里面有什么、没有什么

这个仓库是框架：程序、浏览器扩展、测试和说明。不含任何真实数据、保密词典、账本或密钥；测试里的名字、邮箱和 `sk-…` 之类的密钥都是编造的。

## 出了问题

先在 [Issues](https://github.com/zhufu0801-sudo/ai-privacy-shield-framework/issues?q=is%3Aissue) 里搜一下有没有一样的；没有就新建一条，按里面的格子写：发生了什么、怎么做会出现、用的什么电脑。请不要写客户名、电话和密钥。

## 常见问题

### 用了它，就保证不会泄露吗？

不能保证。识别靠规则和词典，没登记的人名和公司名、换了说法的内容都可能漏掉；直接在网页里打的字和直接上传的文件也不经过它。发送前请自己再看一遍。

### 能和哪些 AI 工具一起用？

能自己填 OpenAI 兼容接口地址的工具、网页版 AI（用浏览器面板）、MCP 工具，以及[知筑](https://github.com/zhufu0801-sudo/zhizhu-framework)。

### AI 看到的是代号，回答还能看懂吗？

能。代号会带上种类（邮箱、电话、金额等），回答回到自己的电脑后，再换回原来的内容。

### 收费吗？能商用吗？

免费，可以商用，许可证是 GPL-3.0：把修改版发给别人时，要同样公开源代码。

## 许可证

[GPL-3.0](LICENSE)。可以使用、修改和商用；把修改版发给别人时，要同样按 GPL-3.0 公开源代码。

第三方依赖按各自的许可证，见 [DEPENDENCIES](docs/DEPENDENCIES.md)。
