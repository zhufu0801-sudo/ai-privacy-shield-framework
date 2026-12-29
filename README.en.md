# AI Privacy Shield

[简体中文](README.md) ｜ [日本語](README.ja.md) ｜ **English**

A relay that runs on your own computer or server. Before text goes to a cloud AI, it replaces e-mail addresses, phone numbers, keys, customer names, prices and confidential words with codes. When the answer comes back, it puts the originals in again.

## See it work (Windows, about 5 minutes)

1. Install [Python](https://www.python.org/downloads/) 3.12 or 3.13 if you do not have it.
2. Download **[ai-privacy-shield-framework-main.zip](https://github.com/zhufu0801-sudo/ai-privacy-shield-framework/archive/refs/heads/main.zip)**, right-click it and choose "Extract All".
3. Double-click `start-demo.bat`. The first run needs the internet and takes a few minutes. It then shows a made-up log before and after masking. No AI is contacted and nothing is sent.

If Windows shows a blue warning the first time, click "More info", then "Run anyway". There is no installer yet, so Releases is empty.

## What it is for

- **Use AI without showing customer details**: names, phone numbers and amounts become codes first.
- **No manual blacking out**: masking and restoring are automatic; the answer you read has the real names and numbers.
- **Important words cannot leave**: registered words either need a person to confirm or are blocked.
- **You can check later**: every request is logged, without the original text.

**Who it suits**: people and companies who want to use cloud AI but handle customer files, quotes or other material that should not leave.

## Ways to use it

| Entry | For |
| --- | --- |
| [Generic gateway](docs/GENERIC_GATEWAY.md) | AI tools where you can set an OpenAI-compatible address |
| [Browser panel](docs/BROWSER_PANEL.md) | AI used in the browser |
| [File masking](docs/FILE_DESK.md) | Excel, PDF, Word, PowerPoint, images |
| [MCP proxy](docs/MCP_PROXY.md) | AI tools that call other tools |
| [Zhizhu gateway](docs/SERVER_GATEWAY.md) | [Zhizhu](https://github.com/zhufu0801-sudo/zhizhu-framework); can run on a Linux server |

Setup is described in the [Chinese README](README.md) and in `docs/` (Chinese).

## Limits

- Tested with made-up data only. Not used in real work yet and not certified.
- It relies on rules and a word list. Unregistered names, rephrased content and misread images can slip through, so it cannot guarantee that nothing leaks.
- Only content that passes through it is covered, not text typed or files uploaded straight into a website.
- On Windows the entries above store their data on drive D: only. `start-demo.bat` works without a D: drive.

## Problems?

Search the [Issues](https://github.com/zhufu0801-sudo/ai-privacy-shield-framework/issues?q=is%3Aissue) first. If it is not there, open a new one and say what happened, how to reproduce it and what computer you use. Leave out customer names, phone numbers and keys.

## Questions and answers

### Does it guarantee that nothing leaks?

No. It relies on rules and a dictionary, so unregistered names or reworded content can slip through, and text typed or files uploaded directly to a website never pass through it. Check before you send.

### Which AI tools does it work with?

Tools that let you set an OpenAI-compatible API address, web-based AI (through the browser panel), MCP tools, and [Zhizhu](https://github.com/zhufu0801-sudo/zhizhu-framework).

### If the AI sees only placeholders, is the answer still readable?

Yes. Placeholders carry their type, such as email, phone or price, and are turned back into the original text once the answer returns to your machine.

### Is it free, and can I use it commercially?

Yes to both. The license is GPL-3.0: if you give a modified version to others, you must publish its source too.

## License

[GPL-3.0](LICENSE). You may use, modify and sell it. If you distribute a modified version, publish its source under GPL-3.0 too. Third-party parts are listed in [DEPENDENCIES](docs/DEPENDENCIES.md).
