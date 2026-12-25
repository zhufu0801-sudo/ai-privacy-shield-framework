# 依赖清单

除 FastAPI、httpx、Pydantic、uvicorn 外，还用到下面几个。完整版本见 `requirements.lock`。

| 依赖 | 固定版本 | 许可证 | 用途 | 运行时联网 |
| --- | --- | --- | --- | --- |
| [cryptography](https://pypi.org/project/cryptography/51.0.0/) | 51.0.0 | Apache-2.0 OR BSD-3-Clause | Ed25519 验证规则包的发行者签名；标准密码算法，不自行实现签名。 | 不需要 |
| [cffi](https://pypi.org/project/cffi/2.1.1/) | 2.1.1 | MIT-0 | cryptography 的 CPython 底层接口依赖。 | 不需要 |
| [pycparser](https://pypi.org/project/pycparser/3.12/) | 3.12 | BSD-3-Clause | cffi 的解析依赖；不用于执行业务脚本。 | 不需要 |
| [pypdf](https://pypi.org/project/pypdf/7.2.0/) | 7.2.0 | BSD-3-Clause | 合成 PDF 文本提取；不含 OCR，提取不等于完整可视内容检查。 | 不需要 |

可选：把 [Betterleaks](https://github.com/betterleaks/betterleaks)（MIT）放到本机后，可以作为离线的凭据补充检测。仓库里只有自己写的进程适配器，不含它的源码和规则。
