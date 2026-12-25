# V0.1 接口契约

所有示例均为合成数据。网关默认 `http://127.0.0.1:8765`，模拟端默认 `http://127.0.0.1:18765`。不支持自定义远程目标、模型路由、文件路径、系统提示词或工具调用。

## 鉴权与请求约束

除 `/health/live` 外，接口要求 `Authorization: Bearer <相应凭据>`。网关、模拟调用、模拟管理凭据互不通用。凭据保存在受权限保护的状态目录；不要把它放在 URL、截图或聊天记录中。

Host 仅允许 `127.0.0.1`、`localhost` 及可选端口。禁止查询参数、Origin、压缩请求体及关键头的重复出现。有请求体时只接受 UTF-8 `application/json`。`run` 和 `DELETE` 不接受请求体。所有响应带 `Cache-Control: no-store` 和服务端生成的请求编号。

## 网关接口

### `POST /v1/log-analyses/prepare`

```json
{"task":"diagnose_error","log_text":"ERROR password=synthetic-password\nTimeoutError"}
```

`task` 只接受 `diagnose_error` 或 `summarize_incident`。额外字段和类型转换均拒绝。

成功预览为 HTTP 200：

```json
{
  "analysis_id":"随机任务编号",
  "status":"prepared",
  "decision":"redact",
  "coverage":"supported_text",
  "policy_version":"logs-v0.1",
  "findings":[{"type":"credential","count":1,"action":"remove"}],
  "sanitized_preview":"ERROR password=<REMOVED>\nTimeoutError",
  "controls_removed":false,
  "expires_in_seconds":300,
  "risk_notice":"……",
  "target":"local_mock",
  "confirmation_required":true
}
```

`decision` 为 `allow` 也仍需确认。可识别的不支持内容返回 HTTP 200、`status: blocked`、`decision: block`、安全原因码和风险提示，**不产生任务编号**。请求字节超限为 413，协议/类型错误为 422；合法请求中的日志内容超限可作为 `blocked` 返回。

### `POST /v1/log-analyses/{analysis_id}/run`

请求体必须为空。绑定原调用身份、已预览内容、固定任务和配置指纹。不能在这里换日志或目标。

成功返回：

```json
{
  "analysis_id":"任务编号",
  "status":"completed",
  "report":{
    "summary":"模拟分析完成……",
    "possible_causes":[{"description":"异常记录待排查","evidence_lines":[1,2]}],
    "next_checks":["核对异常前后的时间和调用顺序。"],
    "missing_information":["需要真实模型适配和诊断质量评测。"]
  },
  "security":{"target":"local_mock","policy_version":"logs-v0.1","findings":[],"risk_notice":"……"},
  "delivery":"responded"
}
```

`evidence_lines` 必须是源日志范围内的整数。网关验证结构、字符串长度、控制字符和已支持敏感数据。显示报告时应按纯文本处理，不能当 HTML 或命令执行。

同一任务正在执行：409 `ALREADY_RUNNING`。同一任务已完成：返回相同报告。已失败：返回缓存错误，不再次发送。新任务遇到模型忙：429，此时仍未消费该任务，可稍后人工重试。

### `DELETE /v1/log-analyses/{analysis_id}`

清除待发送副本或取消执行，返回 `status: cancelled` 和送达状态。执行后的取消无法撤回已经送达对端的数据，也不保证立即停止对端计算。取消后的重复 `run` 返回 409。

### 健康检查

- `GET /health/live`：无需凭据，只表明本进程能响应，不暴露版本、目录或密钥。
- `GET /health/ready`：需网关凭据，检查元数据审计可写及模拟接收端可达；未就绪返回 503，不自动启动或下载模型。

## 错误响应

```json
{
  "error":{
    "code":"UPSTREAM_TIMEOUT",
    "request_id":"服务端随机编号",
    "delivery":"possibly_sent",
    "action":"inspect_status_before_new_request"
  }
}
```

| HTTP | 代表情况 |
| --- | --- |
| 400/415 | 请求头、查询参数、内容编码或媒体类型不支持 |
| 401 | 缺少凭据或凭据无效 |
| 403 | Host/浏览器来源被拒绝，或模拟管理角色不符 |
| 404 | 不存在、已过期、重启前或属于其他身份的任务 |
| 408 | 请求体读取超时 |
| 409 | 正在执行、已取消、配置指纹改变 |
| 413/422 | 体积或严格协议校验失败 |
| 429 | 扫描容量、总任务容量或模型并发限额 |
| 502 | 上游状态/响应不合法、过大、证据越界、输出含敏感内容 |
| 503 | 扫描失败、审计不可用、连接失败等 |
| 504 | 模型总执行时间超限 |

`delivery` 不是对端业务完成证明：`not_sent` 表示尚未发送或连接建立失败；`possibly_sent` 表示可能已发送，禁止自动创建替代任务；`responded` 表示收到响应，即使其内容未通过校验。取消或已经失败的任务也遵守不自动重发。

## 模拟端协议

`POST /api/chat` 需要模拟调用凭据，固定结构：

```json
{
  "model":"mock-log-analyzer-v1",
  "stream":false,
  "messages":[
    {"role":"system","content":"固定安全指令"},
    {"role":"user","content":"{\"task\":\"diagnose_error\",\"log_lines\":[{\"line\":1,\"text\":\"ERROR password=<REMOVED>\"}]}"}
  ]
}
```

消息数量、角色顺序、模型名和任务种类固定。不支持 tools 或附件。`user.content` 中按行组成的文本与已确认预览完全一致。响应为 `message.role: assistant`、`message.content: 报告JSON字符串`、`done: true`。

`GET /admin/observations` 需要独立管理员凭据；默认只返回调用总数和最近 8 条请求元数据。仅在启动时显式加 `--capture` 才会保留这 8 条请求正文于内存。所有数据在模拟端重启后清空。

此端点只用于本地模拟验证。类似的路径名不表示已经完成真实 Ollama 兼容性测试。

## 内部接缝

- `Scanner.scan(text, policy, output=False)`：返回脱敏文本、行数和统计，或阻断原因；任何子进程错误均抛出安全异常。
- `Workflow.prepare(principal, raw, task)`：调用扫描并创建有期限的不可替换预览。
- `Workflow.run(principal, analysis_id)`：原子转换状态，至多调用一次 `analyze`，再做输出验证。
- `Workflow.cancel(principal, analysis_id)`：撤销本地授权状态、释放内容并取消等待。
- `MockHTTPAdapter.analyze(sanitized, task)`：只能接收脱敏内容；固定 loopback 地址、消息和传输约束。
- `Audit.write(event, analysis_id, **metadata)`：只允许安全元数据，不接受原文、脱敏全文、凭据或请求体。

部署入口只加载一个本地身份。内部接口支持多个身份并有交叉访问测试，但本版不含企业身份管理、权限发放或审批流程。
