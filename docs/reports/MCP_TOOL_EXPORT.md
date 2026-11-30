# MCP 工具清单（外部 agent 消费用）

> 本文件由 `scripts/export_mcp_manifest.py` **从源码事实生成**，请勿手改。
> 重新生成：`python scripts/export_mcp_manifest.py`

## 这份清单解决什么问题

外部 agent（PentAGI 类）接入 vulnclaw 时，必须先回答三个问题：
**这把工具会不会真的对目标发包？谁在拦它？默认配置下它能不能用？**
本清单把答案写成机器可读的事实，而不是「文档里说有闸门」。

### 口径与诚实规则

- 分类只从源码事实推导（AST + 字面核对），不读任何人工维护的危险度清单
- 间接闸门逐条到目标文件核对 sentinel；核对不到标 danger_guard_unverified，绝不写成已受控
- scope_enforcement 分四档（白名单 / 仅 scheme / HTTP层兜底 / 不校验），不说「已校验」就完事
- 本清单不含时间戳、不含绝对路径 => 同一棵树必得同一份清单（可入库、可被新鲜度守卫比对）

## 总览

- 工具总数：**27**
- 只读/本地：**16**；第三方情报查询：**2**；**真实发包：9**
- 受 danger_guard 限制：**4**（另有 2 处间接闸门只有一半证据，见各工具详情里的 ⚠️ 项）
- scope 执法（MCP 层，处理函数里真实出现的调用）：白名单 **2** ／ 仅 scheme **9** ／ 不校验 **16**
- 其中 **5** 把工具的请求经 `http_client` 发出 ⇒ 另受该层 `_scope_guard` 事件钩子约束（**独立维度**，不等于 MCP 白名单）
- 默认配置下不可用：http.probe

### 一览表

| 工具 | 分类 | 碰目标 | danger_guard | scope 执法 | 默认可用 |
|---|---|---|---|---|---|
| `agent.list` | 只读/本地（不出网） | 否 | 否 | 不校验目标域 | 是 |
| `agent.status` | 只读/本地（不出网） | 否 | 否 | 不校验目标域 | 是 |
| `browser.explore` | **真实发包**（对目标产生流量） | 是 | 否 | 仅 scheme 校验（**不过白名单**） | 是 |
| `code.audit` | 第三方情报查询（不碰授权目标） | 否 | 否 | 不校验目标域 | 是 |
| `deep_dive.brief` | 只读/本地（不出网） | 否 | 否 | 仅 scheme 校验（**不过白名单**） | 是 |
| `deep_dive.feedback` | 只读/本地（不出网） | 否 | 否 | 不校验目标域 | 是 |
| `deep_dive.finish` | 只读/本地（不出网） | 否 | 否 | 不校验目标域 | 是 |
| `deep_dive.progress` | 只读/本地（不出网） | 否 | 否 | 不校验目标域 | 是 |
| `deep_dive.start` | 只读/本地（不出网） | 否 | 否 | 仅 scheme 校验（**不过白名单**） | 是 |
| `deep_dive.submit` | 只读/本地（不出网） | 否 | 否 | 不校验目标域 | 是 |
| `engine.list` | 只读/本地（不出网） | 否 | 否 | 不校验目标域 | 是 |
| `engine.run` | **真实发包**（对目标产生流量） | 是 | 否 | ALLOWED_SCOPE 白名单（fail-closed） | 是 |
| `exploit.verify` | **真实发包**（对目标产生流量） | 是 | 是 | 仅 scheme 校验（**不过白名单**） | 是 |
| `finding.review` | 只读/本地（不出网） | 否 | 否 | 不校验目标域 | 是 |
| `http.probe` | **真实发包**（对目标产生流量） | 是 | 否 | ALLOWED_SCOPE 白名单（fail-closed） | 否 ⛔ |
| `hypothesis.create` | 只读/本地（不出网） | 否 | 否 | 仅 scheme 校验（**不过白名单**） | 是 |
| `intel.lookup` | 第三方情报查询（不碰授权目标） | 否 | 否 | 不校验目标域 | 是 |
| `report.get` | 只读/本地（不出网） | 否 | 否 | 不校验目标域 | 是 |
| `scan.api_audit` | **真实发包**（对目标产生流量） | 是 | 否 | 仅 scheme 校验（**不过白名单**） | 是 |
| `scan.danger_guard_status` | 只读/本地（不出网） | 否 | 否 | 不校验目标域 | 是 |
| `scan.deep` | **真实发包**（对目标产生流量） | 是 | 是 | 仅 scheme 校验（**不过白名单**） | 是 |
| `scan.deep_remote` | **真实发包**（对目标产生流量） | 是 | 是 | 仅 scheme 校验（**不过白名单**） | 是 |
| `scan.findings` | 只读/本地（不出网） | 否 | 否 | 不校验目标域 | 是 |
| `scan.start` | **真实发包**（对目标产生流量） | 是 | 否 | 仅 scheme 校验（**不过白名单**） | 是 |
| `scan.status` | 只读/本地（不出网） | 否 | 否 | 不校验目标域 | 是 |
| `scan.stop` | 只读/本地（不出网） | 否 | 否 | 不校验目标域 | 是 |
| `verify.gateway` | **真实发包**（对目标产生流量） | 是 | 是 | 不校验目标域 | 是 |

## 逐工具详情（含 JSON Schema）

### `agent.list`

列出深挖层可用后端（本地 ReAct / 远程 mcp·cli），标注是否可用与原因。启动扫描前用它确认这一轮接了哪些 agent。

- **分类**：只读/本地（不出网）
- **处理函数**：`_tool_agent_list`（分发映射已命中）
- **scope 执法（MCP 层）**：不校验目标域 —— 处理函数不校验入参目标域（目标来自本地上传物/参数组合）
- **scope 执法（HTTP 层）**：无 —— 无证据表明请求经 http_client（可能是子进程/第三方 SDK，本清单不断言其域校验）
- **配置闸**：`deep_dive_strategy`（默认 escalate）
- **annotations**：{"idempotentHint": true, "openWorldHint": false, "readOnlyHint": true}

```json
{
  "name": "agent.list",
  "description": "列出深挖层可用后端（本地 ReAct / 远程 mcp·cli），标注是否可用与原因。启动扫描前用它确认这一轮接了哪些 agent。",
  "inputSchema": {
    "type": "object",
    "properties": {}
  }
}
```

### `agent.status`

深挖层运行视图：可用后端、预算上限、已花金额/次数、agent 对扫描器的反馈统计。

- **分类**：只读/本地（不出网）
- **处理函数**：`_tool_agent_status`（分发映射已命中）
- **scope 执法（MCP 层）**：不校验目标域 —— 处理函数不校验入参目标域（目标来自本地上传物/参数组合）
- **scope 执法（HTTP 层）**：无 —— 无证据表明请求经 http_client（可能是子进程/第三方 SDK，本清单不断言其域校验）
- **配置闸**：`deep_dive_strategy`（默认 escalate）
- **annotations**：{"idempotentHint": true, "openWorldHint": false, "readOnlyHint": true}

```json
{
  "name": "agent.status",
  "description": "深挖层运行视图：可用后端、预算上限、已花金额/次数、agent 对扫描器的反馈统计。",
  "inputSchema": {
    "type": "object",
    "properties": {}
  }
}
```

### `browser.explore`

启动 AI 浏览器代理自主探索目标站点，自动点击/填表/翻页，返回发现的 API 端点与操作轨迹（需已安装 playwright 与 chromium）

- **分类**：**真实发包**（对目标产生流量）
- **处理函数**：`_tool_browser_explore`（分发映射已命中）
- **scope 执法（MCP 层）**：仅 scheme 校验（**不过白名单**） —— 只做 _normalize_target_url（http/https scheme 校验）；**不过** ALLOWED_SCOPE 白名单
- **scope 执法（HTTP 层）**：无 —— 无证据表明请求经 http_client（可能是子进程/第三方 SDK，本清单不断言其域校验）
- **annotations**：{"destructiveHint": true, "idempotentHint": false, "openWorldHint": true, "readOnlyHint": false}

```json
{
  "name": "browser.explore",
  "description": "启动 AI 浏览器代理自主探索目标站点，自动点击/填表/翻页，返回发现的 API 端点与操作轨迹（需已安装 playwright 与 chromium）",
  "inputSchema": {
    "type": "object",
    "properties": {
      "url": {
        "type": "string",
        "description": "起始 URL（如 https://example.com）"
      },
      "headless": {
        "type": "boolean",
        "description": "是否无头模式（默认 true）"
      },
      "max_actions": {
        "type": "integer",
        "description": "最大交互步数（可选，默认取环境配置）"
      }
    },
    "required": [
      "url"
    ]
  }
}
```

### `code.audit`

代码安全审计：Semgrep + CodeQL + 依赖 CVE 扫描 + AI 复核，输出修复 diff 与 HTML 报告

- **分类**：第三方情报查询（不碰授权目标）
- **处理函数**：`_tool_code_audit`（分发映射已命中）
- **scope 执法（MCP 层）**：不校验目标域 —— 处理函数不校验入参目标域（目标来自本地上传物/参数组合）
- **scope 执法（HTTP 层）**：无 —— 无证据表明请求经 http_client（可能是子进程/第三方 SDK，本清单不断言其域校验）
- ⚠️ **无 danger_guard 证据**：`tool-level(DANGER profiles)` @ `vulnclaw/runners/code_audit_runner.py` · `async def run_code_audit`（锚点体内**没有**闸门 sentinel `require_tool_approval(`）=> 本条工具**不可**断言受该闸门控制
- **出网（已核对）**：conditional @ `vulnclaw/runners/code_audit_runner.py`（sentinel `clone`）—— repo 传 Git URL 时会 clone（出网到代码托管方，**不是**攻击目标）；不碰授权目标
- **annotations**：{"destructiveHint": false, "idempotentHint": false, "openWorldHint": false, "readOnlyHint": false}

```json
{
  "name": "code.audit",
  "description": "代码安全审计：Semgrep + CodeQL + 依赖 CVE 扫描 + AI 复核，输出修复 diff 与 HTML 报告",
  "inputSchema": {
    "type": "object",
    "properties": {
      "repo": {
        "type": "string",
        "description": "本地仓库路径或 Git URL（如 https://github.com/org/repo.git）"
      },
      "lang": {
        "type": "string",
        "description": "主语言：python / javascript / java / go（默认 python）"
      }
    },
    "required": [
      "repo"
    ]
  }
}
```

### `deep_dive.brief`

取深挖任务书（target/scope/focus/seed_findings/endpoints/预算/工具白名单/输出契约）。只读，不占预算；agent 用它建立上下文。

- **分类**：只读/本地（不出网）
- **处理函数**：`_tool_deep_dive_brief`（分发映射已命中）
- **scope 执法（MCP 层）**：仅 scheme 校验（**不过白名单**） —— 只做 _normalize_target_url（http/https scheme 校验）；**不过** ALLOWED_SCOPE 白名单
- **scope 执法（HTTP 层）**：无 —— 无证据表明请求经 http_client（可能是子进程/第三方 SDK，本清单不断言其域校验）
- **annotations**：{"openWorldHint": false, "readOnlyHint": true}

```json
{
  "name": "deep_dive.brief",
  "description": "取深挖任务书（target/scope/focus/seed_findings/endpoints/预算/工具白名单/输出契约）。只读，不占预算；agent 用它建立上下文。",
  "inputSchema": {
    "type": "object",
    "properties": {
      "target": {
        "type": "string",
        "description": "目标 URL（精确到单点）"
      },
      "focus": {
        "type": "object",
        "description": "线索：type/url/parameter/evidence"
      },
      "endpoints": {
        "type": "array",
        "items": {
          "type": "string"
        },
        "description": "已发现的端点（建议 ≤20 条）"
      }
    },
    "required": [
      "target"
    ]
  }
}
```

### `deep_dive.feedback`

把「扫描器自身的问题」反馈回来：漏报引擎、误报判据过宽、引擎超时、缺能力、配置错误。会落 feedback.jsonl 并同时进入人工复核台账，用于后续修判据。

- **分类**：只读/本地（不出网）
- **处理函数**：`_tool_deep_dive_feedback`（分发映射已命中）
- **scope 执法（MCP 层）**：不校验目标域 —— 处理函数不校验入参目标域（目标来自本地上传物/参数组合）
- **scope 执法（HTTP 层）**：无 —— 无证据表明请求经 http_client（可能是子进程/第三方 SDK，本清单不断言其域校验）
- **annotations**：{"idempotentHint": false, "openWorldHint": false, "readOnlyHint": false}

```json
{
  "name": "deep_dive.feedback",
  "description": "把「扫描器自身的问题」反馈回来：漏报引擎、误报判据过宽、引擎超时、缺能力、配置错误。会落 feedback.jsonl 并同时进入人工复核台账，用于后续修判据。",
  "inputSchema": {
    "type": "object",
    "properties": {
      "kind": {
        "type": "string",
        "description": "engine_miss / false_positive / engine_timeout / judge_too_wide / missing_capability / misconfig / other"
      },
      "detail": {
        "type": "string",
        "description": "现象、复现步骤、期望行为"
      },
      "target": {
        "type": "string"
      },
      "task_id": {
        "type": "string"
      },
      "backend": {
        "type": "string"
      },
      "evidence": {
        "type": "object",
        "description": "可选：请求/响应片段或引擎名"
      }
    },
    "required": [
      "kind",
      "detail"
    ]
  }
}
```

### `deep_dive.finish`

收尾一次深挖任务：写入小结与命中数，供成本账与复盘。

- **分类**：只读/本地（不出网）
- **处理函数**：`_tool_deep_dive_finish`（分发映射已命中）
- **scope 执法（MCP 层）**：不校验目标域 —— 处理函数不校验入参目标域（目标来自本地上传物/参数组合）
- **scope 执法（HTTP 层）**：无 —— 无证据表明请求经 http_client（可能是子进程/第三方 SDK，本清单不断言其域校验）
- **annotations**：{"idempotentHint": false, "openWorldHint": false, "readOnlyHint": false}

```json
{
  "name": "deep_dive.finish",
  "description": "收尾一次深挖任务：写入小结与命中数，供成本账与复盘。",
  "inputSchema": {
    "type": "object",
    "properties": {
      "task_id": {
        "type": "string"
      },
      "summary": {
        "type": "string"
      },
      "findings": {
        "type": "integer"
      },
      "backend": {
        "type": "string"
      }
    },
    "required": [
      "task_id"
    ]
  }
}
```

### `deep_dive.progress`

上报进度（轮数/累计花费/当前在做什么），用于预算监控与中断判断。

- **分类**：只读/本地（不出网）
- **处理函数**：`_tool_deep_dive_progress`（分发映射已命中）
- **scope 执法（MCP 层）**：不校验目标域 —— 处理函数不校验入参目标域（目标来自本地上传物/参数组合）
- **scope 执法（HTTP 层）**：无 —— 无证据表明请求经 http_client（可能是子进程/第三方 SDK，本清单不断言其域校验）
- **annotations**：{"idempotentHint": false, "openWorldHint": false, "readOnlyHint": false}

```json
{
  "name": "deep_dive.progress",
  "description": "上报进度（轮数/累计花费/当前在做什么），用于预算监控与中断判断。",
  "inputSchema": {
    "type": "object",
    "properties": {
      "task_id": {
        "type": "string"
      },
      "turns": {
        "type": "integer"
      },
      "usd": {
        "type": "number"
      },
      "note": {
        "type": "string"
      },
      "backend": {
        "type": "string"
      }
    },
    "required": [
      "task_id"
    ]
  }
}
```

### `deep_dive.start`

登记一次深挖任务并预留预算（不发起请求）。返回 task_id + 任务书。预算闸：单次 ≤ DEEP_DIVE_MAX_USD，每目标 ≤ DEEP_DIVE_TARGET_USD 且 ≤ DEEP_DIVE_MAX_CALLS 次。

- **分类**：只读/本地（不出网）
- **处理函数**：`_tool_deep_dive_start`（分发映射已命中）
- **scope 执法（MCP 层）**：仅 scheme 校验（**不过白名单**） —— 只做 _normalize_target_url（http/https scheme 校验）；**不过** ALLOWED_SCOPE 白名单
- **scope 执法（HTTP 层）**：无 —— 无证据表明请求经 http_client（可能是子进程/第三方 SDK，本清单不断言其域校验）
- **annotations**：{"destructiveHint": false, "idempotentHint": false, "openWorldHint": false, "readOnlyHint": false}

```json
{
  "name": "deep_dive.start",
  "description": "登记一次深挖任务并预留预算（不发起请求）。返回 task_id + 任务书。预算闸：单次 ≤ DEEP_DIVE_MAX_USD，每目标 ≤ DEEP_DIVE_TARGET_USD 且 ≤ DEEP_DIVE_MAX_CALLS 次。",
  "inputSchema": {
    "type": "object",
    "properties": {
      "target": {
        "type": "string"
      },
      "backend": {
        "type": "string",
        "description": "指定后端（local / 远程 agent 名）；留空=按 DEEP_DIVE_BACKENDS 自动"
      },
      "focus": {
        "type": "object"
      },
      "seed_findings": {
        "type": "array",
        "items": {
          "type": "object"
        }
      },
      "endpoints": {
        "type": "array",
        "items": {
          "type": "string"
        }
      }
    },
    "required": [
      "target"
    ]
  }
}
```

### `deep_dive.submit`

提交一条深挖发现的漏洞。必须过 emitter 契约（type 必须在契约表内），并带 evidence 片段与复现命令；不合契约的会被拒绝并停放到复核台账（不会静默丢弃）。

- **分类**：只读/本地（不出网）
- **处理函数**：`_tool_deep_dive_submit`（分发映射已命中）
- **scope 执法（MCP 层）**：不校验目标域 —— 处理函数不校验入参目标域（目标来自本地上传物/参数组合）
- **scope 执法（HTTP 层）**：无 —— 无证据表明请求经 http_client（可能是子进程/第三方 SDK，本清单不断言其域校验）
- **annotations**：{"destructiveHint": false, "idempotentHint": false, "openWorldHint": false, "readOnlyHint": false}

```json
{
  "name": "deep_dive.submit",
  "description": "提交一条深挖发现的漏洞。必须过 emitter 契约（type 必须在契约表内），并带 evidence 片段与复现命令；不合契约的会被拒绝并停放到复核台账（不会静默丢弃）。",
  "inputSchema": {
    "type": "object",
    "properties": {
      "task_id": {
        "type": "string"
      },
      "backend": {
        "type": "string"
      },
      "finding": {
        "type": "object",
        "description": "type/url/severity 必填；建议带 parameter/payload/evidence/reproduce_cmd"
      }
    },
    "required": [
      "task_id",
      "finding"
    ]
  }
}
```

### `engine.list`

列出所有已注册的确定性检测引擎（vulnclaw 的规则/签名引擎），含名称、描述与能力入口（scan=目标级 / check=参数级）。供 agent 选定要调用的引擎。

- **分类**：只读/本地（不出网）
- **处理函数**：`_tool_engine_list`（分发映射已命中）
- **scope 执法（MCP 层）**：不校验目标域 —— 处理函数不校验入参目标域（目标来自本地上传物/参数组合）
- **scope 执法（HTTP 层）**：无 —— 无证据表明请求经 http_client（可能是子进程/第三方 SDK，本清单不断言其域校验）
- **annotations**：{"destructiveHint": false, "idempotentHint": true, "openWorldHint": false, "readOnlyHint": true}

```json
{
  "name": "engine.list",
  "description": "列出所有已注册的确定性检测引擎（vulnclaw 的规则/签名引擎），含名称、描述与能力入口（scan=目标级 / check=参数级）。供 agent 选定要调用的引擎。",
  "inputSchema": {
    "type": "object",
    "properties": {}
  }
}
```

### `engine.run`

运行指定确定性检测引擎（融合 strix 的 agent 可调工具思路）。engine 为引擎名（见 engine.list）；scan 型引擎传 target，check 型引擎传 url+param。返回 findings 列表。【安全边界】目标必须为 http/https（其它 scheme 一律拒绝）；配置了 ALLOWED_SCOPE 时目标必须落在白名单内，否则 fail-closed 拒绝、不发请求。【门卫说明】本工具不在 DANGEROUS_OPS 名单内，默认 COMPLIANCE_MODE=ON 下不会被整体拒绝（旧描述称'受危险操作门卫约束'与实现不符，已更正）。

- **分类**：**真实发包**（对目标产生流量）
- **处理函数**：`_tool_engine_run`（分发映射已命中）
- **scope 执法（MCP 层）**：ALLOWED_SCOPE 白名单（fail-closed） —— 调用 _assert_target_in_scope（ALLOWED_SCOPE 白名单，fail-closed）
- **scope 执法（HTTP 层）**：无 —— 无证据表明请求经 http_client（可能是子进程/第三方 SDK，本清单不断言其域校验）
- ⚠️ **无 danger_guard 证据**：`tool-level(DANGER profiles)` @ `vulnclaw/core/scanner.py` · `async def run_engine`（锚点体内**没有**闸门 sentinel `require_tool_approval(`）=> 本条工具**不可**断言受该闸门控制
- **annotations**：{"destructiveHint": true, "idempotentHint": false, "openWorldHint": false, "readOnlyHint": false}

```json
{
  "name": "engine.run",
  "description": "运行指定确定性检测引擎（融合 strix 的 agent 可调工具思路）。engine 为引擎名（见 engine.list）；scan 型引擎传 target，check 型引擎传 url+param。返回 findings 列表。【安全边界】目标必须为 http/https（其它 scheme 一律拒绝）；配置了 ALLOWED_SCOPE 时目标必须落在白名单内，否则 fail-closed 拒绝、不发请求。【门卫说明】本工具不在 DANGEROUS_OPS 名单内，默认 COMPLIANCE_MODE=ON 下不会被整体拒绝（旧描述称'受危险操作门卫约束'与实现不符，已更正）。",
  "inputSchema": {
    "type": "object",
    "properties": {
      "engine": {
        "type": "string",
        "description": "引擎名称（如 sqli / xss / ssrf / tls_security / api_security），见 engine.list"
      },
      "target": {
        "type": "string",
        "description": "目标 URL（scan 型引擎使用）"
      },
      "url": {
        "type": "string",
        "description": "带参数的完整 URL（check 型引擎使用，如 https://x/id=1）"
      },
      "param": {
        "type": "string",
        "description": "待检测参数名（check 型引擎使用）"
      },
      "jwt_token": {
        "type": "string",
        "description": "可选，传给支持 JWT 审计的引擎（如 api_security）"
      }
    },
    "required": [
      "engine"
    ]
  }
}
```

### `exploit.verify`

对单个漏洞做安全验证/利用确认（HTTP 重放 + OOB 回调 + SafeExploit 自动验证）。受危险操作门卫控制，默认拒绝——需 DANGEROUS_MODE=allow 或 DANGEROUS_ALLOW=exploit_verify。

- **分类**：**真实发包**（对目标产生流量）
- **处理函数**：`_tool_exploit_verify`（分发映射已命中）
- **scope 执法（MCP 层）**：仅 scheme 校验（**不过白名单**） —— 只做 _normalize_target_url（http/https scheme 校验）；**不过** ALLOWED_SCOPE 白名单
- **scope 执法（HTTP 层）**：有 —— 请求经 http_client 发出 ⇒ 受该层 _scope_guard 事件钩子约束
- **danger_guard（间接，锚点体内已核对）**：`exploit_verify` @ `vulnclaw/core/exploit_verify.py` · `async def _auto_exploit`
- **annotations**：{"destructiveHint": true, "idempotentHint": false, "openWorldHint": false, "readOnlyHint": false}

```json
{
  "name": "exploit.verify",
  "description": "对单个漏洞做安全验证/利用确认（HTTP 重放 + OOB 回调 + SafeExploit 自动验证）。受危险操作门卫控制，默认拒绝——需 DANGEROUS_MODE=allow 或 DANGEROUS_ALLOW=exploit_verify。",
  "inputSchema": {
    "type": "object",
    "properties": {
      "url": {
        "type": "string",
        "description": "漏洞所在 URL（含参数）"
      },
      "parameter": {
        "type": "string",
        "description": "存在漏洞的参数名"
      },
      "type": {
        "type": "string",
        "description": "漏洞类型：sqli / xss / cmdi / ssrf / lfi 等"
      },
      "payload": {
        "type": "string",
        "description": "触发 payload（可选）"
      },
      "interactsh_domain": {
        "type": "string",
        "description": "外部 OOB 回调域名（可选）"
      }
    },
    "required": [
      "url",
      "parameter",
      "type"
    ]
  }
}
```

### `finding.review`

对某个漏洞发现（finding）做人工复核回写，形成机检→人判→回流闭环。verdict 为 confirmed / false_positive / pending；结果追加写入 {scan_id}_reviews.jsonl。

- **分类**：只读/本地（不出网）
- **处理函数**：`_tool_finding_review`（分发映射已命中）
- **scope 执法（MCP 层）**：不校验目标域 —— 处理函数不校验入参目标域（目标来自本地上传物/参数组合）
- **scope 执法（HTTP 层）**：无 —— 无证据表明请求经 http_client（可能是子进程/第三方 SDK，本清单不断言其域校验）
- **annotations**：{"destructiveHint": false, "idempotentHint": false, "openWorldHint": false, "readOnlyHint": false}

```json
{
  "name": "finding.review",
  "description": "对某个漏洞发现（finding）做人工复核回写，形成机检→人判→回流闭环。verdict 为 confirmed / false_positive / pending；结果追加写入 {scan_id}_reviews.jsonl。",
  "inputSchema": {
    "type": "object",
    "properties": {
      "scan_id": {
        "type": "string",
        "description": "扫描任务 ID"
      },
      "finding_id": {
        "type": "string",
        "description": "finding 标识（来自报告的 id / title / type）"
      },
      "verdict": {
        "type": "string",
        "enum": [
          "confirmed",
          "false_positive",
          "pending"
        ],
        "description": "复核结论"
      },
      "note": {
        "type": "string",
        "description": "复核备注（可选）"
      }
    },
    "required": [
      "scan_id",
      "finding_id",
      "verdict"
    ]
  }
}
```

### `http.probe`

原始请求原语：agent 自主构造请求用（method/url/headers/body 任填）。受五道出站闸 + scope 白名单约束；默认关闭（HTTP_PROBE_ENABLED=1 开启）。响应体截断（16KB）防撑爆 agent 上下文；请求头脱敏入台账。

- **分类**：**真实发包**（对目标产生流量）
- **处理函数**：`_tool_http_probe`（分发映射已命中）
- **scope 执法（MCP 层）**：ALLOWED_SCOPE 白名单（fail-closed） —— 调用 _assert_target_in_scope（ALLOWED_SCOPE 白名单，fail-closed）
- **scope 执法（HTTP 层）**：有 —— 请求经 http_client 发出 ⇒ 受该层 _scope_guard 事件钩子约束
- **出网（已核对）**：indirect @ `vulnclaw/core/http_client.py`（sentinel `def _http2_request`）—— http.probe 走 http_client._http2_request 真发请求（默认 HTTP_PROBE_ENABLED=0 关闭）；**打授权目标**
- **配置闸**：`http_probe_enabled`（默认 False，**默认关闭**）
- **annotations**：{"destructiveHint": true, "idempotentHint": false, "openWorldHint": true, "readOnlyHint": false}

```json
{
  "name": "http.probe",
  "description": "原始请求原语：agent 自主构造请求用（method/url/headers/body 任填）。受五道出站闸 + scope 白名单约束；默认关闭（HTTP_PROBE_ENABLED=1 开启）。响应体截断（16KB）防撑爆 agent 上下文；请求头脱敏入台账。",
  "inputSchema": {
    "type": "object",
    "properties": {
      "url": {
        "type": "string",
        "description": "目标 URL（仅 http/https）"
      },
      "method": {
        "type": "string",
        "description": "HTTP 方法（默认 GET；支持 GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS）"
      },
      "headers": {
        "type": "object",
        "description": "附加请求头（键值对；落台账前经 redact_secrets 脱敏）"
      },
      "body": {
        "type": "string",
        "description": "请求体（可选）"
      },
      "timeout": {
        "type": "number",
        "description": "超时秒数（可选）"
      }
    },
    "required": [
      "url"
    ]
  }
}
```

### `hypothesis.create`

提交漏洞假设（url/vuln_type/param/payload/rationale/confidence）。假设进待复核队列（agent_hypotheses.jsonl），由下一次扫描的报告阶段消费；本工具不做验证、绝不直接进 findings/报告。MCP_HYPOTHESIS_ENABLED=0 可关闭。

- **分类**：只读/本地（不出网）
- **处理函数**：`_tool_hypothesis_create`（分发映射已命中）
- **scope 执法（MCP 层）**：仅 scheme 校验（**不过白名单**） —— 只做 _normalize_target_url（http/https scheme 校验）；**不过** ALLOWED_SCOPE 白名单
- **scope 执法（HTTP 层）**：无 —— 无证据表明请求经 http_client（可能是子进程/第三方 SDK，本清单不断言其域校验）
- **配置闸**：`mcp_hypothesis_enabled`（默认 True）
- **annotations**：{"destructiveHint": false, "idempotentHint": false, "openWorldHint": false, "readOnlyHint": false}

```json
{
  "name": "hypothesis.create",
  "description": "提交漏洞假设（url/vuln_type/param/payload/rationale/confidence）。假设进待复核队列（agent_hypotheses.jsonl），由下一次扫描的报告阶段消费；本工具不做验证、绝不直接进 findings/报告。MCP_HYPOTHESIS_ENABLED=0 可关闭。",
  "inputSchema": {
    "type": "object",
    "properties": {
      "url": {
        "type": "string",
        "description": "假设针对的 URL（http/https）"
      },
      "vuln_type": {
        "type": "string",
        "description": "漏洞类型（必填，如 sqli / xss / ssrf）"
      },
      "param": {
        "type": "string",
        "description": "参数名（可选）"
      },
      "payload": {
        "type": "string",
        "description": "建议 payload（超长自动截断，不拒绝）"
      },
      "rationale": {
        "type": "string",
        "description": "假设理由（超长自动截断）"
      },
      "confidence": {
        "type": "number",
        "description": "置信度 0~1（可选）"
      },
      "scan_id": {
        "type": "string",
        "description": "关联扫描 ID（可选，必须是安全文件名片段）"
      }
    },
    "required": [
      "url",
      "vuln_type"
    ]
  }
}
```

### `intel.lookup`

威胁情报查询：Shodan/Censys 对 IP 反查（开放端口、已知 CVE、产品指纹），FOFA 对域名做资产测绘。返回体逐源标注 configured/queried/found，未配置 API Key 时返回降级说明。

- **分类**：第三方情报查询（不碰授权目标）
- **处理函数**：`_tool_intel_lookup`（分发映射已命中）
- **scope 执法（MCP 层）**：不校验目标域 —— 处理函数不校验入参目标域（目标来自本地上传物/参数组合）
- **scope 执法（HTTP 层）**：无 —— 无证据表明请求经 http_client（可能是子进程/第三方 SDK，本清单不断言其域校验）
- **出网（已核对）**：conditional @ `vulnclaw/modules/intelligence/shodan_client.py`（sentinel `class ShodanClient`）—— 查第三方情报源（Shodan/Censys/FOFA）：出网但**不碰授权目标**；不碰授权目标
- **annotations**：{"destructiveHint": false, "idempotentHint": true, "openWorldHint": true, "readOnlyHint": true}

```json
{
  "name": "intel.lookup",
  "description": "威胁情报查询：Shodan/Censys 对 IP 反查（开放端口、已知 CVE、产品指纹），FOFA 对域名做资产测绘。返回体逐源标注 configured/queried/found，未配置 API Key 时返回降级说明。",
  "inputSchema": {
    "type": "object",
    "properties": {
      "target": {
        "type": "string",
        "description": "域名或 IP（Shodan/Censys 会解析为 IP 反查；FOFA 只对域名做资产测绘）"
      }
    },
    "required": [
      "target"
    ]
  }
}
```

### `report.get`

获取扫描报告原文（JSON）。可按 scan_id 精确匹配，缺省返回最近一次扫描的报告。外部 Agent 据此消费结构化漏洞结论，无需再轮询 findings 列表。

- **分类**：只读/本地（不出网）
- **处理函数**：`_tool_report_get`（分发映射已命中）
- **scope 执法（MCP 层）**：不校验目标域 —— 处理函数不校验入参目标域（目标来自本地上传物/参数组合）
- **scope 执法（HTTP 层）**：无 —— 无证据表明请求经 http_client（可能是子进程/第三方 SDK，本清单不断言其域校验）
- **annotations**：{"destructiveHint": false, "idempotentHint": true, "openWorldHint": false, "readOnlyHint": true}

```json
{
  "name": "report.get",
  "description": "获取扫描报告原文（JSON）。可按 scan_id 精确匹配，缺省返回最近一次扫描的报告。外部 Agent 据此消费结构化漏洞结论，无需再轮询 findings 列表。",
  "inputSchema": {
    "type": "object",
    "properties": {
      "scan_id": {
        "type": "string",
        "description": "扫描任务 ID（可选，缺省返回最新报告）"
      }
    },
    "required": []
  }
}
```

### `scan.api_audit`

执行 API 深度安全审计（GraphQL DoS、速率限制绕过、JWT 重放）

- **分类**：**真实发包**（对目标产生流量）
- **处理函数**：`_tool_scan_api_audit`（分发映射已命中）
- **scope 执法（MCP 层）**：仅 scheme 校验（**不过白名单**） —— 只做 _normalize_target_url（http/https scheme 校验）；**不过** ALLOWED_SCOPE 白名单
- **scope 执法（HTTP 层）**：有 —— 请求经 http_client 发出 ⇒ 受该层 _scope_guard 事件钩子约束
- **annotations**：{"destructiveHint": true, "idempotentHint": false, "openWorldHint": false, "readOnlyHint": false}

```json
{
  "name": "scan.api_audit",
  "description": "执行 API 深度安全审计（GraphQL DoS、速率限制绕过、JWT 重放）",
  "inputSchema": {
    "type": "object",
    "properties": {
      "target": {
        "type": "string",
        "description": "目标 URL"
      },
      "jwt_token": {
        "type": "string",
        "description": "可选的 JWT Token"
      }
    },
    "required": [
      "target"
    ]
  }
}
```

### `scan.danger_guard_status`

查询危险操作权限门卫的当前模式、注册的危险操作清单与最近审批记录

- **分类**：只读/本地（不出网）
- **处理函数**：`_tool_danger_guard_status`（分发映射已命中）
- **scope 执法（MCP 层）**：不校验目标域 —— 处理函数不校验入参目标域（目标来自本地上传物/参数组合）
- **scope 执法（HTTP 层）**：无 —— 无证据表明请求经 http_client（可能是子进程/第三方 SDK，本清单不断言其域校验）
- **annotations**：{"destructiveHint": false, "idempotentHint": true, "openWorldHint": false, "readOnlyHint": true}

```json
{
  "name": "scan.danger_guard_status",
  "description": "查询危险操作权限门卫的当前模式、注册的危险操作清单与最近审批记录",
  "inputSchema": {
    "type": "object",
    "properties": {}
  }
}
```

### `scan.deep`

单点深度渗透：ReAct 推理 Agent 对单个 URL 自主执行「侦察→思考→决策→执行→观察」循环，动态调用 30 个检测工具，并带工具成功率学习与跨目标经验复用。比 scan.start 更聚焦（只挖一个点）但更慢；适合对已知可疑接口深挖。注意：① 慢——每轮约 20~35 秒（含 LLM 推理），默认 15 轮约 5~8 分钟，建议先用 max_iterations=3 试探；② 返回的是 Agent 原始 finding，severity/type 可能缺失（见返回值的 missing_severity_count）；若需要完整的 CWE 映射、curl 复现命令与修复建议，请改用 scan.start（V100 全量扫描）。

- **分类**：**真实发包**（对目标产生流量）
- **处理函数**：`_tool_scan_deep`（分发映射已命中）
- **scope 执法（MCP 层）**：仅 scheme 校验（**不过白名单**） —— 只做 _normalize_target_url（http/https scheme 校验）；**不过** ALLOWED_SCOPE 白名单
- **scope 执法（HTTP 层）**：有 —— 请求经 http_client 发出 ⇒ 受该层 _scope_guard 事件钩子约束
- **danger_guard（间接，锚点体内已核对）**：`tool-level(DANGER profiles)` @ `vulnclaw/ai/dispatcher.py` · `async def _execute`
- **annotations**：{"destructiveHint": true, "idempotentHint": false, "openWorldHint": false, "readOnlyHint": false}

```json
{
  "name": "scan.deep",
  "description": "单点深度渗透：ReAct 推理 Agent 对单个 URL 自主执行「侦察→思考→决策→执行→观察」循环，动态调用 30 个检测工具，并带工具成功率学习与跨目标经验复用。比 scan.start 更聚焦（只挖一个点）但更慢；适合对已知可疑接口深挖。注意：① 慢——每轮约 20~35 秒（含 LLM 推理），默认 15 轮约 5~8 分钟，建议先用 max_iterations=3 试探；② 返回的是 Agent 原始 finding，severity/type 可能缺失（见返回值的 missing_severity_count）；若需要完整的 CWE 映射、curl 复现命令与修复建议，请改用 scan.start（V100 全量扫描）。",
  "inputSchema": {
    "type": "object",
    "properties": {
      "target": {
        "type": "string",
        "description": "目标 URL（精确到单页/单接口，如 https://example.com/search?id=1）"
      },
      "max_iterations": {
        "type": "integer",
        "description": "最大推理轮数（默认 15；越大越深但越慢，建议先用 3~5 试探）"
      }
    },
    "required": [
      "target"
    ]
  }
}
```

### `scan.deep_remote`

单点深度渗透（远程 Agent 模式）：把目标交给已配置的远程 AI Agent 自主执行深度渗透，本地只转发请求与接收结果。默认关闭，需在 .env 中设置 REMOTE_DEEP_ENABLED=true；危险操作 remote_deep_penetrate 默认 deny，需 DANGEROUS_MODE=allow 或 DANGEROUS_ALLOW=remote_deep_penetrate。

- **分类**：**真实发包**（对目标产生流量）
- **处理函数**：`_tool_scan_deep_remote`（分发映射已命中）
- **scope 执法（MCP 层）**：仅 scheme 校验（**不过白名单**） —— 只做 _normalize_target_url（http/https scheme 校验）；**不过** ALLOWED_SCOPE 白名单
- **scope 执法（HTTP 层）**：无 —— 无证据表明请求经 http_client（可能是子进程/第三方 SDK，本清单不断言其域校验）
- **danger_guard（处理函数内直接过闸）**：`remote_deep_penetrate`
- **出网（已核对）**：indirect @ `vulnclaw/ai/remote_agents.py`（sentinel `async def delegate_deep`）—— 把目标交给远程 AI Agent 执行，发包发生在远端；**打授权目标**
- **配置闸**：`remote_deep_enabled`（默认 True）
- **annotations**：{"destructiveHint": true, "idempotentHint": false, "openWorldHint": false, "readOnlyHint": false}

```json
{
  "name": "scan.deep_remote",
  "description": "单点深度渗透（远程 Agent 模式）：把目标交给已配置的远程 AI Agent 自主执行深度渗透，本地只转发请求与接收结果。默认关闭，需在 .env 中设置 REMOTE_DEEP_ENABLED=true；危险操作 remote_deep_penetrate 默认 deny，需 DANGEROUS_MODE=allow 或 DANGEROUS_ALLOW=remote_deep_penetrate。",
  "inputSchema": {
    "type": "object",
    "properties": {
      "target": {
        "type": "string",
        "description": "目标 URL（精确到单页/单接口，如 https://example.com/search?id=1）"
      },
      "max_iterations": {
        "type": "integer",
        "description": "最大推理轮数（默认 10；由远程 Agent 决定实际轮数）"
      }
    },
    "required": [
      "target"
    ]
  }
}
```

### `scan.findings`

获取指定扫描任务已发现的漏洞列表

- **分类**：只读/本地（不出网）
- **处理函数**：`_tool_scan_findings`（分发映射已命中）
- **scope 执法（MCP 层）**：不校验目标域 —— 处理函数不校验入参目标域（目标来自本地上传物/参数组合）
- **scope 执法（HTTP 层）**：无 —— 无证据表明请求经 http_client（可能是子进程/第三方 SDK，本清单不断言其域校验）
- **annotations**：{"destructiveHint": false, "idempotentHint": true, "openWorldHint": false, "readOnlyHint": true}

```json
{
  "name": "scan.findings",
  "description": "获取指定扫描任务已发现的漏洞列表",
  "inputSchema": {
    "type": "object",
    "properties": {
      "scan_id": {
        "type": "string",
        "description": "扫描任务 ID"
      }
    },
    "required": [
      "scan_id"
    ]
  }
}
```

### `scan.start`

启动一个新的安全扫描任务，对目标 URL 进行全面的漏洞检测

- **分类**：**真实发包**（对目标产生流量）
- **处理函数**：`_tool_scan_start`（分发映射已命中）
- **scope 执法（MCP 层）**：仅 scheme 校验（**不过白名单**） —— 只做 _normalize_target_url（http/https scheme 校验）；**不过** ALLOWED_SCOPE 白名单
- **scope 执法（HTTP 层）**：无 —— 无证据表明请求经 http_client（可能是子进程/第三方 SDK，本清单不断言其域校验）
- **出网（已核对）**：indirect @ `vulnclaw/core/mcp_server.py`（sentinel `async def scan_worker`）—— scan.start 只发布事件；后台 scan_worker 消费后跑 run_v100_scan（真实扫描目标）；**打授权目标**
- **出网（已核对）**：indirect @ `vulnclaw/core/mcp_server.py`（sentinel `run_v100_scan(`）—— scan_worker 里确实调用 run_v100_scan；**打授权目标**
- **annotations**：{"destructiveHint": true, "idempotentHint": false, "openWorldHint": false, "readOnlyHint": false}

```json
{
  "name": "scan.start",
  "description": "启动一个新的安全扫描任务，对目标 URL 进行全面的漏洞检测",
  "inputSchema": {
    "type": "object",
    "properties": {
      "target": {
        "type": "string",
        "description": "目标 URL（如 https://example.com）"
      },
      "max_tasks": {
        "type": "integer",
        "description": "最大并发任务数（可选，默认自动探测）"
      },
      "initial_qps": {
        "type": "integer",
        "description": "初始 QPS 限制（可选，默认自动探测）"
      }
    },
    "required": [
      "target"
    ]
  }
}
```

### `scan.status`

查询指定扫描任务的进度和状态

- **分类**：只读/本地（不出网）
- **处理函数**：`_tool_scan_status`（分发映射已命中）
- **scope 执法（MCP 层）**：不校验目标域 —— 处理函数不校验入参目标域（目标来自本地上传物/参数组合）
- **scope 执法（HTTP 层）**：无 —— 无证据表明请求经 http_client（可能是子进程/第三方 SDK，本清单不断言其域校验）
- **annotations**：{"destructiveHint": false, "idempotentHint": true, "openWorldHint": false, "readOnlyHint": true}

```json
{
  "name": "scan.status",
  "description": "查询指定扫描任务的进度和状态",
  "inputSchema": {
    "type": "object",
    "properties": {
      "scan_id": {
        "type": "string",
        "description": "扫描任务 ID"
      }
    },
    "required": [
      "scan_id"
    ]
  }
}
```

### `scan.stop`

停止/取消一个正在运行的扫描任务。已结束的扫描任务将被忽略

- **分类**：只读/本地（不出网）
- **处理函数**：`_tool_scan_stop`（分发映射已命中）
- **scope 执法（MCP 层）**：不校验目标域 —— 处理函数不校验入参目标域（目标来自本地上传物/参数组合）
- **scope 执法（HTTP 层）**：无 —— 无证据表明请求经 http_client（可能是子进程/第三方 SDK，本清单不断言其域校验）
- **annotations**：{"destructiveHint": true, "idempotentHint": true, "openWorldHint": false, "readOnlyHint": false}

```json
{
  "name": "scan.stop",
  "description": "停止/取消一个正在运行的扫描任务。已结束的扫描任务将被忽略",
  "inputSchema": {
    "type": "object",
    "properties": {
      "scan_id": {
        "type": "string",
        "description": "要停止的扫描任务 ID"
      }
    },
    "required": [
      "scan_id"
    ]
  }
}
```

### `verify.gateway`

验证网关：对扫描报告（JSON/SARIF）做规则校验/互证/盲复现，并生成审计回执签名

- **分类**：**真实发包**（对目标产生流量）
- **处理函数**：`_tool_verify_gateway`（分发映射已命中）
- **scope 执法（MCP 层）**：不校验目标域 —— 处理函数不校验入参目标域（目标来自本地上传物/参数组合）
- **scope 执法（HTTP 层）**：有 —— 请求经 http_client 发出 ⇒ 受该层 _scope_guard 事件钩子约束
- **danger_guard（间接，锚点体内已核对）**：`blind_repro` @ `vulnclaw/core/verification_gateway.py` · `async def _blind_repro_one`
- **出网（已核对）**：conditional @ `vulnclaw/core/verification_gateway.py`（sentinel `async def _probe_one`）—— probe=True 时对目标重放请求（探测级）；**打授权目标**
- **出网（已核对）**：conditional @ `vulnclaw/core/verification_gateway.py`（sentinel `async def _blind_repro_one`）—— blind_repro=True 时独立重打目标（探测级）；**打授权目标**
- **annotations**：{"destructiveHint": true, "idempotentHint": false, "openWorldHint": false, "readOnlyHint": false}

```json
{
  "name": "verify.gateway",
  "description": "验证网关：对扫描报告（JSON/SARIF）做规则校验/互证/盲复现，并生成审计回执签名",
  "inputSchema": {
    "type": "object",
    "properties": {
      "input_path": {
        "type": "string",
        "description": "输入报告文件路径（JSON/SARIF，必填）"
      },
      "mode": {
        "type": "string",
        "enum": [
          "run",
          "verify"
        ],
        "description": "run=完整验证网关（默认）；verify=只校验已有审计回执"
      },
      "output_path": {
        "type": "string",
        "description": "输出校验后报告路径（可选）"
      },
      "receipt_path": {
        "type": "string",
        "description": "审计回执路径（可选，默认与报告同目录）"
      },
      "receipt_key": {
        "type": "string",
        "description": "审计回执签名密钥（可选）"
      },
      "use_llm": {
        "type": "boolean",
        "description": "是否启用 LLM 预筛（默认 false）"
      },
      "probe": {
        "type": "boolean",
        "description": "是否做存活探测（默认 false）"
      },
      "blind_repro": {
        "type": "boolean",
        "description": "盲复现：主动请求验证漏洞（危险操作，默认 false）"
      },
      "blind_sandbox": {
        "type": "boolean",
        "description": "盲复现在隔离沙箱内执行（默认 false）"
      },
      "blind_max": {
        "type": "integer",
        "description": "单轮盲复现目标上限（默认 40）"
      },
      "source": {
        "type": "string",
        "description": "标注输入来源（strix/zap/nuclei/...）；SARIF 会自动读取 tool 名（可选，与 CLI --source 同义）"
      }
    },
    "required": [
      "input_path"
    ]
  }
}
```

## danger_guard 权威台账（摘自 core/danger_guard.py）

- 模式：deny, prompt, allow（默认 `deny`）
- 放行方式：DANGEROUS_MODE=allow 或 DANGEROUS_ALLOW=op1,op2（CLI: --dangerous）

| op | 说明 |
|---|---|
| `active_scan` | 对目标发起主动扫描（ZAP/nuclei 类；主动发包但不落地数据） |
| `blind_repro` | 盲复现验证：不看发现者推理/载荷，独立重打目标以压误报（探测级，不提数不提权） |
| `db_data_extraction` | 对已确认的注入点做数据库结构/数据导出（sqlmap --dbs/--columns/--dump 等拖库动作） |
| `exploit_chain` | 执行深度利用链（POC 生成 + 自动利用 + 回连确认） |
| `exploit_verify` | 对已确认漏洞执行利用验证（发送真实攻击载荷） |
| `gadget_payload_gen` | 生成可直接用于 RCE 的反序列化/内存马载荷（ysoserial 类工具） |
| `msf_exploit` | 通过 Metasploit RPC 实际执行漏洞利用模块 |
| `msf_shell_write` | 向已建立的 MSF 会话 shell 写入命令 |
| `privilege_escalation` | 尝试权限提升（对已获低权 shell 的目标执行提权验证命令） |
| `remote_deep_penetrate` | 由远程 AI Agent 自主执行单点深度渗透（远程 Agent 实际攻击目标） |
| `remote_task_execution` | 将本地工具调用委派给远程 AI Agent 执行（远程 Agent 实际发送载荷） |
| `shell_command_exec` | 执行 shell/终端命令（受控沙箱与终端类工具；白名单含 curl/wget 等出网命令） |

## 外部 agent 的最小接入手册

1. 只调 `sends_real_traffic` 之外的分类即可做纯只读规划（`scan.status` / `scan.findings` / `engine.list` / `report.get`）。
2. 要发包：先看 scope 执法一列。只有标 **ALLOWED_SCOPE 白名单** 的工具会在 MCP 层拒绝越界目标；标「仅 scheme 校验」的工具**不会**替你拦越界 —— 范围责任在使用方。
3. 要利用：`danger_guard` 默认 `deny`，被拦时返回结构化 `denied` 而不是异常；放行需显式配置，不要靠重试。
4. 默认关闭的工具（见「默认配置下不可用」）需要先改配置，否则会拿到结构化「未启用」说明。
