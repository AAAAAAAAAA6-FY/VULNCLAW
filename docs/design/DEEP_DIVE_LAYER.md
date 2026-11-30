# 深挖层（Deep-dive Layer）设计稿

> 状态：已实现（2026-11-17）。代码：`src/vulnclaw/ai/deep_dive.py`；MCP 工具：`src/vulnclaw/core/mcp_server.py`；测试：`tests/test_deep_dive_contract.py`。

## 1. 分工：手 / 脑 / 钱

| 角色 | 谁 | 边界 |
|---|---|---|
| 手 | 扫描器 | 所有请求走 `core/http_client`（五道出站闸 + scope 白名单 + 请求台账）；finding 只能过 `core/emitter` 进报告 |
| 脑 | 外部 agent（dsh / claude code / codex / 本地 ReAct） | 决定单点下一步做什么；不发请求、不写报告 |
| 钱 | 操作者 + 代码硬闸 | 单次 ≤ `DEEP_DIVE_MAX_USD`、每目标 ≤ `DEEP_DIVE_TARGET_USD` 且 ≤ `DEEP_DIVE_MAX_CALLS` |

**不做什么**：agent 不做主扫描。广度由 100 个规则引擎负责（可复现、零 token）；agent 只在"已经闻到味道"的点上工作。

## 2. 后端窗口：两级混合（tier1 model / tier2 coder）

| tier | 类型 | 是什么 | 工具循环 | 单次成本 | 例子 |
|---|---|---|---|---|---|
| 1 | `kind=model` | 单发模型：**筛线索**，读简报给 verdict / next_steps | ❌ | $0.01-0.03 | `model:glm-4-flash`、`model:proxy:e3s8-claude-sonnet` |
| 2 | `kind=coder` | 编码器：**真动手**，自带工具循环 | ✅ | $0.3-1.5 | `coder:dsh`、`coder:claude-code`、`coder:codex`、`coder:local-react` |

### 路由策略 `DEEP_DIVE_STRATEGY`

| 值 | 行为 |
|---|---|
| `escalate`（默认） | 先跑 tier1 筛；**筛出线索才升级** tier2；筛不出东西就停（钱只花在有线索的地方） |
| `first_success` | 谁先答就用谁，不升级（最省） |

升级条件（代码判定，不看自觉）：tier1 返回 `actionable` / 有 `next_steps` / 有 findings / 有 scanner_defects；且剩余预算 ≥ 一次 coder 估算的一半。

升级时把 tier1 的 `next_steps` 一并塞进 coder 的任务书，避免 coder 从零重来。

**编码器可钉任意模型**：`DEEP_DIVE_CODERS=[{"framework":"dsh","model":"sonnet-4.5"}]` → `dsh --profile headless {prompt}`（dsh 的模型由 profile 定）；`claude --model` / `codex -m` 直接透传。
id 自描述：`coder:<framework>[:<model>]` / `model:<name>` / `model:proxy:<agent名>`。

选择方式：`DEEP_DIVE_BACKENDS=...`；留空 = **1 个 model + 全部可用 coder（≤5）**，顺序即升级顺序。

**编码器可钉任意模型**（2026-12-01 更新：本段命令行措辞**已废弃**——实现版为上文另一节的 `dsh --profile headless {prompt}`（dsh 模型由 profile 定），代码依据 `ai/deep_dive.py` CODER_PRESETS（:229 注释、:266 dsh 预设、:305 兜底 args），且 `dsh run` 在 src/ 全仓零命中。下文原文保留仅作历史追溯）：`DEEP_DIVE_CODERS=[{"framework":"dsh","model":"sonnet-4.5"}]` → 实际命令行 `dsh run {prompt} --model sonnet-4.5`（`model` 是编码器的参数，不是后端身份）。
id 自描述：`coder:<framework>[:<model>]` / `model:<name>` / `model:proxy:<agent名>`。

选择方式：`DEEP_DIVE_BACKENDS=coder:dsh:sonnet-4.5,coder:claude-code,model:glm-4-flash`；
留空 = 自动（全部可用 coder + 1 个 model，最多 5 个）。
查看窗口：MCP 工具 `agent.list`（`coders` / `models` 分列）与 `agent.status`。


## 2.5 多模型筛选盘（tier1 panel）

**要不要**：要，但只用在**筛**这一步，不用来挖。

理由（实测 2026-11-18）：单个便宜模型会**编证据**——在它根本发不出请求的目标上，它声称"响应里有 SQL 语法错误"。一个模型的话只能算"线索"，不能算事实。多个模型对同一 (type,url,param) 至少 N 个同意，才把这条 claim 交给 coder 去证实。

设计：
- id `panel:<k>`，k = 参与模型数；`DEEP_DIVE_PANEL_MODELS` 留空用配置池。
- 合并规则：verdict 取多数；claims 只在 `DEEP_DIVE_PANEL_AGREE`（默认 2）个模型一致时保留，并标 `claim=True, support=N`；next_steps 取并集去重；有分歧时 `panel.disagreement=true`（分歧本身是升级信号——这正是 coder 能定的事）。
- 成本：k × 单发（$0.01-0.03）≈ **$0.06/次**，仍然是 coder 的 1/10。


## 2.6 用中转站给 coder 供模型（实测 2026-11-18）

一个中转站（base + key）可以给所有 coder 供模型，平台按框架映射成各自的变量：

| coder | 注入的变量 | 实测结果 |
|---|---|---|
| `claude-code` | `ANTHROPIC_BASE_URL` / `ANTHROPIC_AUTH_TOKEN` | 协议层通过（收到供应商 403），只差**余额** |
| `codex` | `OPENAI_BASE_URL` / `OPENAI_API_KEY` | 需要该中转提供 OpenAI 兼容端点；官方 api.openai.com 另有 TLS 证书拦截 |
| `dsh` | `DEEPSEEK_API_KEY` / `DEEPSEEK_BASE_URL` | 协议层通过，返回 `AUTH: no access to model deepseek-v4-flash`（模型权限问题） |

配置一次即可：

```bash
DEEP_DIVE_RELAY_BASE=https://relay.example/v1
DEEP_DIVE_RELAY_KEY=sk-xxxx
# claude 走 Anthropic 协议时，base 通常不带 /v1：
DEEP_DIVE_RELAY_ANTHROPIC_BASE=https://relay.example
```

显式给某个 coder 的 `env` 永远优先于中转映射；密钥不会出现在 `describe_coders()` 或日志里（有测试钉住）。

**dsh 的额外修复**：npm 的 `dsh.CMD` 会在 `DSH_HOME` 里建 symlink 完成 bootstrap，沙箱子进程会 EPERM。现在优先用
`node <npm>/node_modules/@deepseek-ai/dsh/lib/bin.js --profile headless <task>`，绕开这一步；找不到入口才回落到 shim。


## 2.7 把操作者会话当 coder（inbox 交接，2026-11-18 实测）

GUI/交互式会话无法被外部进程直接调用，所以平台把它当成一个**文件交接型 coder**：

1. `run_task(backend="coder:session")` → 任务书写入 `_runtime_cache/deep_dive/inbox/<task_id>.json`，
   ledger 记 `handoff`，**不计费**（`usd=0`，工作还没发生）；
2. 会话（人或 agent）取件、干活，然后通过 `deep_dive.submit / .feedback / .progress / .finish` 回填；
3. `progress` 里的 turns/usd 是这条路径的真实成本来源（会话本身边际成本为 0）。

实测一轮（2026-11-18）：target `login.aspx`，task `dd13e98c6353`
- submit → `accepted`（`认证绕过(表单SQL注入)` High，payload `' or 1=1--`，13480→16671B、title 摆动、登出链接）
- feedback → `engine_miss`（csrf 引擎零派发）
- ledger：start → handoff → charge(0.0) → finish

优点：零成本、能读代码改判据、证据最硬。缺点：需要人/会话在场，不进无人值守流水线。

## 3. 接口（MCP 工具）

| 工具 | 用途 |
|---|---|
| `agent.list` | 列出可用后端与不可用原因 |
| `agent.status` | 预算上限、已花金额/次数、agent 反馈统计 |
| `deep_dive.brief` | 取任务书（target/scope/focus/seed/endpoints/预算/工具白名单/输出契约） |
| `deep_dive.start` | 登记任务并预留预算（不发请求），返回 `task_id` |
| `deep_dive.submit` | 提交 finding（必过 emitter 契约；不合契约→拒绝并进复核台账） |
| `deep_dive.feedback` | **反馈扫描器缺陷**（漏报/误报/超时/缺能力/配置错误） |
| `deep_dive.progress` | 上报轮数与花费（预算监控） |
| `deep_dive.finish` | 收尾写小结与命中数 |

任务书里的工具白名单：允许 `http.probe / engine.run / engine.list / hypothesis.create / verify.gateway / finding.review / browser.explore`；禁止 `scan.start / scan.deep_remote / code.audit`。

## 4. 触发策略（不白烧钱）

`should_trigger(finding)` 三条同时满足才允许开一次深挖：

1. 类型不是"疑似/待确认"族；
2. 带硬证据标记（`exploited / auth_bypass / technical_confirmed / browser_verified / oob_confirmed / oob_success / cross_confirmed / rule_hit`）；
3. 预算未耗尽。

管线接线点：`phases_verify` 确认漏洞后（`DEEP_DIVE_TRIGGER_ENABLED=true` 才生效，默认关）。

## 5. 成本

默认按 `DEFAULT_USD_PER_TURN = 0.06`（≈12k 输入 + 700 输出，Sonnet 级上界）估算；后端若回报实际 `usd` 则以回报为准。

| 场景 | 轮数 | 估算 |
|---|---|---|
| 验证器复核一条 finding | 5-10 | $0.3-0.6 |
| 单点深挖（有硬证据） | 20 | $1.2，硬闸 $1.5 |
| 每目标总账 | ≤2 次 | ≤ $3 |

对比基线：一次全量扫描 306 请求 / 50 分钟 / 0 token。

## 6. 反馈闭环（agent 报扫描器的问题）

`deep_dive.feedback` 的 kind 枚举：

- `engine_miss` 漏报（真洞引擎没出）
- `false_positive` 误报（引擎给了但复现不了）
- `engine_timeout` 引擎超预算被跳过
- `judge_too_wide` 判据恒真（页面固有文案/转义回显）
- `missing_capability` 缺某类能力
- `misconfig` 工具/治理接线错

前四类会同时写 `feedback.jsonl` 与人工复核台账（`reason=agent_feedback:<kind>`），可直接进入下一轮修判据的输入。

## 7. 落盘

`_runtime_cache/deep_dive/`：`ledger.jsonl`（start/charge/finish/failed）、`findings.jsonl`、`rejected.jsonl`、`feedback.jsonl`、`progress.jsonl`。

## 8. 验收（已通过）

`tests/test_deep_dive_contract.py` 14 用例：任务书字段、预算双闸、提交契约（拒绝+停放）、反馈双写、触发策略、后端选择、MCP 注册与调用。

## 9. 未做（下一棒）

- `deep_dive.submit` 的 evidence 自动核对（把 `reproduce_cmd` 直接跑一遍再收）；
- agent 会话的流式进度（目前 progress 靠 agent 主动上报）；
- 报告里按 `source=deep_dive:<backend>` 单列一节与成本明细。