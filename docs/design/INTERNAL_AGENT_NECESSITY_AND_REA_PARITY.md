# 扫描器内部需不需要 agent？要不要学 REA 让 AI code 直接按扫描器规则使用各种工具

状态：设计提案（未实施）  
日期：2026-10-22  
作者：sqli-budget（受 lead 派单，任务书 `_runtime_cache/tmp/brief_task7.md`）  
评审：GPT-6-astra + Claude-Opus-5-5 双模型交叉评审，原始评审见 `_runtime_cache/tmp/task7_review_gpt-6-astra.md`、`_runtime_cache/tmp/task7_review_claude-opus-5-5.md`

> 全文每个论断都带 `文件路径:行号` 或 REA 工具描述原文。凡是无法落到行号的说法，一律不写。

---

## ① 结论先行

### 一句话结论

**需要 agent，但需要的不是「让模型接管扫描」而是「让模型在确定性护栏内建议下一步探测」——推荐 S2 形态：确定性调度器 + 有界 agent 提议层 + 确定性门卫 + 独立验证器，且必须先修执行底座（超时可终止、结果增量落盘、覆盖率可分母）再谈 agent 能力扩展。**

### 推荐架构（一图）

```
确定性底座（不可交给 agent）
  ├─ 预算 / deadline / 重试上限 / 熔断状态     src/vulnclaw/ai/orchestration/orchestrator.py:2421 _run_phase_timeboxed
  ├─ 危险操作放行                             src/vulnclaw/core/danger_guard.py:382 require_approval
  ├─ 工具治理网（完整性抽检 / 健康记录 / 审计） src/vulnclaw/core/tool_registry.py:1028 run_tool
  └─ 证据判定与 finding 落库                    src/vulnclaw/core/adaptive_actions.py:313 validate_proposal
        ▲
        │ 只读提案（不直接执行任何命令）
        │
agent 提议层（有界、可关、可降级）
  ├─ 动作 schema（严格类型化，无自由参数）
  ├─ 工具契约（capability/ver/danger 之外补 when_to_use / evidence_shape / limitations / blast_radius）
  └─ 预测字段（expected_discriminating_result）
        │
        ▼ 提案
确定性门卫（fail-closed，逐条检查，见 §3.3.2）
        │ 通过 → 签发短期执行许可（绑定动作摘要）
        ▼
执行器（再次核验许可与出站范围）
        │
        ▼ 结果
独立验证器（不采信模型自报成功）
        │
        ▼
账本（action_outcomes.jsonl：hit / miss / inconclusive / not_executed）
```

### 三条硬边界（本文的立场，后面所有细节都由这三条推出）

1. **执行权永不给模型。** 模型只能输出「结构化提案」，提案必须经过确定性门卫；门卫通过后由执行器二次核验。参照现有已落地实现：`src/vulnclaw/core/adaptive_actions.py:313` `def validate_proposal(proposal, *, scope_ok=None, prerequisites_met=None, side_effect_level="read", budget_remaining=None, max_cost=None, allow_destructive=False) -> dict`，其 `:398-399` 四道闸全过才 `ok=True`；`src/vulnclaw/ai/dispatcher.py:1322-1326` 门卫自身异常按 fail-closed 拒绝（`:1323-1324` 注释原文「fail-closed —— 门卫自身异常时**不得放行**」）。
2. **不确定就记 unknown，不许猜 hit。** `src/vulnclaw/core/adaptive_actions.py:48-51` 注释原文：「绝不因为『预测说会 hit』就记 hit……任何字段缺失/类型不对/无法判定 ⇒ `"inconclusive"`」。
3. **agent 未执行 ≠ 检测完成。** `src/vulnclaw/core/adaptive_actions.py:99-100` 已把 `not_executed` 设为显式一档，`:101` `PREDICTION_OUTCOMES = ("hit","miss","inconclusive","not_executed")`。这条纪律必须贯穿到覆盖率统计，否则分母会被污染。

### 选型一句话

近期以 **S1（确定性流水线 + 修好底座）** 为生产默认，**S2（受限 agent 提议层）** 做可一键关闭的增量实验，**S3（全 agent 编排）** 不进生产主流程。详见 §5。

---

## ② 内部 agent 现状清单

### 2.1 六种形态清点

| # | 形态 | 实现位置 | 触发点 | 失败时的降级方式 | 已知失败模式 |
|---|---|---|---|---|---|
| 1 | LLM 单次调用（引擎重排） | `src/vulnclaw/ai/orchestration/phases/phases_executor.py:103` `async def _ai_reshuffle_engines(self, processed: int) -> None` | `phases_executor.py:860-864`（每 N 个任务触发） | `:147` `asyncio.wait_for(client.ask(..., timeout=5.0), timeout=5.0)` 超时即放弃；`:169` `logger.debug("suppressed exception (ai reshuffle)")` 静默吞异常 | 静默空转：异常被吞后调用方无法区分「LLM 说不停这些引擎」与「LLM 没调通」；提示词注册于 `src/vulnclaw/ai/prompt_registry.py:1906`、`:1946` |
| 2 | 多步 ReAct（角色化单 Agent） | `src/vulnclaw/ai/dispatcher.py:214` `class ReActAgent` | `src/vulnclaw/ai/orchestration/phases/phases_executor.py:2165` `_run_multi_agent_dive()` → `:2195-2199` 造 `ReActAgent(role="analysis"/"verify")` | `:2204-2217` 竞争模式 `asyncio.wait(FIRST_COMPLETED, timeout=per_budget)` 后 cancel 落败者并 `await asyncio.gather(*pending, return_exceptions=True)` 回收孤儿协程（注释记录「真扫实证 D1.1 报的 217 个孤儿协程」）；`:2234-2239` 超时/异常各自记日志不中断 | 工具循环被 `src/vulnclaw/ai/tools.py:855-862` 的 `max_steps` 硬上限收口（`:987` `for step in range(self.max_steps)`，`:1003` `stopped_reason="max_steps"`），但 `src/vulnclaw/ai/tools.py:878` 显示 `react_tool_loop` 默认关闭（`src/vulnclaw/config/settings.py:385`） |
| 3 | 派生 sub-agent（Coordinator 树） | `src/vulnclaw/ai/dispatcher.py:2342` `class AgentCoordinator`，`:2364` `async def spawn(self, role: str, parent_addr: str = "root", focus: str = None) -> AgentNode` | `phases_executor.py:2501` `recon_node = await self.spawn("recon","root")`（orchestrator 的 `agent_coordinator` 阶段） | `src/vulnclaw/ai/dispatcher.py:2391` 注释原文：「任何异常都被吞掉——记忆是增强项，不是必需项」 | **上下文参数在签名里就丢了**：`spawn()` 形参只有 `role` / `parent_addr` / `focus`，没有 `max_paths` / 预算等；而 `src/vulnclaw/ai/orchestration/phases/phases_taskgen.py:1513` 给 info_leak 子域任务设 `_sd_task["max_paths"] = 40`、`src/vulnclaw/config/settings.py:372` `max_paths: int = Field(600, alias="MAX_PATHS")` ⇒ 派生 agent 拿不到父任务上下文 |
| 4 | 编排层多 Agent 深挖（竞争/串行） | `src/vulnclaw/ai/orchestration/phases/phases_executor.py:2165` `_run_multi_agent_dive`；`src/vulnclaw/ai/orchestration/orchestrator.py:2332` `_run_react_gated_deep_dive()` | `orchestrator.py:2384-2394` 固定 9 阶段 `recon → taskgen → scan → chain_router → react_deep_dive → agent_coordinator → extras → verify → report` | `orchestrator.py:2351-2355`：`guard.require_approval("react_dive_probe", ...)` 未放行时「降级为本地确定性兜底（扫描继续，不启用 LLM 深挖）」；`orchestrator.py:2358-2377` `_deep_dive_danger_allowed()` 异常按 deny | 阶段级超时：`orchestrator.py:2421` `_run_phase_timeboxed` → `:2434` `asyncio.wait_for(coro, timeout=float(budget))` → `:2435-2445` 超时写 `_phase_timeouts_hit` 并记 `_pending_review_add(kind="gap", reason="phase_timeout")`，但该阶段产出被截断且不落报告 |
| 5 | 冲突消解（确定性裁决雏形） | `src/vulnclaw/ai/orchestration/phases/phases_executor.py:2243` `def _resolve_agent_conflicts(self, findings)` | `phases_executor.py:2232` 合并后调用 | 取最高分者去重，不阻断流程 | **评分把「证据长度」当「证据强度」**：`:2246` docstring 原文「证据强度 = severity 权重 × 100 + 证据文本长度（上限 300）/10 + payload(20) + AI 判定(10)」，`:2248-2249` `sev_weight = critical4/high3/medium2/low1/info0` ⇒ 长错误页会压过短而有效的回显；AI 判定还能给自己 +10 |
| 6 | bandit（自适应优先级，非 LLM） | `src/vulnclaw/ai/orchestration/bandit.py:87` `class ContextualBandit`，`:136` `def adjust(self, base: int, key: str) -> int`，`:161` `def record(self, key, hit)`，`:173` `def _write_feed`（JSONL） | `src/vulnclaw/ai/orchestration/smart_queue.py:18` import，`:127` `__init__(self, max_size: int = 10000, bandit: ContextualBandit | None = None)`，`:249` `_final_priority = self._bandit.adjust(priority, _bk)`；构造点 `src/vulnclaw/ai/orchestration/orchestrator.py:2698-2699`、`:2705` `SmartTaskQueue(max_size=2000, bandit=self._bandit)` | `:245` 判空、`:251` 异常时退回原始优先级（`logger.debug`） | **反馈回路从未闭合**（见 §2.2 实测） |

### 2.2 自适应账本实测（本轮读取 `_runtime_cache/audit/action_outcomes.jsonl`）

```
records              = 648
prediction_outcome   = {"not_executed": 340, "inconclusive": 308}   ← 零 hit
kind                 = {"resolve_prerequisite": 340, "distinguish_explanation": 308}
empty_prediction     = 340   ← 全部 resolve_prerequisite 的 expected_discriminating_result 为空
ts 范围               = 2026-10-18T11:01:56 → 2026-10-22T14:11:54
```

三个必须记住的推论：

1. **零 hit。** 历史引用口径（records=357 / hits=0 / inconclusive=113 / not_executed=244）是更早快照；现盘更差，且 64% 的动作从未执行。
2. **340 条 `resolve_prerequisite` 的预测字段全空。** `src/vulnclaw/core/adaptive_actions.py:237` 要求预测必须是可观测成功条件，空预测 ⇒ 记账只能记 `inconclusive`（对应 `:48-51` 的纪律）。
3. **100% 是既有契约动作，不是 LLM 提案。** 记账路径 `src/vulnclaw/ai/orchestration/phases/phases_verify.py:1651-1658` 调 `validate_proposal(...)`，`:1665-1667` 注释原文「被拦的提案如实记 not_executed（闸拦下没有观测 ⇒ 不能算 miss）」，`:1668-1681` 硬拦则本轮不执行、软拦（scope/prerequisites）则回落既有保守验证。⇒ **「agent 自适应」这条线至今没跑过一次完整闭环**。

### 2.3 结构性缺陷（不是 bug，是设计缺口）

| 缺口 | 证据 |
|---|---|
| **派生 agent 丢上下文参数** | `src/vulnclaw/ai/dispatcher.py:2364` `spawn(self, role, parent_addr="root", focus=None)` 无参数字段 |
| **扫描 profile 被硬编码字典架空** | `src/vulnclaw/ai/orchestration/phases/phases_taskgen.py:1641` `engine_priority = {`（硬编码优先级字典）、`:1799` 过滤；`:1796-1799` `_prof_allow` |
| **无残余未知台账**（REA 有、vulnclaw 没有） | 全库无 `record_unknown` / `verify_unknown_resolution` 对应物；最接近的是 `adaptive_actions.py:101` 的 `not_executed` 档，但它是「动作级」而非「未知项级」 |
| **流式验证有 290 行死重复** | `src/vulnclaw/ai/orchestration/orchestrator_stream.py:19` `class StreamVerifyMixin`；`:22/:35/:60/:77/:114/:128/:158/:198/:251` 为其方法。但 `src/vulnclaw/ai/orchestration/orchestrator.py:198` 是 `class V100Orchestrator(FindingEvidenceMixin):`，导入段（`:8-31`）**没有** `from .orchestrator_stream import StreamVerifyMixin` ⇒ 生产实现已内联在 `orchestrator.py:1116` `_finding_verify_key` / `:1157` `_start_stream_verify` / `:1173` `_stop_stream_verify` / `:1209` `_stream_notify_pending` / `:1222` `_stream_verify_loop` / `:1290` `_stream_verify_batch` / `:1397` `_classify_finding_verdict`，mixin 未被接线 |
| **LLM 可用性判据过宽** | `src/vulnclaw/ai/core.py:408` `def is_ai_enabled() -> bool`，`:411` docstring 原文「判据只能问"模型池是否为空"」⇒ 所有 provider 熔断时它仍返回 True |
---

## ③ 三层决策 + 双层接口设计

### 3.1 分层原则

分层的判据不是「难不难」，而是**「错了之后能不能自动收回」**。能收回的（可重试的只读探测）可以给 agent 建议权；不能收回的（发出去的 payload、会话状态、报告文件）永远不给。

### 3.2 必须由 agent 做 / 绝不该交给 agent / 灰区

#### A. 必须由 agent 做（模型有相对优势，且做错了不致命）

| 事项 | 为什么模型有优势 | 失败可回收性 | 现有可复用件 |
|---|---|---|---|
| 从非结构化响应中判断「这条线索值不值得追」 | 需要语义相似 + 常识，规则难穷举 | 只读推断，无副作用 | `src/vulnclaw/ai/orchestration/phases/phases_verify.py:1122-1124` 已引用 astra 原文口径 |
| 决定「下一步该探测哪个端点 / 哪个参数」 | 需要结合页面语义选动作 | 只读 | 无现成件，需新建 |
| 归纳「这个响应像不像某类漏洞的错位信息」 | 需要语言理解 | 只读 | 无现成件 |
| 选择**已审核**的 payload 变体（从白名单里挑，不是自由生成） | 组合空间大，规则难覆盖 | 变体已在白名单且被约束 | `src/vulnclaw/engines/base.py:1555` `probe_param` 恒返回 True（fail-open，故意）⇒ 跳过它不改变判据 |

**GPT-6-astra 对本表的一处反对意见（已部分采纳，见 §7）**：GPT 认为「异常判断 / 线索归纳 / 技术栈选策略 / 语义变体」是*候选优势*而非*专属能力*——规则路由、差分响应比较、语法变异、bandit 都能做其中一部分。裁决：保留本表，但把措辞从「必须由 agent 做」改为「**模型有相对优势、可优先给 agent 建议**」，并把「差异响应比较」这类能用确定性差分做的部分下沉到引擎层（§3.2 B 档）。

#### B. 绝不该交给 agent（交给模型就是事故）

| 事项 | 现状 | 依据 |
|---|---|---|
| 预算与 deadline 分配 | 已在确定性层 | `src/vulnclaw/ai/orchestration/orchestrator.py:2421` `_run_phase_timeboxed` |
| 重试次数与退避 | 确定性层 | `src/vulnclaw/ai/orchestration/orchestrator.py:2434` `asyncio.wait_for(coro, timeout=float(budget))` |
| 熔断判定与降级 | 确定性层 | `src/vulnclaw/ai/core.py:164` `TokenBudget.consume`、`:209` `is_degraded`、`:539` `_breaker_group`、`:769-775` 熔断跳过 |
| 危险操作放行 | 确定性层 | `src/vulnclaw/core/danger_guard.py:382` `require_approval`、`:192` `DANGEROUS_TOOL_PARAMS` |
| 工具可用性判定 | 确定性层 | `src/vulnclaw/core/tool_registry.py:533` `tool_available`、`:490` `resolve_tool_path` |
| finding 是否成立 / TP-FP 口径 | 确定性验证器 | `src/vulnclaw/core/adaptive_actions.py:415` `_judge_outcome`、`:461` `record_outcome` |
| 执行工具命令 | 确定性执行器 | `src/vulnclaw/core/tool_registry.py:1028` `run_tool`（`:1037-1041` docstring 原文「治理三件事：运行前完整性抽检（供应链）/ 运行后健康记录（降级依据）/ 每次调用审计」）；`:1184-1205` `is_danger_allowed` 是「run_tool 唯一的执行前拦截点」 |
| 写报告 / 写 finding 库 | 确定性落库 | `src/vulnclaw/core/tool_output_guard.py:15` `<UNTRUSTED_TOOL_OUTPUT>` 信封、`:30` `ENVELOPE_OPEN`、`:31` `ENVELOPE_CLOSE` |

#### C. 灰区（agent 可建议，门卫必须否决权）

| 灰区动作 | 为什么是灰区 | 门卫必须强制的约束 |
|---|---|---|
| 工具调用参数（模板选择、字典、速率、深度） | 参数错=慢或噪声，但通常不越界 | 参数必须在契约白名单内，禁自由参数/任意环境变量 |
| 目标端点扩展（发现新 URL） | 越界=打别人 | 授权范围 ≠ 固定 endpoint 集；新端点先登记核验再探测 |
| 高成本动作（大规模枚举、长时间探测） | 错=吃光预算 | 原子预算预留 + 独立于引擎的 agent 预算上限 |
| 证据裁决的**辅助排序** | 排序错了不会丢漏洞，但会误导人看 | 排序不得用于删除反证；确认与去重要分开 |
| 重复执行同一动作 | 错=被封禁 | 幂等键 + 每次扫描调用次数上限 |

### 3.3 双层接口设计

#### 3.3.1 上层：agent 输出什么（严格 schema）

```json
{
  "action_type": "http.differential_probe",
  "contract_version": "v1.0",
  "adapter_version": "v1.0",
  "endpoint_id": "ep-0007",
  "parameter_id": "q-02",
  "variant_id": "approved_variant_07",
  "prerequisite_evidence_ids": ["ev-91a2", "ev-91b7"],
  "expected_observation": "variant 07 的响应长度差 > 200 且状态码变化",
  "reason_code": "baseline_shows_stack_trace",
  "cost_hint": 0.4,
  "confidence": 0.6,
  "session_ref": "sess-3"
}
```

约束：

- `action_type` 必须是枚举，来自**注册表**（不是自由文本）。
- `variant_id` 必须引用**已审核变体表**里的 ID，agent 不能生成 payload 字节；生成留给确定性语法生成器。
- `cost_hint` / `confidence` **仅用于策略评估，不得作为放行依据**——门卫自己算预算。
- `expected_observation` 为空 ⇒ 提案无效（`src/vulnclaw/core/adaptive_actions.py:237` 要求预测是可观测成功条件；空预测的历史后果见 §2.2）。

#### 3.3.2 下层：门卫校验什么规则（fail-closed，按序执行）

每条都要能落到现有代码或新增文件的确定位置：

| # | 规则 | 判定依据 | 失败处置 |
|---|---|---|---|
| G1 | 动作类型 / schema / 版本合法 | 严格类型校验，拒绝未知字段 | `blocked_by="schema_invalid"` |
| G2 | 目标在授权范围内（不可 override） | 授权范围 ≠ 固定 endpoint 集；`src/vulnclaw/ai/orchestration/phases/phases_verify.py:1239` `_adaptive_target_in_scope` 是现成参考 | `blocked_by="scope_not_verified"`（对应 `src/vulnclaw/core/adaptive_actions.py:359-362` 的 `scope_not_verified`） |
| G3 | 前置证据真实存在且未过期 | `adaptive_actions.py:365-371` 现成 `prerequisites_not_verified` | 拒 |
| G4 | 副作用等级 ≤ profile 允许 | `adaptive_actions.py:104` `SIDE_EFFECT_LEVELS = ("read","write","destructive")`、`:108` `DESTRUCTIVE_SIDE_EFFECTS`、`:373-383` | 拒 |
| G5 | 原子预留预算 + 剩余 deadline 充足 | `adaptive_actions.py:385-396`（`:115` `_COST_EPS` 处理相等放行） | 拒 |
| G6 | 幂等 / 重复执行资格 | 新增：(tool, params_hash) 计数 ≤ `max_calls_per_scan` | 拒 |
| G7 | 动作总数 ≤ profile 上限 | 新增：`agent_action_count ≤ scan_profile.max_agent_actions` | 拒 |
| G8 | 门卫自身异常 | **必须 fail-closed**：`ok=False, blocked_by="guard_internal_error"` | 拒 |

G8 的现状缺口（OPUS 指出、本文确认）：`src/vulnclaw/core/adaptive_actions.py:313` `validate_proposal` 内部若抛异常，调用方不知道算通过还是拒绝 ⇒ 存在 fail-open 风险。对照 `src/vulnclaw/ai/dispatcher.py:1322-1326` DangerGuard 的既有正确做法（`:1323-1324` 注释「fail-closed —— 门卫自身异常时**不得放行**」），应在 `validate_proposal` 外层补同样的 try/except。

#### 3.3.3 冲突怎么裁（**排序 ≠ 去重 ≠ 确认**，三件事分开）

现有实现把三件事混在一个分数里：`src/vulnclaw/ai/orchestration/phases/phases_executor.py:2246` docstring 原文「证据强度 = severity 权重 × 100 + 证据文本长度（上限 300）/10 + payload(20) + AI 判定(10)」。GPT-6-astra 明确反对用这个分数裁决真实性或删除反证。

本文裁决：**拆成三个独立动作**。

1. **排序（可排序）**：仅影响展示顺序与任务队列优先级，可以用分数（`src/vulnclaw/ai/orchestration/smart_queue.py:249` `_final_priority = self._bandit.adjust(priority, _bk)`）。
2. **去重（合并来源，不吞反证）**：同一 `(url, type, param)` 的多条 finding 合并为一条，但**保留全部来源证据**，冲突证据并列而不是丢弃。
3. **确认（唯一裁决者＝验证器）**：只有「具体漏洞的最小证据规则」能决定 finding 成立；模型的高严重度描述、长错误页、`ai_verdict` 加分都不能单独确认。这条同时回应 GPT 的「确定性 ≠ 正确」异议（确定性裁决者也要对**规则**负责，规则可以被修，但不能由模型临场改写）。

**GPT 的「确定性 ≠ 正确」异议部分采纳**：应允许保留 `candidate_finding`（待复核）与互相矛盾的证据；这与 OPUS 的「`confirmed_by_engine` 为 null 时不许写 vulnerability，只写 candidate_finding，两者进不同表」一致。裁决：**新增第三张状态层 `candidate_finding`，但其入表条件比 OPUS 放宽**——不是「必须由既有引擎产出」，而是「必须有可追溯的原始观测 + 通过最小证据规则」（GPT 指出 agent 调用受控探针取得的请求/响应/对照结果同样有效，见 §7 分歧 3）。

---

## ④ 学 REA 的可行性分析

### 4.1 REA 实证（本会话实测，非凭印象）

**(a) REA 不靠 MCP resource 暴露方法论。**

调用 `list_mcp_resource_templates(server="rea")` 与 `list_mcp_resources(server="rea")` 均返回空（`{"resourceTemplates":[]}` / `{"resources":[]}`）⇒ 方法论不在 resource 层。

**(b) REA 把方法论放在 skill 文本 + 工具签名两处。**

加载 `skill(name="reverse-engineer-anything")` 成功（content 22113 字符）。skill 原文关键句：

> "Use REA when a claim depends on a shipped binary or package, decompilation, passive application runtime evidence, or comparison with behavior not established by available source. For ordinary analysis of a complete source repository, use normal repository tools and do not run REA readiness or provider commands."
>
> "Installing this skill supplies instructions; it does not register the REA MCP server, install analysis engines, or add tools to an already-running agent."
>
> "Use the connected server's actual tool list and input schemas; a skill installed from repository main may describe capabilities absent from an older npm release."
>
> "Route the target first … Choose the first tool from the target the user supplied."

skill 还明确：「Do not run diagnostics or setup before every investigation」，「setup never installs or upgrades Node.js, npm, Homebrew, Java, Ghidra, IDA, JADX, Binwalk or Unblob」。

**(c) REA 工具签名自带「副作用 + 限制 + 不可做什么」契约。**

调用 `mcp__rea__binary_session()` 返回 `open:false` + 125696 字符的 capabilities 报告，逐 provider 声明 `operations` / `effects` / `limitations` / `available` / `reason` / `availability_code`。原文示例：

- provider `native-macos` 全组 `available=false`，`reason="Native macOS utilities require macOS."`，`availability_code="unsupported_host"`。
- provider `rea-artifact-graph` 的 `extract_artifact` / `inspect_artifact` `available=true`，`effects=["launches_process","may_write_filesystem"]`。
- provider `rea-dotnet-static` 声明 `shared_limitations` 原文：「It never loads the target assembly, resolves dependencies through a CLR, decompiles C#, or executes target code.」。

单个工具描述亦然，例如 `mcp__rea__inspect_wasm_artifact` 的描述自带「No installation, implicit fetch, WASM execution or original-source claim」，`mcp__rea__analyze_javascript_application` 自带「Select `detail="summary"` to retain the complete analysis Evidence…」等交付与覆盖契约。

**(d) REA 有残余未知台账。** 工具目录里存在 `mcp__rea__record_unknown`（描述：「Create one deterministic residual unknown and immutable mutation evidence. Validates all evidence and relationship references, and rejects duplicate stable identity.」）、`mcp__rea__verify_unknown_resolution`（「Revalidate the current residual-unknown head against live bundled evidence, exact authority/confidence/environment requirements, and revision integrity.」）、`mcp__rea__list_unknowns`。

### 4.2 根本差异（不是工程量差异，是语义差异）

| 维度 | REA | vulnclaw | 结论 |
|---|---|---|---|
| 分析对象 | 本地制品（binary / 包 / 应用），分析期间不变 | 活目标，扫描期间会变（WAF 封 IP、rate limit、临时页面、会话过期） | **「重试直到稳定」的 REA 逻辑不可迁移** |
| 爆炸半径 | 本地（Frida/GDB 失败可重启，payload 不外发） | 远端（payload 发出去撤不回，WAF 封禁是真实副作用） | REA 的「模型自主编排工具」不能直接搬 |
| 失败代价 | 「分析不完整」 | 「FP 进基线、回归脚本失效」（项目以 `detect_regression` 检出率 80%+ / FP 0 为口径） | S3 从根本上不适合 vulnclaw |
| 工具契约 | 描述自带 `effects` / `limitations` / `availability_code` / 证据形状 | `src/vulnclaw/core/data/tool_directory.yaml:13` `version: 1`，每个工具只有 `capability` / `ver` / `danger`（例：`:22` nuclei、`:38` ffuf、`:75` sqlmap） | **信息量差一个数量级**，可照抄补齐 |
| 未知项台账 | 有（`record_unknown` / `verify_unknown_resolution`） | 无；最接近的 `src/vulnclaw/core/adaptive_actions.py:101` 的 `not_executed` 是动作级 | 可迁移范式，需新增执行侧 |
| 调度权 | 模型选工具（skill 原文「Choose the first tool from the target the user supplied.」） | 程序选工具：`src/vulnclaw/engines/base.py:782` `check` / `:793` `scan` 固定接口，编排固定 9 阶段（`src/vulnclaw/ai/orchestration/orchestrator.py:2384-2394`） | 这是核心分歧点 |
| 治理网 | 工具签名自带声明 | `src/vulnclaw/core/tool_registry.py:1028` `run_tool` + `src/vulnclaw/core/tool_governance.py:325` `pre_run` / `:337` `post_run` / `:346` `resolve_capability` / `:367` `sandbox_status` | vulnclaw 的**执行治理比 REA 强**，缺的是**给模型读的契约** |

**关于「REA 全是静态本地分析」的不准确说法**：GPT 指出该说法不成立——REA 也含浏览器 / Frida / GDB 动态能力。本文采纳此修正，但仍主张活目标与本地制品在**可重试性、副作用可撤回性、状态漂移**三点上根本不同，结论不变。

**关于 `resourceTemplates: []` 的解读**：GPT 提醒这「只说明该接口无资源模板，不能证明 REA 全部架构」。采纳，写入本节避免过度推论。

### 4.3 中间态设计（可落地的中间路线）

#### 4.3.1 契约补齐：把 `tool_directory.yaml` 从三字段扩到八字段

```yaml
# src/vulnclaw/core/data/tool_directory.yaml —— 在现有 capability/ver/danger 旁新增
when_to_use: "已有 endpoint 集、需要二次发现隐藏路径时"
evidence_shape:
  type: list_of_urls
  confidence: medium
limitations:
  - rate_limit_sensitive
  - session_dependent
  - waf_aware
blast_radius: probe        # read / probe / write / destructive
idempotency: false
max_calls_per_scan: 3
expected_discriminating_result: "新 URL 出现在 endpoint_set 之外"
requires_prerequisite:
  - phase: recon
    evidence: host_resolved
```

字段来源与分工：OPUS 给出上表的字段集（含 `limitations` 必须带活目标特有项）；GPT 补齐为「身份与输入 / 适用与前置 / 实际效果 / 资源约束 / 证据约束 / 重复策略」六组，并强调 `when_to_use` 可以进描述，**安全限制必须由执行器读同一契约强制**（不能只写给人看）。本文采纳两者的并集。

#### 4.3.2 首批开放的动作（受限）

| 动作 | 工具 | 契约要点 | 是否进首批 |
|---|---|---|---|
| 受控 HTTP 基线/差分请求 | 受控 HTTP 客户端 + `httpx` 有限能力（`tool_directory.yaml:30` httpx，capability `liveness`，danger `safe`） | 方法、参数位置、请求体上限、**重定向规则**、身份引用、目标范围、响应截断 | ✅ |
| 有限端点发现 | `katana` | 深度/页数/并发/允许来源/**外部链接处理**/准入规则 | ✅（但发现的端点先登记核验再探测） |
| 小范围路径枚举 | `ffuf`（`tool_directory.yaml:38`，capability `dir_brute`，danger `guarded`） | 字典 ID、最大候选数、最大请求数、速率上限、停止条件、通配响应校准 | ✅ |
| 已审核模板验证 | `nuclei`（`tool_directory.yaml:22`，capability `template_scan`，ver 3.3.8，danger `guarded`） | 模板 ID + 摘要、请求预算、是否 headless-OOB、判定规则与证据要求 | ✅（限 info/low/medium，排除 intrusive tag） |
| 特定漏洞差分验证 | 既有引擎受限探针 | 基线/变体/对照/重复次数/最小判定条件/无法判定时的结果 | ✅ |
| OOB 验证 | `interactsh-client`（`tool_directory.yaml:34`，capability `oob`） | 接收服务归属、发送数据类别、唯一关联标识、有效窗口、延迟回调归属 | ✅ 单独开关 |
| 全量自动化注入 | `sqlmap`（`tool_directory.yaml:75`） | — | ❌ **不进首批**（GPT：「无 --os-shell 不足以证明低风险」；OPUS 归灰区需人工批。两者一致） |
| 任意 URL 抓取 / exploit 类 | `curl` 任意 URL、MSF/exploit | — | ❌ 硬禁止 |

**分歧裁决（首批是否含 sqlmap）**：GPT 明确「sqlmap 不建议进首批」，OPUS 把 sqlmap 放灰区（`no --os-shell`、`no --level>1`、需人工批或 `allow_destructive=True`）。裁决：**不进首批，也暂不进灰区**——理由是 sqlmap 的行为面无法用白名单参数穷举（插件、注入点枚举、并发、指纹、tamper 脚本），而 `src/vulnclaw/core/tool_registry.py:1184-1205` 的 `is_danger_allowed` 只按 `danger` 字段一刀切，`guarded` 级并不等于参数级受控。若将来要进灰区，前置条件是「参数级契约 + 类型化适配器」先落地。

#### 4.3.3 爆炸半径（三道独立约束，任一触发即停）

```
单 scan 的 agent 请求总数 ≤ 200        （独立于引擎请求计数，不共享配额）
agent phase 累计耗时 ≤ 300s           （独立于整体 deadline，先到先触）
同一 (endpoint, tool) 组合重复 ≤ 2
```

同时采纳 GPT 的「预算必须覆盖排队、重试、子进程及网络请求」：排队时间计入总时限（否则 §4.3.5 的失败模式 ②必然发生）。

#### 4.3.4 残余未知台账（补 REA 的第 2 件可迁移物）

新增 `record_unknown` / `verify_unknown_resolution` 范式的漏洞侧版本，与既有 `adaptive_actions.py:101` 的 `not_executed` 口径并存：

- **动作级**：`not_executed`（已有，`src/vulnclaw/core/adaptive_actions.py:101`）——「动作被闸拦下，没有观测」。
- **未知项级**（新增）：「有假设但无判定」——例如「此端点是否需要认证才能看到后端错误」，记为待消解项，带消解条件（需要什么证据才能关闭）。

两者不可混：`not_executed` 不产生未知项，未知项也不产生 `miss`。

#### 4.3.5 三个最致命失败模式与防线

| # | 失败模式 | 防线（设计级） |
|---|---|---|
| 1 | **门卫验证的是声明，执行器做的是另一件事**（工具内部重定向 / 派生进程 / 参数逃逸） | 类型化适配器（禁自由命令行/任意参数/任意环境变量）；执行时再校验出站范围；契约版本钉定；参数与许可绑定；取消后确认子进程与网络操作已停 |
| 2 | **单动作合法但组合后预算与 deadline 失控** | 原子预算预留；排队计入总时限；每步用剩余时间；受控并发；结构化取消；独立收尾与报告预算 |
| 3 | **证据被模型洗成 finding、未执行被洗成完成**（含提示注入） | 目标内容按不可信数据处理（`src/vulnclaw/core/tool_output_guard.py:15` 信封机制已存在）；规划器不能写确认状态；证据判定与动作预测分开；保留反证；覆盖率从完整任务账本计算 |

**分歧裁决（失败模式 1 的「finding 断链」）**：OPUS 主张「`confirmed_by_engine` 为 null 不许写 vulnerability」；GPT 反对「必须挂靠既有引擎」，主张挂靠可追溯原始观测即可。裁决：**取更严的工程约束 + 更宽的证据来源**——finding schema 必须含 `confirmed_by`（指向证据 ID 列表，可来自 agent 调用的受控探针），但 `confirmed_by` 为空 ⇒ 只能写 `candidate_finding`，不得进 `vulnerabilities`。这样既执行了 OPUS 的「schema 级强制」（不是注释级提醒），又不被 GPT 批评为「形式上排除 agent 的合法发现」。

#### 4.3.6 审计（每条动作一条 JSONL）

字段并集（OPUS 的字段 + GPT 的补充）：

```json
{
  "proposal_id": "uuid", "scan_id": "...", "parent_task_id": "...",
  "phase": "react_deep_dive", "timestamp": "ISO8601",
  "policy_version": "v1.0", "model_version": "...", "prompt_template_version": "...",
  "tool": "ffuf", "params_digest": "...",
  "expected_discriminating_result": "新路径在 /api/* 下",
  "prerequisite_evidence_ids": ["ev-91a2"],
  "gate_decision": "ok|blocked", "blocked_by": null, "gate_version": "v1.2",
  "budget_reserved": 0.4, "budget_spent": 0.31,
  "queued_ms": 120, "executed_ms": 830, "exit_status": "ok",
  "execution_outcome": "hit|miss|inconclusive|not_executed",
  "evidence_refs": ["artifact://..."], "verifier_version": "sqli-v2",
  "finding_ids": ["f-001"], "rationale_id": "r-uuid"
}
```

双向可追：finding 侧加 `produced_by_agent_action: proposal_id`。**不记录思维链**；凭据与敏感响应进受控产物库，日志只放引用与摘要。

#### 4.3.7 任务状态与验证结果分离

GPT 提出的模型采纳（与 OPUS 的 `execution_outcome` 并存，不是替代关系）：

- **任务状态**：`pending / blocked / timed_out / cancelled / completed`——描述「动作有没有跑完」。
- **验证结果**：`supports / refutes / undetermined`——描述「证据支持还是反驳假设」。
- **预测评估**：`hit / miss / inconclusive / not_executed`——只用于评估策略质量，**不承载执行状态模型**。

并明确一条：`miss` **不可**自动解释为「目标无漏洞」，它只说明「这次预测没被观测到证实」。
---

## ⑤ 三方案对比与选型

### 5.1 方案定义

- **S1（现状 + 修好底座）**：固定 9 阶段确定性流水线（`src/vulnclaw/ai/orchestration/orchestrator.py:2384-2394`），修超时可终止、结果增量落盘、覆盖率可分母；LLM 只在既有位置做单次辅助。
- **S2（受限 agent 提议层，本文推荐）**：S1 之上加一层有界 agent：产出结构化提案 → 确定性门卫 → 确定性执行器 → 独立验证器 → 账本。模型不碰执行权、预算、证据裁决。
- **S3（全 agent 编排）**：模型主导大部分流程，只保留外部硬门卫。

### 5.2 八维对比

（评分为本文工程判断，非实测；GPT-6-astra 给出的独立评分在 §7 分歧 7 中并列）

| 维度 | S1 | S2 | S3 | 依据 |
|---|---|---|---|---|
| 检出率上限 | 中 | **中高** | 高（但不可验证） | S3 的上限来自模型自由度，但 `src/vulnclaw/ai/orchestration/phases/phases_executor.py:2246` 的弱评分裁决会吞掉证据 |
| 误报风险 | **低** | 低—中 | **高** | S3 下模型自述可进 finding；且 FP 进基线会让回归口径失效 |
| 可复现性 | **高** | 中—高（带随机性） | 低 | 模型调用非确定性；S2 用「提案 + 门卫 + 审计」收窄 |
| 成本 | **最低** | 中（多模型调用 + 审计存储） | 高 | `src/vulnclaw/ai/core.py:124` 注释指出「`AI_COST_BUDGET_USD` 这个熔断旋钮与实际花费脱钩」 |
| 失败可诊断性 | **高** | 高（有提案/门卫/结果三段账） | 低 | S2 的 `gate_decision` + `blocked_by` + `evidence_refs` 可回放 |
| 护栏实现难度 | 低（护栏已存在） | **中**（护栏已存在，需扩展到 agent 提案层） | 高（护栏要覆盖模型自由度） | 现有护栏位置：`src/vulnclaw/core/danger_guard.py:382`、`src/vulnclaw/core/tool_registry.py:1184-1205`、`src/vulnclaw/core/adaptive_actions.py:313` |
| 平台化适配性 | **高**（固定接口） | 中高（需契约 schema） | 低（与平台化目标冲突） | `src/vulnclaw/engines/base.py:782`/`:793` 固定 `check`/`scan` 接口 |
| 团队维护成本 | **最低** | 中（多一套契约 + 门卫 + 账本） | 高 | S3 需要持续维护提示、护栏、评测三套 |

### 5.3 选型

**推荐：S1 立即修，S2 有条件做，S3 不做。**

S2 的上线前置条件（缺一不可）：

1. 每轮扫描都能**停止、保存、解释遗漏**（硬 deadline + 子进程取消 + finding 增量持久化 + 预留收尾预算）。
2. 门卫**实际可执行**（类型化适配器 + 出站校验 + 许可二次核验），且门卫自身异常 fail-closed。
3. 证据状态可追踪（`confirmed_by` 强制 + `candidate_finding` 分表 + 未知项台账）。
4. **同预算对照实验有明确收益**：确定性 vs 规则/bandit 自适应 vs LLM 自适应三组，匹配请求数与时间预算，多次运行，报告检出/误报/覆盖/耗时/成本/波动，并单独测提示注入与运行中熔断表现。

若第 4 条实验无收益，**保留 S1 是合理终局**——不要因为架构「更先进」而保留无收益的复杂度。

---

## ⑥ 落地建议（前 5 项）

### 前置 0（不是建议，是准入条件）：先修底座，不修不许上 S2

依据：`src/vulnclaw/ai/orchestration/orchestrator.py:2434` `asyncio.wait_for(coro, timeout=float(budget))` 只能中断协程，不能保证同步阻塞与外部进程停止；阶段超时只写 `_phase_timeouts_hit` + `_pending_review_add`（`:2435-2445`），产出不落盘。历史事故：R23 的 `react_deep_dive` 卡死 3h57m 导致整轮作废且无报告落盘。

| # | 事项 | 改哪些文件 | 工作量 | 风险 | 验证方法 |
|---|---|---|---|---|---|
| 1 | **统一 deadline 到「排队 + 执行 + 重试 + 子进程」全链**，并让每步用剩余时间 | `src/vulnclaw/ai/orchestration/orchestrator.py:2421` `_run_phase_timeboxed`；引擎侧已完成的预算收敛改造（`src/vulnclaw/engines/web_injection_engines.py` 的 `_resolve_deadline` / `_budget_remaining` / `_converge_timeout`） | 2-3 天 | 中：触碰所有引擎的 timeout 口径 | 注入一个「永不返回」的引擎，断言总时长 ≤ 预算 + 收尾余量，且报告落盘 |
| 2 | **finding 与报告增量持久化**，异常退出后可从账本恢复部分报告 | `src/vulnclaw/ai/orchestration/phases/phases_executor.py`（落库路径）、`src/vulnclaw/ai/orchestration/phases/phases_verify.py:1651-1658`（记账路径） | 2 天 | 低 | 扫描中途 kill，断言已确认 finding 不丢、`not_executed` 不被记成 `miss` |
| 3 | **修 `phases_taskgen.py:1641` 硬编码引擎优先级字典**，让 `scan_profile` 过滤真正成为最终任务集的约束 | `src/vulnclaw/ai/orchestration/phases/phases_taskgen.py:1641`、`:1796-1799` | 1-2 天 | 中：可能改变现有任务集与检出率基线 | 同 profile 两次运行产出任务集一致；`ai_mode=0` 下 profile 过滤仍生效（2026-12-01 更新：已落地——优先级字典已迁治目，`phases_taskgen.py:442-460` `_load_engine_priority_spec()` 从 `tool_directory.yaml` `engine_priority` 段读取（mtime+size 指纹缓存），`:463` 起 `_resolve_one_priority()` 等价求值；本行 :1641/:1796-1799 为撰写时快照行号。历史原文保留。） |
| 4 | **修自适应反馈回路**：让提案能被真正执行并落出 `hit` | `src/vulnclaw/core/adaptive_actions.py:313` `validate_proposal`（补 G8 fail-closed）、`:826` `suggest_actions`；`src/vulnclaw/ai/orchestration/phases/phases_verify.py:1651-1658` | 3-5 天 | 中：会让历史上 64% 的 not_executed 变成真实执行，**目标侧请求量上升**，需同时上速率与请求上限 | 连续跑 3 轮，断言账本出现非空 `hit`；同时断言目标侧请求数不超上限 |
| 5 | **补 LLM 熔断可观测性 + 显式降级状态**（见 §6.2） | `src/vulnclaw/ai/core.py:757` `breaker_skipped`、`:769-775` 熔断日志；`src/vulnclaw/ai/orchestration/orchestrator.py:2078` `_maybe_trip_ai_unavailable_breaker`、`:2076` `settings.ai_mode = 0` | 2 天 | 低 | 熔断后断言：agent 阶段标 `skipped_lm_unavailable`（不是 completed）、报告顶部显示降级、not_executed 分因计数 |

### 6.2 LLM 全程熔断时的退化方案（专项）

**触发条件（两个都要覆盖）**：

1. 显式 `ai_mode=0`（`src/vulnclaw/ai/orchestration/orchestrator.py:2076` `settings.ai_mode = 0`，`:2074` 日志「降级为纯引擎模式（ai_mode=0）」）；
2. **运行中**所有 provider 熔断（`src/vulnclaw/ai/core.py:539` `_breaker_group`、`:757` `breaker_skipped`、`:769-775` 熔断跳过日志）。

**为什么必须区分**：`src/vulnclaw/ai/core.py:408` `is_ai_enabled()` 的判据是「模型池是否为空」（`:411` docstring 原文「判据只能问"模型池是否为空"」），**不判断当前是否全部熔断** ⇒ 熔断期间 agent 框架仍会接任务、产空结果、烧完整 phase 预算。这正是 R23「3h57m 空转」的机制。

**退化行为（八条）**：

1. **入口健康快检**：只查 breaker 状态，不实际调模型（避免再花一次超时）。失败 ⇒ 整个 agent 阶段跳过，标 `skipped_lm_unavailable`，**不标 completed**。
2. **停止新增模型依赖动作**；已获许可且可独立执行的动作可继续。
3. **需模型生成才能成立的任务显式跳过**，写明跳过原因。
4. **基础扫描 / 结果持久化 / 最低限度验证 / 报告必须拥有独立资源**，不被 agent 提前吃光。
5. **覆盖率口径**：报告要列「基础任务完成情况 / 被跳过的自适应机会 / 验证缺口 / 覆盖分母」，不能只标 `degraded=true`。
6. **not_executed 分因计数**：「因 AI 不可用未执行」与「门卫拒绝」分开统计（两者原因完全不同，混在一起会让 §2.2 的分析失真）。
7. **降级状态持久化**：写进 scan 级产物（如 `coverage.json` 的 `ai_degraded: true` + `degraded_phases: [...]`），报告顶部显示降级横幅，且**报告生成不依赖 LLM**。
8. **回归基线保护**：回归工具需要能排除退化扫描（否则退化扫描会污染 FP/检出基线）。

**观察信号（用于告警）**：phase 实际耗时 ≫ phase budget；提案数为 0 但 phase 标 completed。

### 6.3 三方案的实施顺序

```
第 1 步  修底座（§6 前置 0 的 1/2/3/5 项）——不需要任何新架构决策
第 2 步  建契约（tool_directory.yaml 扩字段）+ 类型化适配器（只做 2 个动作：HTTP 差分、ffuf 小枚举）
第 3 步  建门卫扩展（G1-G8 全绿）+ 双层接口 + 审计 JSONL
第 4 步  修反馈回路（§6 第 4 项），跑同预算三组对照实验
第 5 步  有收益 → 扩到 6 个首批动作；无收益 → 停在 S1，保留契约与门卫（它们对 S1 也有价值）
```

---

## ⑦ 双模型交叉评审与回应

### 7.1 评审怎么做的

- 工具：`_runtime_cache/tmp/llm_review.py`（`:13-18` 从同目录 `llm_keys.env` 读 `GPT_KEY` / `OPUS_KEY`；`:20-33` `ask()` POST `https://e3s8.com/v1/chat/completions`，`timeout=300`，`temperature=0.2`）。
- 命令：`venv/Scripts/python.exe -P _runtime_cache/tmp/llm_review.py --prompt-file _runtime_cache/tmp/task7_review_prompt.md --gpt-model gpt-6-astra --opus-model claude-opus-5-5 --max-tokens 4096`。
- 产物（唯一文件名，避免与其他任务的 `review_*.md` 冲突）：`_runtime_cache/tmp/task7_review_gpt-6-astra.md`（7301 字符）、`_runtime_cache/tmp/task7_review_claude-opus-5-5.md`（11854 B / 185 行，末尾在「错误 4（中等）」处被截断）。
- 两模型的「独立判断」原文（未改写）：
  - GPT-6-astra：「vulnclaw 可以保留内部 agent，但现有证据不足以证明它『必须有 agent』。当前优先级应是修复调度、超时、结果落盘和覆盖率记账，再用对照实验判断 agent 的增量价值。目标形态可以选 S2，但应把它定义为『可撤销、可降级的自适应探测策略』，而不是新的控制中枢。」
  - Claude-Opus-5-5：「需要 agent，但甲方对『为什么需要』的定性部分正确、对『当前已有 agent 的状态』的判断过于乐观，导致中间态设计建立在一个已经损坏的地基上。」并补强理由：固定 9 阶段管道**在预算层面无法自我调节**——R19 的 155 任务/144 processed/11 FN 不是引擎能力不足，是「预算分配器是静态的，没有任何东西能在运行时把剩余预算挪给高价值目标」。

### 7.2 对 GPT-6-astra 12 条批评的逐条回应

| # | GPT 批评 | 回应 | 处置 |
|---|---|---|---|
| 1 | 把执行可靠性问题排在架构选型之后（900s 预算却近 4 小时、报告未落盘） | 完全接受。§6 前置 0 已把它提为**准入条件**而非建议项；§6 的 5 项里前 3 项都是终止与持久化 | ✅ 采纳（并升级为前置） |
| 2 | 四道闸全过 ≠ 执行安全（scope/前置/成本若来自模型自述或执行时已变仍会错放行） | 接受。门卫扩到 G1-G8，并新增「许可二次核验」：门卫签发短期、绑定动作摘要的执行许可，执行器再核验实际参数与出站范围 | ✅ 采纳（§3.3.2、§4.3.5 失败模式 1） |
| 3 | 「只读工具」不是稳定安全类别（GET 可改状态、爬虫可能触发退出/管理操作、模板可能跑脚本/浏览器/OOB；活目标不可回滚） | 接受。本文的「blast_radius」四级（read/probe/write/destructive）里，`read` 不等于无副作用；契约里 `limitations` 必含 `session_dependent` / `rate_limit_sensitive` / `waf_aware` | ✅ 采纳（§4.3.1） |
| 4 | 运行安全依赖描述但存在静默降级（`sandbox_enabled=True` ≠ 有隔离；要求隔离而后端缺失应拒绝） | 接受。证据：`src/vulnclaw/core/tool_governance.py:367` `sandbox_status` 自述「sandbox_enabled 默认 True 但后端默认 local —— local 后端没有隔离（只是集中审计）」「docker 不可用时静默降级 local（只有一条 warning）」 | ✅ 采纳（列入 §6 第 5 项与 §4.3.6 的 `exit_status`） |
| 5 | 「证据更强」裁决沿用不可靠评分（长错误页可能胜过短而有效的回显；模型也能生成高严重度描述） | 完全接受。§3.3.3 已把排序/去重/确认三件事拆开；`src/vulnclaw/ai/orchestration/phases/phases_executor.py:2246` 的分数降级为「仅用于排序」 | ✅ 采纳 |
| 6 | 固定 endpoint 集会阻断有价值的新发现（正确边界是授权范围与准入流程） | 接受。§4.3.2 中 katana 的契约加「外部链接处理 / 准入规则」，§3.3.2 G2 明确「授权范围 ≠ 固定 endpoint 集」，新端点先登记核验再探测 | ✅ 采纳 |
| 7 | `ai_mode=0` 不是完整的运行中故障转移；`is_ai_enabled()` 只看模型池非空 | 完全接受。§6.2 把「配置是否启用 AI / 模型当前是否可用 / 本任务是否需要 AI」拆成三态，并加入口健康快检（只查 breaker 不调模型） | ✅ 采纳 |
| 8 | 「agent 不可用就退 S1」仍可能依赖 LLM（需独立确定性执行路径；确认规则若依赖 AI，发现应保留为待复核） | 完全接受。§6.2 第 4 条（基础扫描/持久化/最低验证/报告有独立资源）+ §3.3.3 的 `candidate_finding` 分层 | ✅ 采纳 |
| 9 | 未执行任务直接计 FN 口径不严（须映射到基准中 11 个独立真实未检出漏洞） | 接受。§4.3.7 已把「任务状态 / 验证结果 / 预测评估」三层分开，并写明 `miss` 不可自动解释为目标无漏洞 | ✅ 采纳 |
| 10 | 357 条记录只证明流程产出不足（应拆出未获许可/超预算/缺前置/执行失败/判定器缺失） | 接受，且本轮实测更差（648 条 / 零 hit / 64% not_executed / 340 条空预测）。§2.2 已把这条写进正文 | ✅ 采纳（并升级为正文事实） |
| 11 | FP=0 被当成架构正确性保证（还须防不报告/转未知/缩小覆盖来维持零 FP） | 接受。§5.2 把「误报风险」与「可复现性」分列，并在 §5.3 前置条件 4 要求对照实验同时报告覆盖与耗时，防止用「不报告」换 FP=0 | ✅ 采纳 |
| 12 | 缺 agent 增量价值实验（三组、同请求与时间预算、多次运行、报告检出/误报/覆盖/耗时/成本/波动、测提示注入与熔断表现） | 完全接受，已写进 §5.3 上线前置条件 4 与 §6.3 第 4 步 | ✅ 采纳 |

### 7.3 对 Claude-Opus-5-5 4 条批评的逐条回应

| # | OPUS 批评 | 回应 | 处置 |
|---|---|---|---|
| 1 | （严重）把 bandit hits=0 当成可扩展的「已有基础」 | 完全接受。本文**不用 bandit 作为 agent 基础设施论据**；§2.2 把「反馈回路从未闭合」写成事实，§6 第 4 项「修自适应反馈回路」是独立前置 | ✅ 采纳 |
| 2 | （严重）门卫「通过即执行」缺「执行后 finding 归属」的强制约束（需 schema 级强制，非注释级提醒） | 完全接受。§3.3.3 引入 `confirmed_by` 必填 + `candidate_finding` 分表；§4.3.5 失败模式 3 明写「规划器不能写确认状态」 | ✅ 采纳 |
| 3 | （严重）`phases_taskgen.py:1641` 硬编码字典架空 `scan_profile`，在 `ai_mode=0` 退化路径上更致命 | 完全接受。§6 前置 0 第 3 项就是修它，并列入 §6.2 退化的可信性前提 | ✅ 采纳 |
| 4 | （中等）LLM 熔断可观测性不足，靠 `logger.info` 无法支撑 degraded 报告（`src/vulnclaw/ai/core.py:769-775` 熔断 OPEN 只 logger.info） | 完全接受。§6 第 5 项即补「熔断事件写入 scan 级 metrics」，§6.2 第 7 条要求降级状态持久化且报告生成不依赖 LLM | ✅ 采纳 |

### 7.4 分歧点与裁决（本次评审的核心产出）

| # | 分歧 | GPT-6-astra | Claude-Opus-5-5 | **裁决** |
|---|---|---|---|---|
| D1 | **到底需不需要 agent** | 「保留，但证据不足以证明必须有；先修底座，再用对照实验判断」 | 「需要，且理由比甲方更强：预算分配器是静态的，无法把剩余预算挪给高价值目标」 | **两边对，但落点不同**：结论取「需要受限 agent（GPT 的 S2 形态 + OPUS 的预算再分配视角）」；证据不足的部分取 GPT（必须做对照实验才能决定**扩不扩**）；OPUS 的预算再分配论据采纳为「agent 的第一职责是把剩余预算挪给高价值目标」写进 §4.3.2 |
| D2 | **bandit 算不算已有的 agent 基础设施** | 未直接展开（批评的是「执行可靠性排序」与「缺增量实验」） | 明确否定（hits=0 ⇒ 反馈回路从未闭合，「在沙地建楼」） | **采纳 OPUS**：§2.2 把账本实测写进正文，bandit 只列为「自适应优先级，非 LLM agent」，不作为 agent 能力的既有证据 |
| D3 | **agent 结论能不能挂靠「既有引擎」产出** | 反对形式限制：应挂靠可追溯原始观测与验证规则，agent 调用受控探针取得的请求/响应/对照结果同样有效 | 要求 `confirmed_by_engine` 非空，否则只能写 `candidate_finding` | **折中且更严**：schema 必须有 `confirmed_by`（证据 ID 列表，来源可以是 agent 的受控探针），但为空 ⇒ 只能写 `candidate_finding`，不得进 `vulnerabilities`。既执行 OPUS 的 schema 级强制，又不放宽成「模型自述即可」 |
| D4 | **冲突裁决用哪个权重** | 反对 severity + 证据长度 + payload + ai_verdict；该分数只能辅助排序 | 未直接批评（OPUS 接受甲方现状但要求 schema 级强制归属） | **采纳 GPT**：排序/去重/确认三件事分开（§3.3.3）。现有 `phases_executor.py:2246` 的分数降级为排序用；「确认」只认具体漏洞的最小证据规则 |
| D5 | **S3 是否必然使可复现性/误报/审计倒退** | 不同意「必然」；认为模型自主 + 外部硬门卫可缓解 | 根本不适合（FP 进基线、回归口径失效） | **采纳 OPUS 的结论、保留 GPT 的措辞谨慎**：本文表述为「S3 不进生产主流程」，理由不是「必然退化」，而是「在 vulnclaw 的 FP=0 回归口径 + 活目标不可撤回的双约束下，S3 的额外自由度没有可验证的收益通道」 |
| D6 | **门卫自身异常的 fail 方向** | 未直接展开 | 指出 `validate_proposal` 异常时调用方不知当通过还是拒绝 ⇒ fail-open 风险 | **采纳 OPUS**：G8 明确 `ok=False, blocked_by="guard_internal_error"`；参照 `src/vulnclaw/ai/dispatcher.py:1322-1326` 的既有 fail-closed 写法 |
| D7 | **三方案评分与选型** | 满分 10：落地适配 S1=8/S2=6/S3=3；覆盖稳定性 8/7/5；未知线索潜力 4/8/9；资源可控 8/8/5；LLM 故障持续 9/8/3；审计复现 9/8/5；维护成本 8/5/3；综合 8/7/4 | 无评分表，但动作空间三分（白名单/灰区/硬禁止）比本文更细 | **两表并列保留**：评分取 GPT 的量纲（本文 §5.2 用定性八维并标注「工程判断非实测」）；动作空间三分取 OPUS（白名单=受控 HTTP/katana/httpx/ffuf/nuclei/interactsh-client；灰区=sqlmap 等需人工批；硬禁止=destructive 工具/scope 外目标/curl 任意 URL/MSF-exploit）；**sqlmap 不进首批也不进灰区**（见 §4.3.2 裁决） |
| D8 | **中间态契约字段清单** | 六组：身份与输入 / 适用与前置 / 实际效果 / 资源约束 / 证据约束 / 重复策略 | 一组 YAML：`when_to_use` / `evidence_shape{type,confidence}` / `limitations` / `blast_radius` / `idempotency` / `max_calls_per_scan` / `expected_discriminating_result` / `requires_prerequisite` | **取并集**（§4.3.1）：OPUS 的 YAML 是可直接落盘的最小集，GPT 的六组是分类框架；并采纳 GPT 的关键补充——「安全限制必须由执行器读同一契约强制」 |
| D9 | **is_ai_enabled 的口径** | 反对 `ai_mode=0` 代表完整的运行中故障转移（应区分三态） | 同样指出 `is_ai_enabled()` 只判模型池是否为空、不判是否全部熔断 | **两边一致，采纳**：§6.2 触发条件写两条（显式 `ai_mode=0` + 运行中全熔断），入口加只查 breaker 的健康快检 |
| D10 | **FP=0 的口径** | 反对把 FP=0 当架构正确性保证（防「不报告/转未知/缩小覆盖」刷零 FP） | 用 FP=0 论证 S3 根本不适合 | **两句都要**：OPUS 的论证进 §5.2（误报风险维度），GPT 的警告进 §5.3 前置条件 4（对照实验必须同时报告覆盖与耗时，防止用「不报告」换 FP=0） |
| D11 | **hits=0 的统计口径** | 反对「hits=0 单独证明自适应无效」（244 未执行 / 113 不确定说明评估链未闭合；应分统计可执行率/执行率/可判定率/相对基线增量检出率） | 认为它证明反馈回路从未闭合 | **采纳 GPT 的统计纪律、采纳 OPUS 的事实**：§2.2 用本轮实测（648/零 hit/340 空预测）说明「预测侧从未可判定」，同时 §4.3.7 把可判定率显式列为要统计的指标，避免把「无法判定」误读成「策略无效」 |

### 7.5 两模型都同意、本文升格为硬约束的五条

1. **执行权、预算、证据裁决、熔断、危险放行永不给模型**（GPT 同意 + OPUS 同意）。
2. **先修执行到底 / 证据不丢 / 超时能停，再扩 agent**（GPT 原文「先修执行到底、证据不丢、超时能停，再扩大 agent」；OPUS 的「修硬编码字典」与「熔断可观测性」）。
3. **用原始观测证明 finding，用公平实验证明 agent**（GPT 原文；OPUS 的 schema 级强制是它的工程化）。
4. **LLM 故障与扫描发现缺失必须分开记账**（GPT 原文；OPUS 的 not_executed 分因计数是它的落地形式）。
5. **不可信内容一律当数据**（GPT 的提示注入防线；vulnclaw 已有 `src/vulnclaw/core/tool_output_guard.py:15` 信封机制可复用）。

### 7.6 评审自身的局限（诚实标注）

- OPUS 原文在「错误 4（中等）」处被截断（文件 185 行 / 11854 B），其后续章节（若存在）未纳入本次裁决。
- GPT 原文 7301 字符，比 OPUS 短，其细节展开少于 OPUS；本文对 GPT 的引用以关键论断为准。
- 两模型均为同厂商聚合端点（`https://e3s8.com/v1/chat/completions`）的独立实例，**不等于两家原厂模型**，结论当作第二意见而非权威。
- §5.2 的八维评分是工程判断，**没有实测数据支撑**；§5.3 的对照实验正是为了把它变成实测。

---

## 附：本文引用的文件清单（便于复核）

| 文件 | 引用到的关键位置 |
|---|---|
| `src/vulnclaw/ai/orchestration/orchestrator.py` | `:29` `:198` `:1116` `:1157` `:1173` `:1209` `:1222` `:1290` `:1397` `:2076` `:2078` `:2332` `:2358` `:2384-2394` `:2397` `:2421` `:2426` `:2434` `:2435-2445` `:2698-2699` `:2705` |
| `src/vulnclaw/ai/orchestration/orchestrator_stream.py` | `:19` `:22` `:35` `:60` `:77` `:114` `:128` `:158` `:198` `:251`（290 行死重复） |
| `src/vulnclaw/ai/orchestration/phases/phases_executor.py` | `:103` `:110` `:147` `:169` `:860-864` `:1640` `:1877` `:2165` `:2195-2199` `:2204-2217` `:2232` `:2234-2239` `:2243` `:2246` `:2248-2249` `:2261` |
| `src/vulnclaw/ai/orchestration/phases/phases_verify.py` | `:1122-1124` `:1135` `:1239` `:1301` `:1566` `:1604` `:1636-1646` `:1651-1658` `:1665-1667` `:1668-1681` `:1692-1699` `:1701+` `:2658-2664` |
| `src/vulnclaw/ai/orchestration/phases/phases_taskgen.py` | `:1513` `:1641` `:1796-1799` `:2753` |
| `src/vulnclaw/core/adaptive_actions.py` | `:48-51` `:92-96` `:99-101` `:104` `:108` `:111` `:115` `:231` `:237` `:313` `:359-362` `:365-371` `:373-383` `:385-396` `:398-399` `:415` `:461` `:600` `:826` |
| `src/vulnclaw/ai/core.py` | `:124` `:164` `:209` `:408` `:411` `:414-415` `:539` `:757` `:769-775` `:786-801` |
| `src/vulnclaw/ai/dispatcher.py` | `:166` `:214` `:1321` `:1322-1326` `:2201` `:2342` `:2364` `:2391` |
| `src/vulnclaw/ai/orchestration/bandit.py` | `:87` `:136` `:161` `:173` |
| `src/vulnclaw/ai/orchestration/smart_queue.py` | `:18` `:127` `:245` `:249` |
| `src/vulnclaw/ai/tools.py` | `:855-862` `:878` `:987` `:1003` |
| `src/vulnclaw/ai/prompt_registry.py` | `:1906` `:1946` `:2030` |
| `src/vulnclaw/core/tool_registry.py` | `:490` `:533` `:1028` `:1037-1041` `:1184-1205` |
| `src/vulnclaw/core/tool_governance.py` | `:325` `:337` `:346` `:367` |
| `src/vulnclaw/core/capability_dispatch.py` | `:153` `:161-165` `:173` `:210` |
| `src/vulnclaw/core/tool_output_guard.py` | `:15` `:30` `:31` |
| `src/vulnclaw/core/danger_guard.py` | `:192` `:382` |
| `src/vulnclaw/core/data/tool_directory.yaml` | `:13` `:15-19` `:22` `:30` `:34` `:38` `:75` |
| `src/vulnclaw/engines/base.py` | `:782` `:793` `:1555` |
| `src/vulnclaw/config/settings.py` | `:372` `:381` `:385` `:386` `:432` |
| `src/vulnclaw/engines/web_injection_engines.py` | `_resolve_deadline` / `_budget_remaining` / `_converge_timeout`（本项目另一任务已落地的引擎侧预算收敛口径，§6 前置 0 第 1 项引用） |

运行时产物（本会话实测）：`_runtime_cache/audit/action_outcomes.jsonl`（648 条账本）、`_runtime_cache/tmp/task7_review_gpt-6-astra.md`、`_runtime_cache/tmp/task7_review_claude-opus-5-5.md`、`_runtime_cache/tmp/task7_review_prompt.md`。
