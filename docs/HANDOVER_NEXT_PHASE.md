# 接力包：VULNCLAW 下一阶段开发（写给接手的新 AI）

> **读者**：接替长对话的新 AI 会话。你的上下文是干净的，本文 + 用户下载的对话记录 = 你的全部背景。
> **第一原则**：本文是**交接**，不是**宣传**。凡我没验证的，文中一律标「未验证」；凡有代码证据的，给行号。
> **第二原则**：本仓库的注释密度极高且大量描述**历史缺陷**。**注释 ≠ 现状**。任何结论必须回到代码验证。

---

## 0. 三十秒速览

| 项 | 值 |
|---|---|
| 仓库 | `C:\Users\39624\Desktop\pentest_platform`（VULNCLAW，Python src-layout） |
| 解释器 | **必须用** `.\venv\Scripts\python.exe`（系统 Python 会误报 35+ 假失败） |
| 规模 | src 326 个 .py / tests 480 个 .py / 全量 8697 用例 |
| 全量基线 | **8575 passed / 1 failed（计时型 flaky）/ 114 skipped，1h27m**（日志 `_runtime_cache/tmp/j_full_v55.log`） |
| 工作树 | **60 条改动未提交**（等用户明示；见 §7） |
| 当前主线 | gpt-6-astra 五阶段「证据驱动实验闭环」，阶段①②③已落地，阶段④⑤未开 |
| 最大风险 | 长上下文接力时被**外部审计的误判**带偏（见 §6） |

---

## 1. 必读顺序（按这个顺序读，别跳）

1. **`AGENTS.md`** —— 记录该写哪里、硬性约束、环境事实、守卫说明。**全文必读**。
2. **`.codebuddy/memory/MEMORY.md`** —— 跨会话铁律（尤其 Windows 链接判定、GBK/emoji、记忆位置唯一）。
3. **`.codebuddy/memory/2026-11-06.md`** —— 昨天/今天的完整工作日志，含所有实测数字。
4. **`docs/design/ASTRA_NEXT_PHASE_ROADMAP.md`** —— gpt-6-astra 终局路线图（五阶段原文），**这是当前主线的权威文本**。
5. **`docs/reports/EXTERNAL_AUDIT_REVIEW_20261106.md`** —— 对面审计的逐条验伪，**必读**，防被误导（见 §6）。
6. `docs/reports/ENGINE_VERIFICATION.md` / `AGENT_FUNNEL.md` / `HOLDOUT_EVAL.md` —— 阶段①三件套实测结果。

---

## 2. 本轮（长对话）实际交付了什么

### 阶段② 契约与闭环（核心，全部已落地并验证）

| 文件 | 作用 | 状态 |
|---|---|---|
| `src/vulnclaw/core/experiment_spec.py` | ExperimentSpec 契约 + 三注册表（动作/裁决规则/反证判据）+ ObservationStore（raw/derived 分级）+ `validate_experiment_spec` 四类执行前拒绝 + `spec_fingerprint` | ✅ 新文件 |
| `src/vulnclaw/ai/v100/experiment_loop.py` | 闭环驱动器：九级漏斗、台账 propose/declare/begin_test/evaluate 全接线、per-hypothesis 台账分文件、prior_supported 复利 + 假设 id 相等闸、协议总开关、三闸守卫、`ensure_executor_actions()` | ✅ 新文件 |

**开关（默认全部 False = 零行为变更）**：
- `experiment_protocol_enabled` —— 实验闭环总开关（唯一调度读取点在 `experiment_loop.py` L0.5）
- `experiment_max_specs_per_scan` / `experiment_fingerprint_dedupe`
- `param_context_enabled` —— ParamContext 接线
- `react_funnel_trace`（默认 **True**，纯计数）

### 阶段① 评测基线三件套

- `scripts/engine_verification_registry.py` → `docs/reports/ENGINE_VERIFICATION.md`：**98 静态 / 96 运行时 / 81 confirmed / 9 tested_no_fixture / 6 mapped_only / untested=0 / 覆盖率 93.8%**
- `scripts/react_funnel_audit.py` → `docs/reports/AGENT_FUNNEL.md`：ReAct 稀疏断点=**INPUT 级主断点**（`react_dive_force=False` 时高危参数被排除⇒候选常空）+ GATE-1 次断点（无 LLM key）
- `scripts/eval_holdout.py` + `tests/fixtures/engines/holdout_tasks.yaml` → `docs/reports/HOLDOUT_EVAL.md`

### 阶段③ 数据层

- `src/vulnclaw/ai/v100/param_context.py`：五分档（guessed/observed/sent/accepted/impacting，只升不降）、十字段、`score_discovery`（只按新增且验证有效计分）、`is_negative_case`（三类负例闸）。39 用例。
- 已接线 `phases_taskgen.py` 的 param_mining 任务（附 `param_context` dict）。

### 留出集真实评估结果（重要）

**confirmed=4 / false_positive=0 / missed=0 / correct_no_finding=4**，8/8 全部归因。
探针是**通用形态**（差分对比+参数枚举+链条两步+负例口径），不是抄答案；真值锚点全部实测：
t1 `2 rows/0 rows` / t2 `balance=50/7` / t3 `reset ok (impersonated bob)` / t4 `403 token not bound` / t5 `302 → /admin/default` + `default creds accepted: admin:admin`。

### 守卫测试（本轮新增 4 个文件）

`tests/test_experiment_protocol_guards.py`(20) / `test_experiment_loop_guards.py`(7) / `test_param_context.py`(39) / `test_chain_planning_guards.py`(50，前轮) / 另有 SQLi 布尔对、会话租约等 5 个。

---

## 3. 当前真实状态（分档，不吹）

| 维度 | 强度 | 证据 |
|---|---|---|
| 确定性检测执行 | **强** | 96 引擎加载面、81 confirmed、五靶机 5/5、benchmark TP=391 FP=0 |
| 证据纪律（本轮核心成果） | **强** | 三条铁律机械化落地；留出集 4 正例全中、4 负例零误报 |
| 评测基线 | **已建** | 98 引擎状态登记、漏斗九级、留出集 |
| LLM 主导探索 | **弱（未启用）** | 阶段⑤对照实验未跑；闭环"提出假设"端仍主要由确定性规则供给 |
| 阶段④ 能力组合化 | **未开** | 仍是 4 条能力 / 3 执行器 |
| 阶段⑤ 调度权扩大 | **未开** | 需要 LLM key + 多轮靶场预算 |

**astra 的验收原话**：「给定陌生但受控的任务和固定预算，系统能否自主提出可区分的解释、完成有对照的实验、把结论严格限制在证据允许的范围内？」
⇒ 当前**骨架已就位、闭环已实证、闸还关着**。开闸钥匙是阶段⑤对照实验数据（+20% 新增确认）。

---

## 4. 下一阶段该怎么干（有优先级）

### P0：先用阶段③/④数据回答问题，别急着开 LLM 闸

1. **阶段④ 能力组合化**：把硬编码链改成带类型的能力组合（前置/验证器/清理/预算）。当前只有 4 条 `CHAIN_CAPABILITIES` + 3 个执行器（`_CHAIN_EXECUTORS`）——**这是真实瓶颈**，LLM 再强也编排不出不存在的动作。
2. **扩展顺序由真实失败轨迹决定**（astra 原话）：跑留出集/8791 靶场，看哪些动作反复缺失，再补，而不是按清单堆。

### P1：修本轮复核确认为真的缺陷（只有 1 条硬伤）

**`_per_engine` 270s > 外层 `_task_cap_max` 240s**（详见 `EXTERNAL_AUDIT_REVIEW_20261106.md` #2）：
- `_SLOW_ENGINE_BUDGET_MULT["sqli"]=3.0`（`phases_executor.py:1262`）⇒ `_per_engine=90*3=270`（`:1333`）
- 外层 `min(..., _task_cap_max=240)` ⇒ **内层 wait_for 永不触发，外层先 cancel ⇒ R22 的修复被截断而失效**
- 建议修法：`_task_cap_max` 随 `_slow_mult_task` 同比放大，或该任务单独 `max(_task_cap_max, _per_engine + 余量)`。**修完必须加断言/守卫测试**（防再退化）。

### P2：其余可排期项

- `#4` 静态分支 finding 顺序依赖（`_ai_degrade_exit` 之前走 `_downgrade_unconfirmed_verdict` ⇒ 漏摘）——**值得加一条守卫测试**，但不建议改成全局状态（会破坏测试隔离）。
- `smart_queue` boost 出队不复位（退化非死循环，已文档化）。
- `provider_balancer` 429 语义区分（余额耗尽 vs 单模型限流）——已文档化代价，收益中等。

---

## 5. 环境坑（踩过的，别再踩）

| 坑 | 正确做法 |
|---|---|
| `pwsh` 无 heredoc | 写临时 `.py` 到 `_runtime_cache/` 再跑，用完删 |
| 管道输出变 GBK/UTF-16 乱码 | LLM 响应/中文写入一律 Python 内 `write_text(encoding="utf-8")` |
| 系统 Python 假失败 35+ | **只用** `.\venv\Scripts\python.exe` |
| `int(True)==1` 截断链 | 测试桩的数值开关必须给真实数值（`max_depth=8` 而非 True） |
| 全量 pytest 在 14% 卡死 2h+ | **根因**：`_runtime_cache/tmp/pytest-of-*` 里的 Windows junction ⇒ `compact_runtime_artifacts` 的 `**` glob 打转。修法=清 pytest-of-*；本次已清。若复现：先删 `_runtime_cache/tmp/pytest-of-*` |
| 守卫突然红 | 多数是**派生报表过期**：跑 `scripts/test_coverage_audit.py` + `scripts/apts_audit.py` 重生成 |
| 裸 noqa 超基线 | 基线 1086 **只许减不许增**；补理由，绝不上调基线 |
| `getattr(settings,...)` 暗桩 | 新增配置读取一律**直接属性访问**，守卫会拦 |
| 全量测试期间别改测试文件/别 import vulnclaw | 会写 `__pycache__` ⇒ `test_layout_guard` 红 |

---

## 6. ⚠️ 防被外部审计误导（本文最重要的警告）

用户会把「另一侧 AI 的审计」和「我与你的全部对话」一起给你。**那份审计的误判率 40%**（4 条误判 / 共 10 条），必须按 `docs/reports/EXTERNAL_AUDIT_REVIEW_20261106.md` 逐条核对后再行动。

四类失效模式（**你自己审代码时也会犯**）：

| 模式 | 症状 | 反制 |
|---|---|---|
| **A 读一半就推断** | 看到 A 处代码，推断 B 处消费者行为，不打开 B | 断言"消费者会怎样"必须贴 B 的行号 |
| **B 把刻意设计当遗漏** | "某处没做 X ⇒ 应该做 X" | 先 grep `# 已知` / `刻意` / docstring；本项目 fail-closed 是为**误报率**服务 |
| **C 自己截断报对象缺陷** | 读一半 ⇒ "文件不完整" | `wc -l` + 读末行；末行正常 = 自己输入截断 |
| **D 建议 grep 当已验证** | "建议 grep 一遍" 却计入问题清单 | 要么当场跑，要么标「未验证」 |

**具体别信的 4 条**（已验证为误判）：
- #1 账本双事件重复计入 → 对账器 I3 已按 task_id 去重（`ledger_reconcile.py:374-388`）
- #3 证据合并无 funnel reason → 双打点在 `orchestrator.py:1884-1896`
- #7 `_cp2` 第三处 → 全仓仅 4 命中，全成对
- #8 business_invariants 截断 → 文件 1606 行完整，是对面 dump 截断

**只有 1 条必须当真**：#2 timeout 嵌套（见 §4 P1）。

---

## 7. 交接时待用户决定的事项

1. **60 条工作树改动未提交**。规则出处 `AGENTS.md:39`「只有用户明确要求时才 commit」。**用户 2026-11-06 明确质疑过这条**（「我记得我没有定啊」）并问了好处——说明该条是前维护者写入、非用户本人铁律。**你的动作**：仍按 AGENTS.md 执行（等明示），但用户若说"可以提交/以后自动提交"，直接执行并可同步更新 AGENTS.md。
   - 提交纪律：消息**必须** `git commit -F <文件>`（含反引号），提交后 `git log -1 --format=%B` 复核。
2. 三个靶机服务（8090/8091/8092）当时还在跑，可能已被用户清掉——用 `Get-NetTCPConnection -LocalPort 8090,8091,8092 -State Listen` 确认。
3. `hindsight` 外部记忆服务本轮 **401/ECONNRESET 不可用**，所有记录以 `.codebuddy/memory/` 为权威载体。若它恢复，可把本文当作 `hindsight_ingest_document` 的输入。

---

## 8. 给接手者的三条硬建议

1. **不要因为"全量 8575 passed"就认为没问题**——测试绿只证明"已知的坑没复发"。astra 说得很清楚：「benchmark 的好结果不能证明能发现规则外的新漏洞」。
2. **不要急着开 `experiment_protocol_enabled=True`**——阶段⑤的三组对照（现状 / LLM 规划 / 混合）必须先跑，用固定预算下"新增可复核确认数"决定是否扩大 LLM 主导范围。**没有对照数据的开闸 = 拿误报率换噱头。**
3. **每次改完跑四件套**：
   - `pytest tests/test_core_imports.py tests/test_tool_wiring_regressions.py -q`（守卫）
   - `pytest tests/test_noqa_ble001_has_reason.py tests/test_generated_reports_guard.py -q`
   - 相关功能切片
   - 若改了 src 的报表相关：重生成 `test_coverage_audit.py` + `apts_audit.py`

---

## 9. 文件清单（本轮新增/修改，供快速定位）

**新增源码**
```
src/vulnclaw/core/experiment_spec.py          # 契约层
src/vulnclaw/ai/v100/experiment_loop.py       # 闭环驱动器
src/vulnclaw/ai/v100/param_context.py         # 阶段③数据层
```

**新增脚本**
```
scripts/engine_verification_registry.py       # 阶段①-1
scripts/react_funnel_audit.py                 # 阶段①-2
scripts/eval_holdout.py                       # 阶段①-3
scripts/e2e_lab_scan_check.py                 # 五靶机引擎级 E2E
```

**新增测试**
```
tests/test_experiment_protocol_guards.py      # 20
tests/test_experiment_loop_guards.py          # 7
tests/test_param_context.py                   # 39
tests/test_chain_planning_guards.py           # 50
tests/test_sqli_boolean_probe_guard.py        # 4
tests/test_noparam_body_hint_guard.py         # 19
+ 6 个引擎修复守卫（benchmark_oracle / deepsec_exploit_chain / shared_session_lease /
  tool_cancel_and_repro_keys / upload_receipt_propagation / verify_cross_config）
```

**新增文档/报表**
```
docs/design/ASTRA_NEXT_PHASE_ROADMAP.md       # astra 路线图原文
docs/reports/ENGINE_VERIFICATION.md           # 阶段①-1 产物（脚本生成）
docs/reports/AGENT_FUNNEL.md                  # 阶段①-2 产物（脚本生成）
docs/reports/HOLDOUT_EVAL.md                  # 留出集评估（脚本生成）
docs/reports/EXTERNAL_AUDIT_REVIEW_20261106.md# 对面审计逐条复核（手写）
HANDOVER_NEXT_PHASE.md                        # ← 本文
```

**配置改动**（`src/vulnclaw/config/settings.py`，全部默认关）
```
experiment_protocol_enabled=False
experiment_max_specs_per_scan=12
experiment_fingerprint_dedupe=True
param_context_enabled=False
react_funnel_trace=True
```
