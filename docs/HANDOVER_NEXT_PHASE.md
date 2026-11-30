# 接力包：VULNCLAW 下一阶段开发（写给接手的新 AI）

> **读者**：接替长对话的新 AI 会话。你的上下文是干净的，本文 + 用户下载的对话记录 = 你的全部背景。
> **第一原则**：本文是**交接**，不是**宣传**。凡我没验证的，文中一律标「未验证」；凡有代码证据的，给行号。
> **第二原则**：本仓库的注释密度极高且大量描述**历史缺陷**。**注释 ≠ 现状**。任何结论必须回到代码验证。

---

## 0-NEW. 2026-11-16 接力增量（最高优先级，先读本节）

> 本节由 2026-11-16 会话写入，覆盖下文 §0–§N 的过时数字（例如 §0 的「全量基线 8575 passed / 工作树 60 条改动」以本节为准）。
> **权威明细**：`.codebuddy/memory/2026-11-16.md`（当日日志，逐项带验收证据与开放项清单，即使下列 tmp 报告丢失也够用）。
> 用户最终口径（转录 L32500）：「快速收尾汇报进度并且给下一次对话接力」。
> 报告均在 `_runtime_cache/tmp/`（gitignore，不随交接包下载，须从当前盘面读）：`_relay_q1.md` `_relay_q2.md` `_relay_q3.md` `_relay_q4.md` `_relay_q5.md`（459 行，md/注释/提交十步执行计划）`_relay_deadpool.md` `_relay_sqli.md` `_score_rest.md`；日志 `_r2_main.log` `_r2_rest.log` `_r2_demo.log`、补丁后 `_r3_smoke.log`。

### 必读顺序
1. `AGENTS.md` 全文（记录位置 / 硬约束 / 机械化守卫）。
2. `.codebuddy/memory/2026-11-16.md`（本轮全部结论）。
3. 上列七份子代理报告（含 `_relay_q5.md`）+ `_score_rest.md`（要动手改对应模块时再读；q5 §5 是 md/注释/提交十步执行计划）。

### 本轮已落地并验证（全部可复核）
- 模型 400 / code 1211 根因：`src/vulnclaw/ai/core.py` `ModelRouter.get_models_for_task` 加部署池过滤 + `_get_global_models` 兜底改 `return []`；Patch C（`provider_balancer.py` 部署池唯一真相）+ Patch E（`core.py:1819` `recommend_primary_model` 走 `get_models_for_task`）。验收：运行时探针 VERDICT PASS；补丁后 smoke 日志 1211 = 0。
- 框架状态令牌闸门：`phases_taskgen.py`（revision 64fae8d3…）`FRAMEWORK_STATE_PARAM_NAMES`@948 / `_is_framework_state_param`@954 / 全局池过滤@2622 / 四个消费点；`tests/test_param_mining_taskgen.py` 6 条守卫 + 变异打红还原 VERDICT PASS。
- 反制/蜜罐消极区：`scanner.py` / `recon.py`，`tests/test_anti_scan_consumer_guards.py` 9 守卫全绿 + 三轮变异验证。
- 全量回归红项：`target_anti_scan_baseline.py:197,:206` 去 `getattr` 兜底改显式属性 ⇒ `bash-023d17f51c00441b` exit 0 `[100%]` 无 FAILED/ERROR（16 文件）。
- `tests/test_sp23_tier_router.py` 补 `class _F`；`cross_subdomain` 显式登记 `_known_unscheduled`。
- **覆盖不全修复（03:0x）**：`deep_chimera` 补进 `PRIORITY_P1`（`src/vulnclaw/core/scan_profiles.py`）⇒ 各档位 allowlist 自动收编（档位以 `PROFILES` 为唯一事实源，本文不再手写枚举）；探针 `_runtime_cache/tmp/_coverage_probe.py` 复核 `registry=97 / standard=89`，`registry−standard` 剩 8 个全有显式出口（2 opt-in + 3 artifact + 3 declared-unscheduled）。守卫 `TestEveryRegisteredEngineHasProfileSlotOrExplicitExclusion`（tests/test_engine_priority_registration.py）钉死「注册引擎必须有档位槽位或显式排除」；`test_cost_model.py:182` 钉同步为 `==1`。

### 五问清单结论（详见当日日志 §二）
① 预算：per-host HTTP 2000 上限才是真拦截，503 任务 skipped，推理轨迹 0；② 工具：16 条能力链仅 2 条接线，账本只写不读；③ 跨域：广度宽、深水线运行时全 0，子域枚举被硬跳过（`ENABLE_SUBDOMAIN_ENUM=0`）；④ 变异：保留 `payload_mutator.py` 并接能力链，瓶颈是 8 请求/15 秒预算饥饿；⑤ 清理：`src/` 真实代码中文 `#` 注释 = 0（严格 67 行全是 docstring：63 条 `##` 标题 + 4 条 docstring 内单行 `#`，按 AGENTS.md:42 例外勿盲删）；根目录 md 5 / docs md 271；精确重复 2 组待 hash 比对合并；git staged 259 / untracked 2941 / rename 4 / fsck missing 13；commit 默认允许已写进 `AGENTS.md:39`，push 仍需明确要求。详见 `_relay_q5.md`。

### 当前盘面（2026-11-16 02:12 收口复核）
- rest `bash-eb21893ee8b749ff` completed 0（完整报告 + L2/L3/L4 打分）；demo `bash-5a28ed04f63f413b` completed 0（报告已打分）；**main `bash-e0fd364c960c428e` killed**（23:59 旧代码进程，2h 卡在 `queue=255 pending=256 drained=False`，144 条 1211 属历史噪音，停掉交下轮重跑）；**smoke `bash-0f607c526ff842c2` 验收后停止**（补丁后 1211 / 模型不存在 / API error 400 / qwen-plus 命中全 0，引擎正常派发）。
- `ReadNews.aspx?id=` MSSQL 时间盲注真洞确证（WAITFOR DELAY 0:0:5 Δ=5757.6ms），布尔疑似未确证；旧日志 21 处 `识别数据库: MySQL` 为误判。
- 01:50 归档机制把 3 份 20261116 JSON 移进 `_runtime_cache/reports/reports_archive.zip`（34807122B），打分须从 zip 读或在归档前完成。
- git 复核（02:12）：porcelain 544 / staged 259 / untracked 2941 / rename 4 / `D` 36 / `M` 233 / `MM` 49 / HEAD `30e117f` / fsck missing 13；根目录 md 5、docs md 271。未提交改动含历史他人改动，勿整文件提交。

### 立刻要做的事（按优先级）
1. **用补丁后代码重跑 main**（02:21 已启动 `bash-3e2fd8a01e2a4d93` → `_runtime_cache/tmp/_r4_main.log`，旧进程已 kill）→ 出完整 report → 打 L2/L3/L4；验收信号：`1211/模型不存在/API error 400/qwen-plus`=0、`[param-gate]`≥1、不再派发 `unknown/__VIEWSTATE` 类 320s 超时任务。
2. q1 P0：per-host HTTP 2000 预算上限 + 深水线配额隔离（`core/utils.py:1877-1884`、`core/http_client.py:532-553`）。
3. q3 四个接线点：`ENABLE_SUBDOMAIN_ENUM` 开关、L2 bundle 采集器、cross_subdomain 引擎池登记、ReAct 漏斗/配额隔离。
4. q4：解 `engines/base.py:1305-1307` 预算饥饿；接活 `operators_for`/`mutate_waf_adaptive`；新建 `core/tamper_operators.py` 并入 62 个可函数化 tamper。
5. q5 按 `_relay_q5.md` §5 十步计划裁决：hash 比对删 `docs/reports/COMMIT_PENDING_20261107_experiment_loop.md` 精确重复并更新 `docs/records/INDEX.md`（generated-report guard 双向断言保持绿）；合并 SESSION_VERIFICATION 独有事实；中文注释只清理 `scripts/`/`thirdparty/` 存量（`src/` 真代码 = 0，勿删 67 条 docstring）；按 hunk 归属提交（staged 259 / untracked 2941 / rename 4），13 missing 对象补齐前保留 replace ref + commit-graph 关闭；`provider_balancer.py:55-68` 死池条目是否物理删除。实施阶段硬门禁：`tests/test_core_imports.py`、`tests/test_tool_wiring_regressions.py` 全绿 + `git diff --check`。

### 2026-11-16 21:15 r5 完整报告打分（补丁后基线）

- 报告 `report_http___testaspnet_vulnweb_com_20261116_211315_10904525000.json`：L2 completion=1.0 / budget_exhausted=0（旧 503）/ skipped=0；L3 subdomains=1（旧 0）/ 引擎 97 / unreachable=16；L4 vuln=29 / evidence=29 / poc=20 / pending_review=46 / confirm=3。
- 遗留：engine_timeout=1170 丢弃（无损早退需扩展到全部引擎）；check-only 兜底 `__EVENTVALIDATION` 已补（phases_executor.py:2762）下一轮生效。

### 2026-11-16 晚间增量（第二轮：引擎无损早退 + L2 子域理解 + check-only 补洞）

- **无损早退样板落地**：`input_injection_engines.py` EL check 入口读 `kwargs['deadline']` + `import time`；payload 循环首句 `time.monotonic() >= deadline → log + break`，返回已确认 findings 而非被 wait_for 硬杀（270s 子超时 2099 次的病根修复样板）。exit-lfi-cmdi 中断前已扩展到第二处（:481/:497）。
- **L2 结构化子域理解**（`cross_subdomain_engines.py` evaluate() 三段）：`_check_hierarchy_orphans`（孤儿子域，parent=去首标签，Low/Info 级）→ `_l2_downgrade_wildcard_family`（wildcard_probe.resolved 家族降级 Info + evidence.wildcard_family）→ `_l2_escalate_trust_chain`（≥2 独立兄弟对凭据复用 → Medium + evidence.trust_chain）。6 条离线测试 + wired 断言更新（credential_reuse + hierarchy_orphan 并存）。
- **check-only 兜底补洞**：`phases_executor.py:2762` `_check_only_global_pairs` 直接从 URL query 提取参数**绕过了 taskgen 参数闸门** ⇒ r5 尾部 20:20 仍打 `login.aspx?__EVENTVALIDATION=...`（38 条）。修复：内联 `_is_framework_state_param` 过滤（query 参数 + _dp 显式参数都滤）。`test_check_only_global_fallback.py + test_global_finding_enqueued.py` RC=0。
- **最终验收（20:45）**：13 套件合并门 `_gate_final.out` **RC=0 无 FAILED**（含 csd L2 全部测试）；q1/q3/q4/q5 四线全部落码完成。r5 扫描 queue=0 drained=True、进入 ReAct 深挖阶段（18 候选，2 角色），partial report 已落（vuln_count=134，with_evidence_ref=134）。
- **遗留给下一棒**：① r5 完整 report 出来后打 L2/L3/L4 + 与 partial 对照；② 无损早退扩展到 framework_zero_day/lfi 系引擎（样板已建）；③ `_relay_q4_fix.md` blueprint 中 settings 旋钮的 safe 档验证；④ SESSION_VERIFICATION 合并（q5 遗留）。

### 铁律（本次踩过的坑）
- `phases_taskgen.py` / `tests/test_param_mining_taskgen.py` 是 **CRLF**：`ops_edit_file` 的 oldText 必须按 CRLF（hex `0d 0a`）重建，否则字节级 `EDIT_CONFLICT`；特殊字符锚点取自 `ops_inspect_local_file` 原始行。
- 回归 `.out` 含 GBK 字节，`tools.read`/`ops_read_files` 报 invalid UTF-8，须 `venv/Scripts/python.exe -X utf8` + `read_bytes().decode('utf-8','replace')`。
- 列文件 `ops_glob`、搜 `ops_grep`、读 `ops_read_files`/`ops_inspect_local_file`、改 `ops_edit_file`（需 `expectedRevision`，sha256 或 `absent`）；`tools.job_list({})` 必须传 `{}`；`tools.glob` pattern 只收 string；`tools.grep` include 只收单 glob；`ops_*` 部分需 `ops_load_sdk` 预热。
- MSYS bash 无 unzip/wmic；`ps -W` invalid option；Windows 进程用 `powershell -NoProfile -Command` 查 `Get-Process python`；run_code 裸 `>` 多行字符串触发非法 JSON；TS 模板字符串里的反引号触发语法错；batching-guidance 要求 run_code 首行 `// plan: ...` 且独立操作放 Promise.all。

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
---

## 生产就绪验收记录（2026-11-16/17 冲刺，5h 窗口）

本节是可核对的验收账，不写口号。每条都附证据位置。

### 已闭环（本次冲刺）

| # | 生产化项 | 证据 |
| --- | --- | --- |
| 1 | **OOB 闭环激活**：`_collaborator_domain` 全仓唯一赋值曾为 `None`（orchestrator.py:260），扫描启动即申请 interactsh 域名并回填（orchestrator.py run() 开头）；实测两轮扫描均拿到 `*.oast.live` 域名 | 日志 `[OOB] Collaborator 域名已就绪`；报告 `collaborator_domain` 非 null；fast 轮 `oob_no_callback=5` 证明探测真实发出 |
| 2 | **POST 表单探测链**：新增 `form_post_engines.py`（FormPostEngine，name=`form_post_probe`）：recon forms 字段 + 页面 form action 回放 POST，SQL 报错指纹/唯一 marker 反射双判据，框架态 token 永不篡改，兄弟字段自动补 dummy 值；taskgen 全局任务派发（子域门控外）+ executor 通用分支 kwargs 穿线 | `tests/test_form_post_engine.py` 5/5、`tests/test_form_post_wiring_guard.py` 4/4 |
| 3 | **无损早退全覆盖**：16 处 deadline 闸门（framework_zero_day 5 处 + 6 文件 11 处） + 5 处 helper 显式穿线（`_test_ssrf_oob`/`check_xpath_injection`/`_quick_redirect_test`/`_test_host_reflection`/`_verify_pollution`） | 149 用例绿；engine_timeout 通路已关 |
| 4 | **连接池收敛**：pool-audit 报告 15 个真收敛点，本轮落地 11 个（#1-#7、#12-#15）；#8-11 告警 lane 因低频有据暂缓；C/D 桶（cookie 隔离 / LLM 长驻）按审计结论明确不收敛 | 见 pool-audit 报告（审计结论：统一走 `get_shared_session`，不引入新 pool manager） |
| 5 | **幽灵发现家族守卫**：`tests/test_no_phantom_response_equivalence.py`（AST 扫描：同态比对产出 finding 必须带 2xx 生存闸门）；BOLA / JWT 重放 / 伪 OOB 标签三族已修 | 4/4 绿，持续在岗 |
| 6 | **GraphQL data:null 残留**：双实现 + 测试钉同步收紧（有 errors 保留 True，裸 data:null 判 False） | 3/3 绿 |
| 7 | **DAG nuclei 挂死面**：`dag/executor.py:202` 裸吃 `NUCLEI_RUN_TIMEOUT=20000` → 钳制 `min(env, 600)`；全局值保持 2026-09-24 决策不动 | `test_recon_timeout_wiring.py` 7/7 |
| 8 | **A 类报告新鲜度**：4 份生成器全 RC=0 + `TestReproducibleReportsAreFresh` 1/1 | 冲刺轮内两次重生成 |

### 组合门

`pytest` 10 套件合并门（no_phantom / tool_wiring / engines_core / engine_priority_registration / core_imports / form_post_engine / oob_channel / phase_binding / handoff_replay / recon_timeout_wiring）**394 用例全绿 RC=0**；新增 form_post wiring guard 4/4。

### 诚实未闭环（不是缺陷，是下一棒范围）

1. **form_post 实弹产出**：需要一轮补丁后标准档扫描的结果（本轮 sprint 内已启动，见 daylog §二十五）；fast 轮跑的是补丁前代码，产出归零不代表修复无效。
2. **verify 前置缺口（missing_prerequisite 225）**：已拆解构成——`oob_no_callback=5`（信道工作正常，靶场不可回连是环境事实）、`verify_unconfirmed=21`、`low_confidence=14`、`suspicious_type=9`。这部分要靠 verify 侧深度与标准档 payload 消化，不是单一开关。
3. **alerting lane（audit #8-11）**：4 处 per-send session，频率极低，收益 <1 连接/轮；改错告警通道风险高于收益，暂缓。
4. **POST 探测深度**：当前每字段 2 个探针（SQL 引号 / OR 1=1），保守设计防生产误报；扩深度需先有 verify 侧支撑，避免回声误报。

### 配置事实（防下一棒误判）

- `BUNDLE_ENGINE_CONCURRENCY=10`（.env:438，不是 4——代码默认 4 被 env 覆盖）
- `NUCLEI_RUN_TIMEOUT=20000`（.env:272，2026-09-24 吞吐决策，**不要改小**；挂死面已在 DAG 消费点钳制）
- `DEEP_RECON_TIMEOUT_S=1200`（.env:353，标准档 recon 预算 1500s 自适应）
- `CRAWL_AUTHED=1`（.env:328，唯一显式开启的 crawl 特性；RENDER_SPA/SOURCEMAP/WEBSOCKET 走 settings 默认 True）
### 实弹对照（fast 档，补丁前 vs 补丁后，同一目标同一档位）

| 指标 | 补丁前 fast1 | 补丁后 fast2 | 判断 |
| --- | --- | --- | --- |
| HPP Medium 噪声 | 1（NewsAd） | **0** | 参数相关性闸门生效 |
| SSRF(GCP 元数据) | 6+ 条、High | **1 条、Medium/Info** | 可提取内容+基线负对照闸门生效 |
| SSRF OOB 探测发出 | 5（无 collaborator 时不可能） | **4（oob_no_callback 真实发出）** | OOB 闭环生效 |
| confirm / pending_review | 1 / 28 | **3 / 24** | 精度提升 |
| smart_queue success | 96.9% | **97.0%** | 稳定 |
### 收官数字（2026-11-17 03:20 快照）

| 证据 | 数值 |
| --- | --- |
| 精准回归门 | **987 用例 0 失败 RC=0**（33 文件，全部曾失败过 + 核心守卫） |
| 新增守卫 | form_post wiring 4/4、phantom equivalence 4/4、postback token 断言 6/6 |
| 标准档实弹 | 382 任务 / 1.9h / engine_timeout 291（r5 1170，↓75%）/ success 98.4%（r5 86.8%） |
| fast 实弹 | 66 任务 / HPP 0（旧 1）/ SSRF(GCP) 1 条且无 High（旧 6+ High） |

### 本轮抓到的两个真实生产炸弹（已修，非纸面）

1. `phases_executor` 通用全局分支引用不存在的局部变量 `endpoints` → **NameError 让所有通用全局扫描整段失效**（被 11 个测试抓到，当场改为 `_global_eps` 复用）。
2. `ai/core.py` 全局限流冷却 60s 硬睡 → 引擎预算被杀（实弹 134 次冷却 ↔ 95 次超时）→ 改 fail-fast + `ai_cooldown_max_wait_s` 显式配置项。
