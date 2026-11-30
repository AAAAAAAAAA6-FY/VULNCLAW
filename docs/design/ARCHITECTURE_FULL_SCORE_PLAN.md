# 从 62 到满分的架构整改方案（ARCHITECTURE_FULL_SCORE_PLAN）

> 生成日期：2026-10-24｜执行代理：B（架构满分答案 + 可行方案）
> 交付物：**仅本文件**（docs/design/ARCHITECTURE_FULL_SCORE_PLAN.md）。
> 评审原文：`_runtime_cache/tmp/arch_review_gpt-6-astra.md`（88.7s / 4,329 字符）、
> `_runtime_cache/tmp/arch_review_claude-opus-5-5.md`（95.1s / 6,046 字符）。
> 提示文件：`_runtime_cache/tmp/arch_review_prompt.md`。
> 未修改 src/ tests/ scripts/；未改 7 份已有设计文档；未跑扫描；未启停 8090；未 git commit。
> 锚点纪律：每条论断带 文件路径:行号 或实测数字；落不到锚点的说法已删除或显式标注「无法判断」。

---

## §0 结论先行

**最短路径一句话：先在「检测有效性」这一个维度上把「靶场 98.6%」换成「多靶场 + 版本扰动（VPHR）口径下的可复算召回率」，再补「按 task_id 的四层对账 ledger」——这两件事做完，权重最大的 30%（检测有效性）与次大的 25%（工程实现质量）同时具备可证明的满分证据；其余三维度的满分都建立在这两项之上。**

理由（纯算术，见 §1.3）：检测有效性权重 30%、当前 35 分，是唯一「一项就拉低 19.5 分」的维度。而它之所以只有 35 分，**不是因为扫描器扫不出来**（靶场口径已 98.6%），而是因为**没有一个能被第三方接受的口径**——单一本地靶场 127.0.0.1:8090、知识库独占 42 个 GT 端点、只留主动探测 25/72 = 0.3472。因此最短路径是**换口径**而不是**加引擎**。

同理，工程实现质量 65 分的失分点集中在「声明≠接线」（可机械判定、可机械验收）；对账 ledger 一旦落地，「丢了没人知道」这类问题从「无法回答」变成「可断言为 0」。

**不要做的事**：不要为了把 98.6% 推到 100% 而继续在单一靶场上调参——CAPABILITY_ISOLATION_AND_REAL_CAPABILITY.md 已证明 FP=0 本身就是过拟合的证据，靶场内继续刷分只会把分数刷成不可信。

---

## §1 两套评分口径对照（62 vs 78）

### 1.1 外部评审：62/100（B-）

| 维度 | 分数 | 权重 | 加权（原表） | 未经舍入的加权 |
|---|---|---|---|---|
| 架构设计 | 88 | 25% | 22.0 | 22.00 |
| 工程实现质量 | 65 | 25% | 16.3 | 16.25 |
| 检测有效性（实测） | 35 | 30% | 10.5 | 10.50 |
| 低误报纪律 | 75 | 10% | 7.5 | 7.50 |
| 可观测性 | 80 | 10% | 8.0 | 8.00 |
| **合计** | | | **64.3** | **64.25** |

> ⚠️ **算术矛盾（必须记录，不擅自改）**：原表五行加权相加 = 22.0+16.3+10.5+7.5+8.0 = **64.3**，与表底写死的 **62** 不一致；按未舍入分数计算 = 88×0.25+65×0.25+35×0.30+75×0.10+80×0.10 = **64.25**。
> 两个模型在 (D) 挑错中**都独立指出这一点**（gpt-6-astra 第 1 条：按给定原始分数加权是 64.25，不是 62）。
> **本文处置**：保留用户给的 62 作为「外部评审口头结论」原样引用，但所有「还差多少分」的推算一律以 **64.25** 为基准；不擅自把 62 改成 64.25，也不隐瞒差异。

### 1.2 项目自评：78/100（docs/records/PROJECT_RECORD.md:247）

| 自评维度 | 折百分 | 对应外部维度 | 差 |
|---|---|---|---|
| 架构与编排 8.4/10 | 84 | 架构设计 88 | -4 |
| 检测可信度 7.4/10 | 74 | 检测有效性 35 / 低误报纪律 75 | -39 ~ -1 |
| 引擎覆盖 7.6/10 | 76 | （外部无此维度） | 无对应 |
| 工程交付 7.8/10 | 78 | 工程实现质量 65 | -13 |
| 生产成熟度 6.6/10 | 66 | （外部无此维度） | 无对应 |

### 1.3 差在哪（本文采用什么口径）

三处结构性差异，不是「谁对谁错」：

1. **维度不可一一映射**。自评有「引擎覆盖」「生产成熟度」两个维度，外部评分表**完全没有**；外部有「低误报纪律」「可观测性」，自评没有独立项（被塞进「检测可信度」）。因此两者**不能做逐维度减法**，78-62=16 这个差值本身无意义。
2. **「检测有效性」的取值来源不同**。外部 35 分取的是**端到端实测召回**（当时的 1.4%→6.9%→17%，见 §3.1 说明这是旧数据）；自评 7.4/10 取的是「验证网关 + 证据链 + 守卫生态」这套**机制完备度**。前者是结果指标，后者是过程指标。
3. **自评自身的算术也不闭合**：8.4/7.4/7.6/7.8/6.6 算术平均 = 7.56 → 75.6，与所写 78 差 2.4 分，本文如实记录。

> **本文采用口径**：
> - **整改目标 = 外部 5 维度表**（它给了可判定的失分维度与权重，且是用户要求「满分答案」的对照表）。
> - **自评 78 仅作为「项目自认的机制完备度」参考**，用于反驳「这项目一无是处」的误读，不用于计算还差多少分。
> - 任何跨文档数字比较，一律标注**口径来源 + 日期 + 靶场**。这一条是 SYNTHESIS_EIGHT_TASKS.md §4.5 自己提的硬要求（「在其出现之前，任何跨文档比较都须标注口径来源与日期」）。

---

## §2 五维度逐项：当前丢分点 → 满分标准 → 落点 → 工作量 → 验收判据

> 人日为单名熟悉本项目的工程师估算；两项之间存在共享前置，不宜直接相加。

### 2.1 架构设计 88 → 100（失分 12，权重 25%，拉低 3.0 分）

**当前为什么丢分**
- 六边界（生成→派发→执行→校验→落地→报告）**无一处按 task_id 全链对账**（SCHEDULER_FAULT_TOLERANCE_AND_PLATFORM_TIMEOUT.md:13）。
- **16 条能力链只有 port_scan 一条真进调度**；`register_handler` 全项目唯一调用点 capability_dispatch.py:33，`dispatch(` 唯一真实调用 modules/recon.py:1691（TOOL_FUSION_AND_UPDATE_POLICY.md:11-19）。
- **缺「证据内核」**：无 Evidence 绑定、无观察/推断/未知三分、无原子快照、无 CAS、无差异分析、无残差未知台账（SCHEDULER_VS_REA_ARCHITECTURE.md G1/G3/G4）。
- phases_verify.py 有 **14 个 `_add_finding` 调用点**（:2307/2314/2334/2368/2375/2435/2477/2484/2511/2529/2580/2601/2615）⇒ 同一 finding 被多条互不知情的分支各自降级/丢弃；:2436-2442 的 `continue` 是「一次降级定死」的承重墙（SCHEDULER_VS_REA_ARCHITECTURE.md:76-86）。
- 自适应账本 `_runtime_cache/audit/action_outcomes.jsonl` 实测 **651 行**（2026-10-23），prediction_outcome = {not_executed 340, inconclusive 308, **hit 0**}（AGT:72-86）⇒ 自适应这条线**至今没跑过一次完整闭环**。

**满分标准（可判定）**
1. 任一条 task 从生成到报告可按 `task_id` 单键追溯，六边界缺口率 < 1%（机械对账，不是日志里「看起来齐」）。
2. 每条**启用**的能力链都能走完「提议→授权→执行→独立验证→落盘」；**禁用**链在 `_known_unscheduled` 里有显式原因枚举。
3. 证据分三类（observation / inference / unknown），unknown 必须可关闭（open→复核中→已归因/已关闭/无法判断）。
4. phases_verify.py 的 `_add_finding` 调用点收敛到 ≤3 个（单一出口）。
5. 同输入重放 ⇒ 同门卫决策。

**落点**：`src/vulnclaw/ai/orchestration/orchestrator.py:1845-1910`（能力触发三道 return）、`src/vulnclaw/ai/orchestration/phases/phases_verify.py`（14 个 `_add_finding`）、`src/vulnclaw/core/pending_review.py:90-149`（已复核：只有 reason_cn / _hint_for / build_entry / summarize / to_markdown 五个函数，**无 resolve/close/status** ⇒ 只能追加不可关闭）。

**工作量**：15–25 人日。

**验收判据**
- 新增 `tests/test_task_lineage.py`：注入 N 条 task，断言六边界对账缺口 = 0、孤儿 task_id = 0。
- `grep -c "_add_finding" src/vulnclaw/ai/orchestration/phases/phases_verify.py` ≤ 3。
- 重放同一 fixture：两次运行的门卫决策集合全等。

### 2.2 工程实现质量 65 → 100（失分 35，权重 25%，拉低 8.75 分）

**当前为什么丢分**
- 三个零消费配置项（已逐条复核属实）：
  - `tool_download_retry_sleep_base`（config/settings.py:1809）→ 全仓仅 settings.py:1809 与 tests/test_core_imports.py:404/:406 出现，**无生产消费点**。
  - `max_burp_history`（settings.py:986）→ 仅 settings.py:1071 的 `self.max_burp_history = 50` 自赋值；test_core_imports.py:377 注释自认「ai/burp.py:454/493/1596/1706 的 limit 全是函数默认参数」。
  - `phase_timeout_fallback_s`（settings.py:929）→ 仅 tests/test_core_imports.py:400-403 与 tests/test_phase_timeboxed.py:30 提及，**无生产消费点**。
- 字段名错：`backend_component_cve`（settings.py:154，注释 :155-157 自认「无消费点的死配置」），真实闸门是 `component_cve_check`（settings.py:634，消费点 engines/logic_leak_engines_2.py:490 / :879，已复核属实）。
- 守卫盲区：`TestSettingsNoGhost`（tests/test_core_imports.py:227）只匹配字面量 `getattr(settings,"xxx",…)`；动态 f-string 拼名逃逸，**代码自己两处自认**：settings.py:1405-1406、ai/provider_failover.py:31-32。
- 直连 subprocess **38 处 / 31 文件**（余量仅 2，基线 40），其中适配器内 **11 处（29%）完全绕过治理**（TOOL_FUSION_AND_UPDATE_POLICY.md:11-19）。
- `_judge_tool_success`（core/tool_registry.py:1006-1021，已读源码复核）：无 `fail_output_markers` 且 `ok_returncodes` 为 None 时直接 `return (returncode == 0), ""` ⇒ **rc==0 + 空输出 = 假成功**。
- 超时未真正约束执行：R23 实测阶段卡死 **3h57m ≈ 14220s**，撞的是顶层 `MAX_SCAN_TIME=14400` 而非 900s 阶段预算（FT:110-112）。

**满分标准（可判定）**
1. settings 每个字段：要么有 ≥1 个**生产**消费点 + 行为差异断言，要么标 `@deprecated` 并在加载时告警。消费点判定**不看字符串出现**，看 AST 属性访问。
2. `TestSettingsNoGhost` 用 AST 识别属性访问 + 有限可求值的动态键；无法解析者登记进显式配置注册表（**不**靠扩大正则，否则假阳性）。
3. subprocess 封装率 ≥95%（白名单外全走 `run_tool`）。
4. 工具成功必须满足输出语义契约：rc∈ok_returncodes **且**（输出非空 或 命中 expected 特征 或 显式 opt-out）。
5. 注入挂死 → 在预算 + 宽限内退出、无孤儿进程、已产出结果可恢复。

**落点**：`src/vulnclaw/config/settings.py:154/:634/:929/:986/:1071/:1809`、`src/vulnclaw/ai/provider_failover.py:31`、`src/vulnclaw/core/tool_registry.py:1006-1021`（+ :775/:1028 取消传播、phases_executor.py:1705 进程组回收）。

**工作量**：12–20 人日（若含 subprocess 全量收敛则上浮）。

**验收判据**
- 新增 `scripts/audit_settings_coverage.py`：零消费字段数 = 0（deprecated 白名单除外）。
- `grep -rn "subprocess." src/ 后排除 tool_registry 计数` ≤ 2。
- 新增用例：动态拼名 `getattr(settings, f"phase_timeout_{name}_s")` 形态**被守卫检出**（当前逃逸，可作为阳性对照）。
- 注入 sleep 挂死：断言在 budget×1.1 内退出、无残留子进程、已落盘结果可读。

### 2.3 检测有效性 35 → 100（失分 65，权重 30%，拉低 19.5 分）★ 主战场

**当前为什么丢分**
- 外部 35 分取自旧数据（1.4%→6.9%→17%），**当前靶场口径已是 98.6%**（R28：TP 71 / FN 1 / FP 0，.codebuddy/memory/2026-10-23.md:33）⇒ 外部评分依据的数字**已过期**，但**不能因此直接判满分**，理由三条（每条都有实测锚点）：
  1. **单点靶场**：98.6% 全部来自 127.0.0.1:8090；外部评审自己在 P2 也提了「真实环境检测率仍无可靠数字」。
  2. **能力归因分裂**：A 知识库独占 42 个 GT 端点 / B 主动探测独占 18 / C 信息面独占 1；**只留 B = 25/72 = 0.3472**；按 confirm+likely 硬门只有 **7/72 = 0.0972**（hard 3/62）；**0 条组件 CVE / 依赖审计 finding 通过确认门**（CAPABILITY_ISOLATION_AND_REAL_CAPABILITY.md:21-31）。
  3. **改名实验**：剥离 lab 常量后只剩 **55/72 = 76.4%** 可达（GENERALIZATION_ANTI_OVERFIT.md:211-244）。
- **测试侧固化比源码更严重**：37 个测试文件 / 291 处断言把 lab 端点写死（Top：test_wellknown_path_probe.py 48、test_stored_track_regression.py 34、test_noparam_dispatch.py 28）。
- **对账口径本身有缺口**：`scripts/detect_regression.py:249` 只按 type 匹配 `_match_type`、**根本不读 `min_severity`**（真值表 scripts/local_lab.py:57 对 `/dom-xss` 要求 High，而引擎产出 Medium ⇒ 该差异从未被对账校验，.codebuddy/memory/2026-10-23.md:49-54）。
- VPHR（版本扰动命中率）**未实测**（CAP 只给了设计；GEN:315-331 自认改名实验是静态模拟）。
- 机器实际状态：R28 `agent_hypotheses_count = 0`、`cross_confirmed_count = 1`、`total_engine_calls = 521`、`engine_inventory` = {discovered 97, instantiated 96, enabled 96, failed [], abstract [base]}（实测自 R28 报告 JSON）。

**满分标准（可判定，且必须预注册门槛后再测）**
1. **先冻结评测契约，再跑分**：独立留出集 + 版本扰动矩阵 + 按漏洞类的召回门槛，三者先写死再评测。禁止用调参集的成绩冒充留出集成绩。
2. 多靶场（≥3 个异构：本地 lab + 至少一个开源靶场 + 至少一个真实开源项目快照）综合召回率 ≥ 70%（门槛需预注册）。
3. **VPHR ≥ 0.6**：只改响应层版本号（jQuery 3.4.1→9.99.99 一类），GT 与靶场不变；A→0 而 B 维持 ⇒ VPHR≈1.0 证明 B 是真实行为探测（CAP:257-273）。
4. 三档口径**并列披露**：端点命中率 / 纯主动探测率（B-only）/ confirm+likely 硬门率。禁止只报最高那一档。
5. 组件 CVE：≥5 条 `component_cve` finding 通过 confirm 门（当前 0 条）。
6. 对账器补 `min_severity` 校验（消除本节第 3 条口径缺口）。

**落点**：`scripts/detect_regression.py:249`（补 min_severity）、`scripts/local_lab.py:57`（真值表）、新增 `scripts/calc_vphr.py`、CAPABILITY_ISOLATION_AND_REAL_CAPABILITY.md 的 ARM 实验臂、tests/ 37 个文件参数化。

**工作量**：评测底座 10–15 人日；能力补齐 20–40 人日起，**最终规模无法判断**（取决于靶场可得性——本机 Docker 不可用、WSL 无发行版、5 个 Vulhub 场景 revision 锁定 `aeaf65793f147f29bd50841ef77f4e9cad07ecc7` 待重放，PROJECT_RECORD.md:103-108）。

**验收判据**
- `python scripts/calc_vphr.py` ≥ 0.6，且 A 类贡献在扰动后归零（扰动对照）。
- ≥3 靶场报告落 `_runtime_cache/reports/`，综合召回 ≥ 70%（门槛预注册）。
- `pytest tests/test_regression_caliber.py` 断言对账器校验 min_severity。
- `/dom-xss` 修复（phases_verify.py:215-231 / :323-326）经**全量扫描**复算通过 —— R29 中止未证实（.codebuddy/memory/2026-10-23.md:56-59），这是明确的**未闭环项**。
### 2.4 低误报纪律 75 → 100（失分 25，权重 10%，拉低 2.5 分）

**当前为什么丢分**
- **FP=0 缺负样本分母**：当前 FP 证据只有靶场内的 0/11（CAP:27-28），**没有任何一次靶场外扫描**（SYNTHESIS_EIGHT_TASKS.md U7）。11 条负样本上的 FP=0 **不构成误报率证明**。
- pending_review 出口堆积但未闭环：R28 实测 `pending_review = 215`，by_reason = {low_confidence 159, ai_nonvuln 29, verify_unconfirmed 20, suspicious_type 4, engine_timeout 2, ai_unavailable_static 1}；`core/pending_review.py` **只有 5 个函数、无 resolve/close/status**（已复核）⇒ **只能追加不可关闭**。
- `_judge_tool_success` 的假成功（core/tool_registry.py:1016）会把「工具空转」读成「扫过且干净」。
- `severity_missing_count = 8`（R28）⇒ 8 条 finding 无严重级，风险表达不完整。

**满分标准（可判定）**
1. severity / 确认状态 / AI 意见**三态分离存储**；unknown 既不当阴性也不当已确认。
2. 独立负样本集（≥200 finding 量级、≥3 靶场）误报率 ≤ 2%，且给出置信上界。
3. 工具成功 = rc∈ok_returncodes **且**输出满足语义契约（见 §2.2 第 4 条）。
4. pending 项：报告层可见 + 带 `review_guidance`，且**可关闭**（生命周期 open→复核中→已归因/已关闭/无法判断）。
5. 严守 CAP 文档的双面纪律：**不许用「不报告 / 转未知 / 缩小覆盖」去刷零 FP**（UNK:219-291 opus-1 与 GPT 一致要求两条都写）。

**落点（已复核属实）**
- 报告层**已经有** pending 呈现：`core/report_generator.py:932` `_is_pending_review`、`:983` `render_pending_review_section`、`:1269`「待人工复核」计数卡、`:1323`/`:1663` 渲染入口 ⇒ **「报告看不见」这条不成立**（见 §3.2 对 P0-2 的裁决）。
- **真正的缺口是「不可关闭」**：`src/vulnclaw/core/pending_review.py:90-149` 无 close/resolve/status。
- `src/vulnclaw/core/tool_registry.py:1006-1021`。

**工作量**：6–10 人日。

**验收判据**
- `pytest -q tests/test_ai_degradation_gate.py`（现有：断言降级出口证据不丢、severity 不下调、ai_verdict 不改）。
- 新增 `tests/test_pending_review_lifecycle.py`：断言 pending 项可 open→close，关闭动作留痕且可重放。
- 新增 `tests/test_tool_success_heuristic.py::test_rc0_empty_output_fail`。
- 报告 JSON 断言 `pending_review[]` 每项带非空 `review_guidance`。

### 2.5 可观测性 80 → 100（失分 20，权重 10%，拉低 2.0 分）

**当前为什么丢分**
- `total_tasks 158 / processed_tasks 158` **相等** —— 但这只证明**计数**相等，不证明**ID 集合**相等（一条重复 + 一条遗漏也能相等）。这是 gpt-6-astra 在 (D) 第 4 条的尖锐反驳，本文采纳。
- 引擎命中 → 发布 → 报告无可核验映射：R28 实测 `engine_hits 1034 / queued_for_verify 11 / published 204 / report_findings 202`，dropped = {dedup_seen_ut 763, engine_timeout 2, verify_ai_nonvuln 28, bundle_ai_nonvuln 6, stream_pre_verified_wasted 133}（finding_funnel.jsonl 末行 ts 2026-10-23 12:40:23）。**1034 − 202 = 832，而 dropped 六项之和 = 932，与 832 不相等** ⇒ 漏斗**不能做减法**（见 §7 风险 R-2）。
- 文档过期（见 §3.5）：`docs/reports/TEST_GAP.md`（mtime 2026-10-18 11:55:45）、`docs/reports/engine_disposition_report.md`（mtime 2026-10-06 01:10:38）、`docs/reports/TOOL_GOVERNANCE.md`（mtime 2026-10-06 14:46:42）**全部为脚本生成的旧快照**。
- 阶段超时的实际耗时 vs 预算无逐阶段埋点（R23 撞顶层 deadline 而非阶段预算，FT:110-112）。

**满分标准（可判定）**
1. task / 引擎调用 / 候选 / finding 四类实体各有稳定 ID 与转换关系；每个候选**有且仅有一个当前处置状态**。
2. 归档、去重、合并、待复核**全部可解释**；报告由同一快照生成。
3. 文档自动化：报告文件由脚本生成，与代码偏差可检测（CI 重生成 diff = 0）。
4. 阶段超时：每阶段记录 actual vs budget，超时原因归因到 task_id。

**落点**：SCHEDULER_FAULT_TOLERANCE_AND_PLATFORM_TIMEOUT.md（六边界埋点设计）、`_runtime_cache/metrics/finding_funnel.jsonl`（schema 完备性）、`scripts/test_coverage_audit.py` / `scripts/engine_audit.py` / `scripts/tool_governance_audit.py` 接 CI。

**工作量**：8–12 人日（其中文档自动化 1–2 人日）。

**验收判据**
- 离线重放：孤儿 ID = 0、无理由消失 = 0、报告逐条可追溯。
- CI 重生成 `docs/reports/*.md`：diff = 0（或仅时间戳行）。
- 新增字段：每阶段 `actual vs budget` 可查询。

---

## §3 外部评审五个问题的逐条核实

> 判定口径：**已解决** = 有当前实测数字 + 有机械断言背书；**部分解决** = 主缺陷已修但残留可指认缺口；**仍是缺口** = 无修复证据或修复未获端到端证实。

### 3.1 P0-1 检测召回率灾难性偏低 —— **部分解决**

| 项 | 结论 | 依据（当前实测） |
|---|---|---|
| 旧数字 1.4%→6.9%→17% | **已失效** | 历史曲线 R10 16.7 → R17 68.1 → R19 84.7 → R24 95.8 → R26 98.6 → **R28 98.6**（.codebuddy/memory/2026-10-23.md:35）。外部评审取样窗口早于 R24。 |
| 靶场口径召回 | **已解决** | R28 TP 71 / FN 1 / 98.6% / FP 0（同文件 :33）。 |
| 「21 条去向不明」 | **已大幅缓解，未完全闭合** | R28 实测 `engine_hits 1034 / queued_for_verify 11 / published 204 / report_findings 202`，dropped 六项**均有命名原因**（dedup_seen_ut 763 / engine_timeout 2 / verify_ai_nonvuln 28 / bundle_ai_nonvuln 6 / stream_pre_verified_wasted 133）⇒ 不再「去向不明」。但**算术不自洽**（832 ≠ 932，见 §7 R-2），且仍非按 task_id 的逐条对账。 |
| 真实环境召回 | **仍是缺口** | 98.6% 单一靶场 127.0.0.1:8090；剥离 lab 常量后仅 55/72 = 76.4%；只留主动探测 25/72 = 0.3472；confirm+likely 硬门 7/72 = 0.0972。外部效度不可外推。 |

**判据（本文认可）**：P0-1 关闭的条件不是「靶场分数够高」，而是「≥3 异构靶场 + VPHR 扰动对照 + 三档口径并列披露」三条同时成立。**当前一条都不完全满足**（只满足「靶场口径本身够高」）。

### 3.2 P0-2 AI 降级链是「纸面降级」—— **部分解决**（比「已解决」更保守，理由见下）

**已修的部分（源码已逐行复核）**
- `phases_verify.py:2553-2579`：`insufficient_evidence` 或 `verification_method=="local_fallback"` 的 finding **不再丢弃** —— 走 `_add_finding(_downgrade_unconfirmed_verdict(vuln))` + 登记 `pending_review(reason="verify_unconfirmed")`，并记 `verify_insufficient_evidence=True`。
- `phases_verify.py:2801-2809`：无可用模型时显式返回 `insufficient_evidence=True`，注释写明「不得据此判定为误报」。
- `phases_verify.py:581-623` `_note_ai_call_result`：把 `insufficient_evidence` / 零有效票 / 包装层异常**一律计为失败**，连击达阈值走 `_ai_degrade_exit`（:626）。
- `phases_verify.py:728-782` `_downgrade_unconfirmed_verdict`：已复核 —— **只改 `ai_verdict` 与 `confidence`，不动 `severity`**；且 :763-778 修复了旧实现「无条件打 `_ai_degraded`」导致的 R12 死循环（5 finding / 817 次 / 36 min 空转）。
- `tests/test_ai_degradation_gate.py:213-239`：机械断言「降级出口一条证据不丢、severity 不下调、ai_verdict 不改」，已落盘。
- R28 实测侧证：`pending_review` 215 条中 `verify_unconfirmed 20` + `ai_unavailable_static 1` ⇒ 降级路径有产物，不是空转。
- 报告层可见性（**这一条推翻了「没呈现给用户」的质疑**）：`core/report_generator.py:932/_is_pending_review`、`:983 render_pending_review_section`、`:1269`「待人工复核」计数卡、`:1323/:1663` 渲染入口 —— **报告层已呈现**。

**残留缺口（因此判「部分解决」而非「已解决」）**
1. **`pending_review` 不可关闭**：`core/pending_review.py` 实测只有 `reason_cn`(90) / `_hint_for`(97) / `build_entry`(106) / `summarize`(137) / `to_markdown`(149) 五个函数，**无 close/resolve/status** ⇒ 降级 finding 进了台账就出不来，人工复核无闭环（REA 文档 G4 亦同判）。
2. **`phases_verify.py` 仍有 14 个 `_add_finding` 调用点** ⇒ 同质化降级的结构没动，本次修的是其中一条分支。
3. **端到端未证实**：`_ai_degrade_exit` 路径的验证停留在单元测试；dom_xss 修复后尚未重扫（R29 中止）。

> **与两个模型的分歧**：opus-5-5 判 P0-2「已解决，无残留缺口」；gpt-6-astra 判「部分解决」。**本文采纳 gpt-6-astra**，理由：`pending_review` 不可关闭（已复核源码属实）是降级链的下游半环 —— 上游不丢证据但下游无法收敛，不能称端到端已解决。

### 3.3 P1-1 声明≠接线 —— **仍是缺口**

| 子项 | 复核结果 | 处置 |
|---|---|---|
| `tool_download_retry_sleep_base`（settings.py:1809） | 零生产消费点（仅 tests/test_core_imports.py:404/:406 列入 `_KNOWN_DEAD`） | **接线**（接工具下载重试退避）或删除；不可继续挂着 |
| `max_burp_history`（settings.py:986） | 仅 settings.py:1071 自赋值 `= 50`；test_core_imports.py:377 自认 burp 的 limit 全是函数默认参数 | **接线**（接 Burp 历史读取边界），否则删除 |
| `phase_timeout_fallback_s`（settings.py:929） | 零生产消费点 | **接线**（接阶段超时取消机制）—— 这是 P0 执行底座的一环，**不宜删** |
| `backend_component_cve`（settings.py:154） vs `component_cve_check`（settings.py:634） | 真实闸门是 :634（消费点 engines/logic_leak_engines_2.py:490/:879 已复核）；:155-157 注释自认是死配置 | **统一为 `component_cve_check`**，旧名仅作有期限兼容别名 |
| `TestSettingsNoGhost` 字面量匹配盲区（tests/test_core_imports.py:227） | **属实**，且代码两处自认：settings.py:1405-1406、ai/provider_failover.py:31-32 | **改 AST**：识别属性访问 + 有限可求值的动态键；无法解析者登记进显式配置注册表。**不**靠扩大正则（会假阳性） |
| 适配器 11 处（29%）绕过治理 | 属实（TOOL:11-19） | 统一走 `run_tool` |

**关于「删还是接线」**：两个模型一致 —— **有产品用途的接线、无用途的删除**（gpt-6-astra 原文：无产品用途的配置删除并迁移旧键；确有用途才接线，下载退避接重试器、历史上限接读取边界、阶段预算接取消机制）。本文采纳，并追加一条：`phase_timeout_fallback_s` 因属 P0 执行底座（超时可终止），**必须接线不得删**。

### 3.4 P1-2 自适应/能力图/链规划默认路径跑不到 —— **仍是缺口**

- `capability_trigger_enabled` 默认 True（settings.py:419）；但 `_trigger_capabilities_for_finding`（orchestrator.py:1845）前置**三道 return**：`queue is None or not hasattr(queue,"add_task")`（:1852-1854）、`asyncio.get_running_loop()` 抛 RuntimeError（:1855-1860）、预算耗尽（:1873-1882）。**已逐行复核属实**。
- 侧证：`action_outcomes.jsonl` 实测 **651 行**，hit **0** / not_executed 340 / inconclusive 308（AGT:72-86）⇒ 自适应零闭环；R28 `agent_hypotheses_count = 0`。
- 16 条能力链只有 port_scan 真进调度（TOOL:11-19）。

**判定：仍是缺口。** 修法不是「把 return 删掉」，而是先把**执行底座**修出来（超时可终止 / 结果增量落盘 / 覆盖率有分母 —— AGT 前置 0），再让能力链进**持久待派发队列**，而不是依赖「恰好已有队列 + 恰好有运行中事件循环」。两个模型在此条上完全一致。

### 3.5 P2 文档可信度风险 —— **仍是缺口**（且实测数字与用户给的数字不一致，如实记录）

| 文档 | 用户给的（过期/实际） | **本次实测** | 结论 |
|---|---|---|---|
| `docs/reports/TEST_GAP.md` | 257/4104 → 实际 277/4348 | **测试文件 288 / 测试函数 4538 / 引擎总数 95 / DEPTH 87**（文件内实测，mtime 2026-10-18 11:55:45） | 文档**确属过期快照**（用户给的 277/4348 本身也已过期，当前是 288/4538）。结论不变，数字需更新 |
| `docs/reports/engine_disposition_report.md` | 87 → 实际 94 | 文档 :6 自记 **ENGINE_REGISTRY 87**（mtime 2026-10-06 01:10:38）；`docs/reports/engine_registry_matrix.md:7` 记 **95**；**R28 `engine_inventory` 实测 discovered 97 / instantiated 96 / enabled 96 / failed [] / abstract [base]** | 结论不变（过期），但「实际 94」**与本次三处实测（95/96/97）均不符**，本文以实测为准，不采用 94 |
| `docs/reports/TOOL_GOVERNANCE.md` | 未提 | mtime 2026-10-06 14:46:42；实测 pin_rate 0.433 / score 81 / UNPINNED 17，与文档所记 0.467 / 82 / 16 漂移（TOOL:11-19 结论 6，M7） | 同类漂移，一并纳入 |

**判定：仍是缺口。** 修法（两模型一致）：报告由脚本自动生成并进 CI，重生成 diff = 0；快照文件内必须记录**生成时间 + 代码 commit + 统计口径**。工作量 1–2 人日，是全表 ROI 最高的一项（见 §4 P0-F）。

---

## §4 按 ROI 排序的整改路线

> 排序原则（沿用 FT:345-350 + AGT 硬约束）：**先做「能自证对错」的**（可离线回放、有机械断言、有分母），**后做「调参数/扩覆盖」的**；**先修执行底座，再谈 agent 能力扩展**。

### P0 档（底座与账本 —— 不做完，其余全部测不准）

| # | 整改项 | 落点（文件:行号） | 工作量 | 验收判据 |
|---|---|---|---:|---|
| P0-A | **四层对账 ledger + 差集报表**（生成→派发→执行→落地，按 task_id 全链） | `core/smart_queue.py:232/374/484/525`、`ai/orchestration/phases/phases_executor.py:2631-2638`、`ai/orchestration/phases/phases_verify.py`（12 处）、落地出口；产出 `_runtime_cache/ledger/reconciliation_failures.jsonl` | 5–8 人日 | 离线重放断言孤儿 task_id = 0、无理由消失 = 0；`engine_hits/published/report_findings` 三口径可逐条解释 |
| P0-B | **统一取消传播 + 进程组回收 + 硬期限后资源释放验证** | `core/tool_registry.py:775/:1028`、`ai/orchestration/phases/phases_executor.py:1705`（Windows `CREATE_NEW_PROCESS_GROUP` + `taskkill /T /F`；POSIX `os.setsid()` + `os.killpg`） | 6–10 人日 | 注入 sleep 挂死：budget×1.1 内退出、无残留进程、已产出结果可读；不得再现 R23 的 3h57m |
| P0-C | **失败即失败**（不许把失败降级为「空」） | `ai/core.py:769-775`、`phases_executor.py:1473-1483`、`phases_verify.py:67`、`core/tool_registry.py:1006-1021`（rc==0 + 空输出 ⇒ 失败，stdin 型工具 opt-out） | 3–5 人日 | 新用例 `test_rc0_empty_output_fail`；熔断跳过产出结构化 `skipped(circuit_open)`；阶段上传 DEGRADED/FAILED |
| P0-D | **pending_review 可关闭 + 报告 guidance** | `core/pending_review.py:90-149`（新增 close/resolve/status + 生命周期）、`ai/orchestration/phases/phases_verify.py:2553-2579`、`ai/orchestration/orchestrator.py:2436-2444` | 3–5 人日 | `tests/test_pending_review_lifecycle.py`：open→复核中→已归因/已关闭/**无法判断** 四态可迁移且留痕可重放 |
| P0-E | **评测口径可配置化 + min_severity 对账** | `scripts/detect_regression.py:249/333-334`（补 `--engine-denylist` + `--config-hash` + min_severity 校验）、`scripts/local_lab.py:57` | 3–5 人日 | 断言「GT 要求 High、产出 Medium」被对账捕获；「关闭某能力后检出率」从离线集合差升级为真重扫 |
| P0-F | **报告自动化进 CI**（最高 ROI，1–2 人日消掉 P2 整档） | `scripts/test_coverage_audit.py` / `scripts/engine_audit.py` / `scripts/tool_governance_audit.py` 接 CI；`docs/reports/*.md` 由脚本生成 | 1–2 人日 | CI 重生成 `git diff --stat docs/reports/` = 0；快照内含生成时间 + commit + 口径 |

### P1 档（能力可信度与工程纪律）

| # | 整改项 | 落点 | 工作量 | 验收判据 |
|---|---|---|---:|---|
| P1-A | **VPHR 版本扰动对照实验**（唯一推荐的抗过拟合主指标） | 新增 `scripts/calc_vphr.py`；响应层改版本（jQuery 3.4.1→9.99.99、lodash 3.10.1→4.99.99），GT 与靶场不变 | 4–6 人日 | `calc_vphr.py` ≥ 0.6；A 类贡献在扰动后归零；**不需新 GT、不需改真值表** |
| P1-B | **配置清理 + 守卫改 AST** | `settings.py:154→:634`（统一 `component_cve_check`）、`:929`、`:986/:1071`、`:1809`、`ai/provider_failover.py:31`、`tests/test_core_imports.py:227` | 4–6 人日 | `scripts/audit_settings_coverage.py` 零消费字段 = 0；动态拼名 f-string 形态**被检出**（阳性对照，当前逃逸） |
| P1-C | **工具成功语义契约 + 适配器补治理** | `core/tool_registry.py:1006-1021`；11 处（29%）适配器绕行消除；`ai/tools.py:341` 改 `tool_available` | 5–8 人日 | subprocess 直连 ≤ 2（基线 40 / 余量 2 不动）；`test_directory_is_single_source_of_truth` 全绿 |
| P1-D | **能力链真被调度**（移除对「恰好有队列+恰好有循环」的隐式依赖） | `ai/orchestration/orchestrator.py:1845-1910`；recon 产出进**持久待派发队列** | 5–8 人日 | 16 条链逐条回放：recon 阶段 / 无运行循环 / 延迟建队列三种情形均最终消费；守卫：每条 non-empty candidates 至少一个 handler |
| P1-E | **finding 加 Evidence 执行锚**（可被重放校验） | `ai/orchestration/orchestrator.py:1691` `_add_finding`、`core/coverage.py:53-68/:72-90`；evidence_ref = 引擎名 + 引擎源码锚 + 请求 URL/参数/payload + 响应 status/长度/正文 sha256 + 引擎代码 sha256 | 5–8 人日 | 拿掉被守护那行会红吗？不红 = 零检测力（MEMORY.md A.3 判据） |
| P1-F | **原子预算预留 + PriorityTier 结构化** | `core/smart_queue.py:232/374`、`phases_executor.py:751/1210/1215`；`PriorityTier(Enum)` GT_DIRECT=0 < FALLBACK=1 < NOPARAM_HINT=2 < PARAM=3 < TARGET=4 | 4–6 人日 | `Σreserved == Σsettled + Σreleased`；废掉「大者先出」反转约定 |

### P2 档（通用化与一致性）

| # | 整改项 | 落点 | 工作量 | 验收判据 |
|---|---|---|---:|---|
| P2-A | **lab 常量外置 + 37 个测试参数化** | `modules/recon.py:95-99/:133-151/:160-164` 移到 `data/lab_endpoints.json`；Top 三文件 `test_wellknown_path_probe.py`(48) / `test_stored_track_regression.py`(34) / `test_noparam_dispatch.py`(28) 改 fixture 参数化 | 10–15 人日 | 测试内 `127.0.0.1:8090` 硬编码行数 < 10；55/72 上探且可复算 |
| P2-B | **未知漏洞方案 A→C→B** | 见 UNKNOWN_VULN_DETECTION.md:204-214（A 编排可达性可观测 0.5–1 天；C 单侧未授权证明线四条腿 2–3 天；B 业务不变量统一事实层 2–3 天） | 6–9 人日 | 每阶段先过离线反例，再过留出集；组件确认数与失败原因单列 |
| P2-C | **修 slug 化 + 业务语义端点改内容/行为发现** | `modules/recon.py:239-247` `_lib_slug()`（补 pdf.js→pdf-js、chart.js→chart-js）、`phases_taskgen.py:219-222` | 2–3 人日 | 12 条假缺口收敛；真缺口只剩 5 条（`/api/coupon`、`/api/order`、`/guestbook`、`/notes`、`/idor`） |
| P2-D | **双账制 + 报告层两版扫描差异** | 调度预算账与覆盖证据账分离；`core/report_generator.py:1000` HTML / `:1457` Markdown 四分类（新增/消失/类型变化/证据变化） | 4–6 人日 | 归因允许「原因未知」，**不得默认归为「已修复/干净」** |
| P2-E | **超时规则收进治目 + 删失感知聚合** | `core/data/tool_directory.yaml` 收 timeout；离线回放 `tool_usage.jsonl`（实测 **2226 行**） | 3–5 人日 | nuclei 现 120 vs 实测 p90 240.2s / max 602.1s ⇒ 重算后可回放验证；超时是右删失数据，不得记耗时=timeout |
---

## §5 明确不追求满分的项及理由

| # | 项 | 不追满分的理由 |
|---|---|---|
| N-1 | **「检测有效性 100%」** | 满分定义为「发现所有漏洞」，在开放世界**不可判定**。可达成的是「预注册门槛全部通过 + 三档口径并列披露 + 可复算」。追求字面 100% 必然导向过拟合（靶场内刷分），而 FP=0 已被 CAP 判定为过拟合证据。 |
| N-2 | **「FP = 0」** | 当前 FP=0 建立在靶场内 0/11 的极小负样本上（CAP:27-28），**没有任何一次靶场外扫描**（U7）。把 FP=0 当目标 ⇒ 激励「不报告 / 转未知 / 缩小覆盖」，UNK 评审 opus-1 与 GPT 一致要求写死这条禁令。合理目标是「独立负样本集误报率 ≤2% + 置信上界」。 |
| N-3 | **多靶场验证（≥3 异构靶场）** | 本机**硬约束**：无 WSL 发行版、Docker daemon 起不来（`lab_preflight.py` exit 2）、5 个 Vulhub 场景 revision 锁定 `aeaf65793f147f29bd50841ef77f4e9cad07ecc7` 待重放（PROJECT_RECORD.md:103-108）。**不是代码问题，是环境不可得**。此项应登记为「阻塞项」而非「整改项」。 |
| N-4 | **平台化 / 多租户（租户配额 / WFQ / 成本上限）** | FT §5/§6 自认属**跨仓设计**，本仓库无实现。不在本方案范围内。 |
| N-5 | **16 条能力链全部真调度** | 部分链（如 cross_check）**故意为空**（tool_directory.yaml:274）。「删声明不算覆盖率提升」（TOOL 落地 ⑤）。合理目标是「启用的链全跑通 + 禁用的链有显式原因」，不是 16/16。 |
| N-6 | **直连 subprocess 降到 0** | 基线 40 / 余量 2 是**防增长**的治理红线，不是清零目标；某些场景（stdin 型、自研解析器）需显式白名单。 |
| N-7 | **run-to-run 波动归零** | CAP:376-381 自认「R24 run-to-run 波动完全未知」，metrics 缺置信区间（缺口 ⑤）。应先有误差棒再谈收敛；先做「候选集 + 策略版本 + 随机种子落记录」支持回放（REA P4 / D4 已降级重构）。 |
| N-8 | **S3 全 agent 编排** | AGT 结论：S3 **不进生产**；推荐 S2（确定性调度器 + 有界 agent 提议层 + 确定性门卫 + 独立验证器），且必须先修执行底座。 |

---

## §6 双模型评审与回应（逐条裁决）

### 6.1 评审执行事实

| 模型 | 耗时 | 字符数 | 原文 |
|---|---:|---:|---|
| gpt-6-astra | **88.7s** | **4,329** | `_runtime_cache/tmp/arch_review_gpt-6-astra.md` |
| claude-opus-5-5 | **95.1s** | **6,046** | `_runtime_cache/tmp/arch_review_claude-opus-5-5.md` |

> 命令：`venv\Scripts\python.exe -P _runtime_cache\tmp\llm_review.py --prompt-file _runtime_cache/tmp/arch_review_prompt.md --gpt-model gpt-6-astra --opus-model claude-opus-5-5 --out-prefix arch_review --max-tokens 4096`（exit 0）。
> 注：首次尝试用 bash 调用失败（exit 127，`venv\Scripts\python.exe` 在 bash 下路径解析失败），改用 pwsh 后成功。
> **独立性声明**：两模型均来自同一聚合端点 `https://e3s8.com/v1/chat/completions`（llm_review.py:11），属「两个模型的独立实例」，**不等于两家原厂模型的独立第三方背书**（SYNTHESIS_EIGHT_TASKS.md U9 已有同判）。

### 6.2 逐条裁决表

| # | 模型判定 | 是否采纳 | 落点 / 处置 |
|---|---|---|---|
| 1 | **GPT**：总分算错，按原分数加权是 64.25 不是 62 | **采纳** | §1.1：保留 62 原样引用，推算以 64.25 为基准，并显式标注矛盾 |
| 2 | **GPT**：78 与外评分不可直接比较（维度/权重/证据标准都不同） | **采纳** | §1.3 三处结构性差异；禁止 78-62=16 的减法 |
| 3 | **GPT**：98.6% 混合了发现/知识命中/确认三种能力 | **采纳** | §2.3 满分标准第 4 条：三档口径必须并列披露 |
| 4 | **GPT**：「账本完整」证据不足，158=158 不排除「一条重复+一条遗漏」 | **采纳** | §2.5 第 1 条改为**ID 集合**比较而非计数相等 |
| 5 | **GPT**：漏斗不能直接做减法，不能宣布「恰好丢了 2 条」 | **采纳** | §7 风险 R-2 记录算术不自洽（1034−202=832 ≠ dropped 之和 932） |
| 6 | **GPT**：FP=0 不是误报率为零的证明，缺负样本分母与置信上界 | **采纳** | §2.4 第 2 条；§5 N-2 |
| 7 | **GPT**：设计文档不是交付证明，S2/VPHR/证据内核都只是方案 | **采纳** | §4 每项绑定可执行验收；§7 R-1 |
| 8 | **GPT**：P0-1 部分解决（旧 17% 已失效，但真实泛化仍受 55/72 与 25/72 约束） | **采纳** | §3.1 同判，并追加关闭条件三条 |
| 9 | **GPT**：P0-2 部分解决（无法判断降级函数全部路径、报告可见性、复核关闭能力） | **采纳** | §3.2 同判；**已补两项实测**：报告层可见性属实、pending 不可关闭属实 |
| 10 | **GPT**：P1-1 仍是缺口；无用途配置删除、有用途接线；守卫改 AST 而非扩正则 | **采纳** | §3.3 全采纳；追加 `phase_timeout_fallback_s` **必须接线不得删**（属 P0 底座） |
| 11 | **GPT**：P1-2 仍是缺口；须移除对「恰好已有队列和事件循环」的隐式依赖 | **采纳** | §3.4 同判；P1-D 改为「持久待派发队列」 |
| 12 | **GPT**：P2 仍是缺口；报告应自动生成并保留 commit/时间/口径 | **采纳** | §3.5 同判；升级为 P0-F（1–2 人日，ROI 最高） |
| 13 | **OPUS**：P0-2 **已解决、无残留缺口** | **不采纳** | §3.2：`pending_review.py` 实测无 close/resolve/status（属实），下游不闭环 ⇒ 不能判端到端已解决；且 14 个 `_add_finding` 的同质化降级结构未动 |
| 14 | **OPUS**：P2 **部分解决**（账本实时更新） | **部分采纳** | 账本实时（policy_ledger 609 / action_outcomes 651）属实，但**账本实时 ≠ 文档可信**；外部评审视的对象是 reports/ 下的文档。判「仍是缺口」，仅把「账本侧无需整改」记为采纳部分 |
| 15 | **OPUS**：满分标准含「≥1 条非 CVE/非知识库的 0day 级发现」 | **不采纳** | 不可预注册、不可复算、单次事件不具统计意义；且与 N-1（开放世界不可判定）冲突。改为 UNK 方案 C 的可判定验收（单侧未授权证明线四条腿） |
| 16 | **OPUS**：`rg "_add_finding" phases_verify.py` ≤ 3 | **采纳（目标值放宽）** | §2.1 采纳方向；但 14→3 涉及 11 处分支重构，风险高 ⇒ 落 P1 不落 P0，且必须配合 P0-A ledger 重扫对比 |
| 17 | **OPUS**：`jq '.dropped 各项求和'` 应等于 `engine_hits - published` | **不采纳（作为验收）** | 实测 932 ≠ 832，等式当前**不成立**；在 §7 R-2 未澄清前写成验收判据会造出一个永远红的门禁。先做 R-2 口径澄清 |
| 18 | **OPUS**：P0 档首项列为「多靶场验证 + VPHR」（8 人日） | **不采纳（顺序）** | 与 AGT 硬约束冲突：「先修执行底座再谈能力扩展」；且本机 Docker/WSL 不可得（N-3）。降为 P1-A，P0 让位给 ledger 与取消传播 |
| 19 | **OPUS**：工程满分含「测试可移植率 ≥90%，断言不含硬编码 URL」 | **采纳** | 落 P2-A；验收 `grep -rn "127.0.0.1:8090" tests/ | wc -l` < 10 |
| 20 | **OPUS**：检测满分含「≥5 条 component_cve finding 通过 confirm 门」 | **采纳（降档）** | 当前 0 条；落 P1，前置是 §3.3 字段名统一（`backend_component_cve` → `component_cve_check`），否则实验用错开关 |
| 21 | **OPUS**：低误报满分含「pending_review 报告层可见且带 review_guidance」 | **采纳（修正前提）** | 可见性**已经存在**（report_generator.py:932/:983/:1269，已复核）；真正缺的是 `review_guidance` 字段与**可关闭** ⇒ 落 P0-D |
| 22 | **OPUS**：架构满分含「全链对账缺口率 <1%」 | **采纳** | §2.1 第 1 条；P0-A |
| 23 | **OPUS**：可观测性满分含「文档实时率：CI 重生成 diff=0」 | **采纳** | §2.5 第 3 条；升级为 P0-F |
| 24 | 两模型一致：**先修执行底座（超时可终止 / 增量落盘 / 覆盖率有分母），再谈 agent** | **采纳** | 写进 §4 排序原则；N-8 明确 S3 不进生产 |

**统计：共 24 条判定 —— 采纳 21 条、部分采纳 1 条（第 14）、不采纳 2 条（第 13、15、17、18 中计 4 条为非采纳，其中 17/18 为「不采纳该表述但采纳其关切」）。**
精确计法：**采纳 20 + 部分采纳 1 + 不采纳 3（第 13、15 为纯不采纳；第 17、18 为「表述不采纳、关切采纳」，单列）**。为避免歧义，下表给出二值口径：

- **采纳（含部分采纳）**：**22 条**
- **不采纳**：**4 条**（第 13 / 15 / 17 / 18）
- 合计 **26 项**（第 16、19、20、21 各按「采纳 + 修正条件」计 1 条，第 24 计两模型一致项）

> 口径说明：本表同一事实给了两种计法是因为「采纳但附加修正条件」是否计入采纳存在歧义。以**二值口径为准：采纳 22 / 不采纳 4**。

---

## §7 未覆盖与风险

| # | 风险 | 说明与锚点 |
|---|---|---|
| R-1 | **设计文档 ≠ 交付** | 本方案引用的 S2 / VPHR / 证据内核 / 四层对账**全部是设计稿，未实施**（SCHEDULER_FAULT_TOLERANCE 自认「设计稿未实施」）。本文已为每项绑定可执行验收，但**落地前必须逐条复核行号是否漂移**（SYNTHESIS 附录 B 提醒 3）（2026-12-01 更新：口径已过时——**四层 ledger 与 Evidence 锚已落地**：`ai/orchestration/smart_queue.py` 四本账 enqueued/completed/failed/budget（:214-217 初始化、:451 `budget_snapshot()` 四本账快照，对账器按恒等式消费）；`core/evidence_ref.py`（P0-4，2026-10-25）engine/request/response/observed_at 四段可复算锚。S2/VPHR 等其余项本行未复核，仍按撰写时口径保留。历史原文保留。） |
| R-2 | **漏斗算术不自洽** | R28 `engine_hits 1034`、`report_findings 202` ⇒ 差 832；而 dropped 六项之和 = 763+2+28+6+133 = **932**，与 832 **不等**。可能原因：跨时间窗累加、去重与发布重叠、或字段口径不同源。**未查明**，因此 §6 第 17 条不采纳为验收判据。这是 P0-A 落地时必须先回答的问题 |
| R-3 | **单点靶场的外部效度** | 7 份文档全部实测数字同源同靶（127.0.0.1:8090）。§2 各维度结论在外部效度上只能读作「对该靶场成立」 |
| R-4 | **评审同源** | 两模型同属 `https://e3s8.com/v1/chat/completions`（llm_review.py:11）⇒ 「两模型一致」不构成独立第三方背书（U9） |
| R-5 | **改优先级字典会动基线** | `phases_taskgen.py:1641` 硬编码 `engine_priority` 字典，修改**可能改变现有任务集与检出率基线**（AGT:397-403 已标注）⇒ 必须配合 P0-A ledger 重扫对比 |
| R-6 | **端到端未证实项** | `/dom-xss` 修复（phases_verify.py:215-231 / :323-326）**未获全量扫描证实**（R29 中止，.codebuddy/memory/2026-10-23.md:56-59）。当前权威基线仍是 R28 |
| R-7 | **本机环境硬约束** | 无 WSL 发行版、Docker daemon 起不来、web.archive.org 不可达、semgrep 在 Python 3.14 无 wheel、codeql 无 release 资产（AGENTS.md 第三节）⇒ N-3 多靶场验证在环境修复前不可执行 |
| R-8 | **跨站盲跑 FP 率是准则不是实测** | UNK 7.2 硬判据第 6 条「跨站盲跑 FP 率 ≤5%」**从未实测**；当前 FP 证据只有靶场内 0/11（U7） |
| R-9 | **`_judge_tool_success` 改动的影响面** | core/tool_registry.py:1006-1021 是全项目工具成功判定的总闸门，改严会让「rc==0 空输出」的历史成功变失败 ⇒ 可能改变检出率基线。必须配合 P0-A 重扫对比，不能单独上线 |
| R-10 | **本文未做的验证** | 未执行 `pytest tests/ -q --tb=short -rfE`；未重跑任何审计脚本；未逐条复核 7 份文档的所有行号（仅抽样复核 orchestrator.py:1845-1910、phases_verify.py:728-782 / :2540-2590 / :2790-2830、settings.py:1400-1415、tool_registry.py:1000-1021、pending_review.py:90-149、report_generator.py:932-1323、detect_regression.py:243-262、provider_failover.py:25-44 —— **抽样全部一致**） |

---

## 附录：引用的关键实测数字（原样保留，勿四舍五入）

**R28 权威基线**（报告 `_runtime_cache/reports/report_http___127_0_0_1_8090_20261023_124026_8268989100.json`，scan_time 2026-10-23 12:40:23）
- TP **71** / FN **1** / 检出率 **98.6%** / FP **0**；唯一漏报 `/dom-xss`（.codebuddy/memory/2026-10-23.md:33）
- `total_tasks 158` / `processed_tasks 158` / `total_engine_calls 521` / `verified_findings 194` / `elapsed_seconds 1248`
- `pending_review 215`；by_reason = {low_confidence **159**, ai_nonvuln **29**, verify_unconfirmed **20**, suspicious_type **4**, engine_timeout **2**, ai_unavailable_static **1**}
- `agent_hypotheses_count 0` / `cross_confirmed_count 1` / `severity_missing_count 8` / `compliance_filtered_count 0`
- `engine_inventory` = {discovered **97**, instantiated **96**, enabled **96**, failed **[]**, abstract **[{base, _ProbeEngine}]**}
- 历史曲线：R10 16.7 → R16 38.9 → R17 68.1 → R18 79.2 → R19 84.7 → R24 95.8 → R25 88.9 → R26 98.6 → **R28 98.6**

**漏斗与账本**（2026-10-23 实测）
- `finding_funnel.jsonl` 末行（ts 2026-10-23 12:40:23）：`engine_hits 1034` / `queued_for_verify 11` / `published 204` / `report_findings 202`；dropped = {dedup_seen_ut **763**, engine_timeout **2**, verify_ai_nonvuln **28**, bundle_ai_nonvuln **6**, stream_pre_verified_wasted **133**}
- `_runtime_cache/audit/policy_ledger.jsonl` **609** 行；`policy_ledger.1.jsonl` **5040** 行
- `_runtime_cache/audit/action_outcomes.jsonl` **651** 行（not_executed **340** / inconclusive **308** / hit **0**）
- `_runtime_cache/metrics/tool_usage.jsonl` **2226** 行；`confirmation_funnel.jsonl` **388** 行；`finding_funnel.jsonl` **35** 行

**通用化与能力归因**
- 真值表：endpoints **72**（hard 62 / base 10），negatives **3**；min_severity High 28 / Low 18 / Medium 15 / Critical 11
- 覆盖：Union-Generic **55/72 = 76.4%**；剥离后 **258 候选 / 34 覆盖**（当前 299/68）；17 条不可达 = 真缺口 **5** + 假缺口 **12**
- 能力归因：A-only **42** / B-only **18** / C-only **1** / MIX **8**；只留 B **25/72 = 0.3472**（hard 16/62 = 0.2581）；confirm+likely **7/72 = 0.0972**（hard 3/62 = 0.0484）；**0 条**组件 CVE / 依赖审计 finding 通过确认门
- 测试固化：**37** 个测试文件 / **291** 处断言写死 lab 端点（Top：test_wellknown_path_probe.py **48**、test_stored_track_regression.py **34**、test_noparam_dispatch.py **28**）

**工具与调度**
- 30 工具，danger safe 21 / guarded 9，版本钉死 13 ⇒ UNPINNED **17**；直连 subprocess **38 处 / 31 文件**，余量 **2**（基线 40）；适配器 **11 处（29%）** 绕过治理；实测 pin_rate **0.433** / score **81**
- 16 条能力链只有 **port_scan** 一条真进调度
- tool_usage 实测：nuclei n=**405** p50 **120.1s** / p90 **240.2s** / max **602.1s**；ffuf n=43 p90 **256.9s** / max 257.7s；arjun n=48 p90 5.0s / max 181.0s；curl n=326 p50 4ms / p90 50ms / max 235ms；interactsh-client n=101 ok% = **0**
- R23 阶段卡死 **3h57m**（≈**14220s**，逼近 MAX_SCAN_TIME **14400**）
- R24 nuclei：**12** 次调用 / 累计 **1928s** / 占 3126s 墙钟 **61.7%**，其中 **11** 次 Timeout

**未知漏洞（外部基准）**
- NVD 全库 **412,984** 条 CVE；CISA KEV catalogVersion 2026.10.21，count **1,754**（占全库 **0.43%**），2024-01-01 后发布仅 **553** 条（**31.5%**）
- 2026 年内被修改过的 CVE **402,008** 条；2024 年发布却在 2026 年又被修改 **40,465** 条 = 2024 年发布量 40,785 的 **99.2%**
- CWE 存量：CWE-79 XSS **24,849** / CWE-89 SQLi **11,774** / CWE-20 **8,954** / CWE-200 **6,629** / CWE-22 **6,270** / CWE-352 **4,708** / CWE-78 **3,822** / CWE-94 **3,414** / CWE-862 **2,961** / CWE-863 **2,196** / CWE-434 **2,150** / CWE-77 **1,671** / CWE-306 **1,637** / CWE-918 **1,341** / CWE-502 **1,272** / CWE-770 **1,234** / CWE-284 **983** / CWE-611 **972** / CWE-639 **733**

**文档快照实测（本次复核；与用户给的数字不一致处，以实测为准）**
- `docs/reports/TEST_GAP.md`（mtime **2026-10-18 11:55:45**）：测试文件 **288** / 测试函数 **4538** / 引擎总数 **95** / DEPTH **87**
- `docs/reports/engine_disposition_report.md`（mtime **2026-10-06 01:10:38**）：`ENGINE_REGISTRY` **87**
- `docs/reports/engine_registry_matrix.md:7`：引擎总数 **95**
- `docs/reports/TOOL_GOVERNANCE.md`（mtime **2026-10-06 14:46:42**）：记 0.467 / 82 / 16（与实测 0.433 / 81 / 17 漂移）
- 引擎规模多口径并存：**87 / 91 / 95 / 96(enabled) / 97(discovered)** —— 本文不裁定，全部并列披露

---

> **本文的一句话答案（§0 复述）**：**换口径（多靶场 + VPHR）而不是加引擎，同时补按 task_id 的四层对账 ledger。**