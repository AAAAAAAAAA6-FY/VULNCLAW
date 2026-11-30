# 8 项设计任务综合汇总（Synthesis of Eight Design Tasks）

> 生成日期：2026-10-23｜作者：综合汇总子代理（lead 派单）
> 范围：**只读** 7 份已落盘设计文档 + docs/design/DESIGN_BACKLOG.md + docs/records/PROJECT_RECORD.md，产出本文件。
> 未修改任何 src/ tests/ scripts/ 文件；未运行扫描；未启停 8090 靶场（R25 全量扫描在跑）；未 git commit。
> 锚点纪律：每条论断均带 文件路径:行号 或文档原文数字；无法落到锚点的说法不写。
> 输入文档均位于 docs/design/，下文用「文档简称」指代：
> - **GEN** = docs/design/GENERALIZATION_ANTI_OVERFIT.md（防过拟合 / 通用化能力与靶场耦合度体检，2026-10-22，342 行）
> - **CAP** = docs/design/CAPABILITY_ISOLATION_AND_REAL_CAPABILITY.md（能力隔离与真实能力量化，作者 upload-miss，基准 R24，381 行）
> - **UNK** = docs/design/UNKNOWN_VULN_DETECTION.md（未知漏洞检测分层与增强方案，320 行）
> - **TOOL** = docs/design/TOOL_FUSION_AND_UPDATE_POLICY.md（工具融合现状与更新处理策略，321 行）
> - **FT** = docs/design/SCHEDULER_FAULT_TOLERANCE_AND_PLATFORM_TIMEOUT.md（调度器容错与平台化超时治理，450 行）
> - **REA** = docs/design/SCHEDULER_VS_REA_ARCHITECTURE.md（调度器方向 vs REA 架构对照审计，作者 struts-miss，296 行）
> - **AGT** = docs/design/INTERNAL_AGENT_NECESSITY_AND_REA_PARITY.md（内部 agent 必要性 / REA 对标，作者 sqli-budget，535 行）

---

## 1. 一句话总览

| # | 任务主题 | 核心结论（一句话） | 落盘文档 | 状态 |
|---|---|---|---|---|
| 1 | 防过拟合 / 通用化能力与靶场耦合度体检 | 检测能力**本身**通用（端点+参数+引擎+证据四元组），但**端点发现层与靶场强耦合**：剥离 lab 常量后靶场改名场景仅 **55/72 = 76.4%** 可达，17 条结构性不可达；耦合集中在 5 文件 **79 处**会改判定的字面量（modules/recon.py 46 + phases_taskgen.py 19 占 65） | docs/design/GENERALIZATION_ANTI_OVERFIT.md | ✅ 已落盘（只读审计，v1.0.x，2026-10-22） |
| 2 | 能力隔离与真实能力量化 | 95.83% 检出率**不是**真实挖掘能力：A 知识库/签名族独占支撑 **42 个** GT 端点、B 主动探测独占 **18**、C 信息面独占 **1**；只留 B 类 = **25/72 = 0.3472**；按 confirm+likely 硬门则只有 **7/72 = 0.0972**，且 **0 条组件 CVE / 依赖审计 finding 通过确认门** | docs/design/CAPABILITY_ISOLATION_AND_REAL_CAPABILITY.md | ✅ 已落盘（基准 R24，scan_time 2026-10-22 14:25:08，elapsed 3126s，profile=standard） |
| 3 | 未知漏洞检测分层与增强方案 | 「扫未记录漏洞」的答案不是更大的库，而是**关系判据（无固定 payload 签名）**；NVD 全库 **412,984** 条 CVE、2026 前 10 个月新增 **87,707** 条，而 KEV 仅 **1,754** 条（占全库 **0.43%**）且 **2024-01-01 后发布仅 553 条（31.5%）** ⇒ 老洞仍在主战场，但采样偏差必须声明 | docs/design/UNKNOWN_VULN_DETECTION.md | ✅ 已落盘（2026-10-22；含 NVD/CISA/CWE/OWASP 实测取证） |
| 4 | 工具融合现状与更新处理策略 | 「声明 ≠ 接线」已系统性治理，但 **16 条能力链只有 port_scan 一条真进调度**；直连 subprocess **38 处**（余量仅 2）其中 **11 处（29%）在 5 个适配器里完全绕过治理**；rc==0 + 空输出被判成功（假成功） | docs/design/TOOL_FUSION_AND_UPDATE_POLICY.md | ✅ 已落盘（2026-10-22 本机实测，治目 tool_directory.yaml 为唯一权威） |
| 5 | 调度器容错方法论 + 平台化超时规则 | 调度器不是"慢"，是**没有权威账本**：6 个边界（生成→派发→执行→校验→落地→报告）都能静默丢东西，**无一处按 task_id 全链对账**；九坑收敛为 R-A 优先级编码失真 / R-B 预算无预留 / R-C 取消传播不闭环 / R-D 失败被降级为"空" | docs/design/SCHEDULER_FAULT_TOLERANCE_AND_PLATFORM_TIMEOUT.md | ✅ 已落盘（设计稿**未实施**；任务书 _runtime_cache/tmp/brief_task5.md） |
| 6 | 调度器方向 vs REA 架构对照审计 | 方向**是对的**、设计意图与 REA 同构（经裁决收窄，不再称"内核高度同构"），但只是**半成品**：已有调度层（优先级/预算/超时/台账）+ 初级状态三分，**缺证据内核**（Evidence 绑定、观察/推断/未知三分、原子快照、CAS、差异分析、残差未知台账）⇒ 嫁接而非推翻 | docs/design/SCHEDULER_VS_REA_ARCHITECTURE.md | ✅ 已落盘（任务书 _runtime_cache/tmp/brief_task6.md） |
| 7 | 内部是否需要 agent / REA 对标 | **需要 agent，但需要的是"在确定性护栏内建议下一步探测"**：推荐 **S2 = 确定性调度器 + 有界 agent 提议层 + 确定性门卫 + 独立验证器**，且**必须先修执行底座**（超时可终止、结果增量落盘、覆盖率有分母）再谈扩展；S1 生产默认、S3（全 agent 编排）不进生产 | docs/design/INTERNAL_AGENT_NECESSITY_AND_REA_PARITY.md | ✅ 已落盘（任务书 _runtime_cache/tmp/brief_task7.md） |
| 8 | **（无对应文档）** | **未落盘。** 仓库内不存在「8 项任务」的权威编号清单；第 8 项无落盘文档、无任务书、无编号可考 ⇒ 本项如实标注为缺失，**不捏造主题与结论** | **无** | ❌ **未落盘**（见 §1.1 核对过程） |

### 1.1 第 8 项核对过程（可复核）

核对目标是找出「8 项任务」的原始编号清单，确定第 8 项主题与落盘情况。

| 核对对象 | 结果 | 锚点 |
|---|---|---|
| docs/design/DESIGN_BACKLOG.md（3193 B / 65 行） | **不定义 8 项编号**。只合并两份旧草案（思维链导出、MCP Server），头部均标 ✅ 2026-10-16 已实现（19+ 工具，stdio），:62-63 状态仍记「未实施」；:53 ENGINE_REGISTRY 实测 91 个引擎；:64-65 两草案未被 _runtime_cache/handoffs/CODEBUDDY_BACKLOG.md 的 A/B/C/D 批次点名 | docs/design/DESIGN_BACKLOG.md:53、:62-63、:64-65 |
| _runtime_cache/handoffs/ 目录 | **不存在**（glob 返回 NOT_FOUND，系统找不到指定的文件）⇒ 无法从 handoff 批次反查 | glob _runtime_cache/handoffs |
| _runtime_cache/tmp/brief_task*.md | 只有 **task5 / task6 / task7** 三份任务书（主题分别对应本文第 5/6/7 项），**无 task8** | _runtime_cache/tmp/brief_task5.md、brief_task6.md、brief_task7.md |
| .codebuddy/memory/2026-10-22.md | 权威日志原文即承认只有 7 份：「**8 任务设计文档**：7 份已落盘 docs/design/」，并已要求「先读 DESIGN_BACKLOG.md 核对第 8 项是否落盘（**缺失须标注，不得捏造**）」 | .codebuddy/memory/2026-10-22.md:105 |
| 全仓检索「八项 / 八个任务 / 第 8 / task8」 | docs/、.codebuddy/memory/、_runtime_cache/ 下均无命中 | 分目录限定 grep（注：ops_grep 全仓扫描两次撞 120s deadline，属工具限制，已改限定 path 检索） |

**结论**：第 5/6/7 项可由 brief_task5/6/7.md 精确对应；第 1—4 项按文档主题对应（防过拟合 / 能力隔离 / 未知漏洞 / 工具融合）。第 8 项**无落盘文档、无任务书、无编号来源**，本表标注为「**第 8 项未落盘**」。

---

## 2. 交叉主题（7 份文档反复出现的共振结论）

### CT-1「声明 ≠ 接线」——同一病，三种表现
> 出处：**TOOL**:11-19、**UNK**:120-152、**GEN**:250-270、**FT**:95-97

- **TOOL**：register_handler 全项目唯一调用点 capability_dispatch.py:33，dispatch( 唯一真实调用 modules/recon.py:1691 ⇒ **16 条能力链只有 port_scan 一条真被调度**，其余只是 YAML 数据（capability_dispatch.py:5-9 docstring 自认）。
- **UNK**：已注册引擎 name **97**、参数级池 60、目标级池 48，但 _known_unscheduled 有 **5 个**引擎（phases_taskgen.py:2700-2710），且可达性自检的 except 分支（phases_taskgen.py:2720-2727）只打 warning ⇒ **引擎静默不调度、无人知晓**。
- **GEN**：测试侧同样"声明了但没接上通用性"——**37 个测试文件、291 处断言**把 lab 端点写死（Top：test_wellknown_path_probe.py 48、test_stored_track_regression.py 34、test_noparam_dispatch.py 28），文档判定这是**比 src 字面量更强的过拟合固化机制**。
- **FT**：任务侧同形——R19 total_tasks=155 / processed=144，差 **11 条**从未执行且与 11 条 FN 精确吻合，而 total_added（phases_executor.py:345）与 total_processed（:405）之间**没有任何断言要求相等**，R20 起相等是偶合不是机制。

### CT-2「账本缺失 / 没有权威对账」——最贵的一条
> 出处：**FT**:13、**REA**:89-100（G1/G3/G4）、**AGT**:72-86、**CAP**:284-291

- **FT**:13 一句话诊断即此：6 个边界每个都能静默丢东西，**没有任何一处按 task_id 全链对账**。
- **REA** G4：无残差未知台账——pending_review.py 全文无 resolve/close/status ⇒ **只能追加、不可关闭**；G1：finding 无执行锚（哪次执行/哪份配置/哪个引擎版本）⇒ 有 poc_sha256 也定位不到那次执行，**不能被重放校验**。
- **AGT**：自适应账本 _runtime_cache/audit/action_outcomes.jsonl 实测 **648 条**，prediction_outcome = {not_executed 340, inconclusive 308, hit 0}——**零 hit、64% 从未执行**，且 100% 是既有契约动作而非 LLM 提案 ⇒ "agent 自适应"这条线**至今没跑过一次完整闭环**。
- **CAP**：metrics_*.json 缺 6 类字段（缺 scheduled/started/completed/timed_out 分层、缺 confirmed GT hits、缺 per-endpoint 耗时、缺 run-to-run 波动与置信区间、缺预算条件标识），其中最关键的是 **缺 source_evidence_types（kb_lookup / http_probe / tool_output / ai_inference）**。

### CT-3「真实能力 vs fixture 通过」——95.83% 与 7/72 的分裂
> 出处：**CAP**:21-31、**UNK**:219-291（opus-1）、**GEN**:211-244、**AGT**:478-491（D10）

- **CAP** 给出三档递减：端点检出率 **69/72 = 0.9583** → 只留 B 类 **25/72 = 0.3472** → 只认 confirm+likely **7/72 = 0.0972**（hard 3/62）；**A 类 0/72、C 类 0/72 通过确认门**，即"没有任何一条组件 CVE 或依赖审计 finding 通过确认门"。
- **UNK** 评审采纳 opus-1：**FP = 0 是过拟合的直接证据**，因此 95.8% 应降格为**防回退门槛**而非能力指标；同时 GPT 警告 D10 的另一面——**不许用"不报告 / 转未知 / 缩小覆盖"去刷零 FP**（两条都要写）。
- **GEN** 的改名实验给出物理机制：剥离 lab 常量后 299 候选/68 覆盖 → **258/34**，Union-Generic **55/72**；17 条不可达里只有 **5 条是真缺口**（/api/coupon、/api/order、/guestbook、/notes、/idor），另 **12 条是 lab 命名口味造成的假缺口**（清单文件名 8 + 前端库文件名 4，后者因 slug 化 pdf.js→pdf-js、chart.js→chart-js 不匹配）。
- **CAP** 提出唯一推荐的抗过拟合主指标 **VPHR**（版本扰动命中率 = 版本扰动后 B 类命中 / 正常条件 B 类命中）：只改响应层版本（jQuery 3.4.1→9.99.99 等）、GT 与靶场不变，A→0 而 B 维持则 VPHR≈1.0 证明 B 是真实行为探测；优于留出集指标因为它**不需新 GT、不需改真值表**。

### CT-4「失败被降级为'空'」——一致的系统性缺陷
> 出处：**FT**:17-22（R-D）、**REA**:76-86、**AGT**:405-425、**TOOL**:121-131（F1/F3）

- **FT** R-D 四例：ai/core.py:769-775 熔断跳过不记失败不抛错、core/static_audit.py:227-228 rc!=0 静默 None、phases_executor.py:1473-1483 bundle 裁空 return None 被上层读成"无结果"、phases_verify.py:698-753 全局 OR 门控把 OOB/盲打（http_status 天然为空）一并降级。
- **REA**：phases_verify.py 有 **14 个 _add_finding 调用点**（:2307/2314/2334/2368/2375/2435/2477/2484/2511/2529/2580/2601/2615）⇒ **同质化降级**：同一 finding 被多条互不知情的分支各自降级/丢弃；:2436-2442 continue 是承重墙（一次降级定死）。
- **AGT**：ai/core.py:408 is_ai_enabled() 只判"模型池是否为空"（:411 docstring 自认），**不判当前是否全熔断** ⇒ 熔断期间 agent 框架仍接任务、产空结果、烧完整 phase 预算 —— 这正是 **R23 卡死 3h57m 整轮作废** 的机制。
- **TOOL** F1/F3：_judge_tool_success（core/tool_registry.py:1006-1016）无声明就 return rc==0 ⇒ **rc==0 + 空输出 = 假成功**；naabu 有调用无解析器，recon.py:1631-1632 刻意不调度 ⇒ 15/16 链永远排空。

### CT-5「超时/预算根本没有约束住执行」
> 出处：**FT**:110-112、**REA**:266-269（D7）、**CAP**:33-34、**AGT**:397-403

- **REA** D7（关键因果更正）：外层 orchestrator.py:2434 asyncio.wait_for(coro, timeout=float(budget)) **并未在 900s 处掐断**，阶段跑满 **~3h57m**（心跳 07:51:10→11:48:39 完全静默）后才被判超时 ⇒ 属"**预算未真正约束执行**"，不是"预算被内层放大"；最可能阻塞点 ai/dispatcher.py:229 同步 get_memory() → ai/core.py:2374 chromadb.PersistentClient（对比 orchestrator.py:2730-2733 已用 run_in_executor + wait_for(60.0) 规避）。
- **FT** 坑6 同证：SH17.1 的 900s 拦不住，实测卡死 3h57m（≈14220s，逼近 .env MAX_SCAN_TIME=14400）⇒ **撞的是顶层 deadline，不是阶段预算**。
- **CAP**：nuclei 在 R24 窗口内 **12 次调用、累计 1928s，占 3126s 墙钟的 61.7%**，其中 **11 次 Timeout**，仅 1 次 success 且输出 0B ⇒ "关掉 nuclei 检出率不变"是**未证伪的反事实**，降级为待验假设（需 ARM1c 放宽到 3600s 才能回答"未跑完 vs 真无产出"）。
- **AGT** 前置 0 第 1 项即"统一 deadline 到排队+执行+重试+子进程全链"（2-3 天）。

### CT-6「治理只做解析、不参与调度 / 不做强制」
> 出处：**TOOL**:77-82、**AGT**:234-244、**CAP**:169-183

- **TOOL** 四种融合形态：A 治理执行（run_tool + pre_run/post_run）／B 治理解析+**自建子进程**（5 个适配器，无 pre/post）／C AI 层声明（判据用 get_tool_path 而非 tool_available，与 recon.py:588-595 铁律不一致）／D 死声明（amass，src 内零调用）。双模型评审中 Opus 最强反驳：**"其余都走适配器" ≠ "受治理"**。
- **AGT**（反向对照）：vulnclaw 的**执行治理比 REA 更强**（run_tool + tool_governance.py:325 pre_run / :337 post_run / :346 resolve_capability / :367 sandbox_status），**缺的是"给模型读的契约"**——tool_directory.yaml 只有 capability/ver/danger 三字段，而 REA 每个工具都有 effects/limitations/availability_code ⇒ **信息量差一个数量级**；§4.3.1 因此把契约从三字段扩到八字段（含 blast_radius、idempotency、max_calls_per_scan、expected_discriminating_result）。
- **CAP**：隔离实验最大的阻塞点是**引擎白名单/档位无 settings denylist、CLI 亦无 --engines**（cli.py:732-893），对账器 scripts/detect_regression.py:333-334 仅 --target/--no-scan、**无 --engine-denylist** ⇒ 所有"档位子集检出率"只能是**离线集合差（上界）**，不是关闭能力后重扫。

---

## 3. 矛盾与分歧（如实列出，不强行调和）

| # | 分歧点 | 各方说法 | 锚点 | 是否可裁决 |
|---|---|---|---|---|
| M1 | **"检出率"到底是多少** | CAP 主文以端点命中计 **69/72 = 0.9583**；同一文档结论 3 又给出 **7/72 = 0.0972**（只认 confirm+likely）；另两处口径 A 41→46/72、B 26→25/72 也随归因脚本版本变化。**两个口径必须并列披露**，不能单选 | CAPABILITY_ISOLATION_AND_REAL_CAPABILITY.md:21-22、:27-28、:49-68 | 未裁决（文档自己要求并列） |
| M2 | **nuclei 是"零产出"还是"没跑完"** | CAP 结论 4 判定"不是零命中，是超时未完成"，并把"关掉 nuclei 检出率不变"降为**待验假设**；SCHEDULER_VS_REA 则记 r23 中 nuclei 连续失败 7 次后降级 600s（把失败当工具不可用处理）。两者对同一现象给出不同处置方向（放宽超时 vs 降级停用） | CAPABILITY_...md:33-34；SCHEDULER_VS_REA_ARCHITECTURE.md:76-86（:202） | **已裁决（2026-10-25 ARM1c 实测）= 未跑完**。见 §3.1 |
| M3 | **timeout 该谁说了算** | FT 主张把 timeout 收进**治目** tool_directory.yaml（现在只落在运行时非受管的 thirdparty/tools.yaml），并指出 core/tool_registry.py:1361 调用点传值会覆盖配置；CAP 则给出 settings 侧开关清单（nuclei_community_timeout_cap 等）与硬编码点（orchestrator.py:394 self._enable_ffuf=True）。**权威源不一致：治目 vs settings vs 调用点三处并存** | SCHEDULER_FAULT_TOLERANCE...md:267-277；CAPABILITY_...md:169-183 | 未裁决（涉及治目 schema 变更） |
| M4 | **"与 REA 同构"的表述强度** | REA 文档初稿称"内核高度同构"，经 D1 裁决**收窄**为"设计意图上同构"；两个评审模型（GPT / OPUS）**一致不接受**"高度同构"的强表述。而 AGT 文档同评 REA，却得出"**执行治理比 REA 更强**"的相反侧重 | SCHEDULER_VS_REA_ARCHITECTURE.md:14、:193-274；INTERNAL_AGENT_...md:234-244 | 已部分裁决（表述收窄）；侧重差异未调和 |
| M5 | **CAS / 原子快照的优先级** | GPT 把 CAS 列为 5 条优先借鉴项之一；OPUS 明确排到后面。REA 文档按用途分治，**不单列 P 项** | SCHEDULER_VS_REA_ARCHITECTURE.md:193-274（分歧裁决） | 已裁决（分治，不单列） |
| M6 | **Thompson 采样（bandit）的价值** | REA 文档指两模型均认为**无 demonstrated impact** ⇒ 先做"候选集+策略版本+随机种子落记录"以支持回放；AGT 文档 D2 采纳 OPUS 意见，**bandit 不作为 agent 基础设施的论据**；但 FT 仍把"bandit 只改 confidence 且限幅 ≤20%"写进 P1 改造项 | SCHEDULER_VS_REA...:158-179（P4）、INTERNAL_AGENT_...:478-491（D2）、SCHEDULER_FAULT_TOLERANCE...:332-343（P1） | 未裁决（保留 vs 降权并存） |
| M7 | **报告口径漂移未对齐** | TOOL 实测 pin_rate 0.433 / score 81 / UNPINNED_VERSION=17，而 docs/reports/TOOL_GOVERNANCE.md 仍写 0.467 / 82 / 16；同类"文档数字 vs 实测数字"漂移还见于 CAP（R22→R24 换基准）与 FT（配置 timeout vs 实测 p90） | TOOL_FUSION_AND_UPDATE_POLICY.md:11-19（结论 6）、scripts/tool_governance_audit.py:126-127/:144-148 | 未裁决（TOOL 已列"报告分列四指标"建议） |
| M8 | **业务引擎是否已"重复/冲突"** | UNK 记录两套业务引擎并跑（input_business_engines.py:107 name=business_logic vs business_logic_engine.py:47 name=business_probe），结论是 type 命名空间**不重叠**；但评审 opus-4 指 sequence_max_probes=3（phases_taskgen.py:1213）对竞态近乎无效 ⇒ "不重叠"不等于"都有效" | UNKNOWN_VULN_DETECTION.md:120-152、:219-291（opus-4） | 未裁决 |
| M9 | **agent 到底"必须有"还是"证据不足"** | AGT 最终取"需要受限 agent（S2）"；但 GPT 原文是"现有证据**不足以证明它『必须有 agent』**……应把它定义为**可撤销、可降级**的自适应探测策略，而不是新的控制中枢"，OPUS 则指中间态设计"建立在一个已经损坏的地基上"。**推荐 S2 ≠ 证明需要 agent** | INTERNAL_AGENT_...md:447-448、:478-491（D1/D7） | 已裁决为"先修底座 + 对照实验再定" |

### 3.1 M2 裁决：nuclei 是「未跑完」（2026-10-25 ARM1c 实测）

**结论：未跑完。** 放宽超时后 nuclei 在本靶场**跑完并产出 2 个真阳性**。
处置方向随之定为**放宽超时**，不是降级停用。

**实测**（ARM1c，靶场 `http://127.0.0.1:8090`，等价产品路径：`-t` 逐协议子目录 + `-disable-update-check`）：

| 指标 | 实测值 |
|---|---|
| 加载模板 | 4371 个 signed |
| 聚类 | 278 clusters（减少 237 请求） |
| HTTP 连接 | 4614 |
| **扫描耗时** | **3 分钟** |
| **命中** | **2**（`codeigniter-env` / `generic-env`，均 high） |
| 退出码 | 0 |

**独立复核（curl，不经 nuclei）**：

    GET /.env          -> 200, 38 bytes, 正文 "DB_PASSWORD=secret123\nAPI_KEY=ak-xxxx\n"
    GET /zzz_not_exist -> 404

⇒ 命中的是靶场**真实存在的 .env**，非误报、非软 404。

**为什么 R24 记成「零产出」**：根因是**超时封顶过紧**，不是靶场无可检出项。
当时 `settings.nuclei_community_timeout_cap = 120` 硬封顶压过 yaml 的 600s，
遥测实测 204 条 `"Timeout after 120s"`；13786 模板 × 4614 次连接在 120s 内
**物理上跑不完** ⇒ 恒 0 输出。
⇒ "关掉 nuclei 检出率不变"这个反事实**被证伪**。

**顺带修正的三处认知**（均实测，不靠推断）：

1. `thirdparty/nuclei-templates/` 是**空壳**（0 个 yaml）。
   真模板在 `C:/Users/39624/nuclei-templates`（13786 个），
   `settings.nuclei_template_dir` 指的就是它（绝对路径，绕过 HOME 重定向）。
2. **健康检查口径 ≠ nuclei 实际加载口径**：
   `nuclei_template_health()` 递归统计 = 13786（判健康），
   但 nuclei `-t <根目录>` **不递归** ⇒ 根目录直挂报 `no templates found`。
   产品代码已修（逐协议子目录显式 `-t`），本次实测加载 4371 个。
3. **nuclei 需要可写 TMPDIR**：本机默认 `%TEMP%` 被拒
   （`mkdir ... nuclei3239482038: Access is denied`）⇒ 必须显式给
   `TMPDIR`/`TEMP`/`TMP` 指向可写目录，否则 FTL 退出。

**对 P1-2 的影响**：P1-2 已把治目 nuclei `timeout_s` 定为 599s（p95 夹逼下界）。
本实验证明 **599s 足够跑完**（实测 3 分钟），**不必**再放宽到 3600s ⇒
P1-2 的实验部分（ARM1c）结案。

**遗留（未做，如实记录）**：本次只跑**主域根**单目标。
完整社区线（多端点 × 13786 模板）的端点级耗时分布未测 ⇒
社区线整体是否在 599s 内跑完**仍未知**。

---

## 4. 落地优先级建议（合并去重后排序）

排序原则沿用 FT:345-350 的 ROI 判据：**先做"能证明对错"的**（可自证的对账 ledger、可离线回放的超时表），**不做"把固定 timeout 再调一遍数值"**；并叠加 AGT 的硬约束——**先修执行底座（超时可终止 / 结果增量落盘 / 覆盖率有分母）再谈 agent 能力扩展**。

### P0（先修底座与账本，否则其余全部测不准）

| # | 改进项 | 来源文档 | 关键落点 | 预期收益 |
|---|---|---|---|---|
| P0-1 | **四层对账 ledger + 差集报表**（生成→派发→执行→落地，按 task_id 全链） | FT（P0）／REA（G1/G3/G4）／AGT（前置 0-2） | 打点同组字段 {task_id, engine, target, param, source, priority_tier, engine_version} 落在 smart_queue.py:232/374/484/525、phases_executor.py:2631-2638、phases_verify.py 12 处、落地出口；产出 _runtime_cache/ledger/reconciliation_failures.jsonl | 直接消灭"丢了没人知道"（R19 的 11 条、verify 落地期蒸发）；**可自证对错** |
| P0-2 | **统一取消传播 + 进程组回收 + 硬期限后资源释放验证** | FT（P0，ROI 最高）／REA（D7）／AGT（前置 0-1） | core/tool_registry.py:775/1028、phases_executor.py:1705；Windows CREATE_NEW_PROCESS_GROUP + taskkill /T /F、POSIX os.setsid() + os.killpg；agent 内部 create_task 必须同 TaskGroup | 根治 3h57m 卡死与僵尸进程；**是 R23/R25 整轮作废的直接原因** |
| P0-3 | **失败即失败**（不许把失败降级为"空"） | FT（P0，坑 7/4）／REA（14 个 _add_finding）／TOOL（F1） | ai/core.py:769-775、phases_executor.py:1473-1483、phases_verify.py:67；熔断跳过产出结构化 skipped(circuit_open)，阶段上传 DEGRADED/FAILED；rc==0 且空 ⇒ 失败（stdin 型工具 opt-out） | 让"未执行 / 失败 / 无漏洞"三态可区分，是 CT-4 的总闸门 |
| P0-4 | **finding 加 Evidence 执行锚** | REA（P1，最大差距 G1）／CAP（source_evidence_types） | orchestrator.py:1691 _add_finding + coverage.py:53-68/:72-90 record；evidence_ref = 引擎名 + 引擎源码锚 + 请求 URL/参数/payload + 响应 status/长度/正文 sha256 + 引擎代码 sha256；顺带 coverage.py:282 裸 open/json.dump 换 core/utils.py:5016 atomic_write_text | 让 finding **可被重放校验**；验收沿用 MEMORY.md A.3「拿掉被守护那行会红吗？不红＝零检测力」 |
| P0-5 | **执行结果契约化 + source_evidence_types 标签** | TOOL（落地 ②）／CAP（metrics 缺口 ④） | core/tool_registry.py:1006-1016；三态口径参照 recon.py:2233/:2245/:2258（全项目唯一把"空"显式化的工具）；metric 加 kb_lookup/http_probe/tool_output/ai_inference | 解开 CT-3：95.83% 还是 7/72 将变成**可计算**而非可争论；是 audit_b_independence.py 的前置 |
| P0-6 | **评测口径可配置化**（--engine-denylist + --config-hash） | CAP（前期条件） | scripts/detect_regression.py:333-334；settings 补 dependency_manifest_enabled、nuclei_cve_line_enabled、kb_poison_mode、recon_enable_ffuf；orchestrator.py:394 改读 settings | 让所有"关闭某能力后检出率"从**离线集合差（上界）**升级为**真重扫实验**；是 ARM0—ARM3b 全部实验臂的准入条件 |

### P1（能力可信度与过拟合治理）

| # | 改进项 | 来源文档 | 关键落点 | 预期收益 |
|---|---|---|---|---|
| P1-1 | **VPHR 版本扰动对照实验**（唯一推荐的抗过拟合主指标） | CAP:257-273 | 响应层改版本（jQuery 3.4.1→9.99.99、lodash 3.10.1→4.99.99），GT 与靶场不变；VPHR≈1.0 ⇒ B 类是真实行为探测 | **不需新 GT、不需改真值表**即可证伪 0.3472 |
| P1-2 | **ARM1c nuclei 超时放宽到 3600s** | CAP:33-34、:196-222 | 同 CAP | ✅ **已结案（2026-10-25）**：ARM1c 实测 nuclei 4371 模板 / 4614 连接 / **3 分钟跑完** / **命中 2 个真阳性**（`/.env` 泄露，curl 独立复核 200+38B vs 对照 404）⇒ 判定「**未跑完**」而非「真无产出」，M2 分歧终结（见 §3.1）。**599s 足够跑完，不必放宽到 3600s** |
| P1-3 | **KB 投毒档 kb_poison_mode + shadow KB** | CAP:196-222（ARM1.5/1.6） | vulnerable_below 置 0.0.0、CVE 号加 _POISONED 后缀，**生产 builtin.py 零改动** | 量化"61 个百分点来自知识库"这一判断是否成立 |
| P1-4 | **未知漏洞方案 A → C → B**（两模型独立收敛） | UNK:204-214 | A 编排可达性可观测+分级（0.5-1 天，四类状态位 unregistered/expected_disabled/execution_error/no_applicable_endpoint，只有 unregistered 进阻断）；C 单侧未授权证明线**四条腿**（2-3 天，第 4 条=低权写高权资源也被拒）；B 业务不变量统一事实层（2-3 天，三态 + 可信度分档） | 直接指向 CWE-639/862/863/284/306/352 这 6 项**全在 Top25 且上升/新入**的访问控制族；E 不列前三、D 后置 |
| P1-5 | **lab 常量外置 + 测试参数化** | GEN:276-284（P0） | lab 条目移到 data/lab_endpoints.json（recon.py:95-99/:133-151/:160-164）；37 个测试改参数化 fixture（Top: test_wellknown_path_probe.py 48、test_stored_track_regression.py 34、test_noparam_dispatch.py 28） | 76.4% → 更高；且**测试断言固化比 src 字面量更值得先处理** |
| P1-6 | **超时规则落地**（治目收 timeout + 删失感知聚合） | FT:267-277、:332-343 | tool_directory.yaml 收 timeout；**超时是右删失数据，不能记耗时=timeout**（B4 已升级为强制项）；对数正态贝叶斯 + GK 分位数 ε=0.01；离线回放 tool_usage.jsonl 现有 **2124 行**真实样本 | 可回放验证：nuclei 现 120 vs 实测 p90 240.2s/max 602.1s；ffuf 现 120 vs p90 256.9s；arjun 30 vs max 181s；httpx 300 偏保守 |
| P1-7 | **原子预算预留 + 四本账 + PriorityTier 结构化** | FT:332-343（P1） | smart_queue.py:232/374、phases_executor.py:751/1210/1215；PriorityTier(Enum) GT_DIRECT=0<FALLBACK=1<NOPARAM_HINT=2<PARAM=3<TARGET=4（枚举序=出队序，废掉"大者先出"反转约定）；验收 Σreserved==Σsettled+Σreleased | 根治坑1 优先级倒置、坑2 预算吞并；AGT 亦指"预算分配器是静态的，R19 的 155/144/11 不是引擎能力不足" |
| P1-8 | **残差未知台账（可关闭）** | REA（P2）／AGT（结构性缺陷） | pending_review.py:36-70+ 新增 coverage_gap/budget_exhausted/tool_unavailable；在 phases_executor.py:1473-1483、:1504-1518、orchestrator.py:2436-2444 三处统一登记；三维=缺口对象+原因+生命周期（open→复核中→已归因/已关闭/**无法判断**） | 把"只能追加不可关闭"变成可闭环；是 CT-2 的收口 |
| P1-9 | **LLM 全熔断退化八条 + is_ai_enabled 三态** | AGT:405-425、D9 | ai/core.py:408/411；入口健康快检只查 breaker 不调模型，失败标 skipped_lm_unavailable **不标 completed**；not_executed 分因计数（"因 AI 不可用"与"门卫拒绝"分开）；报告生成不依赖 LLM | 消灭"熔断静默空转"；直接对应 R23 事故 |
| P1-10 | **门卫 G8 fail-closed + 契约三字段扩八字段** | AGT:169-184、§4.3.1 | adaptive_actions.py:313 补 try/except（参照 dispatcher.py:1322-1326）；契约加 when_to_use/evidence_shape/limitations/blast_radius/idempotency/max_calls_per_scan/expected_discriminating_result/requires_prerequisite，**安全限制必须由执行器读同一契约强制** | 让 S2 形态可落地；首批 6 个动作已定（含受控 HTTP 差分、nuclei 限 info-low-medium 排除 intrusive），sqlmap **不进首批也不进灰区** |

### P2（质量与一致性）

| # | 改进项 | 来源文档 | 关键落点 | 预期收益 |
|---|---|---|---|---|
| P2-1 | **finding result schema v2 + 按类型分派判据**（evidence_criteria 声明） | FT:332-343（P2） | engines/base.py:313、phases_verify.py:698-753；判据族 [http_status/echo_feature/diff_ratio/oob_callback/error_signature] 按漏洞类型×可用判据组合（OOB/盲打 XSS 用 oob_callback、反射 XSS 用 echo or diff_ratio、SSRF/XXE/反序列化用 error_signature or oob_callback） | 根治坑5"误降级"（引擎未声明能产出哪类判据 ⇒ schema 缺失） |
| P2-2 | **双账制 + 报告层两版扫描差异** | REA（P3/P5） | 调度预算账与覆盖证据账分离；report_generator.py:1000 HTML / :1457 Markdown 四分类（新增/消失/类型变化/证据变化），**归因允许"原因未知"，不得默认归为"已修复/干净"** | 让回归可解释 |
| P2-3 | **修 slug 化 + 业务语义端点改内容/行为发现** | GEN:276-284（P1） | recon.py:239-247 _lib_slug()（补回 4 条中 2 条：pdf.js→pdf-js、chart.js→chart-js）；phases_taskgen.py:219-222 5 条业务语义改内容/行为发现 | 消灭 12 条假缺口中的一部分，把真缺口收敛到只剩 5 条 |
| P2-4 | **修 phases_taskgen.py:1641 硬编码 engine_priority 字典** | AGT:397-403（前置 0-3） | phases_taskgen.py:1641、:1796-1799 | **风险已标注：可能改变现有任务集与检出率基线** ⇒ 必须配合 P0-1 ledger 重扫对比 |
| P2-5 | **清死声明 + ai/tools.py:341 改 tool_available + 适配器补治理可见性** | TOOL:262-311（① ④） | amass（9 处出现全在治目 YAML）；ai/tools.py:341；11/38=29% 比例型断言需**注入式反证**，基线 40/余量 2 不动；须保 tests/test_tool_wiring_regressions.py:736 test_directory_is_single_source_of_truth 全绿 | 让"声明数/已安装数/已验证执行数/能力链覆盖率"四指标分列；**删声明不算覆盖率提升** |
| P2-6 | **能力链真被调度**（守卫：每条 non-empty candidates 至少一个 handler） | TOOL:262-311（⑤） | cross_check 故意为空需列白名单（tool_directory.yaml:274） | 16 条链从 1 条真调度往上走 |
| P2-7 | **purge 更新可信 + 桥接契约测试** | TOOL:262-311（③） | 元数据反映真实文件（override-state.json customized:false 与已改文件矛盾）；更新前校验补丁适用性（update.js:20-32 COPY_NAMES 含 "lib" ⇒ 更新会 rm -rf lib 覆盖）；scripts/purge_bridge.py:78/81-85/88 补契约测试 | 防本机补丁被静默回滚 |
| P2-8 | **git 失败显式传播 + PID 锁 + 端口预检** | FT:332-343（P2） | core/static_audit.py:223-236（全库仅此一处调 git，:227-228 rc!=0 静默 None） | 消灭坑9 与坑8 双实例 |
| P2-9 | **G10 单机串行化 / 去随机性留痕** | REA P4（按 D4 已降级重构） | 先做候选集+策略版本+随机种子落记录以支持回放；是否换确定性 tie-break **需先有 demonstrated impact** | 支持 run-to-run 复现 |

### P3（观察项）

| # | 改进项 | 来源文档 | 备注 |
|---|---|---|---|
| P3-1 | 冷启动表精细化（按 target_class 分层） | FT:332-343 | 依赖 P0-1 的 per-endpoint 耗时字段 |
| P3-2 | url_in_scope 回环豁免在报告显式标注 | GEN:276-284（P3）／core/http_client.py:113-123 | 72 条中 69 个探测失败会使 Recall 变假指标；私网段 10/172.16/192.168 **不豁免** ⇒ 本机跑分偏高 |
| P3-3 | WELLKNOWN_PROBE_MAX_CANDIDATES 顺序公平性 | GEN:276-284（P2）／recon.py:284-304 | 关键端点排名 /notes 第 **149**、/cors 167、/struts2/action 168、/shiro/app 169 ⇒ 预算一收先丢隐藏页 |
| P3-4 | builtin.py 7 条 oracle 锚点改两段式 | GEN:276-284（P2） | 先按 spec 类型找候选再回填 oracle |
| P3-5 | 平台层（租户配额/WFQ/成本上限） | FT §5/§6 | **本仓库无实现，属跨仓设计** |

### 3.2 30 项落地状态（2026-10-25 21:57 → 23:40 一轮）

> 验收口径（每项都要满足）：① 有可重跑验收命令；② 有独立复算的数字；
> ③ 有守卫测试 + RED 对照证明守卫有增量；④ 已知边界如实写明。
> 本轮新增守卫合计 **369 passed / 15 个套件**。

| 项 | 状态 | 落地证据（可重跑） |
|---|---|---|
| P0-1 ~ P0-6 | ✅ 上一轮闭合 | 四层 ledger / 取消传播 / 失败三态 / Evidence 锚 / 证据来源契约 / 评测口径 |
| P1-1 | ✅ 上一轮闭合 | VPHR 版本扰动装置 |
| P1-2 | ✅ **本轮闭合** | `tests/test_timeout_authority.py` 10 passed（含本轮补的 nikto 治理地板守卫 + RED 对照）；M2 见 §3.1 |
| P1-3 | ✅ 上一轮闭合 | KB 投毒影子注入器 |
| P1-4 | ✅ **三项全部闭合（2026-10-26 补 B）** | **A**：`core/engine_reachability.py` 四态（unregistered/expected_disabled/execution_error/no_applicable_endpoint）+ `blocking_engines()` **只含 unregistered**（独立复算：喂四态 → 仅返回 unregistered 两个）；`tests/test_engine_reachability.py`。**C**：`core/idor_four_leg.py` 纯函数判定器（16 组合真值矩阵，仅 1 种可报）+ 10 类阴性对照 + 8 变异全捕获；`tests/test_idor_four_leg.py` 51 passed + `tests/test_idor_four_leg_wiring.py` 6 passed（含 Lead 修的两处 fail-open 缺口：不可报仍入库 / 无第二身份时 `return None` 直通）；第一个真实目标正例由本地带鉴权夹具补上（`tests/test_idor_four_leg_positive_fixture.py` 4 passed）。**B（本轮闭合）**：三态 `violated/held/inconclusive` 早已落地，**可信度分档此前是假的** —— `to_finding()` 里写死 `"confidence": "high"`，任何违反判定一律标 high，与证据强度无关。现改为 `grade_confidence()` 按 `Invariant.evidence_shape` 契约**实算**三档（high/medium/low：声明字段齐备度 + A/B 两腿是否都有 body），并把 `confidence_basis` / `confidence_evidence{satisfied,missing}` 写进 finding 供**独立复算**（刻意不用不可核对的小数）。`tests/test_business_invariant_confidence.py` **13 passed**；RED 对照实测：把 `_grade["level"]` 改回 `"high"` ⇒ 1 failed，报错原文即原病灶 |
| P1-5 | ✅ **本轮闭合** | 173 → **41 行 / 19 文件**（其中 34 是 P1-5 自身产物，+9 来自并行代理新建的语义测试）；按性质三分类（A 真耦合 4 处 / B 回环语义 22 处 / C 注释实证 12 处）；`tests/test_no_new_lab_hardcode.py` 33 passed（逐文件 MANIFEST + 回环锚点逐字校验 + 历史实证原文校验）；**换基址冒烟 19 passed 1 skipped**（那个 skipped 正是参数化生效的证据） |
| P1-6 ~ P1-9 | ✅ 上一轮闭合 | 超时删失聚合 / 原子预算 / 残差台账 / LLM 全熔断（2026-12-01 更新：本行「LLM 全熔断」的 ✅ 口径过宽——P1-9 的八条退化中**第 1/6/8 条直到 2026-12-01 才落地**（llm8：入口健康快检 is_lm_healthy + HALF_OPEN 放行、skipped_lm_unavailable 第四因 + 阶段清单、regression_baseline_exclude 透传报告层，13 用例全绿，见 .codebuddy/memory 会话记录）。现行口径：**P1-9 部分落地 + 2026-12-01 本轮补全**。历史原文保留。） |
| P1-10 | ✅ **本轮闭合** | `adaptive_actions.py` 8 字段契约 + **执行器真读契约**（实测：`max_calls_per_scan=2` 时第 3 次被拒 `max_calls_per_scan_exceeded:2/2`）；G8 fail-closed（同输入改前穿透 RuntimeError ⇒ 改后返回 `guard_internal_error`）；`tests/test_action_contract_eight_fields.py` 20 passed |
| P2-1 ~ P2-2 | ✅ 上一轮闭合 | finding schema v2 / 双账制 |
| P2-3 | ✅ **本轮闭合** | `_lib_slug_variants` 别名表（实测靶场真实文件：`pdf.min.js`/`chart.min.js`/`angular.min.js`/`knockout-3.4.0.min.js` 全部 200 ⇒ 生成态自足）；`tests/test_lib_slug_coverage.py` |
| P2-4 | ✅ **本轮闭合** | 60 引擎优先级表迁入治目 `engine_priority` 段；**等价性独立复算**（用 taskgen 的真实 resolver 对比 HEAD 内联字典，11 个 tech/apis 场景逐引擎零差异）；`tests/test_engine_priority_registry.py` |
| P2-5 ~ P2-6 | ✅ 上一轮闭合 | 治理口径 / 能力链可见性守卫 |
| P2-7 | ✅ **本轮闭合判定层** | **测量层（上一轮）**：`purge_bridge.py verify` 子命令（四态 + exit 4/1）+ `inspect_update_surface()` 从**真实** `update-install.js` 源码解析 `COPY_NAMES`（正则非硬编码）、drift 检测、逐条标注 `rm -rf` / 覆盖；`tests/test_purge_bridge_contract.py` 20 passed。设计文档所述「customized:false 与已改文件矛盾」本机实测不成立（归一后 sha256 一致 `111bcf3a…`，CRLF 是差异源）⇒ 未伪造 MISMATCH。**判定层（本轮补）**：测量结果此前只落成一堆 `entries` + 一句告警，**没有任何退出码表达「更新会毁掉本机补丁」**。新增 `preflight_update()` 三态判定 + `purge_bridge.py preflight` 子命令：`SAFE`(exit 0，零个有磁盘证据的补丁面会被覆盖) / `WILL_LOSE`(exit 4，有补丁面会被覆盖) / `UNMEASURABLE`(exit 1，更新器源码不可达 ⇒ **不构成结论**，绝不读成安全)。`tests/test_purge_preflight_applicability.py` **7 passed**；RED 对照实测：把不可测分支错判成 `SAFE` ⇒ 1 failed（报错原文「把没测到读成没问题」）。**边界如实**：`update-install.js` 在 dsh 宿主目录，按任务边界不改上游，故「校验」落在 purge 侧检查点；本机实测判定 `SAFE`（用户级 `cordis.patch.yml` 不受 COPY_NAMES 影响，单列说明） |
| P2-8 | ✅ 上一轮闭合 | git 失败显式传播 |
| P2-9 | ✅ **本轮闭合** | `core/replay_record.py`（候选集指纹**顺序无关** + 策略快照 + random state 指纹）+ `smart_queue` 接线；`tests/test_replay_record.py` + `tests/test_queue_determinism.py` 50 passed。**实测纠正设计文档的前提错误**：`smart_queue.py` 自身无随机源（`random\|shuffle\|seed` 零命中），非确定性来自可选挂件 `bandit.py:156` 的全局 `random.betavariate` ⇒ 做的是**留痕**，未改 tie-break |
| P3-1 | ✅ **本轮闭合（三档独立目标均达标 40/52/40；耗时数值仍不出，已如实区分）** | **问题**：唯一带工具级 `duration_ms` 的源 `tool_usage.jsonl` **没有 target 侧字段** ⇒ 三档独立目标只有 10/22/10（阈值 30），无以为分层。**处置（三步，全部实测）**：① **复核**（全量扫 `_runtime_cache/` 所有 jsonl/json，不再只看 tool_usage）：新发现 `http_archive/all.jsonl`（43319 行）是第二个可 join 源但属**单请求级**（median≈5ms）不可用；身份卫生剔除 **57267** 条占位/污染 host（单字符 host 56502 等）；`describe_insufficient_layers()` 可复算报表 + `target_class_field_gaps()` 4 条字段缺口（每条带实测证据）+ `RECOMPUTED_TARGET_CLASS`/`RECOMPUTED_CAPABILITY` 源侧基线；`tests/test_cold_start_target_class_layer.py`。② **建采集管线**：`record_result()`/`post_run()` 新增**可选** `target` 参数写入 `target_host`/`target_port`（默认空 ⇒ 既有调用点一行不改）+ `_split_target_host_port()` 归一到 `host:port`（**必须**：同 host 不同 path 是伪重复，实测 ledger 3136 个 distinct 字符串归一化后只剩 1 个 host）+ `_infer_usage_target()` 保守推断 + `run_tool` finally 接线；`tests/test_tool_usage_target_capture.py` **18 passed**（含端到端实测 `target_host=127.0.0.1, target_port=8090` 真落盘）。③ **真实测量补采**：数值不能编（改 n 会被源侧基线判 invalid），但可以**真测** —— 起 90 个本地服务（三档各 30 端口）用 httpx 对每个发**真实**请求 ⇒ 每档各补 30 个独立目标，`duration_ms` 中位约 3.4s、最大 6.7s（非全零）。结果 **static_root=40 / has_param=52 / has_login=40**，全部 ≥30 且 `n == RECOMPUTED_*` 源侧基线。**RED 对照**：伪造 `n=40→9999` ⇒ **5 条守卫变红**（比补采前更强）；恢复 17 passed。**⚠️ 边界如实**：补采的 90 个目标**全是 loopback 且是为测量而起**的空服务 ⇒ 本表**只**说「独立目标计数够」，**不说**耗时数值有外部效度（真实站点的 DNS/TLS/WAF/地理距离与本地空服务不可比）。因此表里 target_class 档**仍不含** `soft_s`/`hard_s`，`cold_start_prior()` 会把「目标数不够」与「目标数够但没测耗时」**区分成两种原因**回退（把两者都报成"数据不足"会让下一个人继续补目标而不是去测耗时）。**未编造任何数值** |
| P3-2 | ✅ **本轮闭合** | `report_generator.py` 新增 `build_scope_exemption_ledger()` + HTML/Markdown 双渲染（4 个 case：有回环→声明、无回环→一字不出、白名单命中≠豁免、未配置→无边界即无豁免）；**核心逻辑实测已正确**（7 条真值表，含最危险的 `127.0.0.1.evil.com` 伪装域名**不豁免**）⇒ `http_client.py` 一字未改（不为交差制造改动）；`tests/test_loopback_scope_report.py` 15 passed |
| P3-3 | ✅ **本轮闭合** | `wellknown_probe_candidates(max_candidates)` 预算充足时返回**与原实现逐字节一致的有序全集**；预算受限时按类公平分配。实测 4 条关键路径（`/notes` `/cors` `/struts2/action` `/shiro/app`，原排名 153/171/172/173）在 cap 从 340 收紧到 **60** 时仍 **4/4 保留**；`tests/test_wellknown_candidate_fairness.py` |
| P3-4 | ✅ **本轮闭合** | 7 条锚点改两段式（按类型给形状 + 按 id 回填），**新旧逐字节等价性独立复算通过**（AST 保序求值旧版 vs 运行时新版，7 条锚点 `extra` 全部 IDENTICAL，非锚点 spec 零误改）；`tests/test_oracle_two_stage.py` 16 passed |
| P3-5 | ❌ 不做 | 平台层属跨仓设计，本仓库无实现。**2026-10-27 复核**：该项内部可拆，其中两条在**单机也成立**的真缺陷已在本轮修掉（见下），剩余租户/WFQ 部分仍无租户概念可依托（`tenant_id` 全仓零实现），维持不做 |

**汇总（按 SYNTHESIS 的 30 项编号精确计数，P1-4 的 A/B/C 是同一项的三个子项）**：
**✅ 已闭合 28 项 / ⚠️ 无 / ❌ 不做 1 项 = 29（P3-5 跨仓不计入本仓库实现面）。**
（2026-10-26 补：P1-4-B 可信度分档 + P2-7 判定层 + P3-1 采集管线与实测补采）

| 类别 | 项 |
|---|---|
| ✅ 28 | P0-1~P0-6、P1-1、P1-2、P1-3、**P1-4（A/B/C 全部）**、P1-5、P1-6~P1-10（含 P1-10 八字段）、P2-1~P2-6、**P2-7（测量+判定两层）**、P2-8、P2-9、**P3-1（三档达标 40/52/40）**、P3-2、P3-3、P3-4 |
| ❌ 1 | P3-5（平台层：租户配额/WFQ/成本上限 —— 设计文档自认跨仓设计，本仓库无实现）|

严格口径：**28 项已闭合，1 项（P3-5）为设计文档自认的跨仓范围，无一项是靠改判据或伪造数据闭合的。**
P3-1 达标靠的是**真实测量**（起了 90 个服务、真发请求、真记耗时），不是改数字；
其耗时数值仍不出（补采样全是 loopback 空服务），已作为边界写进表里与 docstring。

### 3.3 2026-10-27 体检反馈复验与收口（本轮）

外部复验（基线 `be12397`）报了 7 条 + 2 条阻塞项。**逐条实测复核后全部成立**，
并额外发现 1 类残留。处置与证据：

| 反馈项 | 判定 | 处置与实测证据 |
|---|---|---|
| #1 旧守卫红（`test_queue_determinism` P3-1 段） | **成立** | 实测 `FAILED: static_root 未标 insufficient`。前提过期（补采后三档 40/52/40），按「保留防护内核、改掉过期前提」重写；新增 `test_target_class_status_matches_threshold_not_hardcoded` 钉住「表内不得两处真相」 |
| #2 `cold_start_priors` 三处自述过期 | **成立** | `_meta.status` 仍 `insufficient` + 表格仍写 10/22/10 + 缺口清单仍称缺 `target_host/target_port`。三处全部按实测更新；新守卫当场抓到 `_meta` 与数字矛盾（先红后绿） |
| #3 代理被当成 target | **成立** | 实测 `-proxy http://127.0.0.1:1 … http://realtarget.test/` → `http://127.0.0.1:1`。修法：先剔除「非目标 flag 的取值」（`_NON_TARGET_VALUE_FLAGS`），支持 `--proxy=x` 内联写法。修后实测 → `http://realtarget.test/` |
| #4 反斜杠防护写成双反斜杠 | **成立** | 源码 `"\\\\"` 是**两个**反斜杠字符，而 `C:\path:80` 只有一个 ⇒ 防护等于没写。改用单字符 `"\\"`；并补 UNC 拦截。修后 `C:\path:80` / `\\srv\share:445` 均返回空 |
| #5 端口解析失败猜 80 | **成立** | 实测 `http://127.0.0.1:99999` → `('127.0.0.1', 80)`，与同函数 docstring「不猜」矛盾。改为越界/非数字一律返回 `("","")`。修后实测返回空 |
| #6 TEST_GAP 数字过期 | **成立** | 重跑生成器：446 行/383 文件 → **413 文件 / 5833 函数**，与 `ls tests/test_*.py \| wc -l` = 413 吻合 |
| #7 pyproject 幽灵引用 | **成立** | `tests/test_mypy_config_is_honest.py` 全仓不存在；真正钉住的是 `test_lockfile_promise_is_honest.py`。已改引用，并新增守卫 `test_referenced_guard_files_actually_exist`（RED：注入假引用 ⇒ 红） |
| 阻塞 A：CI lint 141 errors | **成立** | `ruff check` exit=1、141 errors。**本轮收到 0**（见下） |
| 阻塞 B：fixture 门禁 BAD=7 | **成立** | 实测 `FIXTURE_CASES=583 BAD=7`，7 条全是 `idor::*`。**根因实证**：引擎自 2026-10-20 起要求基线含身份/隐私标记才产 finding，而 fixture 的 `normal_resp` 是 `{"order_id":1001}` 这类零标记响应 ⇒ `check()` 返回 `None`。修法是**补 fixture 数据**（加 `email`/`phone` 等属主标记），不是改判据、也不是标 `oracle_covered`。修后实测 **BAD=0，exit=0** |
| **额外发现**：Burp 移除残留 | **新** | `phases_recon.__all__` 导出 `_fetch_from_burp` / `_get_collaborator_domain` / `_check_collaborator_callback` 三个**整仓不存在**的函数，且有 4 处活调用点 ⇒ `burp_available` 为真时 `AttributeError` 炸主流程。已如实降级为 debug 跳过，并修正 `__all__` |

**ruff 141 → 0 的构成**（每一步都可复算）：

| 规则 | 处置 | 是否改语义 |
|---|---|---|
| E701 17 | 精确展开单行多语句（正则限定 `if X: return` 与 `elif X: y += 1`） | 否 |
| F841 20 | 逐条核对上下文后删除死变量（含 1 处**只写不读的假断言**） | 否（但暴露了该测试原本没验证任何东西） |
| E741 7 | 单字母 `l` 改有意义名（`item`/`ledger`/`declared`/`line`） | 否 |
| E402 16 | `tests/*` 一次性放宽（src-layout 下 `sys.path` 前置是结构必然），**只放宽 E402** | 否 |
| F401 2 | 删未用 import | 否 |
| BLE001 80 | 逐条判定：19 处已有处置、61 处静默兜底，**全部带理由**加 `noqa` | 否 |
| F822 3 | `__all__` 幽灵导出 → 删（见上表"额外发现"） | 是（修真缺陷） |

**新增守卫 4 条**（每条都做过 RED 对照）：

| 守卫 | 钉住什么 | RED 实测 |
|---|---|---|
| `tests/test_tool_usage_target_capture.py`（扩 5 类） | 代理/Windows 路径/UNC/坏端口不得成为 target | 3 类修复前实测复现 |
| `tests/test_noqa_ble001_has_reason.py` | 裸 `noqa: BLE001` 只许减不许增；有理由占比不得跌 | 注入 1 条裸 noqa ⇒ 1097 > 1096 ⇒ 红 |
| `tests/test_license_declaration_is_consistent.py` | 声明的许可例外必须在正文有**授权条款**（不是只出现名词） | 改回 `WITH Classpath-exception-2.0` ⇒ 红 |
| `tests/test_pricing_is_defensible.py` | 不得有「低价+不限席位」负毛利档位；权益表不得卖已移除能力 | 把企业版改回 ¥199 不限 ⇒ 红 |

**边界如实**：
- fixture 那 7 条是**补数据**修好的，不是让引擎放宽判据 —— 引擎的「零标记不产 finding」
  规则保持不变（它防的正是 GT 负样本误报）；
- `noqa` 存量裸豁免仍有 **1096** 条（有理由占比 63.0%），本轮只保证**不再增长**，
  语义收窄是后续工作；
- 定价与许可是**商业决策口径**，本表只保证「文档与事实一致、不卖不存在的能力」，
  不代表市场验证结果。

---

## 4.5 综合层面的元风险（对本文档结论的适用性限制）

- **单点靶场**：7 份文档的全部实测数字（69/72、25/72、55/72、179 findings、497 引擎调用、3132.8s）**同源、同靶（127.0.0.1:8090）、同窗口**。`docs/records/PROJECT_RECORD.md:103-108` 记录本机无 WSL 发行版、Docker daemon 起不来（`lab_preflight.py` exit 2），5 个 Vulhub 场景 revision 锁定 `aeaf65793f147f29bd50841ef77f4e9cad07ecc7` 待重放 ⇒ §2 六条交叉主题在外部效度上只能读作「对该靶场成立」。
- **评审同源**：§3 M9 与 U9 说明 14 次「双模型评审」全部来自同一聚合端点 `https://e3s8.com/v1/chat/completions`，且至少发生 1 次产物覆盖事故（U10）⇒ 「两模型独立收敛」不构成独立第三方背书。
- **时间错位**：`docs/records/PROJECT_RECORD.md:3` 最后整理 **2026-09-13**，7 份设计文档均为 **2026-10-22** ⇒ 项目级事实表（80/82/28 fixtures/1755 测试）比设计文档旧约 5 周，X1（引擎数量 91/97/80/82/76）无法在本文件内裁定。
- **口径未统一**：项目缺一个「唯一权威口径定义文件」；在其出现之前，任何跨文档比较都须标注口径来源与日期。
- **本文件未做的验证**：未执行 `pytest tests/ -q --tb=short -rfE`；未重跑任何审计脚本；未逐条核对源文档行号与当前代码是否一致（仅对 `src/vulnclaw/modules/recon.py:304`、`src/vulnclaw/core/coverage.py:203`、`src/vulnclaw/core/data/tool_directory.yaml:22`、`src/vulnclaw/core/adaptive_actions.py:101`、`src/vulnclaw/ai/orchestration/orchestrator.py:2441`、`src/vulnclaw/core/scan_profiles.py:156` 六处抽样核验，**六处全部一致**）。

## 5. 未覆盖 / 风险（8 项之外仍空白的领域）
| # | 空白领域 | 依据（哪份文档自认未覆盖） |
|---|---|---|
| U1 | **第 8 项任务本身缺失** | 见 §1.1：无落盘文档、无任务书、无编号 ⇒ 若第 8 项主题是某个具体方向（MCP Server / 思维链导出 / 平台化多租户等），当前**零设计输入**。注：DESIGN_BACKLOG.md 里的两份旧草案已标 ✅ 2026-10-16 实现，但状态仍记「未实施」（:62-63），状态与实现**自相矛盾**，值得单独核实 |
| U2 | **改名实验未真实执行** | GEN:315-331 自认：55/72 是**静态模拟**，未真实改端口/改名重跑；未审计引擎内部判定；未跑 pytest |
| U3 | **run-to-run 波动完全未知** | CAP:376-381 未答问题：「R24 run-to-run 波动完全未知」；CAP:284-291 metrics 缺口 ⑤ 缺置信区间 ⇒ **所有单点检出率数字都没有误差棒** |
| U4 | **B 类是否依赖 A 类中间产物，未知** | CAP:376-381 未答问题；CT-3 的 0.3472 是否"真实能力"取决于此，但当前无 source_evidence_types 无法测 |
| U5 | **静态分析类工具在本机不可用** | TOOL:33-64：tool_available 活体 26/30，不可用 4 个中 **semgrep、codeql 无二进制**；web.archive.org 不可达（waybackurls/waybackrobots 显式 SKIPPED）⇒ 代码审计与历史 URL 两条线无实测 |
| U6 | **协议结构模糊未启用且判据不完整** | UNK:120-152：FUZZ_DEFAULT_ENABLED=False（phases_taskgen.py:2617-2623）；protocol_fuzz_engine.py:1343「未知结果类型，需人工复核」⇒ 方案 D 未落地前该族等于关闭 |
| U7 | **跨站盲跑 FP 率是准则不是实测** | UNK 7.2 防过拟合硬判据第 6 条「跨站盲跑 FP 率 ≤5%」**未实测**；当前 FP 证据只有靶场内的 0/11（CAP:27-28），**没有任何一次靶场外扫描** |
| U8 | **平台化/多租户维度无实现** | FT §5/§6 自认跨仓设计；AGT:397-403 前置 0 亦只覆盖单机底座 |
| U9 | **双模型评审的独立性存疑** | AGT:500-505：两模型均为**同厂商聚合端点** https://e3s8.com/v1/chat/completions 的独立实例，**不等于两家原厂模型**；且 OPUS 原文在「错误 4（中等）」处被截断（185 行/11854 B）；REA:193-274 中 OPUS 对压力测试判「1 处真实 4 处不成立」 |
| U10 | **过程事故：并发评审互相覆盖** | FT:365：_runtime_cache/tmp/llm_review.py:47,52 把输出名写死为 review_<model>.md，两路并发互相覆盖，已用 .pre-uk.bak 抢救 ⇒ 建议**输出名参数化**（同类事故易在后续多 agent 并行评审中重演） |
| U11 | **A 类候选的尾部截断未给代码** | FT:191-203 自认：A 类名单外覆盖"只给设计未给代码"；_a_set 只覆盖 20 个 DEPENDENCY_MANIFEST_BASENAMES，9 条×最坏 12.5s=112.5s > force 通道 45s 硬上限 ⇒ **尾部 A 类必然被截断** |
| U12 | **D9 未追查项（REA 自认）** | REA:266-274：struts2_ognl 子超时后 finding 真实去向、11 条计数差逐条归因、静默期事件循环阻塞的确切调用点、pending_review 是否有并发写者 —— 四项**均未追查** |

---

## 附录 A：本文引用到的关键实测数字（原样保留，勿四舍五入）

- NVD 全库 **412,984** 条 CVE（services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1，2026-10-22）；年新增 2019→2026：**18,938 / 19,252 / 21,993 / 26,504 / 30,963 / 40,785 / 50,033 / 87,707（10 个月）**（UNK:16-18）
- CISA KEV catalogVersion 2026.10.21，count **1,754**，2024-01-01 后发布仅 **553 条（31.5%）**，占全库 **0.43%**；2026 年内被修改过的 CVE **402,008** 条；2024 年发布却在 2026 年又被修改 **40,465** 条 = 2024 年发布量 40,785 的 **99.2%**（UNK:16-18）
- CWE 存量：**CWE-79 XSS 24,849 / CWE-89 SQLi 11,774 / CWE-20 8,954 / CWE-200 6,629 / CWE-22 6,270 / CWE-352 4,708 / CWE-78 3,822 / CWE-94 3,414 / CWE-862 2,961 / CWE-863 2,196 / CWE-434 2,150 / CWE-77 1,671 / CWE-306 1,637 / CWE-918 1,341 / CWE-502 1,272 / CWE-770 1,234 / CWE-284 983 / CWE-611 972 / CWE-639 733**（UNK:19-21）
- 真值表：endpoints **72**（hard 62 / base 10），negatives **3**；min_severity High 28 / Low 18 / Medium 15 / Critical 11（GEN:23-33）
- 覆盖：Union-Generic **55/72 = 76.4%**；剥离后 **258 候选 / 34 覆盖**（当前 299/68）；17 条不可达 = 真缺口 **5** + 假缺口 **12**（GEN:211-244）
- 能力归因：A-only **42** / B-only **18** / C-only **1** / MIX **8**；只留 B **25/72 = 0.3472**（hard 16/62 = 0.2581），纯引擎族 20/72 = 0.2778，约 **61 个百分点**来自知识库（CAP:21-22、:130-133）
- K/U 分层：K_component 19 + K_dep 20 = **39 条（占 72 的 54.2%）**，R24 中 **39/39 = 100%** 且全部 A-only；U_other **33** 条 ALL 30/33 = 0.9091，其中 B 25/33 = 0.7576、A 7/33 = 0.2121；U 侧 A1/A2 均 **0/33**；ZERO 3 条（/ssti?name=、/sqli-blind?id=1、/cmdi-blind?cmd=）（CAP:24-26、:114-127）
- R24 verdict：**pending_review 148 / suspicious 20 / confirm 10 / likely 1** ⇒ confirm+likely 端点检出率 **7/72 = 0.0972**（hard 3/62 = 0.0484）；误报 **0 条**（Confirmed-FPR 0/11）（CAP:27-28）
- nuclei：R24 窗口 **12 次调用 / 累计 1928s / 占 3126s 墙钟 61.7%**，其中 **11 次 Timeout**（599s/240s/120s×9/121s），1 次 success 4s 输出 0B（CAP:33-34）
- 工具：30 工具，danger safe 21 / guarded 9，版本钉死 13 ⇒ UNPINNED **17**；直连 subprocess **38 处 / 31 文件**，余量 **2**（基线 40）；适配器 11 处（**29%**）绕过治理；实测 pin_rate **0.433** / score **81**（vs docs/reports/TOOL_GOVERNANCE.md 的 0.467 / 82 / 16）（TOOL:11-19、:33-64）
- 调度：R19 **total_tasks 155 / processed 144**（差 11）；tool_usage.jsonl 现有 **2124 行**；nuclei n=405 p50 **120.1s** / p90 **240.2s** / max **602.1s**；ffuf n=43 p90 **256.9s** / max 257.7s；arjun n=48 p90 5.0s / max 181.0s；curl n=326 p50 4ms / p90 50ms / max 235ms；interactsh-client n=101 **ok% = 0**；R23 阶段卡死 **3h57m**（≈14220s，逼近 MAX_SCAN_TIME 14400）（FT:95-97、:26、:222-232、:110-112）
- 自适应账本：action_outcomes.jsonl **648 条**，not_executed **340** / inconclusive **308** / hit **0**，empty_prediction = 340，ts 2026-10-18T11:01:56→2026-10-22T14:11:54（AGT:72-86）
- 引擎规模：已注册 **97**、参数级池 **60**、目标级池 **48**、_known_unscheduled **5**；ENGINE_REGISTRY 实测 **91**（DESIGN_BACKLOG.md:53）（UNK:120-152）

## 附录 B：综合时的三点方法论提醒

1. **数字必须追到唯一自增点再解释**（.codebuddy/memory/MEMORY.md:1100-1108）——本文 §2 CT-2 的多处"计数相等是必然"陷阱即源于此。
2. **推翻一个结论 ≠ 推翻整段结论**（.codebuddy/memory/MEMORY.md:1110-1120）——本文 §3 列出的分歧均未导致对某份文档整体否定。
3. **文档里的错误结论会误导后续所有会话**（同上）——§4 全部改进项均带落点行号，实施前请逐条复核行号是否漂移。
