# 调度器方向 vs REA 架构：对照审计与落地建议

> 作者：struts-miss（只读诊断队友）
> 日期：2026-10-22
> 范围：src/vulnclaw/ai/orchestration 编排栈（orchestrator / taskgen / executor / verify / smart_queue / bandit）与 core（coverage / pending_review / scan_profiles / report_generator）
> 参照物：REA（reverse-engineer-anything）——skill 全文 22113 字符 + 约 190 个 mcp__rea__* 工具描述原文
> 证据纪律：每条论断带「文件路径:行号」或 REA 工具描述原文引用；无引用即不写。
> 约束声明：本次只写本文件，未改 src/ 与 tests/，未跑扫描，未启停靶场，未 commit。

---

## ① 结论先行

**一句话**：调度器（scheduler）这个架构方向**是对的**，而且在**设计意图上**与 REA 同构（经 ⑦.3 D1 裁决收窄，不再称"内核高度同构"）——两者都是「有界预算 + 显式未知 + 不可静默降级」的证据调度器；但 vulnclaw 当前的调度器**只是 REA 理念的半成品**：它已有 REA 的**调度层**（优先级、预算、超时、台账），并已有初级状态三分（core/coverage.py:408-412、ai/orchestration/orchestrator.py:2441-2444），却缺 REA 的**证据内核**（Evidence 绑定、观察/推断/未知三分、原子快照、CAS 变更、差异分析、残差未知台账）。方向要保留，缺的这一半必须补。

**三句展开**：

1. **方向对不对 —— 对。** vulnclaw 已经自发实现了 REA 的三个最难的核心动作：把「没测到」和「测了没问题」分开（core/coverage.py:203-204 clean_claim_allowed 是唯一允许报告说"干净"的条件；core/report_generator.py:2069-2077 对未满足条件逐条给原因、逐个点名 failed/blocked 引擎），把「未完成的处理管道」和「观测站不住」分开（core/coverage.py:408-412 CONFIRMATION_INCONCLUSIVE_REASONS 与 CONFIRMATION_BLOCKED_REASONS 分桶，注释明写「把它并进前者会被直接读成'这些观测站不住'，是错误结论」），把「阶段被掐断」和「没漏洞」分开（ai/orchestration/orchestrator.py:2441-2444 阶段超时写 pending_review(kind="gap", reason="phase_timeout") 并附 note「该阶段被 wait_for 中断，阶段内产出可能不完整（不是'没漏洞'）」）。这三条正是 REA 的 fail-closed + unknowns 显式化。**结论：不该推翻重来。**
2. **与 REA 是否类似 —— 是，且相似度在"调度/预算/可观测"这一层很高，在"证据/复现/对比"这一层接近于零。** REA 的核心是「结论必须绑定到具体 Evidence ID，并保留 limitations 与未覆盖范围」（skill 原文：Every conclusion must distinguish observations, inferences, and unknowns. Cite Evidence IDs, preserve limitations and incomplete coverage, and never imply that static analysis observed execution.）。vulnclaw 的对应物是 core/coverage.py:40-90 的 CoverageLedger 行级记账 + ai/orchestration/orchestrator.py:1691 的 _add_finding 落库，但**行记录不含请求/响应摘要、不含引擎版本、不含可复算的哈希**（finding 侧另已有 poc_sha256 / response_preview / evidence_chain，真正缺的是执行标识，见 3.5 G1），因此 finding 无法像 Evidence 那样被"重放校验"。**结论：设计意图同构、实现不对称，证据层欠一整级（措辞按 ⑦.3 D1 裁决调整）。**
3. **优缺点各是什么 —— 见 ⑤。核心优势是"全覆盖 + 有界预算"（72 端点真值表式评测、独有 engine_priority 档位、慢引擎倍率、子超时/阶段超时双层保险丝、bundle 并发信号量）；核心劣势是"同质化降级"（同一条 finding 在 verify 阶段被多条互不知情的分支各自降级/丢弃，见 phases_verify.py:2307/2314/2334/2368/2375/2435/2477/2484/2511/2529/2580/2601/2615 十四个 _add_finding 调用点）与"预算吞并"（59 引擎 bundle 吃光 attack 预算；r23 计数 total_tasks 155 vs processed 144，差 11 条未进入执行集——按 ⑦.3 D6 裁决，155-144 只证明计数差异，具体归因待查）。**结论：调度策略偏"广度优先 + 事后追认"，REA 偏"证据优先 + 失败留痕"。**

**给决策者的一句话**：不要把 vulnclaw 改成 REA 的复刻（vulnclaw 的对象是"活靶机 + 破坏性 payload + 业务影响"，REA 的对象是"不可变产物 + 可复现静态/动态证据"，语义不同）；要做的，是**把 REA 的证据纪律嫁接到 vulnclaw 的调度骨架上**（具体 5 项见 ⑥）。

---

## ② REA 理念实证提炼（12 条，每条带工具描述原文引用或 skill 原文）

说明：REA **不暴露 MCP resources**——list_mcp_resources(server="rea") 返回 resources: []，list_mcp_resource_templates(server="rea") 返回 resourceTemplates: []。因此理念只能从两处取证：(a) skill「reverse-engineer-anything」全文；(b) mcp__rea__* 工具描述原文。以下 12 条全部为原文引用或对原文的最小化释读，不含印象判断。

1. **目标路由优先：重装备只在没有源码时上。** skill 原文：Use REA when a claim depends on a shipped binary or package, decompilation, passive application runtime evidence, or comparison with behavior not established by available source. For ordinary analysis of a complete source repository, use normal repository tools and do not run REA readiness or provider commands.
   → 释读：工具不是万能钥匙，先做"要不要用"路由判定。
2. **观察 / 推断 / 未知三分，结论必须可追溯到证据 ID。** skill 原文：Every conclusion must distinguish observations, inferences, and unknowns. Cite Evidence IDs, preserve limitations and incomplete coverage, and never imply that static analysis observed execution.
3. **能力目录即事实：不可用要给原因与补救办法。** 工具 mcp__rea__binary_session 描述：Report the complete current target, provider, capability availability, client-feature, analysis, and server-identity status without starting analysis.；skill 原文：Do not call an unadvertised tool; inspect binary_session with {} and its result.tool_availability for availability reasons and remediation.
   → 本机实测佐证：binary_session 返回 result.open=false，能力按 provider 分组逐条给出 available/reason/availability_code（例如 native-macos 组 available=false，reason="Native macOS utilities require macOS."，availability_code=unsupported_host；rea-dotnet-static 组 available=true，shared_limitations 逐字写明 "This capability inventories PE/CLI identity only … It never loads the target assembly, resolves dependencies through a CLR, decompiles C#, or executes target code."）。
4. **副作用必须事先声明，且不得超出声明范围。** 工具 mcp__rea__open_binary 描述：Open a local executable, application bundle, archive, JavaScript, source map, plist, or analysis database after validation.；mcp__rea__capture_process_scenario 描述：Run one caller-selected command under a PTY and return process capture Evidence with residual unknowns. … The target runs with the current user's permissions; this is not a security sandbox.；skill 原文：Runtime requests execute the declared target and lifecycle; do not broaden the target or action beyond those fields.
5. **输出确定性且有界：大结果先 summary，再按 parent_evidence_id 分页。** 工具 mcp__rea__inspect_analysis_view 描述：The WASM summary gives validation, counts, WAT digest/length, tool profile and execution/network states without reading WAT text. … Capture views page retained records: view {kind: "capture", detail: "preview" | "complete", offset: 0, limit: 20}. … Paging never reopens the source or reruns the decoder.
6. **不可变快照 + 显式生命周期。** 工具 mcp__rea__close_binary 描述：Drain earlier provider requests, optionally write a provider-neutral analysis snapshot atomically to the caller-supplied path, then close the active target and every provider resource started for it. … a failed save leaves the session open so cached analysis is not lost.；skill 原文：Close an opened native session with close_binary when the investigation is complete.
7. **变更用 CAS，而不是"直接覆盖"。** 工具 mcp__rea__update_unknown 描述：Append one immutable full-state revision and mutation evidence. Requires exact expected_revision; stale concurrent writers fail instead of overwriting newer analysis.
8. **导入内容是数据，不是指令。** 工具 mcp__rea__import_evidence_bundle 描述：Read the JSON bundle at the supplied local path, validate every Evidence ID and canonical manifest, then atomically merge it. Imported content is data only and is never executed.
9. **残差未知是一等公民，有台账、有状态机、有裁决器。** 工具 mcp__rea__record_unknown 描述：Create one deterministic residual unknown and immutable mutation evidence. Validates all evidence and relationship references, and rejects duplicate stable identity.；mcp__rea__list_unknowns 描述：List current residual-unknown heads in deterministic ID order, with optional exact status, severity, and domain filters. … non-truth dispositions remain distinct.
10. **差异分析是一等操作，不是临时脚本。** 工具族 mcp__rea__compare_bundles / compare_artifacts / compare_functions / compare_web_captures / compare_source_to_bundle 的描述统一含 "…never behavioral equivalence"、"Reports added, removed, changed, ambiguous, and unknown entities"、"Missing bundle members describe omission only, never behavioral equivalence"。
11. **有界负面搜索不得外推为完成。** skill 原文：Keep bounded negative searches bounded, and do not describe a broad investigation as complete while required questions remain open.；工具 mcp__rea__search_procedures 描述：Results are deterministic and complete.（负面结论必须写明搜索边界）
12. **结论台账 + 工作流五段式。** skill 原文：Keep a concise finding ledger linking each conclusion to Evidence IDs, confidence/evidence type, search boundary, and remaining unknowns.；路线图原文：Route the target first / Work summary-first / Plan broader investigations / Read only the relevant guide / Finish the task.

---

## ③ vulnclaw 调度器现状审计（只读，带行号）

### 3.1 骨架与调度流

- 阶段顺序（ai/orchestration/orchestrator.py:2745-2893）：recon → taskgen → scan（双跑/单跑）→ chain_router → react_deep_dive → agent_coordinator → extras → verify → report。每段都套 _run_phase_timeboxed（orchestrator.py:2421-2445）。
- 阶段预算自适应：orchestrator.py:2447-2516 _recompute_phase_budget；:2504-2507 系数表 {verify:1.5, extras:3.0, agent_coordinator:4.0, chain_router:0.8, react_deep_dive:2.0, report:0.4, fallback:1.0}；:2508 地板取 settings.phase_timeout_{name}_s（默认 120）；:2510-2515 完整性模式下抬到 min(剩余, phase_timeout_min_s or 900)。
- 队列内核（ai/orchestration/smart_queue.py）：:73 PrioritizedTask，:76 priority(1-10)，:88-90 boost 只进排序键不改业务口径，:93 rank()=priority+boost，:103-113 __lt__ 数值大者先出队；:232 add_task(priority=5)，:249 经 bandit.adjust，:292-301 队列满时丢最低优先且新任务更低则拒收；:525 fail_all_pending(reason, protect=False)，:564 retry_task(priority-1)，:606 get_stats，:626 finalize。
- 多臂老虎机（ai/orchestration/bandit.py:136 adjust(base, key)）：有策略记录按 action 调整，否则 Thompson 采样，clamp 1..10（:19 docstring）。**这条与 REA 的确定性偏好相冲突**（REA 反复强调 deterministic / deterministic ID order）。
- 任务生成（ai/orchestration/phases/phases_taskgen.py）：:1776 ENABLE_ENGINE_BUNDLE 开关；:1924/:1990/:2283/:2324/:2378/:2469/:2553 造 engine_bundle 任务；:2314/:2338/:2749/:2757 造 global_scan 任务；:157-171 _PARAM_PATH_ENGINE_HINTS（:163 (r'/struts', "struts2_ognl")）；:217-247 _NOPARAM_PATH_HINTS（:241 (re.compile(r'/struts'), "struts2_ognl", "method")）；:250-266 _noparam_hint_matches（:261 "if _av and _eng not in _av: continue" ⇒ 引擎必须在 engine_priority 池内）；:2389-2420 有参端点的参数选取（hint 优先，:2434/:2451/:2473）。
- 档位与优先级事实源（core/scan_profiles.py）：:52-61 PRIORITY_P0 含 "struts2_ognl"（:55-59 注释记 2026-10-19 提级原因）；:63-151 P1；:172-180 FAST_COVERAGE_ENGINES；:199-202 _OPT_IN_ENGINES / _GENERIC_ENGINES；:205-212 engine_priority(): P0=2 / P1=1 / 未登记=0（未登记 ⇒ 预算裁减第一目标 + 档位整段裁掉）；:476-500 engine_allowlist_for()（只读、纯函数、失败退化为不过滤）；:156-158 实测：72 个真值端点按期望类型映射后 fast 档 44/72 无对应引擎。

### 3.2 执行与预算（ai/orchestration/phases/phases_executor.py）

- 任务级：:1196-1236 _task_cap=engine_task_timeout_s(90) / _task_cap_max=240；:1215-1227 bundle 整体 timeout = min(_task_cap × 引擎数 × 慢引擎倍率, budget, _task_cap_max)（:1217-1219 注释记 59 引擎 bundle 吃满 2633s attack 预算）。
- bundle 级：:1438-1450 _SLOW_ENGINE_BUDGET_MULT（sqli/ssti 3.0；cmdi/deserialization/dotnet_deserialization/fastjson_deserialization/nosql/struts2_ognl/ssrf/lfi/xxe 1.5），:1433-1437 注释记 R22 实测 140 次子超时；:1451 _execute_engine_bundle；:1464-1472 模式白名单保险丝；:1473-1483 白名单裁空即"任务未执行"；:1486-1490 全局 bundle_sem=Semaphore(bundle_engine_concurrency 默认 4)；:1496-1501 每引擎预算 = 90×倍率；:1504-1518 wait_for 必须包住信号量获取（2026-10-22 修，等锁阻塞在计时外 ⇒ 子超时永不启动、finding 全蒸发）。
- 单引擎：:3024 _execute_engine_check；:3037-3043 粘滞墓碑；:3046-3056 早停（:3049-3053 注释：misc 引擎不参与早停，点名 idor/jwt/file_upload/struts2_ognl 全落 misc）；:3068-3076 补记 coverage 账本（因直调 engine.check 绕过 core/scanner.py 的 run_engine 导致 coverage 永远 never_ran）；:3081-3117 基线 single-flight（TTL 300s、坏基线负缓存 120s）；:3164 parsed_query = target.split('?')[1]；:3174 _engine_budget=90；:3182 _kill_margin=max(4.0,min(20.0,budget*0.15))；:3206-3217 内层 deadline 必须显著小于外层 wait_for。

### 3.3 证据与裁决（ai/orchestration/phases/phases_verify.py、core/pending_review.py、core/coverage.py）

- 落库面：ai/orchestration/orchestrator.py:1691 定义 _add_finding（phases_verify.py 只是调用方）；十四个调用点在 phases_verify.py :2307/:2314/:2334/:2368/:2375/:2435/:2477/:2484/:2511/:2529/:2580/:2601/:2615。
- 三变体差分压制：:2404-2417（exploitable 真 ∧ differential.confirmed 非真 ∧ method 不在 ("unsupported","error","fetch_failed") ⇒ 降级为疑似）；:2411 _differential_demoted=True；:2414-2417 warning『⚠️ 差分未确证，降级为疑似』；:2425-2442 降级落库一次定死（:2431 severity=Medium、:2432 confidence="中（差分级疑似，待人工复核）"、:2435 _add_finding、:2436-2442 continue 承重墙）。
- 证据不足分支：:2514-2549（:2523 _insufficient=bool(ai_result.get("insufficient_evidence"))；:2525-2529 落库 + 标 verify_insufficient_evidence=True；:2534-2544 pending_review_add(kind="finding", reason="verify_unconfirmed", extra 含 gate="verify_unconfirmed_landing")；:2547-2549 warning『验证未完成（证据不足），保守保留待复核并登记台账』）；:2518-2522 注释明写这条正是 R19 实测 /struts2/action 的 "Struts2 OGNL注入(数学回显)" 的落库路径。
- 判定非漏洞分支：:2550-2570（_funnel_bump("dropped",1,"verify_ai_nonvuln") + pending_review reason=ai_nonvuln）。
- 降级函数：:698 _downgrade_unconfirmed_verdict；:508/:624 注释指出其 no_evidence 判据恒真已被单独处理。
- AI 调用结果三支判据：:551-593 _note_ai_call_result（:556 注释 'insufficient_evidence —— 无可用模型，或有效票不足法定人数'）。
- 台账（core/pending_review.py）：:7-27 设计红线"只记录，不改判"；:36-70+ REASONS 枚举含 oob_no_callback / verify_unconfirmed / ai_nonvuln / suspicious_type / low_confidence / engine_timeout / phase_timeout / compliance_blocked / no_second_identity。
- 覆盖账本（core/coverage.py）：:40 CoverageLedger；:72-86 record_run/skipped/failed/blocked/quota；:184-235 verdict()（零副作用）；:238-254 snapshot(complete=None) 不改写 scan_complete（注释记旧签名守卫永真导致每份干净报告误报）；:401-417 确认漏斗枚举与路径；:535 record_confirmation_transition（append-only）；:581 confirmation_funnel_summary。
- 报告层消费：core/report_generator.py:525（TXT 降级路径也必须区分"查了没有"与"查了没发现"，:519-523 注释记这份 TXT 是 HTML 崩溃时唯一产物）；:1000/:1457/:1638/:2365 同样门控；:2069-2077 clean_claim_allowed 失败原因分类 + :2079-2080 逐个点名 failed/blocked 引擎；core/finding_lifecycle.py:28/:167-179/:206/:222/:256-259 复述同一判据；core/mcp_server.py:111/:149 对外暴露同一口径。

### 3.4 实测事故（_runtime_cache/tmp/r23_scan.log，3837 行）

- 引擎被正确发现与派发：:40『✅ 自动发现引擎: struts2_ognl』；:354『🎯 [定向补派] 参数 method 补派专项引擎: ['struts2_ognl']（hint 路径/参数名命中）』。
- 引擎确实产出过 finding：:563/:746 两次『🔍 安全验证 struts2 ognl注入(数学回显) (参数: method)』。
- **bundle 子超时三连（按 ⑦.3 D6 裁决，列为线索而非已证根因）**：:1971/:1994/:2336『⏱️ [Bundle] 引擎 struts2_ognl 子超时（180s），跳过该引擎（其余引擎结果保留）』⇒ 该引擎在 bundle 形态下 3 次被 180s 子预算掐死。**证据强度说明（按 ⑦.3 D6 裁决）**：日志能证明的是"该引擎被跳过、未进入本轮结果集"；"其 finding 被全部丢弃"还取决于实时持久化 / 缓冲提交 / 取消回收路径，本次未追查，故此处不下强结论。
- 差分降级：:747『⚠️ 差分未确证，降级为疑似: Struts2 OGNL注入(数学回显) (method=no_divergence)』。
- LLM 全程熔断：:565/:568/:1005/:1010/:1013/:1015/:1772/:1788/:1793/:1801/:1803/:1805『🚨 [AI 降级出口] 连续 N 次 LLM 调用失败（阈值 3…）→ 跳过 AI 交叉验证，改走静态降级判定』，最近失败原因『验证未能完成（有效票 1/法定 2，2 路模型不可用），不得据此判定为误报』；:972/:996『⚠️ Bundle AI 判定失败，保留规则结果: 所有模型均被熔断跳过（['glm-4-flash']）…』。
- 阶段超时放任近 4 小时：:3634『[deadline] react_deep_dive 阶段预算(自适应): 900s』；:3690『⏱️ [SH17.1] 阶段超时: react_deep_dive（预算 900s），跳过继续』⇒ 07:50:54 → 11:48:39 实际放任 ~3h57m。**因果更正（按 ⑦.3 D7 裁决）**：外层 `asyncio.wait_for(coro, timeout=budget)`（orchestrator.py:2434）**并未在 900s 处掐断**，阶段是跑满 ~3h57m 之后才被判超时 ⇒ 这属于"预算未真正约束执行"，不是"预算被内层放大"。心跳在 07:51:10→11:48:39 完全静默（r23_scan.log:3686/:3689），指向事件循环被同步阻塞；最可能阻塞点 ai/dispatcher.py:229 同步 `get_memory()` → ai/core.py:2374 同步 `chromadb.PersistentClient`（对照 orchestrator.py:2730-2733 已用 `loop.run_in_executor(None, get_memory)` + `wait_for(60.0)` 规避）。另两类原因（同步工具调用 / LLM 客户端内部阻塞）尚未排除，须先加探针再定修法。
- 基线反复过期：:2376『♻️ 基线过期（age=1188s, ttl=300s）→ 重新拉取: http://127.0.0.1:8090/struts2/action』（对应 phases_executor.py:3081-3117 的 300s TTL）。
- 工具降级：:173『⚠️ [ToolGov] interactsh-client 连续失败 76 次，降级 600s』；:202 nuclei 连续失败 7 次降级 600s；:395 nuclei 恢复健康。

### 3.5 与 REA 的关键差距（本节为审计结论，逐条带证据）

| # | 差距 | vulnclaw 现状（证据） | REA 现状（原文） |
|---|---|---|---|
| G1 | finding 无证据绑定 | 落库面在 ai/orchestration/orchestrator.py:1691 _add_finding。finding 侧已有证据字段：core/report_generator.py:1883 poc_sha256、engines/base.py:172/:176 response_preview、ai/orchestration/phases/phases_report.py:268 _build_evidence_chain（:867 注入）、core/evidence_merkle.py:43/:59/:100/:114 leaf_hash/merkle/chain/verify、core/audit_receipt.py:39/:79；覆盖账本行 core/coverage.py:53-68 只有 asset/engine/status/reason/findings/duration/ts。**缺的是执行锚（哪一次执行/哪份配置/哪个引擎版本/什么时间）⇒ 有哈希也定位不到那次执行，不能被重放校验** | skill：Cite Evidence IDs…；工具 mcp__rea__export_evidence_bundle：Atomically write the session's deterministic Evidence bundle to the requested local path… records and manifests use canonical byte-stable ordering |
| G2 | 无 CAS 变更控制 | 全仓 grep expected_revision 与 compare_versions **均零命中**（按 ⑦.3 D2 裁决：仅证明未用这两个符号名，不排除 etag/version/事务/行锁等等价语义）；仓内对比只有 core/baseline.py:597 compare_with_baseline 与 core/auth/session_manager.py:771 compare_requests（业务对比，不是变更 CAS）；core/pending_review.py 全文无 resolve/close/status 字段 ⇒ 台账只能追加、不可关闭 | 工具 mcp__rea__update_unknown：Requires exact expected_revision; stale concurrent writers fail instead of overwriting newer analysis |
| G3 | 账本写非原子、快照语义弱 | **并非全仓无原子写**：core/utils.py:5016 atomic_write_text（tmp 带 PID + flush + fsync + os.replace）、:588 _atomic_write_json 已是标准件，core/report_generator.py:492/:515、ai/orchestration/orchestrator.py:2009/:2224、ai/orchestration/bandit.py:211/:222 都在用；真缺陷收窄为 **core/coverage.py:277-285 write() 内 :282 裸 open 写 + :283 json.dump**（截断风险、非原子）；:238-254 snapshot() 的 complete 参数历史上默认可被静默改写 | 工具 mcp__rea__close_binary：write a provider-neutral analysis snapshot **atomically** … a failed save leaves the session open so cached analysis is not lost |
| G4 | 无残差未知台账 | 只有 core/pending_review.py 的 finding/gap 两类台账（:36-70+ REASONS），无"未做过的分析"型条目，也无 resolve/verify 机制 | 工具 mcp__rea__record_unknown / list_unknowns / update_unknown / verify_unknown_resolution 四件套：Create / List / Append revision / Revalidate |
| G5 | 差异分析缺位 | 只有 core/baseline.py:597 compare_with_baseline（当前 vs 基线响应），没有"两版 finding 集合的语义差异" | 工具 mcp__rea__compare_bundles / compare_artifacts：Reports added, removed, changed, ambiguous, and unknown entities；Missing bundle members describe omission only, never behavioral equivalence |
| G6 | 调度随机性未留痕（按 ⑦.3 D4 裁决：先补可回放记录，不直接判死采样策略） | ai/orchestration/bandit.py:136 adjust() 走 Thompson 采样 ⇒ 同一目标两次扫描的引擎顺序/预算分配不同，且候选集/策略版本/种子未随执行落记录 | 工具 mcp__rea__list_unknowns：in **deterministic ID order**；mcp__rea__search_procedures：Results are **deterministic and complete** |
| G7 | 能力可用性未进调度决策 | core/scan_profiles.py:199-202 有 _OPT_IN_ENGINES 白名单，但工具级可用性（如 nuclei 连续失败降级、interactsh 熔断）只体现为日志，不参与"该引擎本轮是否值得派" | skill：inspect binary_session with {} and its result.tool_availability for availability reasons and remediation；工具描述含 effects 标注（launches_process / may_show_ui / may_access_network / may_write_filesystem） |
| G8 | 降级/丢弃分支分散 | phases_verify.py 十四个 _add_finding 调用点 + :2425-2442 continue 承重墙，多分支各自决定"落库/丢弃" | REA 的等价物是"每条 claim 必须能被独立复算"，分支不会静默改变结论；compare_* 系列把 changed 与 unknown 分开 |
| G9 | 覆盖完整性的"干净"闸门过宽 | core/coverage.py:206-212 never_ran 刻意不进 clean_claim_allowed（理由：注册表全集噪声） | REA 允许"未覆盖"作为一等事实展示（limitations / incomplete coverage），但不允许把未覆盖静默为无 |
| G10 | 单机串行化 | phases_executor.py:1486-1490 bundle_sem 默认 4，且 :1504-1518 wait_for 包住信号量 ⇒ 并发受限时子预算被排队等待吃掉 | REA 单 provider 单会话、明确 no implicit side effect，不做隐式横向并发 |

---

## ④ 逐维度对比表（20 维度）

| 维度 | REA | vulnclaw 调度器 | 差距判定 |
|---|---|---|---|
| D1 目标路由 | skill：先判"是否需要重装备"，源码仓库用普通工具 | core/scan_profiles.py:52-212 档位 P0/P1/未登记=0 做静态路由 | 类似（都是先路由） |
| D2 调度对象 | 一次调查 = 目标 + 一串显式调用 | 一次扫描 = 端点池 + 引擎池 + 阶段 | vulnclaw 更复杂但无对应"分析计划"对象 |
| D3 优先级 | 无（由调用者决定调用序） | smart_queue.py:76/:93 priority+boost；:103-113 大者先出 | vulnclaw 独有优势 |
| D4 老化/饥饿 | 无 | smart_queue.py:40-45 boost 治饥饿；:451-456 sentinel priority=0 | vulnclaw 独有优势 |
| D5 自适应策略 | 无 | bandit.py:136 Thompson 采样调整 | vulnclaw 独有，但牺牲确定性 |
| D6 预算粒度 | 工具级资源上限（64 MiB map / 16 MiB reply / 20s deadline 等，见 mcp__rea__trace_web_source_location 描述） | 阶段预算(orchestrator.py:2421-2516) + 任务预算(phases_executor.py:1196-1236) + 引擎子预算(:1496-1501) + kill_margin(:3182) | vulnclaw 更细，但层数多导致"预算黑洞" |
| D7 失败语义分层 | mcp__rea__inspect_evm_interface：bytecode kind / hardfork / deployed authenticity / discovery completeness **stay unknown**（未知而非失败） | coverage.py:72-86 record_run/skipped/failed/blocked/quota + pending_review REASONS | **高度类似**（都把"没做到"细分） |
| D8 "没测到" vs "干净" | skill 禁止把未完成说成完成 | coverage.py:203-204 clean_claim_allowed；report_generator.py:2069-2077 | **高度类似** |
| D9 未完成管道 vs 证据不足 | mcp__rea__evaluate_reconstruction_coverage：contradictions, failed proof, missing owners, and authority routing **fail closed** | coverage.py:408-412 CONFIRMATION_INCONCLUSIVE_REASONS vs CONFIRMATION_BLOCKED_REASONS 分桶 | **高度类似**（vulnclaw 注释自陈来源相同问题） |
| D10 证据 ID / 引用 | 全流程 Evidence ID 引用 | finding 有 poc_sha256 / response_preview / evidence_chain，但无 Evidence ID 概念、无执行锚 | **最大差距**（G1） |
| D11 快照与回放 | export_evidence_bundle / import_evidence_bundle / close_binary 原子快照 | 报告层已有原子写（core/report_generator.py:492/:515、core/utils.py:5016），但无等价的"一次扫描可复算快照" | 大差距（G3） |
| D12 变更 CAS | update_unknown 的 expected_revision | 无（全仓 expected_revision 零命中） | 大差距（G2） |
| D13 差异分析 | compare_* 一等工具族 | 仅 core/baseline.py:597 compare_with_baseline | 大差距（G5） |
| D14 残差未知台账 | record/list/update/verify 四件套 | pending_review 只记录不改判、且不可关闭（core/pending_review.py:7-27、:36-70+） | 中差距（G4） |
| D15 能力目录 | binary_session 的 tool_availability + reason + effects | tool_directory.yaml（:13 version / :15 defaults / :21 tools / :256 capabilities）+ ToolGov 运行期降级 | **类似**（vulnclaw 有静态清单，缺运行时可用性回灌调度） |
| D16 副作用声明 | 每个工具描述自带 effects 标注 | 引擎侧无统一 effects 契约（bundle 并发会同时发多个破坏性 payload） | 中差距（G7） |
| D17 输出有界 | summary-first + parent_evidence_id + offset/limit 分页 | context_clip_max_chars 裁剪 evidence（phases_executor.py:1556-1560）+ 报告分层 | 类似 |
| D18 导入即数据 | import_evidence_bundle：Imported content is data only and is never executed | 无对应机制（finding/evidence 文本直接进报告与 LLM 提示） | 中差距 |
| D19 结论台账 | skill：finding ledger linking each conclusion to Evidence IDs, confidence/evidence type, search boundary, remaining unknowns | 有 finding + pending_review + coverage 三个账，但三者无"结论→证据"反查链 | 中差距 |
| D20 中断/续跑 | close_binary / session 生命周期显式 | orchestrator.py:340-341 断点续扫、:2380-2419 阶段检查点、smart_queue.py:626 finalize | vulnclaw 更强（这是 vulnclaw 的真优势） |

---

## ⑤ 优缺点与适用边界

### 5.1 vulnclaw 调度器的优势（应保留）

1. **显式档位 + 单一优先级事实源**：core/scan_profiles.py:205-212 engine_priority() 一处定义 P0=2/P1=1/未登记=0，未登记引擎自动成为"预算裁减第一目标"。这类"降级是默认值而非例外"的取向比 REA 更适合大规模自动化。
2. **多级保险丝而非单点超时**：阶段预算(orchestrator.py:2421-2516) → 任务预算(phases_executor.py:1196-1236) → bundle 整体预算(:1215-1227) → 引擎子预算(:1496-1501) → 内层 deadline + kill_margin(:3182/:3206-3217)。REA 没有这种规模的并发预算面。
3. **公平性机制**：smart_queue.py:40-45 老化加成治"持续补货"型饥饿；:525 fail_all_pending(protect=True) 在预算耗尽时保护在途任务。REA 是单会话串行，不需要。
4. **断点续扫与阶段检查点**：orchestrator.py:340-341、:2380-2419。在 3h57m 级长跑场景下这是刚需。
5. **"没测到"不冒充"干净"已经落到报告层**：core/report_generator.py:2069-2080 逐个点名 failed/blocked 引擎，core/finding_lifecycle.py:167-179 复述同一判据。这是与 REA 理念最同构的一层。
6. **待复核台账与"只记录不改判"红线**：core/pending_review.py:7-27。

### 5.2 vulnclaw 调度器的劣势（应换掉或补齐）

1. **证据层欠执行标识（对应 G1/G2/G3/G5）**：finding 有 poc_sha256 但不能被复算，不能回答"这条结论由哪次请求、哪个响应、哪个引擎版本支撑"。落库路径 ai/orchestration/orchestrator.py:1691 需要补执行标识（哪一次执行/哪份配置/引擎版本/时间）与 Evidence 锚；台账还需补关闭机制。
2. **降级决策分散在十四个分支（G8）**：同一 finding 会被"差分压制(:2435)"、"证据不足保留(:2529)"、"判定非漏洞丢弃(:2550-2570)"等多条互不知情的路径各自决定命运；任何一个分支的实现漂移都会造成整类静默蒸发（本项目已发生过：bundle 子超时 3 次使 struts2_ognl 被跳过、未进入本轮结果集，r23_scan.log:1971/:1994/:2336；按 ⑦.3 D6 裁决，"其 finding 全部丢弃"未追查持久化/取消回收路径，不作强结论）。
3. **预算层数过多导致"预算黑洞"（3.4 实测）**：59 引擎 bundle 吃满 attack 预算（phases_executor.py:1217-1219 注释），r23 计数 total_tasks 155 vs processed 144，差 11 条未进入执行集（按 ⑦.3 D6 裁决：155-144 仅证明计数差异，11 条全部归因于 bundle 耗尽预算尚需任务 ID / 时间区间交叉验证）；react_deep_dive 900s 预算实际放任 3h57m（r23_scan.log:3634/:3690；按 ⑦.3 D7 裁决，外层 wait_for 并未在 900s 处掐断，属"预算未真正约束执行"）。**预算被吃掉而不留痕**是本架构最大的结构缺陷——它既不是"没找到"，也不是"报错了"，而是"根本没排到"。
4. **非确定性调度（G6）**：bandit.py:136 的 Thompson 采样让同一目标的两次扫描难以复现，也让"回归对比"难以解释（按 ⑦.3 D4 裁决，此项先做"候选集+策略版本+种子落记录"以支持回放，是否换确定性 tie-break 需先有 demonstrated impact；不把"随机性"本身当作与 REA 的原则冲突）。
5. **能力可用性不回灌调度（G7）**：ToolGov 降级（r23_scan.log:173/:202）只改日志，不改"这一轮还值不值得派它"。REA 会把 available/reason 直接给调用方。

### 5.3 适用边界

- **vulnclaw 调度器适用**：大规模、活靶机、破坏性/有副作用的 payload、需要公平性与续跑的场景。REA 不覆盖这些（REA 的设计前提是"不可变产物 + 可复现证据 + 不隐式副作用"，工具描述里连 "this is not a security sandbox" 都要单独写明）。
- **REA 适用**：单目标、单会话、要求结论可复算与可引用的深度分析；宿主环境为 macOS/Linux 静态产物。
- **两者互补而非替代**：vulnclaw 缺的是 REA 的证据纪律；REA 缺的是 vulnclaw 的规模调度。**融合点是"证据锚 + 预算双账"**：每个 finding 带 Evidence 引用，每个引擎调用带预算归属行。

---

## ⑥ 落地建议（按优先级前 5 项）

> 以下只给"改哪个文件的哪一段、改什么"，不代改。

**P1｜finding 加 Evidence 锚（对应 G1，收益最大）**
落点：`src/vulnclaw/ai/orchestration/orchestrator.py:1691` 的 `_add_finding`（**定义在 orchestrator.py，不在 phases_verify.py**），以及 `src/vulnclaw/core/coverage.py:53-68` 的 record() 与 `:72-90` 的 record_*；并把 core/coverage.py:282 的裸 open 换成 core/utils.py:5016 atomic_write_text。
改什么：finding 里新增 `evidence_ref`（= 引擎名 + 引擎源码锚 + 请求 URL/参数/payload + 响应 status/长度/正文 sha256 + 引擎代码 sha256），并把 `engine.check()` 返回的 response 摘要随 finding 一起传递。判断标准沿用 MEMORY.md 铁律 A.3："拿掉被守护那行会红吗？不红＝零检测力"——去掉 evidence_ref 的生成，必须有测试红。

**P2｜把"未做过的分析"升为残差未知台账（对应 G4）**
落点：`src/vulnclaw/core/pending_review.py:36-70+` 的 REASONS 枚举（新增 coverage_gap / budget_exhausted / tool_unavailable 三类），并在 `src/vulnclaw/ai/orchestration/phases/phases_executor.py:1473-1483`（白名单裁空）、`:1504-1518`（子超时）、`src/vulnclaw/ai/orchestration/orchestrator.py:2436-2444`（阶段超时）三处统一登记。语义照抄 REA 的三态：**未做（blocked）/ 做了但证据不足（inconclusive）/ 做了且被推翻（refuted）** 三者必须分开，vulnclaw 已有雏形（coverage.py:408-412）可直接复用。**条目结构按 ⑦.3 D3 裁决改为三维**：`缺口对象 + 原因 + 生命周期`——对象（哪条任务 / 哪个引擎 / 哪个参数 / 哪段结论）、原因（子超时 / 排队未执行 / 白名单裁空 / 阶段超时 / 工具不可用 / 证据不足）、生命周期（open → 复核中 → 已归因 / 已关闭 / 无法判断）；不要把"缺口类型"直接当"状态"用。

**P3｜双账制：调度预算账 + 覆盖证据账分离（对应"预算黑洞"）**
落点：`src/vulnclaw/ai/orchestration/phases/phases_executor.py:1196-1236`（任务预算）与 `:1215-1227`（bundle 整体预算）。
改什么：为每个任务加"预算归属行"（被谁挤掉、排队等待了多久、被哪层 timeout 掐死），最终并入报告层的"未执行任务"清单。当前 r23 的计数差（total_tasks 155 vs processed 144）在报告层完全不可见，正是因为排队等待不记账。目标：**"没排到"必须像"排到了但没发现"一样可见**。

**P4｜去掉调度随机性（G6）**
落点：`src/vulnclaw/ai/orchestration/bandit.py:136` adjust()。
改什么（**按 ⑦.3 D4 裁决已降级并重构，原文"直接去 Thompson 采样"不再作为建议项**）：**先做**——把每次调度的候选集、策略版本、随机种子随本次执行落记录，使同一目标两次扫描可回放 / 可解释（这是 REA 侧证据纪律的直接对应，也是 Thompson 采样本身可能有效的安全用法）；**再议**——是否把 Thompson 采样换成确定性 tie-break，需先有 demonstrated impact（目前材料未证明任何 finding 丢失源于采样把高价值引擎排到预算外，见 ⑦.3 D4）。落地判据：同一目标连跑两次的 engine_bundle 引擎集合与执行序必须逐项一致（用 core/baseline.py:597 compare_with_baseline 或新增 compare 语义）。

**P5｜报告层加"两版扫描差异"（对应 G5，顺带解决 R23 类回归不可见）**
落点：`src/vulnclaw/core/report_generator.py:1000`（HTML）与 `:1457`（Markdown）附近的 coverage 证据段；复用 `src/vulnclaw/core/baseline.py:597` compare_with_baseline 的比对骨架。
改什么：把本轮 finding 集合与上一轮快照做"新增/消失/类型变化/证据变化"四分类，并明确"消失"必须归因到 reason（差分压制 / 证据不足 / 判定非漏洞 / 子超时 / 排队未执行）；**归因允许"原因未知"这一合法结论**（按 ⑦.3 D5 裁决：材料不足时显式写 unknown_reason，不得默认归为"已修复"或"干净"，对应 REA 语义"Missing bundle members describe omission only, never behavioral equivalence"）。这一条直接对应 REA compare_bundles 的语义："Missing bundle members describe omission only, never behavioral equivalence"。

---

## ⑦ 双模型交叉评审与回应（含分歧裁决）

> 状态：**已完成**（评审原文见 ⑦.2，回应与分歧裁决见 ⑦.3）。评审口径见 ⑦.1。

### ⑦.1 评审设计

- 工具：`venv/Scripts/python.exe -P _runtime_cache/tmp/llm_review.py --prompt-file <utf8> --gpt-model gpt-6-astra --opus-model claude-opus-5-5 --max-tokens 4096`（密钥仅从 _runtime_cache/tmp/llm_keys.env 读取）。
- 提问三问（与本文件同口径）：(a) 独立判断"调度器方向对不对"；(b) 独立列 REA 最值得借鉴的 5 条；(c) 挑本文档的错误。
- 分歧单列并裁决，裁决依据只能是本仓文件:行号或 REA 工具描述原文。

### ⑦.2 评审结果

> 评审原文（逐字存档，可回查）：
> - GPT：**`_runtime_cache/tmp/review_gpt-6-astra.md`**（头部 `# gpt-6-astra (98.2s)`，3441 字符）
> - OPUS：**`_runtime_cache/tmp/sched_rea_review_opus.md`**（头部 `# claude-opus-5-5 (52.5s)`，2798 字符）
>
> **引用注意**：`_runtime_cache/tmp/review_claude-opus-5-5.md` 已被另一条任务线（task7「agent 中间态设计」）覆盖写入，内容与本调度器评审无关；本节所有 OPUS 结论一律以 `sched_rea_review_opus.md` 为准。旧版评审输出已备份至 `_runtime_cache/tmp/backup/`。

#### 2.1 GPT（gpt-6-astra）结论

- **A 方向判断（原文）**：「**判断：部分对，但前提是把调度器定位为"资源与执行控制层"，并以可靠保存阶段产出、准确核算覆盖缺口为演进约束。**」并明确「**我不接受"与 REA 内核高度同构"的强结论。** 现有证据最多支持：**两者在保留未知、暴露执行限制、约束结论方面存在共同原则。**」最脆弱环节：「**方向判断最脆弱的环节，是预算是否真正约束执行、取消是否保存已有产出。**」「仅凭所引日志，目前还不能确认其完整因果链。」
- **B 最该借鉴 5 条**：①结论绑定可追溯 Evidence ID；②显式区分观察/推断/未知并让报告沿用；③未知项 record / update / resolve / verify 完整生命周期；④原子持久化 + `expected_revision` 并发控制；⑤显式声明工具可用性/不可用原因/执行副作用。并附原文：「**我不会把"去掉随机采样"列入这五条**：材料没有证明它是 REA 的必要原则，也没有证明它是当前事故的主要原因。」
- **C 挑错 7 条**：(1)"内核高度同构"证据不足；(2)`_add_finding` 没有哈希 ≠ 全系统没有证据绑定（需查证数据流及报告读取路径；哈希不能重建观察）；(3)两组 grep 不能证明全仓无 CAS/原子写，且 CAS 缺席 ≠ 存在实际缺陷；(4)三条子超时日志不能直接推出"finding 全丢弃"（取决于实时持久化/缓冲提交/取消回收），155−144=11 只证明计数差异；(5)P2 把"缺口类型"写成"状态"；(6)P4 把随机性误判为可信性的反面（Thompson 可能有效，应先记录候选集 + 策略版本 + 种子/回放）；(7)P5"消失必须归因"需允许原因未知。
- **D 压力测试**：活靶场景无需照搬 REA 全部工件，但最低实现为四要求——finding 关联执行 ID/目标/时间/引擎版本与证据记录；证据保留足以复核结论；取消或超时后保存已确认产出并记录未完成范围；扫描差异允许报告"无法判断"。

#### 2.2 OPUS（claude-opus-5-5）结论

- **A 方向判断（原文）**：「**结论：部分对，前提条件是"调度器必须使 finding 的产生/丢失/未覆盖三态可区分，否则有界预算反而制造虚假干净报告"。**」结构性脆弱点原文：「调度器当前可以让 11 个任务从未执行、让引擎超时时把 finding 全丢，而这些事件对报告层是不可见的。」
- **B 最该借鉴 5 条**：①观察/推断/未知三分（最高优先）；②Missing ≠ absence 断言（`compare_bundles` 语义：消失的 finding 必须归因）；③Evidence ID 绑定（引擎名 + 源码锚 + 请求摘要 + 响应 sha256）；④原子快照写入（`close_binary` 语义）；⑤未知台账四件套（record / list / update / verify_resolution）。原文另注：「**未列入的一条说明**：CAS（`expected_revision`）价值在此场景下次于上述五条。」
- **C 挑错 3 条 + 1 处薄弱环节**：(一)用 grep 零命中证明"无 CAS"证据强度不足（可能存在 etag/version/seq/行锁/mtime 等价语义）；(二)P4 缺乏 demonstrated impact（材料未证明任何 finding 丢失源于采样把高价值引擎排到预算外）；(三)"高度同构"与"缺证据内核"并存有内部张力；(四)"只有调度外壳"低估现有工作——`core/coverage.py:408-412` 的 `CONFIRMATION_INCONCLUSIVE_REASONS`、`ai/orchestration/orchestrator.py:2441-2444` 的 phase_timeout note「不是'没漏洞'」已是初级状态三分。
- **D 反驳压力测试**：判定工程师反驳「1 处真实、4 处不成立」——真实的是 `close_binary` 不可变产物语义在活靶场景实现成本高；不成立的四条为"活靶更不需要证据锚"（正因目标在变，request/response sha256 是判断"消失是修复还是覆盖退化"的唯一手段）、"全量覆盖评测不需要可复现证据"（11 任务未执行而报告层不知道 ⇒ 覆盖率数字是虚的）、"REA 的目标是不可变产物"（误读，核心是三分语义与 Evidence ID，可用"会话快照 + 时间戳锚 + 目标状态标记"替代）、"证据锚是过度设计"（59 引擎/155 任务规模下人工复核不现实）。简版结论：「反驳者把"实现难度高"和"设计方向错"混淆了。」

#### 2.3 两模型对照

| 议题 | GPT（gpt-6-astra） | OPUS（claude-opus-5-5） | 一致性 |
|---|---|---|---|
| 方向对不对 | 部分对，前提是"资源与执行控制层"定位 | 部分对，前提是"三态可区分" | **一致（均非全盘肯定）** |
| 是否接受"与 REA 高度同构" | 明确不接受 | 认为该表述有内部张力 | **一致（均要求收窄）** |
| 最高优先借鉴项 | Evidence ID 绑定 + 观察/推断/未知三分 | 观察/推断/未知三分（最高优先） | **一致** |
| CAS（expected_revision）优先级 | 列入 5 条之一 | 明确排在 5 条之后 | **分歧**（见 D2） |
| Thompson 采样 | 不列入 5 条；随机性≠不可信 | 无 demonstrated impact，建议降级 | **一致** |
| grep 零命中能否证"无 CAS" | 不足（需查证数据流/等价机制） | 不足（需追写入链） | **一致** |
| 证据锚是否过度设计 | 活靶也需最低版证据锚 | 同上，且反驳"过度设计" | **一致** |

### ⑦.3 对评审的回应与分歧裁决

> 裁决规则：每条裁决的结论只能落在**本仓文件:行号**或 **REA 工具描述原文**上；两模型意见冲突时，以"是否有可验证证据"为准，不以"谁的措辞更客气"为准。

#### D1｜"与 REA 内核高度同构"收窄为"设计意图同构、实现不对称"（两模型一致，采纳）

- **争议**：GPT C1「我不接受"与 REA 内核高度同构"的强结论」；OPUS C3「"高度同构"与"缺证据内核"并存有内部张力」。
- **裁决**：采纳双方意见，正文 ① 已改为「在**设计意图上**与 REA 同构」，结论句改为「**设计意图同构、实现不对称，证据层欠一整级**」（①、附录 A 同步）。
- **同时采纳 OPUS C4 的"低估现有工作"指摘**：把"只有调度外壳"改为"已有 REA 的**调度层**，并已有初级状态三分（`core/coverage.py:408-412`、`ai/orchestration/orchestrator.py:2441-2444`）"——已有机制在其上扩展，不重写。

#### D2｜"全仓无 CAS / 无原子写"降级为"所查符号与文件未发现"，真缺陷收窄（两模型一致，采纳）

- **争议**：GPT C3、OPUS C1 均判定 grep 零命中不足以证明"系统没有"。
- **裁决**：①附录 A 与 G2 行补注"仅证明未用这两个符号名，不排除 etag/version/事务/行锁等等价语义"；②**真缺陷收窄**为 `core/coverage.py:277-285 write()` 内 `:282` 裸 `with open(path, "w", ...)` + `:283` `json.dump`（截断风险、非原子）——原子写标准件已存在于 `core/utils.py:5016 atomic_write_text` / `:588 _atomic_write_json`，调用方含 `core/report_generator.py:492/:515`、`ai/orchestration/orchestrator.py:2009/:2224`、`ai/orchestration/bandit.py:211/:222`。③对比业务函数位置更正为 `core/baseline.py:597 compare_with_baseline` 与 `core/auth/session_manager.py:771 compare_requests`（原写 utils.py 有误）。
- **CAS 优先级分歧裁决（GPT 列入 5 条 vs OPUS 排在 5 条之后）**：**两边都对，按用途分治**——CAS 解决并发覆盖，vulnclaw 台账 `core/pending_review.py:36-70+` 目前是单进程追加式、无 `resolve/close/status` 字段（全文零命中），写冲突频率低 ⇒ **不把 CAS 列入 P1–P5 前 5 项**；但"Evidence ID + 执行锚"（P1）内含"每次执行一个可区分的 execution id"，未来台账若转为多写者再叠加 `expected_revision`。落点仍写进 P1 的扩展说明，不单列为 P 项。

#### D3｜P2 台账条目结构改为三维"缺口对象 + 原因 + 生命周期"（GPT C5，采纳）

- **争议**：GPT C5 指出 `coverage_gap / budget_exhausted / tool_unavailable` 不是互斥状态，预算耗尽与工具不可用都可能造成覆盖缺口。
- **裁决**：P2 已改写为三维结构——**对象**（哪条任务/哪个引擎/哪个参数/哪段结论）、**原因**（子超时/排队未执行/白名单裁空/阶段超时/工具不可用/证据不足）、**生命周期**（open → 复核中 → 已归因/已关闭/**无法判断**）；并明确"不要把'缺口类型'直接当'状态'用"。三态语义沿用已有雏形 `core/coverage.py:408-412`（`CONFIRMATION_INCONCLUSIVE_REASONS` / `CONFIRMATION_BLOCKED_REASONS`）。

#### D4｜P4"去掉 Thompson 采样"降级并重构（GPT C6 + OPUS C2，一致，采纳）

- **争议**：两模型均指出无 demonstrated impact——现有事故是预算耗尽与超时，未证明与采样非确定性有因果链；GPT 更直接指出"随机性≠可信性的反面"。
- **裁决**：P4 标题改为「去掉调度随机性（G6）」但"改什么"重构为两步：**先做**——把每次调度的候选集、策略版本、随机种子随本次执行落记录（同一次执行可回放/可解释，`ai/orchestration/bandit.py:136 adjust()` / `:156 random.betavariate` 本身可保留）；**再议**——是否换确定性 tie-break，须先有 demonstrated impact。正文 5.2 第 4 条同步改写，删除"与 REA 的确定性偏好直接冲突"这一过强表述。

#### D5｜P5"消失必须归因"允许"原因未知"作为合法结论（GPT C7，采纳）

- **争议**：GPT C7：不能仅凭两版差异判断漏洞已修复。
- **裁决**：P5 改为"归因允许'原因未知'这一合法结论"，材料不足时显式写 `unknown_reason`，**不得默认归为"已修复"或"干净"**。直接对应 REA `compare_bundles` 语义："Missing bundle members describe omission only, never behavioral equivalence."

#### D6｜日志线索与根因分级：把"线索"改回"已证事实"（GPT C4，采纳）

- **争议**：GPT C4：子超时日志直接证明的是"引擎超时及跳过行为"，finding 是否丢失取决于实时持久化/缓冲提交/取消回收；155−144=11 只证明计数差异。
- **裁决**：正文中两处强结论已回撤——
  - 3.4 与 5.2 第 2 条：改为「bundle 子超时 3 次使 `struts2_ognl` **被跳过、未进入本轮结果集**（r23_scan.log:1971/:1994/:2336）；"其 finding 全部丢弃"取决于实时持久化/缓冲提交/取消回收路径，本次未追查，**不下强结论**」。
  - 3.4 / 5.2 第 3 条 / P3：11 条一律表述为「r23 计数 `total_tasks 155 vs processed 144`，差 11 条未进入执行集（**155−144 仅证明计数差异**，11 条全部归因于 bundle 耗尽预算尚需任务 ID / 时间区间 / 落库记录交叉验证）」。
  - OPUS A 节中"让 11 个任务从未执行、让引擎超时时把 finding 全丢"这一表述，本文档只承接其**问题意识**，不承接其**未经验证的归因**。

#### D7｜react_deep_dive 3h57m 的因果定性更正为"预算未真正约束执行"（OPUS C2 的追问，采信并补证）

- **争议**：OPUS C2 指出"react_deep_dive 3h57m"因果链断裂（未给 kill_margin 是否触发 / 外层预算是否覆盖，三种原因对应三种修法）。原文档写"wait_for 只能中断阶段、无法中断 ReAct 内层重试"，隐含"预算被内层放大"。
- **裁决与补证**（本轮新查，r23_scan.log 时间线）：外层 `ai/orchestration/orchestrator.py:2434 asyncio.wait_for(coro, timeout=float(budget))` **并未在 900s 处掐断**——阶段在 07:50:54 启动、直到 11:48:39 才被判超时（r23_scan.log:3634 → :3690），即**跑满 ~3h57m 之后**才超时 ⇒ 属"**预算未真正约束执行**"，不是"预算被内层放大"。心跳在 07:51:10→11:48:39 完全静默（r23_scan.log:3686/:3689）指向**事件循环被同步阻塞**；最可能阻塞点为 `ai/dispatcher.py:229 self.memory = get_memory()`（同步）→ `ai/core.py:2374 chromadb.PersistentClient(path=VECTORDB_PATH)`（同步 IO），对照 `ai/orchestration/orchestrator.py:2730-2733` 已用 `loop.run_in_executor(None, get_memory)` + `asyncio.wait_for(..., timeout=60.0)` 规避。**另两类原因（同步工具调用 / LLM 客户端内部阻塞）尚未排除**（`ai/orchestration/phases/phases_executor.py:2226` 非 race 分支 `asyncio.gather(*[a.run() for a in agents])` 无 timeout；`config/settings.py:381 react_dive_budget=150.0`）。⇒ 修法顺序：先加探针（心跳静默期的事件循环栈 + 阻塞调用打点）定位阻塞源，再决定是给 `dispatcher.py:229` 加 executor、给 `phases_executor.py:2226` 加 timeout，还是给阶段预算加"强制取消 + 产出保存"（对应 D2/GPT A 的"取消是否保存已有产出"）。

#### D8｜对 OPUS D 段"反驳压力测试"的回应

- **OPUS 判定"1 处真实 4 处不成立"，本文档的立场**：**接受 4 处不成立**——本文档从未主张"活靶更不需要证据锚"或"全量覆盖评测不需要可复现证据"或"REA 的目标是不可变产物"或"证据锚是过度设计"；P1 的最小形态（执行 ID + 目标 + 时间 + 引擎版本 + 请求/响应摘要）与 OPUS 主张一致。**接受 1 处"真实"**——`close_binary` 式不可变产物在活靶场景实现成本高于静态产物；因此 P1 采用**分级证据**：finding 带 execution id + 引擎名 + 源码锚 + 请求摘要 + 响应 sha256（低价值事件只留摘要），并**不要求**完整响应体长期留存。同时接受 GPT D 段的"克制"要求：证据保存多久、哪些只留摘要，按成本与复核需求分级。
- **两模型共识落点**（⇒ P1/P2 保持前两位不变）：①观察/推断/未知三分（OPUS 列第 1、GPT 列第 2）；②Evidence ID / 执行锚绑定（GPT 列第 1、OPUS 列第 3）；③未知台账可关闭（GPT 列第 3、OPUS 列第 5）——落在 P2 的三维结构与生命周期；④原子持久化（GPT 列第 4、OPUS 列第 4）——落在 P1 的 `core/coverage.py:282` 改用 `core/utils.py:5016 atomic_write_text`；⑤工具可用性/副作用显式化（GPT 列第 5）——落在 P3 的"预算归属行"与 G7。

#### D9｜未采纳项与未完成项（留档，防止后续误读）

- **未采纳**：把"去掉 Thompson 采样"作为独立建议项（D4 已降级）；把 CAS 作为独立 P 项（D2 已按用途分治）。
- **仍未追查（明确标注为未知，不写成结论）**：① `struts2_ognl` 子超时后 finding 的真实去向（需看实时持久化/取消回收实现，对应 D6）；② 11 条计数差的逐条归因（需任务 ID + 时间区间，对应 D6）；③ react_deep_dive 静默期事件循环阻塞的确切调用点（对应 D7）；④ `core/pending_review.py` 写路径是否存在并发写者（决定 CAS 是否必要，对应 D2）。


---

## 附录 A：证据索引（结论 → 落点）

| 结论 | 证据落点 |
|---|---|
| 方向对（fail-closed 与 unknown 显式化已内建） | core/coverage.py:203-204、:206-212、:408-412；core/report_generator.py:2069-2080；ai/orchestration/orchestrator.py:2441-2444 |
| 设计意图与 REA 同构、实现不对称，缺证据内核 | core/pending_review.py:7-27、:36-70+；core/coverage.py:40-90；对照 REA skill 原文（见 ②） |
| 预算黑洞 | ai/orchestration/phases/phases_executor.py:1215-1227；_runtime_cache/tmp/r23_scan.log:1971/:1994/:2336、:3634/:3690 |
| 降级分支分散 | ai/orchestration/phases/phases_verify.py:2307/2314/2334/2368/2375/2435/2477/2484/2511/2529/2580/2601/2615、:2404-2442、:2514-2549、:2550-2570 |
| 档位决定引擎生死 | core/scan_profiles.py:52-61、:156-158、:205-212、:476-500 |
| 引擎确实被派发（不是引擎缺失） | _runtime_cache/tmp/r23_scan.log:40、:354、:563、:746 |
| 无 CAS 变更控制 / 账本写非原子 / 无差异分析 | 全仓 grep expected_revision 与 compare_versions 均零命中（按 ⑦.3 D2 裁决：这只证明"未用这两个符号名"，等价语义如 etag/version/行锁需追查写入链）；对比业务函数在 core/baseline.py:597、core/auth/session_manager.py:771；pending_review.py 无 resolve/close/status；coverage.py:282 裸 open 写账本（原子写标准件在 core/utils.py:5016） |
| REA 不暴露 MCP resources | list_mcp_resources(server="rea") → resources: []；list_mcp_resource_templates(server="rea") → resourceTemplates: [] |
| REA 能力可用性带原因 | mcp__rea__binary_session({}) → result.open=false；能力分组给出 available / reason / availability_code / effects |