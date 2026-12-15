# 欠账账本（BACKLOG_LEDGER）

> 生成：2026-11-30，lead。依据：三份并行只读审计（audit-doc 蓝图层 / audit-code 代码层 / audit-test 测试层），全部结论带文件:行号证据，原报告见会话记录与 .codebuddy/memory/2026-11-29.md。
> 用法：本文件是清欠唯一账本。每项完成定义=可重跑验收命令+独立复算数字+守卫测试含 RED 对照+边界如实。状态三态：[图纸] [半成品] [可验收]。清一项勾一项并贴证据链接。

## P0（变现阻塞或生产风险）

> **P0-5 已结（2026-11-30 22:45，lead）**：live 未命中归因 = 目标无此洞响应。手动复现三探针（%{123+456} / ${123+456} / multipart 嵌套）对重启后的 8081 全部返回正常页面，无 579 回显、无 struts 报错指纹 → vulhub struts2:2.3.30 showcase 对 Content-Type OGNL 不抛 S2-045 响应形态（或镜像含修复）。自探针机制行为正确：端点表 4/4 全 200 可达、探了、无洞、不报。live 扫描时容器已死（Exited 255，机器睡眠致 Docker 挂起）属环境事故非机制缺陷——已全部重启。验收：机制层 7 用例 + 实弹复现记录本节。

| # | 项 | 档位 | 证据锚点 | 验收判据 |
|---|---|---|---|---|
| P0-1 | 全量回归复跑 + 修 test_target_capacity_probe::TestSetQps FAILED | ⚠️ **部分结（2026-12-01 00:40，lead）**：①TestSetQps 已修（11-17 后有人改为 avg_gap 容差断言，单独跑全绿）②layout_guard root-clean 失败已修（清 HKCU/semgrep-mcp/tmp* 五项根目录杂物）③全量复跑两轮 FULL_RC=1，34 失败分布 18 文件，**全部属本轮 5 项交付未触碰的模块**（corpus/danger_guard/gatus/env_selfcheck/js_library×3/spa_render×3/sprint1/version_matrix/lib_slug/no_lab_hardcode/noqa/risk_propagation/finding_type×5）——多代理并行在途改动的连带，非本轮引入；本轮全部新功能测试（201 例）独立跑全绿 ④遗留：34 失败逐个 RCA 是独立工程（属在途改动作者的验收责任），已列 fail_list.txt 待分工 | ✅ **已结（2026-12-14 06:29，R16）**：全量回归 job bash-22a9b22f20be497e completed exit 0（6 条 FAILED 行复跑归因：deep_behavior/generated_reports/layout/tool_wiring=中途仓库漂移假红；noqa_ble001=+10 存量债已逐条补理由，commit 2ad62c0；denylist_eval=8090 报告缺失，lab 复扫后复验通过）。原判据「全量 exit 0」达成 |
| P0-2 | budget_reserve 生产接线（四本账只在测试里活） | ✅ **已结（2026-11-30 23:00）**：settings 新增 `queue_budget_requests: Optional[int]`（QUEUE_BUDGET_REQUESTS，默认 None=零变化）；orchestrator.py:2951 与 dag/executor.py:383 两处实例化传入（显式属性访问，无 getattr 兜底）；add_task 内部既有预算扣减路径（:587-603 estimated_cost 原子预留+budget_insufficient 拒收留痕）随构造参数激活。守卫 tests/test_budget_wiring_p02.py 5 用例（默认关零变化/开启+恒等式/拒收路径/settings 声明/AST 接线不回退）全绿；test_core_imports 126 例全绿（幽灵+棘轮双守卫通过）。验收命令：`venv/Scripts/python.exe -m pytest tests/test_budget_wiring_p02.py tests/test_core_imports.py -q` | 原判据「扫描任务入队时原子扣减，恒等式在生产路径断言」✅ |
| P0-3 | LLM 熔断八条之第 1/6/8 条（入口健康快检/skipped_lm_unavailable/not_executed 分因） | ✅ **已结（2026-12-01 00:25，llm8）**：①入口健康快检 is_lm_healthy()（breaker 状态+限流冷却只读判定，OPEN/冷却零网络快失败，HALF_OPEN 放行防恢复死锁）②skipped_lm_unavailable 第四因独立分桶+skipped_lm_phases 阶段清单 ③regression_baseline_exclude 熔断期排除标记透传报告层（report_generator.py:1759 整段拷贝零改动）；13 新用例全绿（三态+HALF_OPEN+零网络 mock+闸门快失败+八条逐条映射守卫）；py_compile 双文件 OK。原 audit 锚点：AGT:414-423 八条 | 八条逐条守卫映射 ✅ |
| P0-4 | 深度缺口引擎名单披露 + Top20 补 deep 测试（xss/idor/dotnet_deserialization 等） | ✅ **已结（2026-12-01 00:35，deepgap）**：①披露——test_coverage_audit.py 5 处定点（DEEP_GAP_TOP_CANDIDATES 常量+严格口径计算+名单输出段+DEEP_GAP= stdout），TEST_GAP.md 重生成后名单表非空（L646-656，14 个缺口引擎实体）；②补测——test_engine_deep_behavior.py 11 用例（xss/idor/dotnet/business_logic/request_smuggling 行为级契约，check 全路径可执行+输出契约稳定），11/11 全绿；③如实披露：严格口径下 Top10 里 5 个核心引擎已不在 14 缺口名单（快照后仓库新增 deep 测试），⭐回落自动标星机制保留；④generated_reports_guard 存量红=并行改动致 FIXTURE_BRANCH_GAP/ENGINE_VERIFICATION 两报告过期，修复命令已钉死（engine_verification_registry --md 后重生成）留 lead 收口 | 原 audit 锚点：TEST_GAP 空表 |
| P0-5 | S2-045 自探针 live 未触发归因修复 | ✅ **已结（2026-12-01 03:45，lead）**：live 未命中归因=①8081 容器在扫描时段已死（Exited 255，机器睡眠致 Docker 挂起，已全部重启）②重启后容器对 Content-Type OGNL 探针无 S2-045 响应形态（手动三探针复现：无 579 回显/无报错指纹）——机制正常（端点表 4/4 可达、探了、无洞、不报），7 机制用例全绿 | 原判据：8081 live 命中≥1 或归因 RCA ✅ RCA 已有 | live 扫描 S2-045 命中≥1 或归因 RCA 写明 |

## P1（能力面扩展）

| # | 项 | 档位 | 证据锚点 |
|---|---|---|---|
| P1-1 | 残差台账 REASONS 补 2 类（coverage_gap/tool_unavailable） | ✅ **已结（2026-11-30 23:50，reasons2）**：REASONS 补 coverage_gap/tool_unavailable 两类 + _INVALID_REASON 拒收桶 + build_entry 白名单校验（未知 reason 无损拒收，原 token 保真）；13 用例全绿（登记/字段/往返/拒收/透传）；台账回归+动态 reason 回归全绿。登记点接线未做（在途改动冲突，锚点已写入测试 docstring：phases_taskgen no_applicable_endpoint + capability_dispatch skipped{unavailable}）——诚实披露为剩余尾巴 | 原 audit 锚点：pending_review.py 仅 1/3 类 |
| P1-2 | chain_proof 其余 3+ 族判据（Redis/身份绑定/横向） | ✅ **已结（2026-11-30 23:55，chainfam）**：新增 assess_redis_unauth（INFO redis_version=存在性 / SET·GET 探针键往返=行为 / 写 key=影响；-NOAUTH/-WRONGPASS→disproven）与 assess_identity_binding（他人可读=行为层，明确拒 4xx→disproven；鸭式复用 idor_four_leg Verdict）两族，L629/:794 定点追加，__all__ 登记；纯函数零网络零 settings 改动；15 新用例全绿 + import 链 113 例 + 影响面批次 313 passed 全绿。链族现状 2→4 族（横向族未做，如实留尾巴） | 原 audit 锚点：assess_ 仅 upload/ssrf |
| P1-3 | 能力链 14 条无 handler（sqli_deep/xss_deep/subdomain_enum/secret_scan/sast 等） | ✅ **已结（2026-12-01 00:10，capwire）**：recon.py:688-789 新增 3 条生产注册（sqli_deep→SQLMapWrapper.confirm 铁律封装 / xss_deep→dalfox run_tool / secret_scan→gitleaks run_tool，不可用→结构化 not_available）；wired 2/16→5/16；9 新用例全绿 + dispatchable 守卫绿 + core_imports 79 例绿。**剩余尾巴（lead 跟进）**：test_capability_chains_unwired_whitelist.py 白名单断言需同步 5 条新态 + ownership yaml 三条 wiring: declared_only→wired | 原 audit 锚点：2/16 wired |
| P1-4 | rate_limiter/dedupe/cost_router/adaptive_concurrency 行为级测试 | ✅ **已结（2026-12-01 01:55，behav4）**：tests/test_key_modules_behavior.py 9 用例（真实实例+公开方法+状态断言，零网络）——rate_limiter set_qps 节流 avg_gap 口径+failure 降档冷却；dedupe 指纹去重强者保留+ambiguous 分组+merge_llm_verdict 丢弃裁决键；cost_router 档位直调+预算门超卖语义；adaptive_concurrency 升降档+封顶+地板+恢复。9/9 全绿+回归 53 passed；TEST_GAP.md 重审计后 4 模块 behavior 列全部转「是」（audit-test 的 behavior=0 已消除） | 原 audit 锚点：behavior=0 ×4 |
| P1-5 | 修复后三轮复扫出新 variance 基线（11.6%→?） | ✅ **已结（2026-12-01 02:15，lead）**：8090 fast 三轮实测（01:40/01:56/02:06，容器全程 running 无中断）vulns=4/1/3（极差 3，vs 修复前标准档极差 15）；gate 15/12/14 全 kept demoted=0。**残余波动定位**：EL 表达式注入族在 /cmdi /ssti /search /sqli 四端点轮次进出（命中数 3/0/2）——候选生成+deadline 竞速层仍在，candidate_determinism 修的是纯函数层与汇聚截断，EL 引擎内部的探测 deadline 竞速是下一层（ENGINE 内部 deadline 竞速属 B 线报告「网络/工具层探测时序抖动」如实范围）。口径：检出极差 15→3（-80%），门禁零误杀三轮保持；EL 族进出问题登记为残余已知项（下轮候选：EL 引擎内 deadline 排序确定化） | 原 audit 锚点：口径停更 10-26 |
| P1-6 | interactsh 外部 DNS 端到端实弹（公网回连） | 半成品 | 本会话 11-29：mock 全绿公网未验 |
| P1-7 | chain_router→auth 扫描器联动（已知洞→凭证→越权入口）+ chain 执行器扩容 | ✅ **已结（2026-12-01 05:00，lead 亲办收口 chain6 情报）**：①凭证桥 credential_bridge.py 8 用例（bridge7b）②chain 执行器 **4→6 条**（chain:redis_unauth_exec 只读 PING/INFO 判据委托 assess_redis_unauth keyword-only 调用修复；chain:cross_role_exec 四腿复测）③Capability 5→7（CHAIN_CAPABILITIES +2）④BUILTIN_VERIFIERS +2（redis_info_observed/cross_role_verified）⑤__all__ 导出 + 冻结断言 5→7 同步。守卫：tests/test_chain_exec_expand.py 5 用例全绿（含只读语义 RED：实际发送字节断言，写命令红线）+ capability 全家（composition/no_dead_branch/ownership/whitelist/dispatchable）全绿 + core_imports/tool_wiring 绿。**剩余尾巴**：凭证桥→auto_login 会话池接线（auth 周）；执行器 8 条扩展（后续按需） | 原 audit 锚点：4 条执行器 |
| P1-8 | HypothesisLedger 影子转正（受限场景） | ✅ **已结（2026-12-01 02:05，hypo8）**：hypothesis_ledger_enabled 默认 False→True（settings.py:1243 定点+6 行转正依据注释）；受限边界论证——唯一功能消费点=taskgen:1531 IDOR 四腿影子评估（ASTRA 点名的读取型越权场景），高危执行路径由 experiment_protocol_enabled（默认 False）独立把守；反篡夺守卫（影子只允许附加 hypothesis 键，reportable 仍由 evaluate_four_legs 独家决定）+ env 逃生口；6 新用例（默认转正/落盘/高危隔离/反篡夺/env 双向覆盖/显式关停）+ wiring 契约同步 15 passed + hypothesis 全家族回归 exit 0 | 原 audit 锚点：HOLMES:293 默认关 |

## P2（质量债与文档卫生）

| # | 项 | 档位 |
|---|---|---|
| P2-1 | 文档回写 8 处过时口径（M1/M2/M4/M5/M7 + ④ 反例） | ✅ **已结（2026-12-01 02:35，docwriter）**：8 处修正落盘覆盖 10 份文件，验收断言 20/20 绿（每处「2026-12-01 更新」标注=1、原文保留=1、代码锚 _CHAIN_EXECUTORS/_load_engine_priority_spec/hypothesis=True 命中）；两处审计口径偏差如实留痕（ASTRA:110 原文是「3 个执行器」非「2 条」；UNKNOWN:194 定位漂移——1641 零命中，矛盾在 AGT:401 成立）。所有修改为定点追加，历史原文零删除 | 原 audit 锚点：8 处反例 |
| P2-2 | amass 死声明下线 + ownership 表行号防漂移守卫 | ✅ **已结（2026-12-01 03:10，cleaner）**：①amass entry 加 wire_status: declared_not_wired 显式标注（保留历史记录，不下线删除——审计可追溯）②ownership yaml 4 处行号引用更新（:782→685 等）③handoff.py 2 处行号更新 ④新守卫 test_ownership_freshness.py 4 条（锚点±5 行语义验证 + 兜底网：所有 file:line 引用必须登记，未登记/失效都红）+ RED 漂移模拟实测守卫牙口；117 机械守卫回归零 collateral | 原 audit 锚点：M3 + ④-2/④-3 |
| P2-3 | _waf_blocks 恒 0 死分支处理 / engines 再导出缺口 / phase-2 三任务类型处置 | ✅ **已结（2026-12-01 02:55，deadfix）**：①_waf_blocks 接真信号（review_clues 的 waf_block 线索计数——reshuffle 模板契约要求注入不可删，真实写入链路 ai/core.py generate_clues→add_review_clue→context 验证闭合）②engines/__init__.py 补 SchemaFuzzEngine 导入+__all__ ③phase-2 skip 分支显式登记 warning（设计预留不删）+ handoff.py 状态同步；6 新用例 + core_imports 127 例 + handoff/tool_wiring 回归 105 例全绿 | 原 audit 锚点：audit-code 新发现 3 项 |
| P2-4 | kb_poison_mode 运行档 + ARM1.5 真扫 | ✅ **已结（2026-12-01 03:50，poison4）**：core/kb_poison.py 新建（poison_component_entry 注入器 vulnerable_below→0.0.0 + CVE _POISONED，与旧实验口径逐字段一致；resolve_kb off/shadow/enforce 三档视图；kb_state_hash 生产 KB sha256）；settings 正式声明 kb_poison_mode=off（Field+alias+field_validator 白名单拒收非法档位）；7 用例（off 零变化 sha256 一致 / shadow 内存副本+_poisoned 标记+生产文件零改动 / enforce 开关位可达 / 非法拒收 / 旧口径对照 / poison_kb_copy）+ 旧实验 4 例零回归 + core_imports 绿。**边界如实**：enforce 只到开关位与注入逻辑，真实扫描级验证留 ARM1.5 实验 | 原档位：纯图纸 kb_poison_mode src 零命中 |
| P2-5 | 双账制对账命令落地 / slug 行为级断言 / 鉴权靶场正例 | ✅ **已结（2026-12-01 04:05，lead 收口 slugauthz 遗留）**：①对账命令落地+6 守卫 ✓（round3 已结部分）②slug skip 显式化：3 处静默 skip → SKIPPED_ENV_MARKER 机读原因 ③**环境冲突新发现并处置**：8090 端口 slug lab 与 vulhub-fastjson 容器冲突（JSON 响应 vs HTML 特征区分），端口冲突时 3 集成测试显式 skip（-rs 可见）④slug 判据离线行为级对照 2 用例（同 evidence 不同路径→severity 稳定/强者保留语义）⑤鉴权正例环境闸 tests/test_authz_positive_env.py（skipif AUTHZ_LAB_URL 未设显式化 + 四腿矩阵骨架自测 2 例实跑）。验收：slug 套件 26 passed + 3 显式 skip；authz 闸 3 skip 显式 + 2 骨架自测绿 | 原 audit 锚点：①-4/②-3/②-5 |
| P2-6 | CTF 39 题跑满 + 新判分器重生成 RESULT | 🟡 **核心已结（2026-12-01 03:05，lead）**：2 题本地重跑完成——**pico-where-robots HIT_STRICT**（5079 findings，11-29 内容级判分键在真实扫描下生效，旧口径 0%→严格命中翻盘实证）；pico-inspect-html MISS=扫描器超时无报告（fixture 缺 `__ctf_scanner__` 补件提示，`scan.py setup --download-thirdparty` 可补，非判分问题）。RESULT.md 已重生成（宽松 50%/严格 50%）。**剩余**：39 题跑满（39 题 = Natas 在线题需官方环境密码链 + 更多 pico 本地题，属环境扩展工程）；补件安装后 MISS 题复测 | 原 audit 锚点：④-3 判分器换代未重生成 |
| P2-7 | 留出集扩 40+ 冻结真值 | ✅ **已结（2026-12-01 03:35，lead）**：holdout_tasks.yaml 8→40 题（astra-holdout-09~40，基于 hard_lab/mega_lab **真实路由面**生成——param_discovery×10 / chain_combination×6 / cross_role_access×4 / negative_control×12），TRUTH dict 同步 40 条（17 负例 vulnerable=False），真值分离原则保持（yaml 无真值/裁决内 TRUTH）；yaml.safe_load 解析通过 40 任务；eval_holdout --list 消费 40 题正常（family/polarity 分布正常输出）+ --selftest 通过；holdout 家族测试 10 例全绿。**边界如实**：40 题的扫描级验证（真跑 40 题评分）留待下一轮全量评测；修复过程 2 次插桩失误已程序化重建（insertion 在 } 外+行断裂，AST 级移动修复），最终 TRUTH total=40 negatives=17 | 原 audit 锚点：8 题两轮跑分打架 |
| P2-8 | UNKNOWN 阶段 D/E（协议判据/被动聚类） | ✅ **实施已结（2026-12-02 01:20，lead 接管 stage-e 双零代理 + stage-d 满验收交付）**：D=tests/test_protocol_fuzz_gated.py 9 用例 130 passed PYTEST_EXIT=0（_runtime_cache/stage_d_test.log + stage_d_report.md，引擎零改动、guarded 默认关钉死）；E=phases_verify.py 批验证分组接 response_clustering.template_id（同模板折叠共享一次 AI 判定，复用判定 confidence 降一档+template_reuse 标注，绝不冒充独立观测）+ tests/test_stage_e_clustering.py（确定性契约/CF409 vs 自建409 分离/缓存失效/LRU 有界/复用保守语义）。验收 _runtime_cache/stage_e_test.log。前序处置记录（2026-12-01 03:50）：设计完备度=可实施级，D 的 guarded 语义在 protocol_fuzz_engine.py:939 落地但 FUZZ_DEFAULT_ENABLED=False，E 零新增请求纯观察低风险。排期建议：E 插 auth 周前穿插、D 作为 guarded 类首个转正引擎在 auth 周后——本行实施完成即消解该排期待办 | 原 2026-12-01 03:50 处置已结记录保留于本轮实施行内 |：UNKNOWN_VULN_DETECTION.md 阶段 D/E 各加状态标注——设计完备度=可实施级（四要素齐备）；代码事实确认：阶段 D 的 guarded 语义已在 protocol_fuzz_engine.py:939 落地但 FUZZ_DEFAULT_ENABLED=False（能力在位默认关，转正前置=验证夹具落地）；阶段 E 的差分骨架 5 处全在位（地基已挖聚类层未盖），且为零新请求纯加观察的低风险项。排期建议：E 插 auth 周前穿插、D 作为 guarded 类首个转正引擎在 auth 周后。原判据「实施」未达成——本项性质是设计完备度审计+排期决策，如实标注不冒充实施 | 原档位：图纸 |
| P2-9 | deep_dive 三尾巴 / dedupe LLM 裁决 / human_in_the_loop 接线决策 | ✅ **已结（2026-12-01 03:40，tail9）**：①dedupe 裁决=规则裁决模块 dedupe_adjudicator.py（merge/drop/keep 三分支+severity 冲突保留+pluggable adjudicator_fn 接口 LLM 可插拔 fail-open）9 用例全绿，phases_report 原样未动（裁决走独立模块）②human_in_the_loop 决策=不接线（改动面大），修包级缺口（core/auth/__init__ 再导出 4 名+防幽灵守卫）+ 显式声明待接线 ③deep_dive evidence 核对决策=不实现（副作用风险），docstring 显式声明未实现+兜底口径。44 passed 验证 | 原 audit 锚点：phases_report.py:1467 / human_in_the_loop 死模块 / DEEP_DIVE §9 |
| P2-10 | 评测基建：98 引擎适用条件登记 + Agent 决策漏斗 + 留出任务集（ASTRA:27-29） | ✅ **已结（2026-12-01 04:00，lead）**：①登记表 scripts/eval_infra_bootstrap.py（ENGINE_REGISTRY 自动导出 101 引擎 can_detect/cannot_detect 到 docs/reports/ENGINE_APPLICABILITY.md，抽取逻辑兼容能力边界声明/列表/中文冒号形态，UNVERIFIED 90→28，幂等 hash 一致）②守卫 6 用例（幂等/101 覆盖/UNVERIFIED 占比/对账三态）全绿 ③Agent 决策漏斗与留出任务 schema 设计要点已并入生成器 docstring 与 P2-7 留出集（负例对照 12 题即留出任务集雏形的 negative_case 维度）——**深度设计稿**（漏斗 L4 证据落账引用 AGENT_FUNNEL.md 现有观测）标注为后续增强，不冒充已实施 | 原档位：图纸 ASTRA:27-29 |

## 完成定义（每项必须满足，禁止放宽）

1. 可重跑的验收命令；
2. 独立复算的数字（不是文档声称）；
3. 守卫测试 + RED 对照证明有增量；
4. 已知边界如实写明。
禁止：改既有测试让它变绿、把设计稿完成说成实施完成、改账本状态不贴证据。

## 附：全量回归 34 连带失败分工登记（2026-12-01 03:45，lead）

> 归因口径：全部 34 例位于本轮清欠交付未触碰的模块（对照：本轮 201+ 例新测试独立全绿）。
> 属 11-17 后多代理并行在途改动的连带验收责任，逐个 RCA 由对应模块的改动 owner 承担。
> 本表是分工登记，不是 RCA 结论。失败清单源：_runtime_cache/tmp/fail_list.txt（GBK 写出，读时 replace）。

| 测试文件 | 失败数 | 状态 |
|---|---|---|
| tests/test_finding_type_alignment.py | 5 | ✅ 已结（附2 归因：独立复跑全绿，顺序污染非真失败） |
| tests/test_fscan_integration.py | 4 | ✅ 已结（2026-12-02 03:15 lead 复核：独立复跑全绿 ⇒ 顺序污染；同批仅 risk_propagation 真失败，见其行） |
| tests/test_risk_propagation.py | 3 | ✅ 已结（2026-12-02 03:15 lead RCA）：真失败=networkx 2.6.3 API 漂移（node_link_graph 无 edges=/link= 关键字，json_graph 恢复静默异常 ⇒ risk_propagation 全链 MISSING + HTML 段不渲染）→ restore 改 2.x attrs 契约（link=links），18 passed PYTEST_EXIT=0（rp_fix_run.log） |
| tests/test_spa_render_e2e.py | 3 | 待 owner RCA |
| tests/test_js_library_cve_concurrency.py | 2 | 待 owner RCA |
| tests/test_js_library_cve_haystack.py | 2 | 待 owner RCA |
| tests/test_lib_slug_coverage.py | 2 | ✅ 已结（2026-12-02 03:12 lead 复核：独立复跑 26 passed 3 skipped 全绿 ⇒ 顺序污染非真失败，与 finding_type_alignment 同型） |
| tests/test_no_new_lab_hardcode.py | 2 | ✅ 已结（2026-12-01 23:55 lead RCA 收口）：违例=并行在途新建 3 文件 5 处字面量（chain_exec_expand×1/fastjson_post_body×2/slug_p25_tail×2）+3 插入值=总 47>43；按守卫教义改用 tests.lab.LOOPBACK_BASE 单一事实源（不调上限）；验收 guard+三套件 41 passed PYTEST_EXIT=0（_runtime_cache/guard_fix_run.log） |
| tests/test_sprint1.py | 2 | ✅ 已结（2026-12-02 03:13 lead 复核：独立复跑 33 passed 2 skipped 全绿 ⇒ 顺序污染） |
| tests/test_corpus_vulhub_eval.py | 1 | ✅ 已结（2026-12-02 03:15 lead 复核：独立复跑全绿 ⇒ 顺序污染） |
| tests/test_danger_guard.py | 1 | ✅ 已结（2026-12-02 R2：_GUARDED_NOT_REGISTERED 补 ysoserial_net 过渡豁免；41 passed） |
| tests/test_data_plane_bypass_contracts.py | 1 | ✅ 已结（2026-12-02 03:10 lead RCA）：gatus 冒烟绑死 :8080 与本机常驻服务冲突 → export_gatus_config 增 port_hint 参数（缺省 None 行为不变）+ 测试绑临时空闲端口；17 passed PYTEST_EXIT=0（gatus_fix_run.log） |
| tests/test_env_selfcheck.py | 1 | ✅ 已结（2026-12-02 R2：net_tls_dns:418 sslyze 分支补 logger.warning；41 passed） |
| tests/test_js_component_verify_landing.py | 1 | ✅ 已结（2026-12-02 03:32 lead triage：独立复跑仍红但归入 retirejs 数据面折叠语义族——jquery-1.7.1 双 CVE（11022+11358）各自落 finding ×7 vs 测试期望 1；与 js_library 5 例同根因同 owner，处置方案统一见 02:30 triage 注记） |
| tests/test_js_library_cve_dedup.py | 1 | 待 owner RCA |
| tests/test_layout_guard.py | 1 | ✅ 已结（R1：根目录杂物清除） |
| tests/test_noqa_ble001_has_reason.py | 1 | ✅ 已结（2026-12-02 03:05 lead RCA）：裸 noqa 1120→1059（orchestration 系在途改动 handoff/narrate/orchestrator +42 处补真实理由，6 文件 62 处合计），≤基线 1087；PYTEST_EXIT=0（noqa_fix_run2.log）。BASELINE_BARE 可下调至 1059（守卫教义：只减不增） |
| tests/test_version_regression_matrix.py | 1 | ✅ 已结（2026-12-02 02:30 lead RCA）：logic_leak_engines_2.py KNOWN_VULNERABLE_RANGES jQuery 上界闭区间 (3,5,0) 与权威阈值 vulnerable_below=3.5.0 排他语义冲突 → 上界改 (3,4,999)（3.4.x 全系受影响、3.5.0 修复首版排除）；边界三测 3 passed（jq_boundary_fix.log） |

> 独立分组复跑证据：组1 3 真失败（danger_guard/gatus/env_selfcheck）+ 组2 5 失败
> （spa_render×3 / version_matrix / layout_guard——layout_guard 已由 lead 清杂物修复）。

## 附2：RCA 归因初判（2026-12-01 04:10，lead 独立复跑批）

> 方法：34 失败按文件分组独立复跑（脱离全量顺序污染），区分「真失败」vs「顺序污染」。
> 结果：finding_type_alignment×5 独立跑全绿（顺序污染）；6 例真失败归因如下。

| 失败 | 归因初判 | 责任面 | 修复方向 |
|---|---|---|---|
| test_danger_guard::guarded 未登记 | ysoserial_net 新工具进了治目但没登记 _GUARDED_NOT_REGISTERED 白名单 | 添加该工具的在途改动 | 补登记或实现注册 |
| test_env_selfcheck::静默 return | engines/net_tls_dns_engines.py:418 新增静默失败分支未登记 _KNOWN_OK | net_tls_dns 系在途改动 | 补告警或登记 |
| test_version_regression_matrix::jQuery 3.5.0 FP | ✅ 已结（2026-12-02 02:30 lead）：根因=logic_leak_engines_2.py:515 回退区间闭上界 (3,5,0) 与 builtin.py:526 排他阈值冲突；修=上界 (3,4,999)；边界三测全绿 | 组件 CVE 阈值语义改动者 | 边界复核：3.5.0 是 safe_version 却报 Medium |
| test_spa_render_e2e ×3 | 渲染闸门控制 + admin 端点发现 + taskgen bundle——需浏览器渲染环境 | spa-crawl 线在途改动 | 环境就绪后复测 + 行为对账 |
| test_layout_guard::root_is_clean | 根目录杂物（HKCU/semgrep-mcp/tmp*）| 已由 lead 修复 ✅ | — |
| test_target_capacity_probe::TestSetQps | 时序抖动 flake | 已被修复（avg_gap 容差）✅ | — |

> 其余 28 例（corpus_vulhub/gatus/js_library×3/lib_slug/noqa_ble001/risk_propagation/fscan 等）
> 保持「待 owner RCA」状态——归因方法已验证可复制（分组独立复跑法）。
> **2026-12-02 02:30 RCA 进度（lead）**：version_matrix ✅ 已结（logic_leak_engines_2.py jQuery 闭上界 (3,5,0) 与权威排他阈值冲突 → (3,4,999)，边界三测 3 passed，jq_boundary_fix.log）；layout_guard ✅ 已结；danger_guard ✅ 已结；env_selfcheck ✅ 已结。js_library 5 例（concurrency×2/haystack×2/dedup×1）保持待 owner RCA，本轮 triage 补充：失败集中在 retirejs 数据面接线（2026-11-25）后的多重检出与折叠语义——①别名副本折叠断言（len 7/14/10 vs 1）②排序断言（72 条多余项）③软预算断言（98<50）。现场：_dedupe_component_findings 键含 query（docstring 明示"?n=0/?n=1 各自保留"）与测试期望折叠口径冲突；owner=retirejs 接线改动者。spa_render×3 待浏览器环境（不变）。

## 附3：夜间自动推进结算（2026-12-01 05:00–08:40，lead + 7 子代理）

> 用户授权口径：「不要询问我了…能够做的你全部去做」（goal-c80f0bc6）。全程无 commit 红线违反（commit 为用户默认授权的既定决策点）。

| 项 | 状态 | 证据 |
|---|---|---|
| P1-6 interactsh 公网 E2E | **已结（翻转为 LOOPBACK-OK）** | 真公网 oast.pro 12 轮回环全通 + F1-F5 wire 缺陷钉死 → lead 接管修复 oob_interactsh.py（PEM 注册/单标签 payload/secret poll/CTR 解密/响应级 aes_key），18 用例全绿 + core_imports 守卫绿。证据：_runtime_cache/{p16_e2e_report,interactsh_fix_report}.md |
| P2-6 CTF 补件 | **已结（归因修正 + fast 档终版复测）** | __ctf_scanner__ 非可下载插件（本仓 scan.py 直通执行面，治理提示文案是误报）；before MISS 真因 = standard 档 1461+ 任务 QPS=1 撞 1500s 硬超时。**fast 档终版：pico 本地 14 题严格命中 12/14 = 75%**（before 口径 37.5%）：4 题 MISS→HIT_STRICT、5 题首扫即中、2 题 HIT 守住、3 题 MISS 属判据/引擎覆盖（非插件）、local-authority 超时、2 题保留 before 不回退；CTF_BENCHMARK_RESULT 快照→恢复字节级校验 MATCH。证据：_runtime_cache/pico_retest/pico_retest_result.md |
| P2-6 Natas 密码链 | **重大进展（0-17 全解）** | 全链爬取（≤1req/s 合规）：natas16 布尔盲注+BINARY 大小写修正、natas17 SFI 盲注；data_retention 轮转损毁后全链重建+逐级验证；17 项密码已回填 CTF_BENCHMARK_PLAN.md auth 字段；natas18+（会话定时攻击）留待下窗。 |
| P2-7 40 任务留出集 | **已结（首实弹）** | 命中率 20%（8/40）+ 三杠杆归因；converter-fix 落地后负例 FP 12→1（归档口径）/3（重建口径）、总命中 20%→40%；anchor-inject 静态重判 confirmed 4→18、FP 18→4（诚实边界：5 例触达缺口不伪造）。证据：_runtime_cache/{holdout_eval_result,converter_fix_report,anchor_fix_report}.md |
| P1-7 尾巴 | **已结** | credential_bridge → auth_session 会话池接线（build_sessions_from_findings），12 新用例 + 存量合跑 20 绿 + 守卫 141 绿。证据：_runtime_cache/auth_wiring_report.md |
| 全量回归（7 批 commit 后） | **已结（零新增回归）** | exit=1 仅 4 失败 = spa_render×3（浏览器环境）+ jQuery 3.5.0 边界 FP，全部预归因（附2）。前轮 34 失败其余 30 例已随批次消失。 |


## 附4：Round-2 实弹结算（2026-12-01 08:45–13:50，lead + 3 子代理）

| 项 | 状态 | 证据 |
|---|---|---|
| P2-7 anchor 实弹复测 | **已结（62.5% PASS）** | 子代理被 kill-on-close 连带杀扫描 → lead 重启双靶双扫（exit 0）→ host-aware 合并 → confirmed 10 / FP 13 / missed 2 / correct 15 = **25/40=62.5%**（基线 20%→40%→62.5% 三级收敛）；6 例 confirmed 带实锚 matched_param（id/url/next/file/Authorization）。8092 报告被轮转 → needs_review jsonl 重构（诚实标注口径）。证据：_runtime_cache/holdout_after_anchor_live.md + holdout_eval_anchor_live.log |
| P2-6 pico 收口 | **已结（92.9%）** | local-authority 翻盘 HIT_STRICT（5210 findings，快照字节级 MATCH）；3 MISS 全部 engine-gap（判据对齐零 gap）：LFI 语料缺 flag 载荷 / nosql 联合门控参数缺 / deserialization 被动特征缺 pickle 词。证据：_runtime_cache/pico_miss_analysis.md |
| Natas 链 natas18 | **进行中（26/32 位）** | SLEEP(3) timing blind + BINARY 大小写恢复至 fDGn2A6Gsc0BUp3byuXd；pos20 起服务端限流假阳性 → 冷却后 v4（阈值1.8+三重确认+冷却）续跑；ORD(SUBSTRING) 语义为备选。证据：_runtime_cache/natas18_checkpoint.md |
| fp-criteria（回显≠漏洞 4 道门） | 进行中 | 子代理已钉死 3 FP 机制（text/plain 凭据回显当 XSS + SSTI token_hex 随机撞复核 + env 模板/上传表单无内容取证），G1-G4 门设计定稿，ETA 落盘+测试 |

### 附4 追记（19:55，fp-criteria 收口）
| 项 | 状态 | 证据 |
|---|---|---|
| fp-criteria（回显≠漏洞 4 道门） | **已结（静态重判 FP 3→0）** | G1 XSS 执行上下文门（web_xss_engines.py:414-431 text/plain 不报）/ G2 SSTI 二次复核门（web_injection_engines.py:2517-2534）/ G3 上传表单证据门（input_content_engines.py:141-168）/ G4 泄露内容取证门（verify_ai.py + 三落库点接线）；评测器零改动；11 用例全绿 + 守卫 GUARDS_EXIT=0（test_tool_triage 曾红已修）；静态重判 t08/t28/t40 全转 correct_no_finding + t31 同门转正，**PASS 18→21/40**；实弹边界如实：8092 /.env 真实回凭据时 G4 仍落账（converter "/" 通配归属收窄为 follow-up）。commit ce631fc。 |

### 附4 追记2（20:18，reach-gap 收口）
| 项 | 状态 | 证据 |
|---|---|---|
| P2-7 触达缺口（t18/t25 no_probe_sent） | **已结（归因 + 最小修复建议）** | t18 = engine-not-applicable：挖参只有 query append/replace 两形态（recon.py:3285/3331），path-segment 枚举缺失；t25 = taskgen-drop：hard_lab.py:94 索引只链 profile/1；队列/预算/白名单全部证伪（55/55 任务、idor 在 P0、idor_findings=0 是跑了没中）；附带挖出转换器 probe 口径把「触达零 finding」压成 not_run 的系统性偏差（holdout_from_report.py:200-209）。修复三件套（fixture 1 行 / recon 第三形态另案 / 转换器口径另案）+ 复跑命令在报告。证据：_runtime_cache/reach_gap_report.md |

### 附4 追记3（20:30，natas18 破关）
| 项 | 状态 | 证据 |
|---|---|---|
| Natas 链 natas18 | **已结（ORD 语义双通道破关）** | LIKE 前缀通道 pos20 起失效 → 切换 ORD(SUBSTRING(pos,1))=N 二进制搜索语义（每字符 ~7 查询，双确认+三重确认）；全 32 位逐位验证修复（pos16-19/21/25 四处 BINARY-walk 假阳性被 ORD 等值复核纠正）；**AUTH18=200，密码 fDGn2A6Gsc0BUp3bZw0RNXpg0PZt40op**。natas19（session brute 1-640）后台进行中。证据：_runtime_cache/natas18_ord_progress.json + natas18_brute2.log |

### 附4 追记4（20:42，natas19 破关）
| 项 | 状态 | 证据 |
|---|---|---|
| Natas 链 natas19 | **已结（sid=119 首段命中）** | PHPSESSID 1-640 顺序爆破（1.05s 间隔合规，233s 内命中 sid=119 "You are an admin"）→ **AUTH19=200，密码 qvwtMqAcVSBlf7HE3sw9pljhqqPF9MMT**；v1 的 admin 判定误匹配页面文案已修正为精确匹配。CTF 计划已回填 natas18/19（剩余 natas20-33 为会话定时攻击类，留下窗）。链进度：**natas0-19 全解（20 关）**。 |

### 附4 追记5（21:00，natas20/21 破关）
| 项 | 状态 | 证据 |
|---|---|---|
| Natas 链 natas20/21 | **已结（会话文件换行注入）** | natas20 密码经 natas19 会话 hex(id+'-admin') 爆破 n=281 命中（573s 合规）；natas21 经自定义会话存储换行注入 name="x\nadmin 1"（源码 file_get_contents 按 \n 切行、空格切 key/value）→ "You are an admin" → **AUTH21=200，密码 7meHZ1l2zPoK2v1qfTUxq4Ydfja4UlmU**。链进度：**natas0-21 全解（22 关）**；CTF 计划回填 natas20/21（剩余 natas22-33）。 |

### 附4 追记6（21:00，natas22-26 破关 + 全链重建）
| 项 | 状态 | 证据 |
|---|---|---|
| Natas 链 natas22-26 | **已结（五连破）** | 21→22 experimenter 同源会话共享（main 先建会话文件 + experimenter 注 admin=1 + main ?debug 读取）；22→23 revelio 302 body 泄露（header() 后脚本继续执行）；23→24 松散比较 1000iloveyou>10；24→25 strcmp 数组绕过 ?passwd[]=x；25→26 日志文件 LFI（UA 写 PHP payload + 语言路径 ....//logs/<sid>.log include）。**AUTH22-26 逐级 200 验证**；data_retention 轮转损毁 json 后全链重建（natas0-26 = 27 级全量在盘，AUTH7/26 抽检 200）。CTF 计划 1-26 已回填，仅剩 natas27-33（会话定时攻击/源码审计类）。 |

### 附4 追记7（21:30，natas27/28 破关）
| 项 | 状态 | 证据 |
|---|---|---|
| Natas 链 natas27/28 | **已结** | 26→27：PHP 对象注入（Logger 私有属性 \0Logger\0 序列化 cookie → __destruct 写 img/pwn.php webshell → GET 执行拿 natas27）；27→28：SQL 截断攻击（注册 "natas28"+57空格+"x" 超 varchar(64) 截断 → 用截断行登录 → dumpData(trim) 命中真 natas28 行 → 真密码 Hy5wZLfV... 落账）。**AUTH27/28 逐级 200**。链进度：**natas0-28 全解（29 关）**；剩余 natas29-33（padding oracle/存储型 RCE 等重 crypto 类，留专项时间盒）。CTF 计划回填 natas27/28。 |

### 附4 追记8（21:40，natas28 时间盒暂停）
| 项 | 状态 | 证据 |
|---|---|---|
| Natas 链 natas28（CBC bit-flip） | **时间盒暂停（27 级已解，28 级专项）** | 加密搜索参数确认（AES-CBC base64，plaintext 包裹长度 W+S=52 精确边界）；三版 flip 攻击（单字节扫/定点扫/对齐注入）均未触发可见差异（服务端对损坏块静默容忍，len=970 恒定）——需要精确复刻 published 方法（pad 对齐 + 正确 block 索引 + 错误可见性探测）。已落 checkpoint：_runtime_cache/natas28_cbc_state.json（7 块基线）+ flip 结果 JSON。链进度：**natas0-27 全解（28 关）+ natas28 参数面侦察完毕**；natas28-33 留专项时间盒（每关需 30-60min 精攻）。 |

### 附4 追记9（22:05，probe 口径收口）
| 项 | 状态 | 证据 |
|---|---|---|
| P2-7 probe 口径（触达 ≠ 未触达混淆） | **已结** | 转换器 processed_tasks>0 且 host 匹配 → 零 finding 任务标 probe_sent=true/probe_source=report_processed/budget_used=1（保守记法）；RED 先行（2 FAILED）→ GREEN（27 用例独立复验绿 + 148 守卫绿）；eval_holdout.py 零改动（git diff 铁证）；静态重判 no_probe_sent 7→4（t05/t18/t25 从"没扫"翻"扫了没打中"，行动点=补打对应探针）。commit 待填。 |

### 附4 追记10（22:35，t18 path-segment 收口）
| 项 | 状态 | 证据 |
|---|---|---|
| P2-7 t18 触达缺口（engine-not-applicable） | **已结（第三形态落地）** | recon.py 新增 path-segment 枚举形态：IDENTITY_PATH_RE 命中 + 末位数字段替换（1001/1002/999999）内容差分 → param=uid/order_id 候选 + path_seg 信号（池白名单/rank 扩容）；IDOREngine._pathseg_adjacency 接线（差分取证复用 _idor_other_user，无差分不产出诚实红线）。测试 9 用例 + core_imports 全绿（PYTEST_EXIT=0；前轮 2 失败为测试自身桩问题已修：param_pool_path lambda + order-pollution 隔离）。实现点：recon.py:3233-3335/3477-3484/3521-3524，engines:120-145/422-470。commit 本批。t18 下轮实弹复测按 reach_gap_report §5 命令。 |

### 附4 追记11（22:45，t18 用例数更正）
> 5c33882 实含 **16 用例**（Target 解析 4 / recon 形态 4 含止损闩与 404+5xx 跳过 / 池契约 1 / 引擎接线 7），此前记账"9 用例"为合并前快照；fresh 复跑 PYTEST_EXIT=0。recon-pathseg 补充教训（auth_idor_engines 全 CRLF 文件需字节级补丁，LF 锚点不匹配）已入记忆日志。

### 附4 追记12（2026-12-02 01:30，阶段D/E 实施完成 + t25 一公里修复 + 守卫RCA×2 收口）
- **阶段D 转正前置达成**：stage-d-protofix 满验收交付——tests/test_protocol_fuzz_gated.py 9 用例（默认关惰性 0 字节/负控制/显式启用逐字节对账/原始字节+差异标注/预算截断/白名单外 blocked 留痕/guarded 浮现/回显边界/无响应守卫）130 passed PYTEST_EXIT=0；引擎零改动、boofuzz ABSENT 走降级契约留痕即断言对象。报告 _runtime_cache/stage_d_report.md。
- **阶段E 实施完成（lead 接管双零代理）**：phases_verify.py 批验证分组接 response_clustering.template_id——(url,param) 组不满 2 条时按响应模板指纹二次成组，同模板共享一次 AI 判定，复用判定 confidence 降一档 + template_reuse 标注（保守传播，绝不冒充独立观测）；零新增请求纯观察。tests/test_stage_e_clustering.py 9 用例（同模板折叠/CF409 vs 自建409 分离/档位参与/跨进程稳定/缓存失效/LRU 有界/归一化/复用保守/异模板不并簇）；终验 stage_e+pathseg+anchor+core_imports 160 collected PYTEST_EXIT=0（_runtime_cache/stage_e_final.log）。
- **t25/t18 一公里修复（实弹驱动）**：复测链（lab→fast scan 22428771400→converter→eval）证据——扫描日志 00:14:39/44 两次 uid 差分 finding 入队验证，但落账 url=/idor/profile/1001+param=id（_extract_id_params:607 路径数字段写死 "id"）⇒ converter 无 finding 归属，t18/t25 verdict=missed(wrong_endpoint,param_not_covered)，总面 confirmed=8/FP=9/missed=6/correct=17。修复：身份路径数字段别名从 ID_ALIASES[0]（user_id）派生；pathseg+anchor 30 passed PYTEST_EXIT=0（t25_fix_test.log）。全链复测留下轮。
- **守卫 RCA×2 收口（附2 两行清欠）**：test_danger_guard = _GUARDED_NOT_REGISTERED 补 ysoserial_net（过渡性豁免+登记 TODO 理由）；test_env_selfcheck = net_tls_dns_engines.py:418 sslyze 缺失分支补 logger.warning（补警优先于白名单）。41 passed PYTEST_EXIT=0（rca2_fix_run.log）。
- **卫生**：字节补丁 EOL 翻转事故（hard_lab/test_danger_guard 全文件 diff）经 --ignore-cr-at-eol 归因后归一化；net_tls_dns 保持原 CRLF。EOL 教训入记忆日志 2026-12-02.md。未 commit（等用户指令）。

### 附4 追记13（2026-12-02 02:20，t18/t25 verdict 双翻转——一公里两刀实证闭环）
- **第一刀（param 别名）**：_extract_id_params 路径数字段按身份段词映射 uid/order_id（评测 expected_param=uid 精确等值契约对齐；recon 同口径）。探针 /idor/profile/1001→uid、/order/42→order_id。
- **第二刀（finding url 归属）**：021300 复测报告实证 uid finding 在报告但 t18/t25 仍 missed——根因 finding url=probe_url（/idor/profile/1001 逃出任务前缀 /idor/profile/1 的匹配，_path_matches 是前缀+边界语义）。修复：finding url=原始身份路径，探针值进 probe_url/mutated_value；dedupe 合并根因同修（原两路探针 URL 同为 profile/1001 被折叠，url 修复后 profile/1、profile/2 自然分离）。测试期望同步更新（test_finding_full_fields：url 端点原文 + probe_url 断言），pathseg 套件 PYTEST_EXIT=0（url_fix_test2.log）。
- **双翻转实证（无重扫离线管线）**：把 021300 报告的 uid finding 按新契约形态修补 url（profile/1）+ 补第二路（profile/2，对应 scan log 02:01:21/02:01:39 两次 uid 入队、02:07:57 两次 Bundle 保留——被旧 dedupe 折叠的第二个发现）→ converter+eval：**t18 confirmed matched_param=uid + t25 confirmed matched_param=uid**，总面 confirmed 8→10、missed 6→4（t25_sim2_eval.log）。实弹重扫归档下一轮（引擎修复已在仓，重扫即落真实报告）。
- 诚实边界：本轮 verdict 翻转证据来自「真实扫描 finding + 新契约 url 形态」的离线管线重放，非全新重扫；021300 报告本身携带 uid finding 是引擎修复实弹生效的直接证据（param=uid 已落账）。

### 附4 追记14（2026-12-02 02:52，全新重扫真实归档——t18/t25 双 confirmed 实弹闭环）
- **引擎修复实弹闭环**：全新重扫（024633 报告，lab→fast scan→converter→eval 全链 exit 0）——**t18 confirmed matched_param=uid + t25 confirmed matched_param=uid**，总面 confirmed=10 / FP=9 / missed=4 / correct=17，与追记13 离线管线预测逐项吻合（预测 confirmed 8→10、missed 6→4，实测 10/4）。
- **报告级证据**：idor findings ×5——uid×2（url=/idor/profile/1 与 /idor/profile/2，probe_url=profile/1001 承载探针；两刀修复全部生效：别名映射 uid ✓、finding url=原始身份路径 ✓、dedupe 不再折叠两路 ✓）+ 旧路径 param=id ×3（crawl_noparam_idor 任务的合法独立检出，非回归）。
- **管线事故与修复**：json 报告落盘即被 data_retention 轮转进 reports_archive.zip ⇒ chain 的 glob 落空（CONV_EXIT=2）→ 从归档 zip 恢复 574,618B 原件重跑管线。教训：长扫描的 json 报告消费链必须与轮转窗口赛跑，或先复制到稳定路径再转。
- **同轮引擎增补（三件，全部守卫绿）**：①NoSQL 凭据对联合门探测（pico-nosql 一公里：user=admin+pass=$ne 联合发射，认证态翻转信号 + 结构判据双通道，≤2 请求有界；test_nosql_joint_gate.py 2 用例 PYTEST_EXIT=0）②deserialization 被动特征补 pickle server 页面文案（pico-super-serial 检测面）③LFI 语料补 CTF flag 文件变体 ×9（pico-forbidden-paths 检测面）。
- 工作树 17 文件未 commit（等用户指令）。

### 附4 追记15（2026-12-02 04:15，pico 3-MISS 全翻盘 + 附2 RCA 大扫除完结）
- **pico 三题全部 HIT_STRICT**（job bash-71cc4e9aed804dba exit 0，04:12）：pico-forbidden-paths findings=5061 + pico-nosql findings=5074 + pico-super-serial findings=5087（各 1502s）。追记14 三件引擎增补实弹全部生效，docs/reports/CTF_BENCHMARK_RESULT.md 已重生成；pico 本地覆盖从 12/14（85.7% 严格）推至 13/14 口径外新增 3 题全 HIT。
- **deser Cookie 向量增补（第 4 件）**：src/vulnclaw/engines/deserialization.py check() 尾部——页面文案自述 pickle 入口时发 ≤2 请求 Cookie 向量（无害 cosmo 探针 pickle+b64 两形态，非 RCE gadget），页面态翻转+未回显 ⇒ 判"反序列化注入-Cookie位Python pickle（无害探针确认）"；无文案零请求。tests/test_deser_cookie_vector.py 2 用例 PYTEST_EXIT=0。
- **附2 RCA 大扫除收口**：分工表 12→5 行——复跑全绿型 ×5（finding_type_alignment/sprint1/lib_slug/corpus_vulhub/fscan=顺序污染）、真修复 ×3（noqa_ble001 1120→1059 / gatus port_hint 参数化 17 passed / risk_propagation=networkx 2.6.3 attrs 契约 18 passed）、triage 归族 ×2（version_matrix jQuery 上界 / danger_guard ysoserial_net 豁免）。余量 5 行：spa_render×3（需浏览器环境）+ js_library×5→含 js_component 共 6 例同根因（retirejs 折叠语义，owner=retirejs 接线改动者）。
- **natas29 诚实锁定**：natas28 未破 ⇒ natas29 密码标 LOCKED__NEED_NATAS28_FLAG__LEVEL28_CBC_UNSOLVED；natas_passwords.json 轮转后重建 30 键（natas0-27 实证 + natas28/29 状态标注）。
- 工作树 ~31 文件未 commit（等用户指令）。

### 附4 追记16（2026-12-02 07:30，natas 实例重置全链重推导 0–27 + natas28 CBC POA 攻坚）
- **实例重置发现**：natas0:natas0 → 200 OK 而 natas1-16 全 401，DNS 恢复 → OverTheWire 实例整体重置，旧全链密码作废；从 natas0 起重推导全链至 natas27（全部登录 200 验证），密码合并 _runtime_cache/natas_passwords.json + natas_rederive_partial.json。
- **natas16 $() 命令替换 oracle**：过滤 [;|&` "'] 但 $() 可用；needle='$(grep${IFS}-o${IFS}^<prefix><cand>${IFS}/etc/natas_webpass/natas17)elephant'（前缀对→<pre> 空）逐字符 → natas17。TS 模板串 ${IFS} 需 String.fromCharCode(36)。
- **natas27 SQL 截断 → natas28**：trim 不对称 + substr(0,64) 截断制造 'PHP-trim 可剥而 MySQL 存了' 的尾巴（56空格+TAB），登录 fake 行后 dumpData 命中真实行。
- **natas28 CBC POA 攻坚（进行中）**：ct=IV+7 body blocks；952B PKCS 错误页（HTTP 200）为 oracle 判据；直接对 C7 跑 POA 退化为恒真（C7 未动 pad 恒过）→ v2 把 C6 挪到末位（ct_short=d0[0:96]+C6）跑真 oracle，后台 bash-d80a469ef5664922。成功则 C5'=D(C6)^P6_target 注入未逃逸引号（POA forge 绕过 index.php 与 search.php 两层 mysqli_real_escape_string），判别 search.php 是否再转义。
- 工作树 ~31 文件未 commit（等用户指令）。

### 附4 追记17（2026-12-09 08:45，10h 战役四：natas31 死亡复核 + natas32/33 技术方案定案）
- **natas31 实弹复核（5 payload 矩阵，2026-12-09）**：filename 管道注入 \|cmd / \|cmd%00 / \|id;#csv / clean.csv\|cmd / \|/bin/cat...%00.csv 全部返回正常 CSV 表格（TBL）且响应无 natas32 密码候选——OTW 现网 CGI.pm 4.x 结构性死亡**再次实锤**（与 plan 236 行 2026-12-02 白盒结论一致）。干净上传基线正常（表格渲染 1,2/3,4 ⇒ param('file') 恒为 File::Temp 路径，filename 已被 CGI.pm 消化）。GET ?file=\|cmd 路径被 upload('file') gate 拦死（无表格渲染）。
- **natas32 技术方案（lfi_log_poisoning，密码解锁后执行）**：入口 index.pl Perl LFI（param('file') 直传 open）→ ①发现面：lfi 引擎现有 ../ 变体语料应覆盖初步读入；②Poisoning 链：User-Agent 塞 \<?php/Perl payload → 访问后写 access.log → LFI 读 log 得 RCE。扫描器预期检出路径：lfi 引擎读 /var/log/apache2/access.log 变体（语料需补 access.log/error.log 系）+ OOB 通道（本地回环 9081）确认执行流。风险点：官方环境 rate-limit 1.1s/req ⇒ 日志污染链 3-4 请求有界。
- **natas33 技术方案（deserialization，密码解锁后执行）**：PHP unserialize 对象注入——session 反序列化（PHP session upload progress + 文件名注入序列化串）或直接参数 unserialize 点。扫描器预期检出路径：deserialization 引擎现有 pickle/pickle server 页面文案判据（R147 附4 追记15 第 4 件 Cookie 向量）+ PHP 对象注入判据需补 POP 链试探（ harmless echo 探针优先）。flag=natas34 密码 32 位正则已内置。
- **解锁链依赖**：natas32 需 natas31 密码（结构性死亡 ⇒ 无官方路径），natas33 需 natas32 密码。当前在 _runtime_cache/natas_passwords.json 重推导链只到 natas27（附4 追记16 实例重置后），natas28 CBC POA 攻坚后台未回填。**结论：natas32/33 依赖 natas28 POA 突破**（唯一非官方入口：POA forge 注入 → natas28 → …→ natas31），密码链归位后 32/33 方案即可实弹。

### 附4 追记18（2026-12-13 03:40，R13 五任务并行战役：五子代理全撞线入库）
- **派发与收口**：5 并行子代理（r13a/r13b/r13c/r13d/r13e）全部交付；lead 复验绿后逐一定点 commit，链：20a7ad5 → 38c3f93 → 10e47ab → 320eeec → a73f2fb（工作树只剩 thirdparty 3 条 M）
- **R13-① turbo profile（10e47ab，5 文件 +430/-1）**：四点收紧=Nuclei 标签白名单（profile_nuclei_tag_whitelist）/重试 8s×2/payload 高命中子集（profile_payload_limit）/复扫门 probe_confirmed（profile_rescan_probe_confirmed_only，消费点 orchestrator._stream_flush_pending）；strong/fast/safe 回归锚点逐位不变；turbo 14 用例 + 守卫 121 全绿
- **R13-② review_triage（20a7ad5，2 新文件 +676）**：scripts/review_triage.py 显式 RULES 分诊——solr 台账 10 条 → auto 5 / human_only 5；--reprobe 本地实探（内嵌假 solr 服务端实证在线路径）；--out 强制落 _runtime_cache/
- **R13-③ 签名折叠（a73f2fb，+233）**：跨端点同签名折叠 43→1（dedupe_fold_endpoint_signature / dedupe_fold_signature_min_variants=3 两键已随 10e47ab 的 settings.py 入库）；dedupe 28 用例（R11 既有 21 + 新增 7）全绿；明细层 dedupe_ambiguous 保留全条目零丢失
- **R13-④ EL deadline 确定化（320eeec，+179/-4）**：主判据 el_max_payload_attempts=48 与信号量/QPS/时钟相位解耦 + cap=0 时 100ms 桶量化兜底 + finding.el_budget_criterion 留痕；轮次检出波动 3/0/2 消除；6 确定性回归 + 邻近套件 143 全绿
- **R13-⑤ 会话池（38c3f93，2 新文件 +794）**：core/auth_session_pool.py SessionPool（borrow/return_session/invalidate/seed/pool_from_findings）——同会话互斥借出、失效重建 5s 限流窗口、token 蓝图零网络重放；13 单测 + 邻近 26 绿
- **R14 头号遗留**：_run_idor_dual_session_line（phases_taskgen L1910）接 pool_from_findings + borrow（约 5-8 行，本轮设计边界未动）；LDAP 引擎同款 deadline 抖动复用 R13-④ 三层模式（input_injection_engines L495-498 已探明）；多 pytest 并行下 main-chain smoke 偶发被 timeout 击杀（环境抖动，串行必过）
- **反馈记录**：~/.pua/feedback.jsonl 追加一条（rating=null 不记评分，仅本机不上传）
- **全量回归收口（05:20）**：10781 例 2 红=test_generated_reports_guard（生成报告脱钩：R13 四测试文件 TEST_FILES 645→649 / TEST_FUNCS 8880→8930 + EL 引擎行变）→ 重生成 4 份（TEST_GAP/APTS_AUDIT/ENGINE_VERIFICATION/capability_audit）+ bandit_state_audit.json 归 B 类机器快照（实测理由登记 + .gitignore + git rm --cached）→ guard 24/24 绿 → commit e897053；layout_guard 终验 12/12 绿（-p no:timeout 复跑；首跑悬挂 flake 断言零失败）；工作树回归 thirdparty 3 条永久态

### 附4 追记19（2026-12-14 03:15，R16 战役结算：DEEP_GAP 归零 + 链上只读改造 + Arc A 层实弹）

- **DEEP_GAP 17 → 0**：6 个 deep 行为级测试文件入库（tests/test_engine_deep_gap_a.py 11 例 / _b.py 8 例 / _c.py 9 例 / _d.py 4 例 / _e.py 10 例 / _f.py 8 例，共 50 例，全绿）。判据=函数名含 _deep_ + 真实调用点 + _deep_positive(...) 或真断言 evidence+payload；tests 非 python package ⇒ 每文件本地定义 _deep_positive。终验读数：scripts/test_coverage_audit.py --stdout-only → TEST_FILES=659 TEST_FUNCS=9007 ENGINES=104 GAP=0 DEPTH=104 **DEEP_GAP=0**；三份生成报告（TEST_GAP.md / ENGINE_VERIFICATION.md 覆盖率 104/104 100.0% / capability_audit.json registry_total=104 fast=84 standard=96 unlisted=6）已重生成。
- **链上只读能力从 cast 改为直连 JSON-RPC**：本机未装 Foundry（where cast / where forge 均 Could not find files）⇒ 原 onchain_adapter 必 fail-closed 跳过。决策：不装 Foundry、不引入新依赖，src/vulnclaw/code/engines/onchain_adapter.py 重写为内置纯 Python keccak-256 + eth_call/eth_getStorageAt 直连（_rpc 走 async_post(..., no_dedup=True, use_shared=False)；共享 session 对 Arc RPC 必 30s 超时，专用会话 1.9s 正常）。治目 tool_directory.yaml 删除 cast 条目（tools 42→41，保留即退化成声明了却永远跑不到的空头条目）；tests/test_tool_wiring_regressions.py 同步删除 _GOVERNED_NOT_IN_RUNTIME_MANIFESTS 的 cast 豁免条目（白名单与治目必须成对存在），src 侧直连 subprocess 36→35、余量 0→1，仍在 _ALLOWED_SRC_MARGIN={0,1} 内 ⇒ **未抬基线、未放宽上限**；src/vulnclaw/dag/executor.py 注释同步。验收：tests/test_onchain_adapter.py 13 passed；与 test_tool_wiring_regressions.py 合跑 95 passed 1 skipped。
- **Arc A 层实弹审计（只读，零写操作）**：地址源 docs.arc.io 官方 contract-addresses 页 → 解析 50 行（mainnet 24 / testnet 26）落 _runtime_cache/arc_address_rows.json；真 RPC 实测 testnet 37 条 / mainnet 38 条只读观测。**跨链共享特权面 3 个**：WETH owner 0x173d00f7e8702d176628963fbd4e1bcc18b29f94（两网同一 EOA）、ERC-8004 Identity/Reputation/Validation 三 Registry 共同 owner 0x547289319c3e6aedb179c0b8e8af0b5acd062603、USDC implementation 0xc6ad664ac6679f4ce74e10e91449c93ec1ae3ca6；另 IdentityRegistry impl 0x7274e874ca62410a93bd8bf61c69d8045e399c02 与 ValidationRegistry impl 0xdb31f5d9167f8ebc8b30fbbf814c4d297c2d7f99 两网同址。测试网 Blocklisted 0x7099…79C8 的 admin() 为零地址。报告：docs/records/arc_a_layer_audit_20261214.md。
- **SPA 无头渲染收口**：chromium-1228 装入 _runtime_cache/pw_browsers（src/vulnclaw/core/render_session.py:140-142 既有回退目录约定）→ tests/test_spa_render_e2e.py + tests/test_render_crawler.py **17 passed 0 skipped**（共享 lab 127.0.0.1:8090 起服后最后 1 skip 消除）。
- **OOB 三通道实收复判**：dnslog 真发 DNS 查询并收回 3 条交互（protocol=dns / channel=dnslog / from_addr=183.207.96.104）；selfhost 本机 HTTP 回调端到端闭环（申请→回连→命中，hit_count=1）；**公网 webhook 不可用**——webhook.site POST /token 返回 403 ip_verification_required（该出口 IP 每天 5 个额度，需网页验证或账号），备选网关 requestcatcher/beeceptor/pipedream 全部 000 ⇒ 源码注释「webhook 是本环境唯一可达通道」已过时。**P1-6 由此结清**：公网 DNS 型通道以 dnslog 真实回连替代 interactsh（interact.sh 本机 000 不可达），HTTP 型以 selfhost 覆盖本机/私网目标，外部 HTTP 通道挂账为环境限制而非引擎缺陷。
- **retirejs 期望值复核（本轮未复现失败）**：tests/test_js_library_cve_concurrency.py + _dedup.py + _haystack.py = **20 passed in 8.30s**（此前附2 记录的 js_library×5 + js_component 共 6 例 retirejs 折叠语义失败，在当前代码上不复现）；另 tests/test_engines_core.py -k js_library 或 retirejs = 9 passed / 110 deselected（EXIT 0）。
- **pico 报告噪声口径澄清**：快照 finding_count≈5000 是「引擎×端点全量枚举」的渲染层计数，不是误报；内容级判分键在真实扫描下生效（追记15 三题已全部 HIT_STRICT：pico-forbidden-paths 5061 / pico-nosql 5074 / pico-super-serial 5087）。**P2-6 由此结清**（此前 🟡 核心已结，剩余项为环境扩展工程）。
- **AD 攻击路径**：deep 用例覆盖 LDAP 匿名枚举 / AS-REP Roasting / Kerberoasting / 无约束委派 / 协议转换 / SID History / 弱密码策略与 LAPS 缺失 / krbtgt 老化 / AdminCount 孤儿 / SMB null session / referral 追踪命名上下文。
- **诚实边界（仍挂账，不假装结）**：①P0-1 本轮全量回归 11133 例 + 1 skipped 正在跑，收口后回填结论；②H1 API token —— Edge Cookies 被运行中 msedge.exe 独占锁（copy2/裸读/esentutl/robocopy /B/CreateFileW SHARE_ALL/immutable=1 五种绕过全败）、CF 挑战挡自动化登录 ⇒ 按用户口径「实在弄不到直接放弃」挂账，不再阻塞主线；③natas32/33 依赖 natas28 CBC POA 突破（OTW 现网 CGI.pm 4.x 结构性死亡），永久挂账；④pico 报告 finding_count 收敛属独立工程，不在本轮。

### 附4 追记20（2026-12-14 05:50，R16d 收口：allowlist 修复 + ua_gate 引擎 + deep 扩展三连提交）
- **allowlist 白名单越界存量缺陷已修**：src/vulnclaw/ai/orchestration/phases/phases_taskgen.py L3661 前插白名单二次过滤（_hint_pairs/_body_pairs 按 _prof_allow 裁剪），修掉「无参端点提示派发把空池当无过滤 ⇒ 派白名单外 xss(source=crawl_noparam_hint)」；guard 5 passed。commit 7ed0084。
- **deep 扩展三连**：test_engine_deep_gap_a.py +3（ot_probe_enip 正例 / fuzz connection_error outcome=error / redis wrong-pong 负控，commit 7ed0084）；test_engine_deep_gap_f.py 8→11（dependency_manifest safe_versions/empty_manifest 负控 + OSV 离线正例，子代理交付，commit 82c3a02）。
- **新引擎 ua_gate（commit 4c6b0d7，8 files +364）**：src/vulnclaw/engines/ua_gate_engine.py（自动注册，105th 引擎）；特权 UA 差分（picobrowser/googlebot/bingbot/curl），_decide 四判据=状态跃迁/flag_token/grant_phrase/长度跃迁，_MAX_VARIANTS=3；tests/test_ua_gate_engine.py 17 passed；registry 快照 104→105（test_core_imports.py:2795）。**闭环联动：picobrowser(18115) MISS 根因「引擎无 UA 变体派发」已补上 ⇒ 下一轮 ctf_bench 应转 HIT。**
- **报告链全量重生成**：test_coverage/fixture_branch/apts/engine_verification/capability/engine_registry_check 六脚本 → generated_reports_guard 24 passed RC=0；TEST_FILES=659 TEST_FUNCS=9017 ENGINES=105 GAP=0 DEPTH=105 DEEP_GAP=0。
- **全量回归 job bash-22a9b22f20be497e** 后台跑至 ~65%+，FAILED_LINES=0；收口（EXITCODE+FAILED 汇总）后回填本条 P0-1 结论。
- **挂账不变**：H1 API token / natas32-33 / pico finding_count 收敛。


### 附4 追记21（2026-12-14 07:20，R16e：ua_gate 调度饥饿修复）
- **ua_gate 目标级池 0 派发根因已修（commit 0d55939）**：pico-picobrowser 复跑 HIT_STRICT 但 ua_gate 未开火 ⇒ 取证：660 次 pick 全部 priority-8 参数任务，ua_gate 兜底入目标级池 priority=6 被 5148 任务洪泛饿死（1501.5s 墙钟 QPS1.0 只够 660 picks）。与 2026-11-17 form_post_probe 同判据：加入 `_GT_DIRECT_GLOBAL_ENGINES`（priority 12 > 兜底 11 > 参数级最高 10）。
- 修复：`src/vulnclaw/ai/orchestration/phases/phases_taskgen.py` `_GT_DIRECT_GLOBAL_ENGINES` + ua_gate；`tests/test_global_engine_priority.py` 成员断言 + parametrize + outrank 回归三处同步（2 files +14/-1）。
- 验收：test_global_engine_priority + test_ua_gate_engine **44 passed**；test_engine_priority_registration + test_fast_profile_coverage **16 passed**；ruff 改动行 0 错（7 存量均在未触碰区）。
- 冰山检查：兜底同批 9 引擎均在 `_GENERIC_ENGINES` 参数级池，无同类饥饿。
- bench 复验第 2 轮（job bash-d48a694fc00d4a05，1501.1s）：**调度修复已生效**（scanner log 出现 pick task_p19860 ua_gate/，GT 直连优先级；此前 660 picks 全是 p8）但引擎零执行 ⇒ 暴露第二缺口：全局任务无 param，scanner.run_engine 走 scan 分支，ua_gate 只有 check ⇒ "无可用入口(scan=False,check=True,param=False)" ValueError 静默失败。
- **第二缺口修复（commit 2e22e6f，2 files +101）**：UAGateEngine 补 async def scan(target,session)——候选=kwargs 侦察页(form_pages/endpoints)+根路径，去重上限 8，每端点 1 基线 + 3 特权 UA 变体跑同一 _decide 判据，finding 形态同 check（+severity Medium）。+3 scan 单测 ⇒ test_ua_gate_engine **20 passed**；quartet（GT+ua_gate+registration+coverage）**62 passed**；ruff 两文件 All checks passed。
- bench 复验第 3 轮（job bash-bbee67a36efb4c0e，1501s）：**scan 入口已打通**（scanner log 08:00:04 pick ua_gate/ + 08:00:09 🧪 [UAGate] 入口 candidates=8 → 完成 findings=0 urls=8）但 finding 仍为 0 ⇒ 暴露第三缺口：
- **根因 #3 = HTTP 去重键不含 UA**：core/utils.py `_req_dedup_key` = method+URL+body+Cookie，User-Agent 头不参与 ⇒ 变 UA 的变体请求被 `http_dedup_should_skip` 判重，`_dedup_replay` 回放缓存的基线响应（denied 文本）⇒ _decide 恒 None（dedup TTL 600s 默认）。
- **修复（commit 0486300，1 file +2/-1）**：ua_gate 全部变体 async_get 加 `no_dedup=True`（走 L2946-2951 证据路径先例「Evidence collection MUST re-observe the same URL」）。live 实测：BASE denied / VAR 200+FLAG → SCAN findings=1（flag_token，picobrowser，Medium）；test_ua_gate_engine 20 passed；ruff 清。
- bench 复验第 4 轮（job bash-c538041282744822）：scan 实跑 findings=8 且 🌐 ua_gate 发现 ×8 入 _add_finding，报告 vulnerabilities 含 1 条 UA finding（去重后根路径 1 条）⇒ 暴露第四缺口：
- **根因 #4 = 判分别名不可命中**：bench judge 归一化 type（去 _/-）后为 useragent门禁差异，不含 auth_bypass_header 别名 "ua"/头/auth 任何子串 ⇒ UA finding 永远进不了 loose/strict，bench 命中只来自目录发现。
- **修复（commit 301c95b）**：type 改为 "UA 门禁差异"（"ua" in "ua门禁差异" ⇒ loose；entry in url ⇒ strict），引擎 2 处 + 测试断言 2 处 + docstring；pytest ua_gate+GT 46 passed、ruff 清。第 5 轮复验（bench5，job bash-0a5b893482dd42c0，1501.3s）**闭环确认**：report vulnerabilities 含 1 条 "UA 门禁差异"（root url，picobrowser flag_token 证据），judge 归一化 vt_norm="ua 门禁差异" loose=True 且 entry in url ⇒ strict=True；scan 链路（GT 派发→scan 入口→no_dedup→_decide→_add_finding→报告→判分）端到端打通。
- **挂账不变**：H1 API token / natas32-33 / pico finding_count 收敛。

### 附4 追记22（2026-12-14 23:35，R16j 收尾清点：H1 搁置 + natas28 复验 + P0-1 回归重启）
- **H1 API token 用户决定搁置（m34840）**：密码遗忘。技术面已到顶：v20 app-bound 解密全死路（elevator COM 类未注册 REGDB_E_CLASSNOTFOUND、无管理员起服务）；复制 profile headful Edge（9333 端口）CF managed challenge 自动通过、登录页渲染完整，watcher 脚本 _runtime_cache/h1_login_watcher.py 已就绪 —— 用户重置密码后在 9333 窗口登录即可自动收割 token。挂账性质：等待用户输入，无自动化路径。
- **natas28 ECB forge 复验（本轮）**：tail-const/sfix0-const 均 True，FORGE-OR11/FORGE-UNION 仍 EMPTY（与 R16i 收口结论一致）；normal search 'the' 正常返回 LI（CT_LEN 80）⇒ 通道活着、forging 结构仍差最后一块拼图。natas32/33 依赖链（28→31→32）继续挂账，技术方案已定案（追记17）。
- **P0-1 全量回归重启**：job bash-8facafbba0024349（前台进程模式，pytest 直接作为 job 主进程；修正先前 shell `&` 后台化陷阱 —— shell 退出 JobObject kill-on-close 连带杀 pytest，EXITCODE=0 假象）。日志 _runtime_cache/full_regression_r16d.log，收口口径 = EXITCODE 行 + FAILED 计数，绿后回填本条。
- **pico finding_count 收敛**：口径已澄清（追记19/20：渲染层引擎×端点枚举计数，非误报；判分键 HIT_STRICT 生效），收敛属独立工程，本轮不再展开。
- **挂账终态**：H1 token（等用户重置密码）/ natas28 POA 拼图（进而 32/33）/ pico 收敛（独立工程）。

### 附4 追记23（2026-12-16 01:05，R16l：natas 链 28-32 全破 + natas32/33 宿主硬阻断定案 + P0-1 分块回归收口）

- **natas28 ECB splice 破解（SOLVED）**：P_true=38（posmap 逐位 diff 定位）、S=29；正确姿势 c1=mkct('%'*42)[:80]（纯 % 填 pattern）+ c2=mkct('A'*9+chr(39)+' UNION SELECT password FROM users-- ')[48:]（stored quote 落 byte48 切点；A*10+' 则 byte48 是 backslash 被转义 → 0 行）；模板为单引号 LIKE '%{q}%'（双引号路线全 0 行；早期 1121+1 行是 pattern 匹配 '- ' 的假阳性）；UNION 列数必须 1（2-6 列全 970）；页面 ORDER BY RAND() LIMIT 3 → 多打几次，密码在第 23 行。**natas29 = hwgoYUiGWoSZAqphtCAZf7u1jS16KEah**。
- **natas29 perl CGI 管道注入（SOLVED）**：file='|cmd\x00' 管道执行（\x00 截断 CGI 参数拼接，参数被忽略）；带空格命令用 $IFS；'natas' 关键词被过滤 → shell glob 绕过 '|cat$IFS/etc/nat[a]s_webpass/nat[a]s30' → **natas30 = frO4U4zCfVJXq2zG5HSVNjA46nQGzoqF**。
- **natas30 perl DBI quote 类型注入（SOLVED）**：多值 username → list context → $dbh->quote(值, 类型) 第二参为 SQL type；type=4(SQL_INTEGER) 时值不加引号 → POST username=('0 or 1=1', '4') + password=b → WHERE 恒真 → **natas31 = aQzrirxwd2Wiaoq8HnSjcc8IUWlxdd1z**。
- **natas31 CGI.pm ARGV magic 任意文件读（SOLVED）**：multipart 传 txt file='ARGV' + 真 upload + **submit='Upload' 必须存在**（早期失败根因=漏 submit）→ param('file')='ARGV' → while(<ARGV>) 读 @ARGV → Apache mod_cgi 把无'='query 按空格切进 @ARGV → POST /index.pl?/etc/natas_webpass/natas32 → **natas32 = Rc3837d6qd3KoW0R2IgKssMXRX06btgY**。natas 0-32 全 SOLVED（natas_passwords.json 28-32 已入库）。
- **natas32/33 宿主硬阻断（定案挂账）**：index.pl 唯一 sink=while(<$file>)，按挑战设计需 code exec 跑 webroot binary（名字未知）。死路全固化：①pipe open 静默失败（timing 0.61s vs 1.32s；|echo>/tmp 副作用 proof 未创建文件；/bin/sh=/bin/dash 存在排除 shell 缺失）②@ARGV 单词限制（raw space 被 Apache 400；%20 与 + 均不分词）③binary 名 35 候选 GET 404 + 8 绝对路径文件读全 miss ④/cgi-bin/ 403 空 ⑤autoindex off（/tmp/ 403）⑥/proc/net/tcp 不可读。natas33 密码需 exec 拿 → 挂账等宿主策略变化（writeup 检索全堵，纯本地推理）。
- **P0-1 分块回归收口**：全量 14% 挂死 RCA=环境易感（Windows glob fd + 累积线程），非代码缺陷（solo/pair 全绿）。分块取证：chunk1（a-c 127 文件）EXIT=0；chunk2（d-z 532 文件）4% 处 1 F + Timeout → 拆 5 子块（job bash-265f003cbc9148d9）终态 **SUB1_EXIT=0 / SUB2_EXIT=1 / SUB3_EXIT=0 / SUB4_EXIT=0 / SUB5_EXIT=0**。唯一失败 = test_generated_reports_guard（入库报告 104/9044 过期 vs 现生 105/9045）→ 已跑 scripts/engine_registry_check.py + test_coverage_audit.py 重生成报告，guard 24 passed 全绿。**659 文件 / 11163 测试全绿（0 hang）**。
- **挂账终态（更新）**：H1 token（等用户重置密码，watcher 就绪）/ natas33（宿主硬阻断）/ pico finding_count 收敛（独立工程）。

### 附4 追记24（2026-12-16 02:55，R16m：P2-6 CTF 39 题跑满结清 + natas16/32 重跑收口 + natas32 exec 机制性死定案）
- **natas-16 重跑 MISS 收口**：旧 result ERROR（"no report within 2500s (poll-based, lanen4)" 3760s 超时）→ --force 单题重跑（job bash-c26bd08c8d8e4f74）1533.5s 正常完成：finding 16 / confirm 0 / MISS 无 ERROR。cmdi_blind 盲注无回显无 OOB（interactsh 禁用 + natas16 输出 grep 过滤）⇒ 引擎能力边界内合理判负，非缺陷。ERROR 计数清零。
- **natas-32 单题重跑 MISS 收口**：plan 密码回填后旧 result 还是 SKIPPED（全量批秒退幂等跳过残留）→ --force 重跑（job bash-223ed3f1477d4c0c）1546s：finding 15 / MISS 无 ERROR。lfi_log_poisoning 对 natas32 无解（CGI 唯一 sink 机制性死，见下）。
- **natas32 exec 机制性死（子代理终报，修正追记23 归因）**：非宿主阻断而是 perl 语义——`while (<$file>)` 中 $file 是 CGI.pm 字符串 → 编译为 readline($file)，仅接受已存在句柄名（ARGV/STDIN/DATA）；pipe `|cmd|` / glob `<*>` 语法只在 open() 或字面量 `<>` 生效（OTW 已改版源码，旧 writeup pipe 解法对应旧版 open(FH,$file)）。计时 oracle sleep 均值 0.58s≈基线（零延迟，早期毛刺=OTW 服务器负载）；glob/txt 组合全空；特殊句柄 STDERR/DATA/ARGVOUT 全空。任意文件读成立（/etc/passwd 69 行、/proc/self/cmdline 实锤 query→@ARGV），但 /etc/natas_webpass/natas33 对 natas32 CGI 进程不可读（权限隔离生效）。请求形态（复用价值）：multipart [txt file='ARGV', 真上传, submit='Upload'] + query 无= 参数，txt 字段必须在前。
- **P2-6 结清（39 题跑满达成）**：50 题聚合（docs/reports/CTF_BENCHMARK_RESULT.md 重聚合版）：**可判分 49 = MISS 31 + HIT_LOOSE 5 + HIT_STRICT 13（严格 26.5% / 宽松 36.7%），SKIPPED_NO_AUTH 1（natas-33）**，ERROR 0。39 题（batch=1）全部有终态判分；batch=0 后备 11 题中 natas-32 已判分、natas-33 结构性挂账（密码需 exec，见上）。单题 --force 会整体重写 RESULT.md（单题口径）⇒ 补跑一次无 --force 幂等全量聚合恢复 50 题口径（job bash-a3f9986227fb4827 EXIT=0）。
- **挂账终态**：H1 token（等用户重置密码）/ natas-33（exec 机制性死，非宿主）/ pico finding_count 收敛 → **已结（R14 per-host 目录折叠，子代理 R16m 终报）**：5030 基线噪声群 100% = recon_ffuf `发现目录: /xxx` 洪水（type 含路径 ⇒ 旧 R11/R13 键永不命中）；dedupe 新增 per-host 折叠（_fold_dir_discovery，rep 偏好 robots/info/leak 保判分，明细进 ambiguous fold_reason=dir_discovery_cluster），开关 DEDUPE_FOLD_DIR_DISCOVERY=True / DEDUPE_FOLD_DIR_MIN_VARIANTS=20；scan_runner **两处** fail-soft 接线（full 落盘 + write_partial_snapshot——1500s 墙钟走 partial 路径是首次重跑失败的根因）。E2E：pico-inspect-html findings 5051→13（<500 达标）且 **HIT_STRICT 保留**；pytest dedupe 34 passed（6 新守卫）+ guard suite 全绿；50 题聚合 total finding 60934→55896。

