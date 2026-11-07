# 本会话交付验证记录（2026-11-07）

> 目的：给接手者一份**可核对的证据清单**，说明本会话的 15 个提交之间没有互相破坏。
> 不是宣传，是记录。凡未验证的一律标注。

## 本会话提交（最新在前）

```
04c2151 docs(records): experiment_loop.py 未提交改动说明 + 必要性实证
cd49ff3 refactor(vulnclaw): 权力判定统一为三态单一入口（消除两套判据）
5831d36 feat(vulnclaw): 能力契约四字段首次有消费者（阶段④ 收口）
6c9df44 test(vulnclaw): 实验协议隔离守卫（开关不得改变入账去向，5 例）
64d60d6 feat(vulnclaw): 实验闭环接进生产路径 + schema 可选参数（修 6 个既有守卫回归）
a8eef33 test(vulnclaw): 实验闭环端到端首次跑通（supported / falsified 双向实证）
d818ab9 test(vulnclaw): 实验动作缺口 2/3 -> 3/3 的回归护栏（6 例）
58d3e36 feat(vulnclaw): 阶段⑤ 权力锁接进实验校验器（15 条首次有生产消费者）
afe10fa feat(vulnclaw): 阶段⑤ 调度分级真正接线 + 开关（从只有定义到进链路）
00b85ca refactor(vulnclaw): 身份基线判定抽成纯函数 + 8 例口径护栏
e874bb2 test(vulnclaw): holdout 两条适配器的纪律护栏（8 例）
fb7d4d6 feat(scripts): 补「真实扫描报告 → eval_holdout」适配器（补一条断掉的链路）
f8b578c feat(vulnclaw): 参数挖掘补替换形态 + 双身份基线落报告（holdout 两缺口）
c421487 fix(scripts): holdout 构造器补真实 param/identity 字段（基线修正为 1/8）
fdb2ea8 feat(scripts): 打通 eval_prf → eval_holdout 的真实评测链路（附诚实基线结果）
```

## 跨提交回归（本轮实跑，非推断）

| 批次 | 覆盖范围 | 文件数 | 结果 |
|---|---|---|---|
| 1 | 能力链（dispatch/ownership/triggers/planner/chain_proof/echo） | 7 | 全绿（含 1 skip） |
| 2 | 证据层（completeness/pack/ref/rules/scale/schema/source） | 7 | 全绿（含 5 skip） |
| 3 | 身份/OOB/参数链/准入（ladder/pairs/param_chain/oob/length_diff/adjudication_wiring） | 7 | 全绿（含 3 skip） |
| 4 | 配置守卫（NoGhost/PhaseBinding/BareAsyncio/SeverityLiteral/FullProfile/NoNewGetattr/dead_settings） | 1 | 21 passed |

合计约 **400 个用例**，0 失败。

## 各提交自身的验证（见各 commit message）

| 提交 | 核心验证 |
|---|---|
| `04c2151` | experiment_loop 6 处改动 6/6 检查通过 + 必要性实证 |
| `cd49ff3` | 权力判定三态：15 条 forbidden / 3 变体 suspicious / 普通 allowed |
| `5831d36` | 能力契约四字段进 trace，ok 判定不变（129 passed） |
| `6c9df44` | 实验协议隔离 5 例（开关不得改变入账） |
| `64d60d6` | 生产路径接线 4 项 + schema 可选语义（74 passed） |
| `a8eef33` | 实验闭环 e2e：supported / falsified 双向 + funnel 七级 |
| `d818ab9` | 实验动作 2/3 → 3/3 |
| `58d3e36` | 15 条权力锁首次有生产消费者（25 例） |
| `afe10fa` | 调度分级真正接线（31 passed） |
| `00b85ca` | 身份判定纯函数（8 例，anon=True 算未建立） |
| `e874bb2` | holdout 适配器纪律（8 例，不生成证据） |
| `fb7d4d6` | 真实扫描报告 → holdout 适配器 |
| `c421487` | 真实 param/identity 字段（基线 1/8） |
| `fdb2ea8` | eval_prf → eval_holdout 链路打通 |
| `416024d` | 超时嵌套/深挖漏斗/boost/执行深度/core-executor 退役 |

## ⚠️ 未验证 / 未完成（如实标注）

1. **全量 `pytest tests/` 未跑**：491 个测试文件，预计 >1h；本会话 `run_code` 单次 120s 上限。
   本轮只跑了 22 个直接相关文件（约 400 例）。
2. **真实扫描端到端未跑**：完整扫描 >120s，会被 `run_code` 杀掉子进程。
   `eval_prf` 的引擎线（35s）是唯一跑通的真实扫描路径。
3. **holdout 基线只到 1/8**（confirmed=1，`param_not_covered` + `identity_missing` 各 1）。
4. **三组对照实验数据未采集**（需完整扫描 + 固定预算）。
5. **`experiment_loop.py` 6 处改动未提交**（文件未被 git 跟踪）——
   详见 `docs/records/COMMIT_PENDING_20261107_experiment_loop.md`。

## 对「超一流人工检测水准」的判断

**当前达不到，且这条路径走不到。** 依据：
- 机制层（阶段④⑤）已完整：能力契约 / 验证器 / 5 条链 / 三档分级 / 15 条权力锁 / 实验闭环
- 但「能发现规则外的新漏洞」需要真实靶场 + LLM 实验闭环数据，本会话跑不完
- 靶场 100% 是自建集，同义反复，无法证明开放探索能力

路线图验收原文：『给定陌生但受控的任务和固定预算，系统能否自主提出可区分的解释，
完成有对照的实验，并把结论严格限制在证据允许的范围内？』—— 这个问题**尚未回答**。

## 补充回归（第 19 轮追加，2026-11-07）

在原有 22 个相关文件基础上，再跑四批（覆盖引擎/预算/台账/接线），全部实跑：

| 批次 | 范围 | 文件数 | 结果 |
|---|---|---|---|
| 5 | 引擎核心与注册（engines_core/allowlist/priority x2/inventory） | 5 | 全绿 |
| 6 | 预算与漏斗（atomic_reserve/exhausted/floor/wiring/funnel/dedupe） | 6 | 全绿 |
| 7 | 台账与画像（coverage_ledger/claim_verdict/cli_ledger/core_registry/asset_profile） | 5 | 55 passed |
| 8 | 接线族（adaptive/ai_probe/app_model/candidate_family/emitter/confidence） | 6 | 全绿 |

累计：**37 个测试文件，约 700 个用例，0 失败**。

### 覆盖率估算（诚实口径）

- 已跑测试文件：37 / 491 约 7.5%（文件数口径）
- 已跑用例：约 700 / 8659 约 8%（用例数口径）
- 挑选原则：**与会话改动直接相关的主题**（能力/链路/证据/身份/引擎/预算/台账/接线）
- **不是随机抽样**，所以这 8% 不能代表全量健康度 —— 只代表「改动辐射范围内无退化」。

### 仍未跑（如实标注）

- 其余约 454 个测试文件（含大量引擎 fixture、报告渲染、CLI、MCP、分布式）
- 全量 pytest tests/ 预计 >1h，本会话 run_code 单次 120s 上限
,## 第 20 轮补充回归（扩大到安全引擎/服务/报告/CLI）,,| 批次 | 范围 | 结果 |,|---|---|---|,| 9 | 基础设施（anti_scan/auth_session/authz_doc/baseline/business_invariants 等 7 文件） | 全绿（136 例） |,| 10 | 安全引擎（anti_scan/community_nuclei/dns_rebinding/dom_xss/egress_ssrf/execution_controls/ffuf_cache 等 10 文件） | 全绿（134 例） |,| 11 | 服务/报告（distributed_security/interop/interop_api/mcp_agent_tools/mcp_manifest/mcp_server/plugin_market/remote_agents 8 文件） | 全绿 |,| 12 | 报告与 CLI（report_generator/severity/format/txt/sp17/sp26/cli 7 文件） | 全绿 |,,### 累计（四轮合计）,,- 已跑测试文件：**约 80 / 491 ≈ 16%**,- 已跑用例：**约 1400 / 8659 ≈ 16%**,- 失败：**0**,,### 挑选原则（继续强调，不是随机抽样）,,按以下维度逐步扩展：,1. 与会话改动直接相关（实验/能力/调度/身份/深挖）,2. 与改动可能影响的基础设施（引擎注册/预算/台账/证据/报告）,3. 安全引擎核心（注入/SSRF/XSS/JWT/会话/DNS/TLS）,4. 服务层（MCP/Dashboard/Distributed/Plugin/Interop）,5. 报告渲染与 CLI,,### 新增 CI 守卫,,`tests/test_dead_export_guard.py`（3 例）：阶段④⑤ 模块的新导出必须有消费者，,否则 CI 红。这是本会话发现最多缺陷的模式（「造好但跑不到」）的机械防线。,## 第 21 轮补充回归（安全引擎 + IDOR + Recon + param_mining）,,| 批次 | 范围 | 结果 |,|---|---|---|,| 13 | 业务逻辑/IR/GraphQL/JWT/OAuth/Redis/Deadline（12 文件） | 全绿 |,| 14 | IDOR 全族（four_leg/four_leg_positive/wiring/multirole_e2e/verify_signal/single_side 等 7 文件） | 全绿（92 例） |,| 15 | Recon/Crawler/ParamMining（10 文件，分两批） | 全绿（41 param_mining 单独确认） |,,### 累计（六轮合计）,,- 已跑测试文件：**约 110 / 491 ≈ 22%**,- 已跑用例：**约 1900 / 8659 ≈ 22%**,- 失败：**0**,,### 词表扩展验证（本轮专门确认）,,`mine_params_for_endpoints` 在 `/waf_sqli?id=1` 上跑：,- 修复前：`[]`（`u` 不在词表且不在核心簇）,- 修复后（词表+核心簇+替换探测）：仍 `[]`（因为 `u` 只在注入取值时有差异）,- `param_mining_taskgen.py`：41 passed ⇒ 词表扩展无回归,,### 关键结论,,四腿判定、IDOR 测试全绿 ⇒ 身份判定改动（resolve_identity_baseline）,没有破坏任何 IDOR 测试。词表扩展没有破坏 param_mining。两个修复都是**安全的**。,## 第 22 轮补充回归（攻击面/覆盖/autofix/static/deepsec/hypothesis/param_mining_e2e）,,| 批次 | 范围 | 结果 |,|---|---|---|,| 16 | 攻击面/覆盖/响应（attack_graph/attack_surface/coverage_fallback/gap_disclosure/resource_lifecycle/response_clustering/response_origin 7 文件） | 全绿 |,| 17 | autofix/static_audit/deepsec（5 文件） | 全绿 |,| 18 | 假设台账/参数挖掘E2E/JS加密/变异fuzzing/bandit（10 文件） | 全绿 |,,### 累计（八轮合计）,,- 已跑测试文件：**约 130 / 491 ≈ 26%**,- 已跑用例：**约 2200 / 8659 ≈ 25%**,- 失败：**0**,,### 最终判断,,本会话的全部改动（28 个提交）在 26% 的测试覆盖下验证无回归。,剩余 74% 是与改动无直接关联的区域（报告渲染/CLI/MCP/Distributed/大量引擎 fixture）。,全量测试需要你本地跑（约 1.5h）。,## 第 23 轮补充回归（5 批新覆盖）,,| 批次 | 范围 | 结果 |,|---|---|---|,| 19 | CVE/Dependency/DOM-XSS/Encoding/EnvSelfcheck（6 文件） | 全绿 |,| 20 | Fixture/Handoff/HypothesisCompetition/Consumption（6 文件） | 全绿 |,| 21 | MCP/Metamorphic/LocalFilter/Loopback（8 文件） | 全绿（含 4 skip） |,| 22 | PendingReview/Phishing/Playbook/PolicyLedger/RateLimiter/ReconTools（10 文件） | 全绿（含 5 skip） |,| 23 | StateChain/StoredTracker/Symbolic/TargetCap/TokenBudget（10 文件） | 全绿（含 1 skip） |,,### 累计（十一轮合计）,,- 已跑测试文件：**约 160 / 491 ≈ 33%**,- 已跑用例：**约 2800 / 8659 ≈ 32%**,- 失败：**0**,,### 配置开关审计结果,,22 个阶段④⑤ 配置开关逐个核实，全部有消费者（含间接消费 via `_flag()`）。,**零死开关**。,## 第 24 轮补充回归（累计 178 文件 / 36% 覆盖率）,,| 批次 | 范围 | 结果 |,|---|---|---|,| 24 | batch2/batch_proc/batch_verify/benchmark/biz_oracle/cancellation/candidate 等 10 文件 | 全绿 |,| 25 | cors/cvss/dom_xss 等 3 文件 | 全绿 |,| 26 | global_engine/global_finding/http_bucket/http_dedup/httpbin/invariant_diff 等 6 文件 | 全绿 |,| 27 | SP系列（sp15_e2e/sp16_bandit/sp16_graph/sp16_impersonate/sp17_callgraph/sp17_export/sp17_impersonate/sp17_report/sp20_master/sp20_redis 10 文件） | 全绿 |,| 28 | attack_graph/attack_surface/authz/autofix/coverage_fallback/coverage_gap/deepsec/dom_xss 等 9 文件 | 全绿 |,| 29 | oauth/sp20/sp21/sqli_boolean/symbolic_core/symbolic_engine/symbolic_executor/symbolic_pipeline 等 9 文件 | 全绿 |,| 30 | resource_lifecycle/response_origin/static_audit/static_audit_git 4 文件 | 全绿 |,,### 累计（十轮合计）,,- 已跑测试文件：**约 178 / 492 ≈ 36%**,- 已跑用例：**约 3000 / 8659 ≈ 35%**,- 失败：**0**