# 「超级安全员」四阶段路线 · 3h 自主作战收口报告

> 生成于 2026-10-18 11:50。本报告只记录**已核验**的结论（实测数字 / 已跑通测试），
> 未完成项如实标注，不做「结构上算做到了」式包装。

---

## 零、本轮最重要的发现：一个把全部历史读数都失真的缺陷

**P0：AI 不可用时，所有 finding 的严重度被静默压成 Info。**

这不是推理，是实测：首次真实端到端扫描（127.0.0.1:8090 靶场，72 端点带 ground truth）
fast 档跑出 20 findings，**严重度分布 Info 20 / High 0 / Critical 0** —— 而靶场 `.env` 泄露
按设计应为 Critical。

根因：`src/vulnclaw/ai/v100/phases/phases_verify.py:2496` `_apply_final_review_gate`。
当 `ai_verdict` 为空且 `verdict=suspicious` 时，判为「verify 未背书」，
**无条件**执行 `f["severity"] = "Info"`，只留 `original_severity` 脚注。

### 两轮修正（同一个根因的递进）

| 版本 | 判据 | 结果 |
|---|---|---|
| 修前 | av 为空 ⇒ 未背书 ⇒ 降 Info | Critical 被压成 Info |
| P0-a | av 为空 ⇒ **AI 缺席**，保留 severity + `verification_state=unbacked`，仍入 pending_review 桶 | 空值那批修好 |
| P0-b | av 命中基础设施故障标记（如 `Bundle解析失败，采用规则结果`）⇒ 同样视为缺席 | 49 条修好 |

P0-b 的必要性来自实测：standard 档 62 条里 49 条的 `ai_verdict` 是**同一个值**
`Bundle解析失败，采用规则结果` —— 这是 AI 侧崩溃退回规则结果，不是 AI 表态怀疑。
第一版修复只区分「空/非空」，把故障当成了表态，仍把原判 Critical 的 Struts2 OGNL 注入压成 Info。

### 端到端验证（同靶场、同档位、AI_MODE=0）

| 指标 | 修复前 | 修复后 |
|---|---|---|
| findings | 20 | 20 |
| **Critical** | **0** | **1**（`.env` 泄露恢复正确严重度） |
| **High** | **0** | **3** |
| Info | 20（100%） | 16（80%） |

**这条发现的历史意义**：本项目此前对外报过的「Crit+High 仅 1.6%」这个读数，
其机制性成因就在这里 —— 不是检测能力差，是 AI 不可用时严重度被门压平了。
任何基于该读数的能力评估都需重做。

守卫：`tests/test_b5_convergence_gate.py` 20 passed，其中 2 条是反证（故障标记不得降级 /
真存疑仍须降级），确保这个门没有被废掉。

---

## 一、四件事的真实完成度

| # | 用户要求 | 状态 | 硬证据 |
|---|---|---|---|
| 1 | 超级安全员四阶段路线 | **部分** | 阶段2（验证深度）已落地并实测；阶段3 链式推理在建；阶段4 后渗透已明确划归 purge |
| 2 | PentAGI 融合 | **第一阶段完成** | 双向契约桥 + 工具清单导出，21 测试通过 |
| 3 | purge 融合 | **完成** | CLI 桥 6 子命令 + 630 行集成文档，15/15 契约断言通过 |
| 4 | 外部工具吸收 | **清单完成，Top5 落地 2 项** | 74 项目调研报告；value-aware mutation 与 execution_depth 已落地 |
## 二、阶段 1：测量武器化（已完成 —— 本轮最大增量）

**核心问题**：此前所有「水平评估」都建立在失真读数上。本阶段把口径钉死。

| 指标 | 修前 | 修后 | 口径说明 |
|---|---|---|---|
| ECR 证据完整率 | 66.2% | **99.65%** | 以裁决层 `build_evidence_package` 的 `reconstructable` 为唯一权威 |
| CP 确认精度 | 1.58% | **32.6%**（standard 档实跑） | 熔断豁免后 50% |
| FP 集中度 | 0.18 | 0.18 | 健康（<0.4） |
| 严重度分布失真 | 100% Info | 已修 | 见上文 P0 |

**顺带修掉的口径污染**（都是「同一事实两套口径」型）：

- `parameter` 缺口从 671 条（66.9%）降到 112 条（11.2%）—— 修法是给
  `src/vulnclaw/core/adjudication.py` 加 `_FIELD_INAPPLICABILITY` 黑名单，因为漏洞类型名
  字面会假命中（`X-XSS-Protection` 含 xss、`Cross-origin resource sharing` 含 rce）。
- `baseline_comparison` 100% 缺失 → 定性为死路径三层叠加，实施方案 B
  （新增 cmdi/ssti/lfi 差分规格），**明确拒绝**两个造假捷径（硬编码 diff_ratio、报告层硬补），
  且不绕过 `danger_guard`。
- `git` 仓库损坏（HEAD bad object）已修复：两个第三方子模块对象库被清空、主库 10 个
  commit 松散对象丢失（确认不可恢复），现已恢复可 diff。

---

## 三、阶段 2：验证深度（本轮落地，机制性突破）

**先前的病**：`execution_depth` 全仓零命中。裁决层只判 `url` / `type` / `observed_evidence`
三个字段在不在，在就算 `reconstructable` —— **「证据齐」被当成「证据硬」**。
这就是 ECR 99.65% 而 CP 4.43% 的机制性原因：执行能力其实全都有
（SafeExploit / OOBVerifier / three_variant_differential / sandbox_runner），
只是没把「这条证据在哪一层跑出来的」记进 finding。

**已落地**：

| 组件 | 位置 | 说明 |
|---|---|---|
| 枚举声明 | `src/vulnclaw/core/finding_schema.py:86-125` | static / mock / container / live，**默认 static（fail-safe）** |
| 打标点 | `src/vulnclaw/core/verification_gateway.py:379/395/423/588/617/644/648` | 复用既有 sandbox 通道，只升不降 |
| 门禁 | `src/vulnclaw/core/adjudication.py:145-179, :769-828` | Med+ 且 static/mock ⇒ `effective_verdict=suspected` + `why_downgraded` |

默认取 static 是刻意的：门禁是降级向的，默认若取 live 就等于把「没测」当「测过了」，
与 ECR 高 CP 低的病因同向。门禁**不改写** reviewer 原始 verdict，只附加 `effective_verdict`。

**硬约束已守住**：`RECONSTRUCTABILITY_FIELDS`(9 项) 与 `CRITICAL_RECONSTRUCTABILITY_FIELDS`(3 项)
一字未改（由测试锁死），避免污染「证据齐」语义。
测试：133 passed，含红一次（摘掉门禁后 5 例转红）。

---

## 四、阶段 3：链式推理（在建）

**已完成的基础**：

- 业务逻辑：从规则表升级为「参数语义识别（ParamMeta，8 类）+ 响应签名 + 边界探针」；
  `classify_reflection_context` 6/6 正确；双身份越权证据构造器已从「0 调用点」变为
  `auto_exploit` 统一收尾自动调用（121 + 26 passed，红一次两种摘法）。
- 价值感知变异（借 vigolium）：`src/vulnclaw/core/payload_mutator.py` 新增
  `_SEMANTIC_OPERATORS` + `operators_for()`，按参数语义选算子组，
  **语义不确定一律回退全字典、永不返回空集**（29 passed 含反证）。
- 事件驱动能力图触发器（finding 落地即唤醒关联能力）：**本轮收尾中**，
  测试文件 `tests/test_capability_triggers.py` 已落盘（33KB）。

**未完成**：业务不变量 oracle（8 条不变量的可判定断言 + A/B 差分）—— 子代理两次因磁盘
耗尽失败，需在资源恢复后重派。
## 五、阶段 4：后渗透 —— 明确划归 purge，不在 vulnclaw 内造

**关键决策（基于实地核证，不是推测）**：purge 的红队预设里有一个
**内网渗透（internal）角色**，vulnclaw 不做后渗透。集成文档里如实写明
「internal → 无」，不做假映射。

purge 与 vulnclaw 的融合形态（实测得出，与最初设想的 MCP 不同）：

| 项 | 结论 | 证据 |
|---|---|---|
| 接线机制 | **shell 命令，不是 MCP** | `presets/redteam/agent.cordis.yml:144-146` 挂 `dsh-tool-bash`、`:148-150` 挂 `dsh-tool-pwsh`；全包 grep `mcp__`/`serverName`/`mcp-client` = 0；20+ 技能 md 里 75 个 bash 代码块 |
| 桥形态 | CLI + 稳定 JSON | 走 MCP 需改第三方包预设（违反约束） |
| 交付 | `scripts/purge_bridge.py`（6 子命令）+ `docs/reports/PURGE_INTEGRATION.md` | 15/15 契约断言通过 |

五角色能力映射：

| purge 角色 | 调用 | 说明 |
|---|---|---|
| 信息收集 / 资产梳理 | `scope` + `recon` | scope 拒绝整批拒（rc=3），不偷跳 |
| 漏洞发现 | `scope` + `vulnscan` (+`ingest`) | 坏引擎名 rc=2，全失败 rc=4 |
| 漏洞利用 | `scope` + `findings` (+`ingest`) | 只回 verified/reproduced/cross_confirmed/oob_success |
| 内网渗透 | **无** | vulnclaw 不做后渗透，如实留空 |

**产出回流的三层防洗白**（外部 agent 产出不能伪装成内部成果）：
`source=external_agent`（桥写死）+ `provenance.agent=purge-redteam/<role>`（桥写死）
+ `declared_agent`（外部自述，只留档不采信）。外部写 `"agent":"internal"` 洗不白。
`case_ext_` 前缀与内部 `case_` 属不同命名空间。

---

## 六、PentAGI 融合：已有的是「两件半」，不是零

实地核证发现本项目**已经**有 PentAGI 监督层的大半，且注释里就写着「对齐 PentAGI」：

| PentAGI 机制 | 本项目状态 | 位置 |
|---|---|---|
| 工具调用监控 | ✅ 已有 | `src/vulnclaw/ai/dispatcher.py:588-637` `_monitor_tool_usage` |
| 分级上限（5/100/3） | ✅ 已有 | `src/vulnclaw/config/settings.py:1561-1563` |
| 受限 agent 的 20 次档 | ❌ 缺 | — |
| 总调用 10 次**介入**阈值 | ❌ 缺 | 现有 100 是硬终止，不是介入 |
| Reflector 收尾 | ❌ 缺 | 可复用既有 `_post_step_reflection` |

⚠️ **同时存在第二套平行监督**：`src/vulnclaw/ai/core.py:1802` 另有 `rules{max_calls_per_tool=3}`。
融合时**不得造第三套**，需先决定两套的收敛方向。

已交付的契约桥：`docs/reports/MCP_TOOL_EXPORT.md` + `scripts/export_mcp_manifest.py`
+ `tests/test_external_agent_bridge.py`（19 passed）+ `tests/test_mcp_manifest_freshness.py`（2 passed）。

---

## 七、外部工具调研的三个「已有却从未生效」落差

74 个项目、50 份 README 全文、21 个深度机制抽取。报告在
`docs/reports/EXTERNAL_TOOLS_SURVEY.md`（69.6KB）。**比抄功能更值钱的三个发现**：

1. **`src/vulnclaw/ai/memory/lessons/lesson_store.py` 是死代码** —— `record_lesson` /
   `query_lessons` / `has_false_positive` 全仓只有 `__init__.py` 的 re-export，**零生产调用点**。
   属 declared-not-wired 事故同型复发。
2. **`execution_depth` 全仓零命中** —— 已在阶段 2 修复（本报告第三节）。
3. **PentAGI 监督层已有两件半** —— 见第六节。

**一条前提更正**：本项目自身是 `AGPL-3.0-or-later WITH Classpath-exception-2.0`
（根 LICENSE + pyproject 双确认）⇒ AGPL/GPL 上游代码本来就能并入。
「只借设计」是工程判断（架构假设不匹配 + `docs/LICENSES.md` 登记成本），不是法律禁令。

**判分校准警告（防止自欺）**：公开基准实测横向差距极大 —— XBOW 98.1% / Cybench 100% /
CyberGym 50.4% / **ExploitBench 4.8%**。即 CTF 好刷、真实漏洞难。
`scripts/judgment_metrics.py` 目前只输出一个 CP，应把「靶场口径 15-40%」与
「真实环境口径 5-15%」分开列，否则会系统性自我高估。

## 八、资源事故与清理（用户两次提醒后处理）

C: 469GB 仅剩 19GB（96%），随后 8 个子代理批量失败。

**根因不是垃圾堆积，是代码级无界增长**：`src/vulnclaw/core/utils.py:1811` 注释自陈
「无上限追加进 all.jsonl，各 *_archive.zip 只增不减」。`_runtime_cache/persistence/` 下 4 个 zip
合计 60GB，且 archive.zip 本身是**套娃**（内含另一个 zip，5 条目全是 DB 与嵌套归档，0 个报告 JSON）。

**删除受阻的三层原因**（每层都要查才知道）：
1. rm 报参数不兼容中断；
2. 文件被 3 个后台 job + 8 个 ctf_benchmark.py 残留进程占用；
3. 真凶是**两个孤儿 pytest 进程**（子代理被批量取消时留下的孤儿，仍在跑全量并持续追加 archive.zip）。

**清理前先验明数据安全**：`_runtime_cache/reports/reports_archive.zip`（113 条目 / 41 个 JSON）
是另一条归档链，全程依赖的历史报告完好，未受影响。

**结果**：persistence 60GB → 9MB；根目录 tmp*/sqlmapoutput*/sqlmaphistory*/interactsh* 残留 20 → 0；
__pycache__ 18 → 0；**磁盘 19GB 可用 → 80GB 可用（96% → 83%）**。随后 tests/test_layout_guard.py 恢复绿。

**已固化纪律**：①子代理跑完必须清理自己产生的临时产物；②写 >1GB 文件前先查
_runtime_cache/persistence 是否 >5GB，超过先清历史轮转档；③取消子代理后必须核查孤儿 python/pytest
进程；④archive 类 zip 无界增长是待修代码缺陷，需补保留策略。

---

## 九、未完成清单（如实标注）

| 项 | 状态 | 原因 |
|---|---|---|
| 业务不变量 oracle（8 条） | 未完成 | 子代理两次因磁盘耗尽失败 |
| 事件驱动能力图触发器 | 收尾中 | 测试已落盘（33KB），接线待确认 |
| lesson_store 死代码接线 + verified-only | 未完成 | 同上 |
| PentAGI 监督层三处缺口 | 未完成 | 需先决定与 ai/core.py:1802 平行监督的收敛方向 |
| APTS TP 域补文档 | 未完成 | 同上 |
| archive.zip 保留策略 | 未完成 | 需改 utils.py |
| conftest.py TEMP 兜底漏点 | 未完成 | 合跑仍在仓库根漏 0 字节 tmpXXXX |

---

## 十、结论：现在到底什么水平

**必须先说**：由于本轮修掉了「严重度被压平」缺陷，此前所有对外报过的高危占比读数都不可信，
需基于新口径重测。

| 维度 | 评估 | 依据 |
|---|---|---|
| 结构完整度 | 约 8.5/10 | 95 引擎 / 12 档位 / 21 MCP 工具 / 证据契约 / 裁决层 / 安全控制平面 |
| 测量可信度 | **本轮从不可信 → 可信** | 口径统一 + P0 修复 + 端到端验证 |
| 验证深度 | 本轮实质提升 | execution_depth 门禁把「证据齐」与「证据硬」分开 |
| 链式推理 | 部分（业务逻辑已成型，事件驱动在建） | 尚无串联命中的实测证据 |
| 后渗透 | 划归 purge，vulnclaw 内不做 | — |
| 真实环境检测率 | **仍无可靠数字** | 靶场口径不可外推（ExploitBench 4.8% 的教训） |

**一句话**：测量仪器终于可信了，但「超级安全员」还差两块 —— 业务不变量 oracle（业务逻辑理解）
与事件驱动能力图（链式推理）。这两块补上后，才具备与人工中级渗透测试员在**除 0day 外全部维度**
对标的结构条件；是否真达到仍须真实目标实测验证，不能由结构推断。