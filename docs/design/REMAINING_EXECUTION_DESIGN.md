# 剩余任务执行设计（2026-10-25）

> 目标：把 docs/design/SYNTHESIS_EIGHT_TASKS.md 的 30 项里尚未闭合的 19 项，
> 在**剩余预算内**按依赖关系全部推进到「可复算验收」的状态。
> 编制：lead ｜ 依据：本轮已独立复算的实测数据（不是文档声称）

## 一、设计的三条底层逻辑

### 1.1 依赖优先于编号

文档里的 P0/P1/P2/P3 是**按 ROI 排的**，不是按依赖排的。实测执行顺序必须按依赖：

```
P0-4 Evidence锚 ──> P2-2 双账制（报告要引用 evidence_ref）
                    └> P1-1 VPHR（需要两版扫描做对比）
P0-5 evidence_source ──> P1-3 KB投毒（要按证据来源过滤）
P0-6 --engine-denylist ──> P1-3 KB投毒（denylist 要支持按来源过滤）
P1-6 超时治理 ──> P1-2 nuclei超时（先用数据定值再改 yaml）
P0-2 取消传播 ──> P1-7 原子预算（取消的账本有了，预算才有账可对）
```

### 1.2 离线可验证优先于需要扫描

一轮全量扫描 50 分钟 + 一次全量回归 37 分钟。7 小时最多做 3 组「改-扫-对账」。

所以：**能在离线样本上证明的（tool_usage.jsonl / 既有报告 / 合成夹具）先做**，
需要真扫描的（P1-1 / P1-3 / P2-4 验证）排到最后统一跑。

### 1.3 「不可信」比「不知道」更危险

本轮已两次踩到：nuclei 删失 49% 时外推出 16 天的 p90；
全量测试估「100 分钟」实际是**永远跑不完**。
⇒ 每个数字都必须标注**可信度与来源**，宁可标「不可信」也不给一个看起来精确的错数。

## 二、执行批次（按依赖排序）

### 批次 A：已闭合，登记验收证据（0.5h）

| 项 | 已落地 | 验收证据 |
|---|---|---|
| P0-1 四层 ledger | task_ledger.py + ledger_reconcile.py | R34/R35 两轮 I1~I7 ALL PASS（lead 独立复算） |
| P0-2 取消传播 | except BaseException + _kill_process_tree + 取消落账本 | tests/test_cancellation_cleanup.py 4 passed |
| P0-3 失败即失败 | classify_tool_outcome 三态 + 降级落账本 | 90 passed + RED 对照 |
| P0-4 Evidence 锚 | evidence_ref.py 四段锚 | tests/test_evidence_ref.py 7 passed |
| P0-5 证据来源契约 | classify_evidence_source 四类 | tests/test_evidence_source_contract.py 6 passed |
| P0-6 评测口径 | --engine-denylist/--config-hash/--compare | tests/test_denylist_eval.py 4 passed |
| P1-6 超时治理 | timeout_stats.py Tobit 删失感知 | tests/test_timeout_censored_stats.py 7 passed |
| P1-8 残差台账 | pending_review 生命周期三态 | tests/test_pending_review_lifecycle.py 8 passed |
| P2-5 治理口径 | ai/tools.py 走 tool_available | 188 passed |

### 批次 B：离线可验证的剩余项（3h）

| # | 项 | 做什么 | 验收判据 |
|---|---|---|---|
| B1 | **P1-7 原子预算预留** | 入队时原子扣减预算，四本账（reserved/settled/released/available） | Σreserved == Σsettled + Σreleased（机械断言） |
| B2 | **P1-9 LLM 全熔断退化八条** | 逐条核实八条退化路径是否完备，缺的补 | 八条各有守卫；全熔断时扫描仍能跑完并产出报告 |
| B3 | **P2-2 双账制** | 调度预算账 / 覆盖证据账分开呈现 + 两版扫描差异 | 两账键不重叠；缺基线时显式标「无基线」 |
| B4 | **P2-3 slug 化** | 业务语义端点改内容/行为判据，路径名只作降级兜底 | 路径名不同但响应行为相同 ⇒ 仍被识别（反向断言也必须有） |
| B5 | **P2-6 能力链真被调度** | 选一个纯只读能力真接上 + 守卫列出未接线清单 | 守卫列出未接线能力；选中的能力有 handler 被注册 |
| B6 | **P2-8 git 失败显式传播** | git 非零退出 ⇒ 结构化失败，不静默当空 | 用必然失败的 git 命令断言返回的是失败结果 |
| B7 | **P2-9 G10 单机串行化** | 候选集确定性化 + 去随机性留痕 | 同输入两次跑出同一候选集 |

### 批次 C：需要扫描的实验（2h 扫描 + 1h 分析）

| # | 项 | 做什么 | 验收判据 |
|---|---|---|---|
| C1 | **P1-1 VPHR 版本扰动** | 靶场响应层改组件版本（jQuery 3.4.1→9.99.99 等），重跑一轮 | 给出 VPHR 数值与判读；判据见 CAP:257-273 |
| C2 | **P1-3 KB 投毒** | shadow KB：vulnerable_below 置 0.0.0、CVE 加 _POISONED 后缀，**生产 builtin.py 零改动** | 生产 builtin.py sha256 前后一致；A 类检出趋 0；**B 类是否维持有明确结论** |
| C3 | **P1-2 nuclei 超时** | 用 P1-6 的建议值（600→1200s）+ 模板总量闸 | 回答「未跑完 vs 真无产出」 |
| C4 | **P2-4 taskgen 硬编码** | 消除 phases_taskgen.py:1641 硬编码 engine_priority 字典 | 优先级改由治目/配置驱动 |
| C5 | **P1-4 未知漏洞 A** | 编排可达性可观测+分级（unregistered/expected_disabled/execution_error/no_applicable_endpoint） | 只有 unregistered 进阻断清单 |

### 批次 D：收尾（1h）

- 全量回归（排除已知永久挂死用例）+ 提交 + 更新 SYNTHESIS 状态表
- 把本轮所有「实测数字」写回对应设计文档，替换过期的静态模拟值

## 三、本轮不做（及理由）

| 项 | 理由 |
|---|---|
| P1-4 未知漏洞 C（单侧未授权证明四条腿）| 2-3 天工程量，需新增身份体系与差分框架，不在本轮预算内；但 **A 部分（可观测+分级）本轮做** |
| P1-4 未知漏洞 B（业务不变量统一事实层）| 2-3 天，同上 |
| P3-1 冷启动表精细化 | 依赖 P1-7 的 per-endpoint 耗时数据，B1 做完才有数据 |
| P3-2 / P3-3 / P3-4 | 均为 P2/P1 的下游优化项 |
| P3-5 平台层（租户配额/WFQ/成本上限）| 文档自认「本仓库无实现，属跨仓设计」 |

## 四、风险与止损

| 风险 | 触发信号 | 止损动作 |
|---|---|---|
| 并行改同文件互相覆盖 | git 出现他人未预期改动 | 立即停手，重新分配写域 |
| 全量回归变红 | 出现非本轮引入的失败 | 先判定归属，**不改测试让它变绿** |
| 扫描跑不完 | 日志 20 分钟无增长 | 按上次教训用 timeout 定位卡点，必要时排除该用例 |
| 数字不可信 | 与另一独立口径矛盾 | 标「不可信」并写明理由，不给精确错数 |

## 五、验收总口径

**完成定义**（每项都要满足）：
1. 有可重跑的验收命令；
2. 有独立复算的数字（不是文档声称）；
3. 有守卫测试，且守卫有 RED 对照证明它有增量；
4. 已知边界如实写明（不吹）。

**禁止**：改既有测试让它变绿、把两个独立口径的数字凑成同一个、
把「设计稿完成」说成「实施完成」。
