# 调度器容错与平台化超时治理设计

> 状态：设计稿（未实施）。日期：2026-10-22。范围：vulnclaw 扫描调度栈（recon → taskgen → smart_queue → executor → engine → verify → coverage）。
> 状态补充（2026-12-01 更新）：整体「未实施」定位已过时，改为**部分实施**——四层账本/原子预算已落地（`ai/orchestration/smart_queue.py:214-217` enqueued/completed/failed/budget 四本账初始化、`:451` `budget_snapshot()` 快照供对账器消费）+ Evidence 可复算锚（`core/evidence_ref.py`，P0-4）；对应 SYNTHESIS_EIGHT_TASKS 汇总表 P1-6~P1-9 行（超时删失聚合/原子预算/残差台账/LLM 全熔断）。其余项仍按设计稿口径保留。原文历史保留。
> 约束：本文只做设计，不改 `src/`、不跑扫描、不启停靶场、不做 git 提交。所有论断都带 `文件路径:行号` 或本机实测数字。
> 评审：双模型交叉评审（gpt-6-astra / claude-opus-5-5）产物见 §8，原始文件在 `_runtime_cache/tmp/`。

---

## §1 结论先行

### 1.1 一句话诊断

**调度器不是"慢"，是"没有权威账本"**：任务从生成 → 派发 → 引擎执行 → 校验 → 落地 → 报告共 6 个边界，每个边界都能静默丢东西，而**没有任何一处按 task_id 做全链对账**。九起事故的共同形态不是"能力不足"，而是"丢了但没人知道丢了"。

### 1.2 九坑收敛为 4 类系统根因

| 类 | 根因 | 覆盖的坑 | 关键代码落点 |
|---|---|---|---|
| R-A 优先级编码失真 | 把"业务档位/价值/紧急度"压成一个可被通用数值变换的标量；调权器与业务档位**域不一致** | 坑1（优先级倒置） | `src/vulnclaw/ai/orchestration/phases/phases_taskgen.py:361`（12/11/10 三档）、`src/vulnclaw/ai/orchestration/bandit.py:146,148,158`（`max(1, min(10, ...))` 硬夹逼） |
| R-B 预算无预留、无归属 | 任务在**读**剩余预算时不预留，事后扣减；多个任务各自读到"全额剩余" | 坑2（预算被大包吃光）、坑3（任务从未执行） | `src/vulnclaw/ai/orchestration/phases/phases_executor.py:751,766-783`（预算=min(自适应, 外层-80)）、`:1201-1227`（任务级 timeout 夹逼）、`src/vulnclaw/ai/orchestration/smart_queue.py:525-553`（预算耗尽整队清空） |
| R-C 取消/超时传播不闭环 | 外层 deadline 只取消"自己这一层 await"，子进程与 agent 内部派生的 task 逃出取消链 | 坑6（阶段预算对 ReAct 无效，实测卡死 3h57m）、坑8（双实例/僵尸进程） | `src/vulnclaw/ai/orchestration/phases/phases_executor.py:1705`（`wait_for(agent.run(), timeout=per_budget)` 之外仍有退避 sleep）、`src/vulnclaw/core/tool_registry.py:661`（旧实现超时只取消等待、从不终止子进程）、`:467-487`（JobObject 仅兜底当前进程） |
| R-D 失败被降级为"空" | 失败/跳过/未执行与"确实没有漏洞"在下游不可区分 | 坑4（落地期蒸发）、坑5（误降级）、坑7（熔断静默空转）、坑9（git 树损坏） | `src/vulnclaw/ai/core.py:769-775`（熔断跳过不记失败不抛错）、`src/vulnclaw/core/static_audit.py:227-228`（returncode!=0 静默 None）、`src/vulnclaw/ai/orchestration/phases/phases_executor.py:1473-1483`（bundle 引擎裁空 → return None 被上层当"无结果"） |

### 1.3 平台化"工具真实耗时不可得"的前提，只有一半成立

- **已可得**：`_runtime_cache/metrics/tool_usage.jsonl` 现有 **2124 行**真实样本（2026-10-18T11:02 → 2026-10-22T14:07，实时追加），每行含 `duration_ms`；写点在 `src/vulnclaw/core/tool_governance.py:160-175`。
- **真正缺的不是数据，是三件事**：① 聚合口径（按工具 + 能力 + 目标规模档，而非按 URL 高基数）；② 删失处理（超时是右删失样本，不能当"耗时=timeout"）；③ 冷启动外推规则（零样本时的先验与层级回退）。

### 1.4 无历史数据第一天的超时规则（一句话）

> **用"行为类别先验 + 平台硬顶"两层夹逼**：先验表给每个工具类别一个 soft 默认（冷启动即生效，不依赖样本），平台硬顶给一个不可协商的 hard 上限（= min(阶段剩余/10, 600s)），任务级超时取 `clamp(soft, 10s, hard)`；**任何情况下都不得用"预测耗时"去降优先级或决定谁先跑**。

### 1.5 三大高风险点（给决策者）

1. **取消传播断链**（R-C）：阶段 deadline 对 agent 与子进程**不生效**，这是坑6/坑8/坑4 的共同上游；调小任何 timeout 数值都不解决它。
2. **预算既不预留也不对账**（R-B）：`total_added` 与 `total_processed` 的差额（坑3 实测 R19: 155 vs 144）在架构上是"合法"的——因为没有任何一处要求两者相等并对账。
3. **失败被当空集**（R-D）：报告层无法区分"没漏洞"与"没跑到"，因此 `clean_claim_allowed` 只能在极窄条件下成立（`src/vulnclaw/core/coverage.py:203`；且 `never_ran` 被刻意排除在门禁外，`:206`）——这让"漏报"在报告里不可见。

---

## §2 调度栈现状与已有防错机制

### 2.1 六段链路（每段给行号）

| 段 | 组件 | 关键行 |
|---|---|---|
| ① 侦察产出 brief | `recon_wellknown()` 等写 `brief["crawled_endpoints"]` | `src/vulnclaw/ai/orchestration/phases/phases_recon.py:921-964`（:952 回填 crawled_endpoints）、:394-417（`_budget_slice` 预算切片）、:970-998（组2 三步并发：静态端点收割/迭代爬虫/well-known 探测） |
| ② 任务生成 | `_is_manifest_basename` → `global_scan(engine=dependency_manifest)` | `src/vulnclaw/ai/orchestration/phases/phases_taskgen.py:78-103`（20 个清单 basename）、:2178-2192（端点池入口 + `_crawl_cap` 截断）、:2227-2228（scope 判定）、:2295-2299（清单 → dependency_manifest 映射）、:352-361（GT 直连引擎 12 档） |
| ③ 优先级队列 | `PrioritizedTask` 堆 + bandit 调权 + 去重 + 老化 | `src/vulnclaw/ai/orchestration/smart_queue.py:73-115`（rank=priority+boost，数值大者先出队）、:232-355（add_task）、:245-249（bandit 调权）、:274-288（去重丢弃）、:291-304（队列满且优先级≤最低 ⇒ 丢弃）、:374-406（get_next_full）、:410-443（老化，:426 未开派发时禁老化）、:445-472（sentinel 广播） |
| ④ 派发与预算 | worker 池 + 阶段预算 + 截止强制 | `src/vulnclaw/ai/orchestration/phases/phases_executor.py:741-784`（attack 预算=min(自适应,外层-80)；:766-780 完整性模式放宽）、:793-887（worker）、:934-993（watchdog，>300s 滞留强制回收）、:995-1052（孤儿任务侦测）、:1056-1106（deadline enforcer → `fail_all_pending`）、:2850-2897（预算耗尽任务逐条记 `skipped(budget_exhausted)`） |
| ⑤ 任务级执行 | 单任务 timeout 夹逼 / bundle 拆包 | `src/vulnclaw/ai/orchestration/phases/phases_executor.py:1187-1236`（:1201-1208 完整性模式放宽；:1210 `timeout=max(10, min(_task_cap, budget))`；:1215-1227 bundle 乘数）、:1438-1450（慢引擎倍率 sqli/ssti=3.0、deser 系=1.5）、:1451-1634（bundle 执行，:1496-1527 子引擎 wait_for，:1473-1483 白名单裁空） |
| ⑥ 落地与报告 | 校验 → 降级 → finding → 覆盖统计 | `src/vulnclaw/ai/orchestration/phases/phases_verify.py:698-753`（`_downgrade_unconfirmed_verdict`）、`src/vulnclaw/engines/base.py:313`（`_evidence_echo_signal`）、`src/vulnclaw/core/coverage.py:203`（`clean_claim_allowed`）、`src/vulnclaw/core/finding_lifecycle.py:28`、`src/vulnclaw/core/pending_review.py:62`（缺口原因表） |

### 2.2 端点池到引擎的传递链（本次重点复核的"清白链"）

`recon_wellknown` 命中 → `brief["crawled_endpoints"]`（`phases_recon.py:940-953`）→ taskgen 端点池（`phases_taskgen.py:2178-2192`）→ 清单端点映射到 `dependency_manifest`（`:2295-2299`）→ executor 组装 endpoints（`phases_executor.py:2363-2400`，**无条数上限**）→ 引擎消费（`src/vulnclaw/engines/dependency_manifest_engine.py:526-541`，`_MAX_ENDPOINTS=50` 截断，但 20 条 GT 清单远低于 50）。

结论：**这条链上 4 处截断/上限（400 新端点/轮、`_crawl_cap`、50 端点/引擎）都不足以吃掉 20 条清单**；真正的漏点只能落在"命中没产生"或"任务没被派/没被执行"。

### 2.3 已有的防错机制清单（可复用资产，不要重复造）

| 机制 | 落点 | 有效性边界 |
|---|---|---|
| 预算切片（防止一个子步吃掉整段并冒泡 CancelledError） | `phases_recon.py:394-417, 974-987` | 只覆盖 recon 单步；不覆盖 agent 内部派生 task |
| 端点池静态资源闸门 | `phases_taskgen.py:2186-2189, 2220-2228` | 顺序敏感：截断发生在剔除之后（已按 2026-10-20 修复） |
| 引擎白名单裁空 ⇒ 显式判"未执行" | `phases_executor.py:1473-1483` | 只在 bundle 路径；global_scan 路径无同等显式态 |
| 预算耗尽任务逐条记 gap | `phases_executor.py:2850-2897` + `core/pending_review.py:62` | 只覆盖"已入队但未取"的任务 |
| 回显判据语义修正（AND 而非 OR） | `phases_verify.py:724-726` + `src/vulnclaw/engines/base.py:313` | 仍是对所有类型一刀切的静态判据（见 §4.6） |
| A 类候选抢占 + 保底重试 | `src/vulnclaw/modules/recon.py:396-427` | 见 §4.9 的残余风险 |
| 预算判定移出信号量 | `modules/recon.py:357-359` | 仅修 A/B/C 连坐，force 通道另有 45s 上限（:363） |
| 工具调用治理与耗时落盘 | `core/tool_governance.py:160-175`；`core/tool_registry.py:622,775,1028` | 只记录不参与调度决策 |
| 工具级 deny 开关 | `core/tool_registry.py:324-340`（读 `settings.tool_denylist`） | 人工白等治理（.env 已 denylist semgrep，未 denylist interactsh-client） |
| 孤儿工具进程启动期兜底 | `core/tool_registry.py:343-359` | 只处理"已声明工具名 + 父进程已死" |
| 子进程 kill-on-close | `core/tool_registry.py:467-487`（JobObject 0x2000） | 绑定当前进程生命周期，跨进程不生效 |
| 覆盖统计与"可以说干净"的唯一门禁 | `core/coverage.py:203,206,232,248,317` | `never_ran` 刻意不入门禁（决策见 :206） |
| 熔断器状态机 | `ai/provider_failover.py:81-137`（CLOSED→OPEN→HALF_OPEN） | 跳过时不记失败、不抛错（`ai/core.py:769-775`） |

---

## §3 九个坑的根因归纳

> 现象来自 lead 提供的实测记录；根因均已在源码中定位到行。

### 坑1 优先级倒置
- 现象：GT 直连设 10、兜底 `_COVERAGE_FALLBACK_PRIORITY=11`，而 `__lt__` 数值大者先出队 ⇒ 兜底先于 GT 直连跑。
- 根因：R-A。档位 12/11/10 是**业务语义常量**，但 bandit 的调权域是 `[1,10]`（`bandit.py:146,148,158` 三处 `max(1, min(10, ...))`），两者不兼容。
- 现状态：已把 GT 直连提到 12（`phases_taskgen.py:361`），并用注释锁定"必须严格高于 11"（:359-360）。**但 bandit 仍可把 12 压回 ≤10**（`bandit.py:158`）——修复未闭环。

### 坑2 预算被大包吃光
- 现象：59 引擎 bundle 吃光 2633s attack 预算。
- 根因：R-B。`_execute_engine_bundle` 的 timeout 是 `max(10, min(_task_cap*_bn*_slow_mult, budget, _task_cap_max))`（`phases_executor.py:1215-1227`），其中 `_bn`=引擎数、`_slow_mult`=包内最慢倍率（:1438-1450，sqli/ssti=3.0）⇒ 单任务上限被引擎数与倍率**放大**，而预算**没有在入队时预留**。
- 现状态：已加 `crawl_bundle_max_engines=6`（`config/settings.py:969`）+ bundle timeout 封顶 240（:855），并在 `phases_taskgen.py:2434-2439` 把参数级引擎选择收口到 `_bundle_cap`。**仍未解决"多任务共享同一份剩余预算"的会计问题**。

### 坑3 任务从未执行
- 现象：R19 `total_tasks=155` 但 `processed=144`，11 条未执行与 11 条 FN 精确吻合。
- 根因：R-B + 缺对账。队列在预算耗尽时被整队清空（`smart_queue.py:525-553`，:552 打出"📋 [...]: N 个未执行任务判失败出队"），而 `total_added`（:345）与 `total_processed`（:405）**没有任何一处被断言相等**；报告层也不要求对账。
- 现状态：R20 起 `total_added=processed`（说明是预算参数改动带来的偶合，不是机制保证）。

### 坑4 结果落地期蒸发
- 现象：引擎出 High，verify 判据不匹配 ⇒ finding 凭空消失。
- 根因：R-D。降级函数 `_downgrade_unconfirmed_verdict`（`phases_verify.py:698-753`）用**全局 OR 门控**判"无证据"：`http_status` 缺失 **或** `echo_feature is False` 即降级（:702 注释原文、:724-726）。
- 现状态：R20 把判据改成 AND（`phases_verify.py:724-726`，`no_evidence = (echo is False) and (http_status in (None,"",0))`），并把 `echo_feature` 提到顶层（`src/vulnclaw/engines/base.py:313,372`）。**但 OOB/盲打类漏洞的 `http_status` 天然为空，仍会被降级**（见 §4.6）。

### 坑5 误降级
- 现象：`_downgrade_unconfirmed_verdict` 因 echo 判据恒 False，把有 `diff_ratio` 的 XSS 降级。
- 根因：R-D + 契约缺失。`diff_ratio`（相似度浮点）与 `echo_feature`（二值回显）是两种信号；校验层读不到引擎能产出的判据字段时默认 False。
- 现状态：已由 `_evidence_echo_signal`（`src/vulnclaw/engines/base.py:313`）正向判定，:372 写入 `echo_feature`。**引擎侧仍未声明"我能产出哪类判据"**（schema 缺失）。

### 坑6 阶段预算对 ReAct agent 无效
- 现象：SH17.1 的 900s 拦不住 `react_deep_dive`，实测卡死 3h57m。
- 根因：R-C。`phases_executor.py:1705` 的 `wait_for(agent.run(), timeout=per_budget)` **只覆盖 agent.run() 本身**，退避 sleep 在其外；agent 内部若 `create_task`/`run_in_executor` 派生任务，则逃出取消链。
- 交叉验证：3h57m ≈ 14220s，接近 `.env` 的 `MAX_SCAN_TIME=14400` ⇒ 卡的是**顶层 deadline**，不是阶段 deadline。**这证明"阶段发 CancelledError"不等于"阶段真受限"。**

### 坑7 LLM 全程熔断时 LLM 依赖阶段静默空转
- 现象：zhipu 熔断、阿里云连续失败进冷却、外网 `getaddrinfo failed`。
- 根因：R-D。`ai/core.py:769-775`：熔断 OPEN ⇒ `breaker_skipped.add(model)` + `continue`，**不记失败、不抛错**；调用方拿到空返回，阶段以"成功但零输出"完成。
- 现状态：`_breaker_group`（`ai/core.py:539-545`）已修正分组（glm/zhipu→zhipu、qwen→aliyun、deepseek→siliconflow），但"跳过=成功"的语义未变。

### 坑8 双实例/僵尸进程
- 现象：重启靶场起双实例端口冲突；残留 scan 占 9090。
- 根因：R-C 的两个独立缺失：① 扫描进程未以 `os.setsid()` 建独立进程组，父进程退出时子进程孤儿化（`core/tool_registry.py:661` 注释明确旧实现"超时只用 wait_for 取消等待、从不终止子进程"）；② 无 PID 文件锁防重启双启。**端口冲突是结果不是原因。**

### 坑9 git 树损坏导致归因困难
- 现象：`fatal: unable to read tree`，归因信息全无。
- 根因：R-D。`core/static_audit.py:223-229`：`subprocess.run(...)` 后 `return p.stdout if p.returncode == 0 else None` ⇒ **失败与"无变更"不可区分**，且无 stderr、无告警；`:232-236` 的 `_changed_line_ranges` 随之返回 `[]`。
- 补充：全库仅此一处调 git（grep `git tree|rev-parse|git_status|subprocess.*git` 只命中 :225）⇒ 落点单一，易修。

---

## §4 防错机制设计

> 设计原则：**每个机制的验收标准都是"可对账的差集"，不是"日志更清楚"**。所有机制都要求新增 task_id 级打点，而不是新增人读的日志。

### 4.1 优先级类型化（治 R-A / 坑1）
- 引入 `PriorityTier(Enum)`：`GT_DIRECT=0` < `FALLBACK=1` < `NOPARAM_HINT=2` < `PARAM=3` < `TARGET=4`（**枚举序与出队序一致**，不要再用"数值大者先出队"的反转约定）。
- 任务优先级改为结构体 `(tier, urgency, confidence)`：
  - `tier`：业务档位，**只由生成期决定，bandit 不得修改**；
  - `urgency`：由老化（aging）单调抬升（现 `smart_queue.py:410-443`，注意 :426 静态排空期禁老化——该策略需保留并显式化）；
  - `confidence`：由 bandit 在 `[0,1]` 上调整，且**限幅 ≤20%**（GT/OPUS 一致建议）。
- 断言：入队时 `tier(GT_DIRECT) < tier(FALLBACK)` 必须成立，否则 **raise**（现状只是注释约定，`phases_taskgen.py:359-360`）。
- bandit 调权域从 `[1,10]`（`bandit.py:146,148,158`）改为 `confidence ∈ [0,1]`，**不再触碰 tier**。
- 验收：新增属性测试——随机任务序列下，"GT 直连任务出队序号 < 兜底任务出队序号"必须 100% 成立；同时输出"新旧出队顺序 diff 影子日志"。

### 4.2 调度期原子预留（治 R-B / 坑2、坑3）
- 在 `smart_queue.add_task`（:232）与 `get_next_full`（:374）之间引入**预留账本**：
  - 任务入队时按 `estimated_max_cost` 原子预留预算（`reserved_total + estimate ≤ remaining_budget`），超限则拒绝入队并记 `rejected(budget_reservation)`；
  - 任务实际执行完按 `actual_cost` 结算，差额释放回池。
- `estimated_max_cost` 取值规则：`engine_bundle ⇒ sum(per_engine_cap)`、`global_scan ⇒ per-engine cap`、参数级 ⇒ 同 bundle 规则——**不用"跑完第一个任务才知道还剩多少"的懒账**。
- 现状对照：今天所有任务在 `phases_executor.py:1210/1227` 各自 `min(..., budget)` 读**同一份**剩余预算（:751/766-783 计算一次后共享）⇒ 典型"读时共享、事后扣减"。
- 验收：任意一轮扫描结束时 `Σ reserved == Σ settled + Σ released`，不等即记 gap。

### 4.3 四层对账打点（治坑3的不可见性；采纳 OPUS 缺陷3）
在四个边界记录同一组字段 `{task_id, engine, target, param, source, priority_tier, engine_version}`：
1. **调度层**：入队/出队/完成/失败（`smart_queue.py:232/374/484/525`）；
2. **引擎出口**：`engine.scan()` 返回前（`phases_executor.py:2631-2638`）；
3. **校验入口**：`_add_finding` 之前（`phases_verify.py` 各调用点，含 :2307/:2334/:2435/:2511/:2580 等 12 处）；
4. **落地出口**：写入报告台账之后。
- 产出 `_runtime_cache/ledger/reconciliation_failures.jsonl`：**四层集合的逐层差集**（不是"total 减 processed"这种聚合推理）。
- 验收：R19 场景（11 条未执行）必须能被精确定位到"哪一层丢的哪几条"。

### 4.4 取消传播闭环（治 R-C / 坑6、坑8）
- 统一 `CancellationToken`（单调时钟 deadline）贯穿：阶段 → 任务 → 工具 → agent。
  - 工具侧：`core/tool_registry.py:775` 的 `wait_for(proc.communicate())` 超时后，必须进入 `terminate → wait(grace) → kill tree` 序列（Windows 用 `CREATE_NEW_PROCESS_GROUP` + `taskkill /T /F`，POSIX 用 `os.setsid()` + `os.killpg`），并把 `{cmd, pid, elapsed, reason}` 落 `tool_usage.jsonl`。
  - agent 侧：`phases_executor.py:1705` 的 `wait_for` 必须覆盖"退避 sleep + agent.run()"整体；agent 内部 `create_task` 必须在同一 TaskGroup/取消域内（Python 3.11+ `asyncio.TaskGroup`）。
- 硬期限后必须**验证资源释放**：超时处理结束时回收子进程并断言端口/句柄释放，而不是"发信号就返回"。
- 验收：注入一个"永不返回的 ReAct"与一个"睡 1h 的子进程"，两者的总墙钟必须 < 硬期限 + 清理期（≤ 硬期限 + 30s）。

### 4.5 失败即失败，禁止"空集当成功"（治 R-D / 坑7）
- 熔断跳过必须产出**结构化状态** `skipped(circuit_open)`，而不是空返回（改 `ai/core.py:769-775` 的 `continue` 为"记录并继续"，并在阶段结束时按 `required_capabilities` 判定阶段态）：
  - 所需 provider 全 OPEN ⇒ 阶段置 `DEGRADED`/**FAILED** 并向上传播（`ai/orchestration/phases/phases_verify.py:67` 的 `_llm_degraded` 是现成的判据入口）。
- bundle 引擎裁空已是正确形态（`phases_executor.py:1473-1483` 显式 `logger.error`），**global_scan 路径要同等对待**。
- 报告层：`never_ran` 的引擎必须在报告里显式列出"未运行"，且 `clean_claim_allowed`（`core/coverage.py:203`）**必须**把 `never_ran` 纳入考虑（现 :206 刻意排除，需重新论证该决策）。
- 验收：把 zhipu 熔断，阶段报告必须显示 `DEGRADED: llm_unavailable`，而不是"无漏洞"。

### 4.6 判据分派与引擎 schema（治坑4、坑5）
- 引入 **finding result schema v2**：引擎在结果里声明 `evidence_criteria: ["http_status","echo_feature","diff_ratio","oob_callback","error_signature"]`，校验层按**漏洞类型 × 可用判据**选择组合，而不是全局 OR。
  - 例：OOB/盲打 XSS 用 `oob_callback`/`error_signature`，不需要 `http_status`；
  - 反射型 XSS 用 `echo_feature or diff_ratio`；
  - SSRF/XXE/反序列化用 `error_signature or oob_callback`。
- 现状对照：`phases_verify.py:724-726` 是全局一刀切；`echo_feature` 由 `src/vulnclaw/engines/base.py:313` 产出。
- 验收：差分回放统计各规则的**接受率/降级率**，任何规则降级率 > 阈值即阻断发布。

### 4.7 外部依赖失败显式传播（治坑9）
- `core/static_audit.py:223-229` 改造：先 `git rev-parse --is-inside-work-tree` 校验（可区分"cwd 错/非 git 目录/浅克隆"与"树损坏"），失败则**携带 {stderr, cwd, argv, returncode} raise**，不再 `return None`。
- 归因链：`changed_only_files` 为空 ⇒ 归因结果不可用（记 gap），而不是"没有变更"。

### 4.8 实例唯一性与进程组（治坑8）
- PID 文件锁（绑定 `{scan_id, start_ts, pid, listen_ports}`）+ 启动前端口预检（`SO_REUSEADDR=False`），锁必须绑定**实例生命周期**并支持崩溃恢复（陈旧锁按 `start_ts` 判死）。
- 扫描进程以 `os.setsid()` 建独立进程组；子进程继承组，父进程退出时由 JobObject（Windows）/`prctl(PR_SET_PDEATHSIG)`（POSIX）连带回收。

### 4.9 A 类候选抢占机制的残余风险（回答专项问题）

**问题**：`src/vulnclaw/modules/recon.py` 里 A 类先跑 + A 类保底重试（`WELLKNOWN_PROBE_A_RETRY_S=45`，:74-84 常量、:396-427 实现）在 R17 那种 205s 预算下**是否仍可能丢掉 A 类候选**？

**答：仍可能，且有四条具体通道。**

1. **force 通道自身的 45s 硬上限**：:363 的 force 分支只受 `_force_deadline`（= `now+45`，:416-417）约束，**不受主预算 `_stop` 保护**。A 类保底重试是在 B/C 类已经跑完之后才发起（:411-413 之后），此时主预算早已耗尽，45s 全部可用于 A 类——这条是安全的。**但反过来**：A 类首次 gather（:405-410）与 B/C 类 gather（:411-413）之间没有时间隔离，A 类若自身慢（每候选 `ATTEMPTS=2` 次重试、单次 `WELLKNOWN_PROBE_TIMEOUT_S=6`s + `BACKOFF_S=0.5`，:366-372 ⇒ 单候选最坏 ~12.5s），A 类 9 条串行化后可能吃掉 45s+。
2. **A 类候选集不是"全部真值"**：:402-404 的 `_a_set = set(wellknown_manifest_candidates())` 只覆盖 `DEPENDENCY_MANIFEST_BASENAMES`（:89-99，20 个 basename）。**凡是不在这 20 个 basename 里的清单型真值（如 `/deps-npm-extra.json`、`/package-lock.json` 变体、`/jackson-pom.xml` 之外的命名）都不受 A 类保底保护**——A 类机制只保证"名单内"不丢，不保证"名单外"被识别。
3. **候选集来源被 `MAX_CANDIDATES` 截断——但被截的其实是 C 类，不是 A 类**：:304 `return out[:WELLKNOWN_PROBE_MAX_CANDIDATES]`（=340，:74-84）；生成顺序见 :298-303（先 `_add` 清单 → 静态库 → 隐藏页）⇒ A 类 22 条排在最前，340 名额用尽时**先被砍掉的是 C 类隐藏页**，A 类本身被截断概率极低。真正的盲区是**名单外清单真值**：它们既不在 `_a_set`（:402），又排在清单段之后而可能落在 340 名额之外 ⇒ 既进不了 A 类保底，也永远不会被探测。
4. **外层切片比 45s 更早砍断**：`phases_recon.py:935` `_probe_budget = max(20, min(int(_static_slice or 0) or 300, 600))`，:936-939 传入 `deadline_s`。`_static_slice = _budget_slice(_dl, 0.6, floor=1.0)`（:972）——若组2 启动时深度侦察剩余预算已不足 66.7s，`_static_slice` 会被 floor 压到 1.0s，`_probe_budget` 退化为 `max(20, 1)=20`s，**主预算 20s 会在 A 类保底之前先触发 `_stop`**，此时 A 类保底虽仍可跑（force 通道独立于 `_stop`），但 A 类**首次**探测已全部作废，等于"45s 只够做一次全量重试"，若 A 类有 9 条且每条最坏 12.5s ⇒ 9×12.5=112.5s > 45s ⇒ **尾部 A 类候选必然被截断**。

**结论**：A 类机制把"连坐丢弃"降级为"顺序风险"，但**没有消除**：① 名单外清单真值既不受保底保护、又可能落在 340 名额之外；② 45s 硬上限 vs 最坏 112.5s 需求有结构性缺口；③ 外层 `_probe_budget` 可退化为 20s，使 A 类"首次探测"全部作废、45s 保底通道独力承重。
**改进建议（不改代码，仅设计）**：把 A 类保底从"45s 一次性"改成"**A 类专属并发通道**"——A 类 9 条用 `Semaphore(len(_a_class))` 全并发探测（当前是 8 并发下 A 类与 B/C 混跑），最坏耗时从 112.5s 降到 ~12.5s；并把 `_force_deadline` 提到 `max(A_RETRY_S, 2 × WELLKNOWN_PROBE_TIMEOUT_S × ATTEMPTS + BACKOFF)`；名单外清单类真值用 `_detect_format`（`src/vulnclaw/engines/dependency_manifest_engine.py:534` 已在用）**反向扩充 A 类集合**，而不是只信 basename 名单。

## §5 平台化超时规则（含冷启动默认表）

### 5.1 先把"超时"拆成四种语义（缺这层，规则必然互相打架）

| 语义 | 谁来定 | 是否计入工具运行时长 | 说明 |
|---|---|---|---|
| **排队截止** | 调度层（公平队列/配额） | 否 | 任务等了多久，与工具快慢无关；今天没有这一维（`src/vulnclaw/ai/orchestration/smart_queue.py:374-406` 出队即执行） |
| **工具执行截止** | 执行器（本文规则） | 是 | 工具单次调用的 soft/hard |
| **任务执行截止** | 调度层（按预留额反推） | 是 | 一个 bundle 的总预算 = Σ 子引擎截止 + 清理期 |
| **阶段/扫描截止** | 平台 | 是 | 最外层；**必须能真正终止**（见 §4.4） |

规则：**排队时间不计入工具截止**（否则慢目标会被误判为"工具慢"），**清理期独立于截止**（取消后另给 5~30s 收尾窗）。

### 5.2 冷启动默认表（零样本第一天的唯一依据）

> 原则：冷启动表给的是**行为类别先验**，不是统计分位承诺；它只作"派发建议"与"软上限"，真正的硬顶来自平台层。

**表 A：按行为类别的冷启动先验（soft / hard，单位 s）**

| 类别 | 代表工具 | soft | hard | 依据（实测 `_runtime_cache/metrics/tool_usage.jsonl`） |
|---|---|---|---|---|
| 单包/单点探测 | curl、EHole、fscan | 15 | 60 | curl n=326 p50=4ms p90=50ms max=235ms；fscan n=59 p90=2.8s |
| 轻量爬取 | katana、目录枚举 | 60 | 180 | katana n=172 p90=29ms max=11.2s |
| 模糊测试/参数发现 | ffuf、arjun | 90 / 30 | 300 / 200 | ffuf n=43 p90=256.9s max=257.7s（截断明显）；arjun n=48 p90=5.0s max=181.0s（长尾） |
| 主动扫描 | nuclei、httpx、nikto | 300 / 60 / 90 | 600 / 120 / 240 | nuclei n=405 p50=120.1s p90=240.2s max=602.1s；httpx n=153 p90=8.5s max=28.5s；nikto n=88 ok=30% |
| 重型扫描 | rustscan、nmap | 60 / 30 | 120 / 60 | rustscan n=59 p90=1.8s max=2.1s；nmap n=222 p90=0.74s max=1.6s |
| URL 收集 | gau、waybackurls | 120 | 240 | gau n=84 p50=18.3s p90=19.8s max=107.6s |
| OOB 协作 | interactsh-client | 10 | 15 | n=101 **ok%=0**，p50=8.1s max=9.0s（恒 8s 超时 ⇒ 本机不可达 ⇒ 应进 deny 名单） |

**表 B：平台硬顶（不可协商）**

```
TOOL_ABSOLUTE_MAX = min(阶段剩余预算 / 10, 600s)
TASK_ABSOLUTE_MAX = min(阶段剩余预算 / 3, 900s)
SCAN_ABSOLUTE_MAX = MAX_SCAN_TIME（.env 现值 14400s）
```

冲突时取**更小者**；租户与用户只能**申请**更宽（走审计），不得破硬顶。

**表 C：三层存储（平台化后）**

```
platform_global（表 A 先验）
  -> target_class_layer（按目标规模档：单主机/多子域/API 密集，乘数 0.6/1.0/1.8）
    -> tenant_adjustment（租户乘数，单扫描可覆盖，需审计）
```

并按 `model_key = (tool, target_class)` 分桶，**不用高基数 URL**（避免每目标一个桶）。

### 5.3 在线自适应规则

1. **删失感知（必须）**：超时样本是右删失数据，**不能记成"耗时 = timeout"**。用删失分位数估计（Kaplan-Meier / 生存分析）算真实 p90/p99，而不是把 timeout 值直接喂进分位数计算。数据源已是每调用一行的 `duration_ms`（`src/vulnclaw/core/tool_governance.py:160-175`），只需在聚合层区分 `error` 以 "Timeout after" 开头的行。
2. **模型**：对数正态贝叶斯更新 `μ_new = (μ_prior*κ + log t) / (κ+1)`，冷启动 `κ=5`；`soft = exp(μ + 1.65σ) ≈ p95`，`hard = clamp(soft*1.5, 10s, 平台硬顶)`。
3. **限幅**：每批更新 soft/hard 变化 ≤ **20%**；hard 单调不减（避免目标抖动导致任务被反复腰斩）。
4. **稀疏回退**：`n < 10` 不更新 soft，只用先验 + 类别回退；`Wilson` 单侧置信下界宽度/中位数 > 0.5 时跳过更新。
5. **流式分位数**：Greenwald-Khanna，ε=0.01，O(1) 内存，适配"实时追加 2124+ 行/天"的写入模式。
6. **不收缩已开始任务**：自适应值只用于**新派发**的截止建议；已在跑的任务期限不被改写。
7. **不得用预测耗时降优先级**：公平性只由租户/目标配额与 aging 保证（防饿死）。
8. **慢目标解耦**：`model_key=(tool, target_class)`，且**不跨租户共享**样本（隔离性）。

### 5.4 与现行配置的错配（必须先修，否则新规则不生效）

| 工具 | `thirdparty/tools.yaml` 现值 | 实测 p90 | 实测 max | 建议（soft/hard） |
|---|---|---|---|---|
| nuclei | 120 | 240.2s | 602.1s | 300 / 600 |
| ffuf | 120 | 256.9s | 257.7s | 300 / 300 |
| arjun | 30 | 5.0s | 181.0s | 30 / 200 |
| httpx | 300 | 8.5s | 28.5s | 60 / 120（现值偏保守，白等） |
| interactsh-client | 15 | 8.1s | 9.0s | 建议进 deny 名单（ok%=0） |
| curl | 120 | 0.05s | 0.24s | 15 / 60（另有 163 次被 DangerGuard(G5) 拦截） |

- 超时配置目前只落在 `thirdparty/tools.yaml`（运行时文件，非受管声明），而治理权威清单 `src/vulnclaw/core/data/tool_directory.yaml` **没有 timeout 字段** ⇒ 平台化时把 timeout 收进治理清单并做 schema 校验。
- 调用点优先级：`src/vulnclaw/core/tool_registry.py:1361` `timeout = timeout or config.get("timeout", 60)` ⇒ **调用点传值会覆盖配置**（例：`src/vulnclaw/modules/recon.py:2404` 的 katana 调用传 `timeout=60`，同文件另见 :1504 `timeout=600`、:2638 `timeout=60`）。平台化后须改为"调用点只能调低、不能调高"，且调低需落日志。

### 5.5 用户可见面

- 扫描前：每工具显示"预计区间 / 硬顶 / 预算来源（平台先验|历史样本|用户覆盖）/ 是否冷启动估算"。
- 扫描后：实际耗时、超时原因、**是否有部分结果**、重试选项。
- 报告三态严格区分：**平台预算耗尽** / **工具自身超时** / **目标慢或不可达**。
- 提供 `--tool-timeout-override` 与 profile 倍率（fast 0.6 / standard 1.0 / thorough 1.8），并在超时率 > 30% 时给 inline 建议。

---

## §6 平台化总体架构

```
平台层（多租户）
  Policy: 租户配额 / 日成本上限 / 硬顶 TOOL_ABSOLUTE_MAX
  Fairness: WFQ / token bucket（租户 x 目标 x 引擎组）
  Estimation: 三层存储 + 对数正态贝叶斯 + GK 流式分位数 + 删失感知
  Telemetry: tool_usage.jsonl（2124 行已存在）+ 聚合视图
        |
        v  (task_id, tier, urgency, confidence, deadline, budget_reservation)
Orchestrator: 任务账本 ledger + 四层对账 + 阶段能力门禁
Scheduler(smart_queue): PriorityTier + aging + 原子预算预留
Executor: 统一执行器（mandatory deadline + 取消传播 + 进程回收）
Engines: result schema v2（声明 evidence_criteria）
Verify: 按类型 x 判据分派 + 逐判据 trace（不删除，仅标注）
Report: 三态呈现（干净 / 降级 / 未跑）+ 缺口台账
```

**统一执行器契约（所有外部命令与 agent 调用只此一条路）**

```python
@dataclass
class ExecResult:
    ok: bool
    output: str
    error: Optional[ToolError]   # {cmd, args, returncode, stderr[:2048], elapsed_ms, reason}
    partial: bool                # 超时但有部分结果
    deadline_hit: bool
```

- 超时分类必须落进 `reason`：`platform_budget_exhausted` / `tool_timeout` / `target_unreachable` / `cancelled`。
- `returncode != 0` **必须**记 `{cmd, args, returncode, stderr}`（今天 `src/vulnclaw/core/tool_registry.py:661` 只取消等待、不终止进程、且不落结构化失败）。
- `partial=True` 的结果进入报告的"部分完成"区，而不是被丢弃。

**阶段能力门禁**

每个阶段声明 `required_capabilities: [llm.zhipu, tool.nuclei, ...]`；阶段结束按"必需能力是否全部可用"产出 `OK / DEGRADED / FAILED`，`DEGRADED` 时**禁止**输出"该维度无漏洞"这类结论。

---

## §7 优先级与 ROI

### 7.1 排期（按"止血快、覆盖面大"排序）

| 优先级 | 机制 | 治的坑 | 改动面 | 验收成本 | ROI |
|---|---|---|---|---|---|
| P0 | 统一取消传播 + 进程组回收 + 硬期限后资源释放验证 | 6, 8 | `src/vulnclaw/core/tool_registry.py:775/1028`、`src/vulnclaw/ai/orchestration/phases/phases_executor.py:1705` | 注入式测试（永不返回的 agent / 睡 1h 子进程） | 最高：它是坑4/坑8 的共同上游，且今天"改 timeout 数值"完全无效 |
| P0 | 四层对账 ledger + 差集报表 | 3, 4, 5 | 新增 `_runtime_cache/ledger/` + 四处打点 | 复现 R19 场景 | 最高：把"看不见的漏报"变成"可指认的差集" |
| P0 | 失败即失败（熔断跳过/裁空 → 结构化状态 + 阶段 DEGRADED） | 7, 4 | `src/vulnclaw/ai/core.py:769-775`、`src/vulnclaw/ai/orchestration/phases/phases_executor.py:1473-1483`、`src/vulnclaw/ai/orchestration/phases/phases_verify.py:67` | 把 zhipu 熔断跑一轮 | 最高：改动最小、语义最正 |
| P1 | 原子预算预留 + 任务/阶段/工具/落地四本账 | 2, 3 | `src/vulnclaw/ai/orchestration/smart_queue.py:232/374`、`src/vulnclaw/ai/orchestration/phases/phases_executor.py:751/1210/1215` | 账目恒等式断言 | 高 |
| P1 | PriorityTier 结构化 + bandit 只改 confidence + 入队断言 | 1 | `src/vulnclaw/ai/orchestration/bandit.py:136-158`、`src/vulnclaw/ai/orchestration/phases/phases_taskgen.py:359-361`、`src/vulnclaw/ai/orchestration/smart_queue.py:73-115` | 属性测试 + 影子排序 diff | 高 |
| P1 | 超时规则落地：治理清单收 timeout + 删失感知聚合 + 限幅更新 | 2, 6 | `src/vulnclaw/core/data/tool_directory.yaml`、`src/vulnclaw/core/tool_governance.py:160-175` | 离线回放历史 2124 行 | 高 |
| P2 | finding result schema v2 + 按类型分派判据 | 4, 5 | `src/vulnclaw/engines/base.py:313`、`src/vulnclaw/ai/orchestration/phases/phases_verify.py:698-753` | 差分回放降级率统计 | 中高 |
| P2 | git 失败显式传播 + 归因缺口记账 | 9 | `src/vulnclaw/core/static_audit.py:223-236` | 单测（伪造 returncode != 0） | 中（落点单一、收益确定） |
| P2 | PID 锁 + 启动前端口预检 | 8 | 扫描入口 | 双启演练 | 中 |
| P3 | 冷启动表精细化（规模档、租户层、流式分位数） | 2, 6 | 平台层 | 需积累新样本 | 中低（但没有它就无法"零样本第一天"） |

### 7.2 ROI 判据

- **优先做"能证明对错"的东西**：四层对账与账目恒等式是**可自证的**（能算出差集）；超时表是**可回放的**（2124 行历史可离线重算）；两者都不依赖"跑一次看效果"。
- **推迟"需要长期样本才能验证"的**：租户级公平性、跨目标规模档建模。
- **不做**：把固定 timeout 再调一遍数值（今天 `thirdparty/tools.yaml` 与实测 p90 已脱节，但调数字不解决坑2/坑6 —— 真正的问题是预留与取消传播）。

---

## §8 双模型交叉评审与回应

**评审方式**（可复现）：

```
venv/Scripts/python.exe -P _runtime_cache/tmp/llm_review.py \
  --prompt-file _runtime_cache/tmp/review_prompt.md \
  --gpt-model gpt-6-astra --opus-model claude-opus-5-5 --max-tokens 4096
```

- 提问要求两模型**独立**给：(A) 调度器防错方法清单；(B) 工具耗时不可得时的超时规则方案（含冷启动默认表、在线自适应、稀疏长尾、防饿死、用户暴露面）；(C) 挑本文方案的错。
- 产物：GPT 侧 `_runtime_cache/tmp/review_gpt-6-astra.pre-uk.bak`（正文 5906 chars，77.5s）；OPUS 侧 `_runtime_cache/tmp/sched_review_claude-opus-5-5.md`（正文 6598 chars，247.4s）与 `_runtime_cache/tmp/sched_review_c_claude-opus-5-5.md`（只挑错，2742 chars，94.9s）。
- 过程事故（值得记录）：`_runtime_cache/tmp/llm_review.py:47,52` 把输出名**写死**为 `review_<model>.md`，两路并发跑同一脚本会互相覆盖 —— 一次 GPT 产物被另一路覆盖，已用 `.pre-uk.bak` 抢救。**建议把输出名参数化并加运行标识**（本文 §4.5"失败显式化"精神同样适用于评审工具本身）。

### 8.1 对 GPT 建议的逐条回应

| # | GPT 建议 | 裁决 | 理由 / 落点 |
|---|---|---|---|
| A1 | 优先级类型化 + 跨类排序不变量 + 影子排序 | **采纳** | 直接落到 §4.1（PriorityTier + 入队断言 + 属性测试 / 影子 diff） |
| A2 | 原子任务账本与终态对账 | **采纳** | §4.3 四层打点 + §4.2 预留账本；采纳其"finding 必须带 task_id"要求 |
| A3 | Bundle 拆分、配额、公平调度（WFQ + 最大连续服务量） | **采纳（拆包部分）**，配额/公平性 P3 | 拆包进 §4.2 的 `estimated_max_cost` 规则；租户级 WFQ 需平台层，列 P3 |
| A4 | 分层账本 + 派发前可执行性检查 + 单调时钟 deadline | **采纳** | §4.2（入队时原子预留）+ §4.4（单调时钟 CancellationToken） |
| A5 | 结构化取消 + 子进程生命周期（进程组/租约/启动标识） | **采纳** | §4.4 + §4.8（setsid / JobObject / PID 锁） |
| A6 | 阶段能力门禁 + 降级显式化（skipped_circuit_open） | **采纳** | §4.5 + §6 阶段能力门禁；现成判据入口 `src/vulnclaw/ai/orchestration/phases/phases_verify.py:67` |
| A7 | 结果契约版本化 + 机器可读拒绝原因 + 不静默丢弃 | **采纳** | §4.6（result schema v2）+ §4.3（逐层 trace） |
| A8 | 统一超时执行器 + 工具配置进版本控制并 schema 校验 | **采纳** | §6 统一执行器契约 + §5.4（timeout 收进 `src/vulnclaw/core/data/tool_directory.yaml`） |
| A9 | Git/外部依赖失败显式传播 | **采纳** | §4.7（`src/vulnclaw/core/static_audit.py:223-229` 改造） |
| A10 | 扫描级不变量 + 影子发布 | **采纳** | §4.3 验收 + §7.2 |
| B1 | 超时语义四分（排队/执行/阶段 + 清理期） | **采纳** | §5.1 原样纳入（本文把"任务截止"也拆出来，共四类） |
| B2 | 冷启动表是"单次执行默认硬上限"（curl 30 / httpx 60 / rustscan 60 / fscan 60 / katana 180 / gau 180 / arjun 120 / ffuf 300 / nuclei 600） | **部分采纳** | 采纳其量级，但按本机实测把 curl/httpx/rustscan/fscan 调低（实测 p90 分别 0.05s/8.5s/1.8s/2.8s，见 §5.2 表 A）；ffuf=300 采纳；nuclei=600 采纳（实测 max 602s） |
| B3 | 在线更新：分桶 + 对数耗时 + 限幅 ±20% + 平台上下限 + 回滚 | **采纳** | §5.3 第 2/3 条 |
| B4 | **超时样本是右删失数据，不能当"耗时=timeout"** | **采纳（升级为强制项）** | §5.3 第 1 条：删失感知分位数（KM / 生存分析）+ 聚合层区分 Timeout 行 —— 这正是"耗时不可得"命题的真解：数据在，只是被右删失了 |
| B5 | 自适应值只用于派发建议，不收缩已开始任务 | **采纳** | §5.3 第 6 条 |
| B6 | 稀疏与长尾：类别回退 + 置信上界 + P50 不杀任务/P90 排程 + EWMA 滑窗 + 长尾拆分续跑 | **采纳（部分改写）** | 采纳"类别回退 / P90 排程 / 拆分续跑"；用贝叶斯先验（κ=5）替代 EWMA 表述（§5.3 第 2 条），保留"超时但有部分结果"标记（§6 ExecResult.partial） |
| B7 | 防饿死：不得用预测耗时降优先级；分片续跑 + 累计工作预算 + 报告区分三类超时 | **采纳** | §5.3 第 7 条 + §5.5 报告三态 |
| B8 | 多租户与冷启动两端：扫描前后暴露面 + 逐扫描预算覆盖 + 成本上限 + 审计 | **采纳** | §5.5 + §5.2 表 C（tenant_adjustment 乘数 + 审计） |
| C1 | 坑1 根因是"把策略类别编码成可被通用数值变换的优先级" + 调权器域不一致 | **采纳** | §1.2 R-A + §4.1（bandit 只改 confidence、不得跨 tier） |
| C2 | 坑2 不能只归因 timeout 公式；正确方向是拆包 + 预算预留 + 公平队列 | **采纳** | §4.2 + §7.1 P1 |
| C3 | 坑3 的 11 条差额只是线索不是因果 | **采纳** | §4.3（改为四层差集，不做聚合推理） |
| C4 | 落地消失与 echo 恒 False 是两类 bug | **采纳** | §3 坑4/坑5 分列 + §4.6 统一按"契约缺失"治 |
| C5 | 阶段发 CancelledError 不等于阶段真受限 | **采纳** | §3 坑6（3h57m ≈ 14220s 接近 `MAX_SCAN_TIME=14400`）+ §4.4 |
| C6 | 熔断不记失败本身合理，错在"跳过被当成成功" | **采纳** | §4.5（不污染计数，但必须显式 skipped(circuit_open)） |
| C7 | 端口锁不可靠，应按进程组/租约/启动标识 | **采纳** | §4.8（锁绑定实例生命周期 + 崩溃恢复） |
| C8 | "git 树损坏"归类不准，但 returncode!=0 返回 None 确是缺陷 | **采纳** | §4.7（先 `git rev-parse --is-inside-work-tree` 校验，再带 stderr raise） |
| C9 | 固定常量夹逼不能作多租户核心模型 | **采纳** | §5.2 表 C 分层 + §5.3 第 7 条 |

### 8.2 对 OPUS 反驳（C 部分）的逐条回应

| # | OPUS 反驳 | 裁决 | 理由 / 落点 |
|---|---|---|---|
| 缺陷1 | "赋值错误"与"bandit clamp"是**正交**两缺陷，捆绑修反而掩盖边界 | **采纳** | 本文 §1.2 拆成"档位语义"（R-A-1）与"调权器域"（R-A-2）两条，§4.1 分别修：tier 结构化 vs bandit 只调 confidence。**驳回"互为因果"表述**，但保留 GPT 指出的"契约不一致"耦合 |
| 缺陷2 | timeout 是执行上限不是预算预留量；真正问题是**调度时没有原子预留** | **采纳** | §4.2（入队时 `reserved_total + estimate <= remaining`，事后结算释放）—— 这是本文对坑2 的主修法 |
| 缺陷3 | "11 条未执行 = 11 条漏报"是相关性替代因果 | **采纳** | §4.3 四层差集（与 GPT C3 一致） |
| 缺陷4 | 降级门控是 **OR** 才是根因；应按漏洞类型分派判据组合 | **采纳** | §4.6（本文直接采纳其"分派"主张，并补 result schema 声明机制） |
| 缺陷5 | diff_ratio 与 echo_feature 是不同信号，根因是**引擎 result schema 契约缺失** | **采纳** | §4.6（evidence_criteria 声明） |
| 缺陷6 | 3h57m ≈ 14220s ≈ max_scan_time 14400s ⇒ 撞的是顶层 deadline；agent 内部 create_task / run_in_executor 派生**脱离取消链**的 task | **采纳** | §3 坑6 + §4.4（TaskGroup 取消域） |
| 缺陷7 | 熔断跳过后阶段以"成功但零输出"完成 ⇒ **阶段契约已被破坏**；应在所需 provider 全 OPEN 时显式 raise/fail 并向上传播 | **采纳** | §4.5（阶段 DEGRADED/FAILED + 门禁） |
| 缺陷8 | 双实例是两个独立缺失：① 未 os.setsid() 建独立进程组 ② 无 PID 文件锁；端口冲突是结果不是原因 | **采纳** | §4.8（两条独立修法） |
| 缺陷9 | "仓库损坏"归因方向错，更常见是 cwd 错/非 git 目录/浅克隆；应先 git rev-parse --is-inside-work-tree，失败带 stderr+cwd+argv raise | **采纳** | §4.7 |
| Q1 | 固定整数分档是设计缺陷且不止数字错：把 value/urgency/confidence 三个正交维度压成不透明标量 | **采纳** | §4.1（tier/urgency/confidence 三元组，bandit 只改 confidence，aging 只改 urgency） |
| Q2 | max/min 夹逼**不可扩展**：表达式无状态、不感知并发租户实时消耗；应分四层（用户软偏好 / 目标规模乘数 / 平台硬顶 / 公平性 WFQ） | **采纳** | §5.2 表 B（硬顶在执行器，不参与调度算术）+ 表 C（三层存储）+ §5.3 第 7 条（公平性独立） |
| B-A | 冷启动表按**行为类别**（并给对齐检验 default_hard >= p90*1.2） | **采纳并校正** | 采纳类别分层与 `>= p90*1.2` 检验；本文按本机实测重算（nuclei p90=240.2s ⇒ >=288s → hard 取 600；ffuf p90=256.9s ⇒ >=308s → 取 300，**略低于其建议的 360，以本机 p90 为准**） |
| B-B | 对数正态贝叶斯 + Greenwald-Khanna 流式分位数 + 稀疏 n<10 跳过 + hard 增速 <=20% + 慢目标解耦 + 暴露面 + 三层存储 | **采纳** | §5.3 / §5.5 / §5.2 表 C 全部纳入 |
| B-C | bundle 注入 budget_remaining 并按 estimated_max > budget_remaining*0.6 拆分 | **采纳**（阈值作为可配默认） | §4.2（estimated_max_cost 预留 + 0.6 拆分阈值） |
| B-D | 阶段心跳 30s + STALL 检测（tasks_dispatched=0 且 llm_calls_skipped>0 连续 3 次） | **采纳** | §4.5（把"熔断导致空转"变成可自动检测的 STALL 条件） |
| B-E | PID 文件 + SO_REUSEADDR=False 端口预检；统一 run_tool 包装、returncode!=0 必记 | **采纳** | §4.8 + §6 统一执行器契约 |

### 8.3 分歧点与裁决（两模型不一致处）

| 分歧 | GPT | OPUS | 裁决 | 理由 |
|---|---|---|---|---|
| D1 坑1 的因果结构 | 档位编码 + 调权器域不一致（互相耦合） | 两个缺陷**正交**，互为因果说不成立 | **采纳 OPUS 的"正交"，采纳 GPT 的"契约不一致"** | 两者可同时成立：现象上正交（一个改生成期、一个改调权期），耦合点是"调权器写死了 [1,10] 这个与业务档位无关的域"。§4.1 按两条分别修，避免捆绑掩盖边界 |
| D2 降级门控的根因表述 | 落地消失与 echo 恒 False 是**两类** bug | 门控是 **OR** 才是根因 | **合并采纳**：两类都存在，但都归到同一个修复点 | §4.6：全局 OR 门控是**机制缺陷**，两类现象是它的不同表现；修复点唯一（按类型 x 声明判据分派），不需要两个补丁 |
| D3 超时样本的统计处理 | 右删失 ⇒ 用删失分位/生存分析 | 对数正态贝叶斯先验 + 流式分位数 | **两者叠加**：删失感知做后端（保证分位数不偏），贝叶斯先验做冷启动（保证零样本可用） | 前者修"样本有偏"，后者修"样本没有"。§5.3 第 1/2 条分别落位 |
| D4 冷启动表的粒度 | 逐工具给数字（curl 30/httpx 60/...） | 按行为类别给（单包/爬取/模糊/主动/重型/URL/OOB） | **采纳 OPUS 的类别化 + GPT 的工具级数值** | 类别化决定"先验结构"，工具级数值决定"第一天可执行"；本文表 A 两者合并，并按本机实测校正数值 |
| D5 bundle 超时的修法 | 拆包 + 预算预留 + 公平队列（timeout 只是单项上限） | 入队时**原子预留**（账本层） | **两者是同一件事的两面**：拆包是"降低 estimate"，预留是"承诺 estimate" | §4.2 同时实现；单做拆包不解决共享预算，单做预留不降低单任务规模 |
| D6 固定夹逼 vs 分层 | 不能作多租户核心模型 | 不可扩展，需四层 | **一致** | §5.2 表 B/C |
| D7 端口锁 | 按进程组/租约/启动标识 | 端口锁 + setsid + PID 文件锁 | **合并** | §4.8 三者都要：setsid 解决孤儿、租约/PID 锁解决双启、端口预检只是最后一道早期失败 |

### 8.4 评审之外的自省（本文仍有的未闭环项）

1. **§4.2 的 `estimated_max_cost` 需要真实基线**：今天没有"任务级耗时分布"这一层数据（`tool_usage.jsonl` 只有工具级）。第一版只能用"引擎数 x per-engine cap"这种保守上界，代价是预留过紧 ⇒ 吞吐下降。上线时必须同时开启 §4.3 的对账，才能逐步把估计换成实测。
2. **删失感知需要聚合层新代码**：`tool_usage.jsonl` 现有字段里，超时混在 `error` 字符串里（`"Timeout after 120s"`），要做右删失拟合需先归一化为结构化 `timeout_class` 字段（写入点 `src/vulnclaw/core/tool_governance.py:160-175`）。
3. **A 类清单候选的名单外覆盖**（§4.9 第 2/3 条）属于本次事故链的遗留项，本文只给设计结论，未给代码改动。
4. **平台层（租户配额/WFQ/成本上限）在本仓库无对应实现**，§5/§6 是跨仓设计，需与平台仓对齐字段命名后再落地。

---

**附：本设计的验收清单（可逐条打勾）**

- [ ] 注入"永不返回的 ReAct"，总墙钟 <= 硬期限 + 30s，且无残留子进程
- [ ] 复现 R19（155/144），四层差集能指名 11 条任务各自消失在哪一层
- [ ] 熔断 zhipu 后阶段输出 `DEGRADED: llm_unavailable`，报告不出现"无漏洞"结论
- [ ] bandit 连续 100 次调权后，GT 直连任务出队序号始终早于兜底任务
- [ ] 扫描结束 `Σreserved == Σsettled + Σreleased`
- [ ] 离线回放 2124 行历史：分位数在删失感知处理前后差异 < 5%
- [ ] 差分回放：任一判据规则降级率 > 5% 即阻断发布
- [ ] git 目录异常时，归因结果标记为"不可用"而非"无变更"
