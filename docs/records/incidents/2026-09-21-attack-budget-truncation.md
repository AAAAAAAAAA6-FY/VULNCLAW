# 2026-09-21 attack 预算硬截断：150 个任务被原地丢弃

本文件合并同一处的两段注释：**内层/外层预算约束**（`phases_executor.py:652`）与**完整性模式放宽**（`phases_executor.py:666`）。

- **原始位置**：`src/vulnclaw/ai/v100/phases/phases_executor.py:652`、`:666`
- **结论（半句"为什么"）**：预算只按**进入 attack 那一瞬**的 pending 采样估算（211 任务 → 500s，等价于假设 ~24s/任务），但任务在 attack 期间**持续入队**（生成时 159 → 实际待执行 211+）⇒ 到点硬截断 = 「一轮跑不完整」的主因。

## 现象（真扫实证，P0）

```text
12:56:28 开跑
13:04:48 预算到点硬截断
watchdog 最后一条：queue=150 pending=160 drained=False
```

- **150 个任务被原地丢弃**；
- 上一轮 98/145、报告里 `never_ran` 一堆 —— **同一个病根**。

## 根因（两层）

### ① 静态采样低估单任务耗时

`attack_budget = min(compute_adaptive_budget(_pending, _worker, _avg_rt_ms), _outer - 80)`

- 只按**进入 attack 那一瞬**的 `_pending` 估算；
- 211 任务 → 500s，等价于假设 **~24s/任务**；
- 实测单任务含 **WAF 绕过循环 / LLM 判定 / 90s 自适应超时**，普遍 **30~90s**。

### ② attack 期间队列仍在增长

`live_intake` / 联邦补测（sp15.3）/ Burp 入池在 attack 期间**持续入队**（生成时 159 → 实际待执行 211+）。因此"按入场快照估计的工作量"从定义上就是**下界**。

## 反例 / 不这么做会怎样

- 若只把预算线抬高到"看起来够"的固定值：外层 `phase_timeout_scan_s=600` 仍是硬顶，问题被推到外层；
- 若直接去掉 deadline：attack 墙钟时间不可控（LLM QPS 降级到 1.5~2.1 时尤甚），会吃掉后续 verify/extras/report 的时间。

## 修法

保留**内层 < 外层**的硬约束（`min(..., _outer - 80)`），但在**完整性模式**（`scan_completeness_mode`，默认 True）下按"全局剩余时间"放宽上限：

```text
_ceiling = max(0.0, (max_scan_time - _elapsed) - attack_budget_reserve_s) - 80.0
_ceiling = min(_ceiling, _outer - 80.0)
if _ceiling > attack_budget:
    attack_budget = _ceiling
```

- 预留：`verify / extras / coordinator / report` 各 900s 地板 → 共留 **3600s**；
- **零额外耗时**：attack 的 worker 循环在队列真正 drain 时由 `queue_ended` / sentinel **自行退出**，抬高 ceiling 只是"别提前砍"。

## 为什么这样修

- 关键洞察：**队列 drain 本身就是一个天然终止条件**。把上限从"工作量估计"改为"时间预留"，只是取消了一个过紧的人工截断，不会让本来就跑完的轮次多花一秒。
- 保留 `min(..., _outer - 80)`：外层阶段超时是 orchestrator 的硬约束，**不能**由内层绕过（否则会出现"内层 > 外层"矛盾，见 `orchestrator.py` 里 recon 阶段的同型修正）。
- 用 `scan_completeness_mode` 开关而不是直接改默认值：给"我要快速出报告"的场景留退路。

## 原文摘录（迁移前逐字）

`src/vulnclaw/ai/v100/phases/phases_executor.py:652`：

```python
    # 第3次修复：attack 阶段预算硬顶（settings.attack_node_budget，P0 已收口为正式字段，
    # 默认 500s 且须小于外层 phase_timeout_scan_s=600）。LLM QPS 降级(1.5~2.1)时任务
    # 墙钟时间不可控，用 deadline 保证 attack 节点耗时上限。超预算任务判败出队
    # （SP21.2：动态补测任务 protected 保留宽限窗口），已产出的 finding 已进 StreamVerify 队列。
    # 超时工作量自适应（2026-09-06）：与 scan 外层预算同源(compute_adaptive_budget)，
    # 保证 内层 < 外层。封顶用外层动态预算-余量（外层已在 orchestrator taskgen 后重算）。
```

`src/vulnclaw/ai/v100/phases/phases_executor.py:666`：

```python
    # ============================================================
    # 2026-09-21 完整性模式：attack 预算按"全局剩余时间"放宽（真扫实证驱动，P0）
    # ------------------------------------------------------------
    # 问题：上式只按**进入 attack 那一瞬**的 pending 采样估算（211 任务 → 500s，等价于
    #   假设 ~24s/任务），但实测单任务含 WAF 绕过循环 / LLM 判定 / 90s 自适应超时，
    #   普遍 30~90s；且 live_intake / 联邦补测(sp15.3) / Burp 入池在 attack 期间**持续入队**
    #   （生成时 159 → 实际待执行 211+）。结果 12:56:28 开跑、13:04:48 预算到点硬截断，
    #   watchdog 最后一条是 `queue=150 pending=160 drained=False` ⇒ **150 个任务被原地丢弃**，
    #   这就是"一轮跑不完整"的主因（上一轮 98/145、报告里 never_ran 一堆，同一个病根）。
    # 对策：完整性模式下，上限改为「全局剩余 − 后续阶段预留(verify/extras/coordinator/report
    #   各 900s 地板 → 留 3600s)」。**零额外耗时**：attack 的 worker 循环在队列真正 drain 时
    #   会由 queue_ended/sentinel 自行退出，所以把 ceiling 抬高只是"别提前砍"，
    #   不会让本来就跑完的轮次多花一秒。
    # ============================================================
```
