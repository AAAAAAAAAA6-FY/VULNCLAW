# 2026-09-20 覆盖度记账缺口：27 个全局引擎被误判 `never_ran`

- **原始位置**：`src/vulnclaw/ai/v100/phases/phases_executor.py:1963`（`_execute_global_scan`）
- **结论（半句"为什么"）**：目标级引擎走 `engine.scan` 这条路径，此前**完全不记账** ⇒ coverage 只有 32 row 而实际 pick 执行 41 个，`gaps` 把 `websocket_security` 这类**已经产出过 `websocket_cswsh`** 的引擎也判成 `never_ran`。

## 现象（实测）

- coverage 表 **32 行**，实际 pick 执行 **41 个**引擎；
- `gaps` 报告里出现一批 `never_ran`，其中若干**明明有产出**。

## 根因

覆盖度账本只在 `_execute_engine_check`（参数级路径）里记，
而**目标级全局扫描**走的是另一条路径 `engine.scan`，**没有对应的旁路记账**。

两条形同"两套账"，缺的那套不会被报错，只是静默少记。

## 反例 / 不这么做会怎样

- 只把 `gaps` 当参考、不修：覆盖度是"还有哪些能力没跑过"的**决策输入**，
  误判 `never_ran` 会让下一轮扫描重复调度已跑过的引擎（浪费预算），
  真正没跑过的反而排不上。
- 记账代码直接放进主流程：账本不可用/抛错会**中断扫描**，违反"绝不中断主流程"纪律。

## 修法

在 `_execute_global_scan` 里补齐与 `_execute_engine_check` **同口径**的旁路记账：

- `from vulnclaw.core.coverage import get_coverage_ledger` 放在 `try` 里，
  失败即 `_gc_ledger = None`（记账不可用绝不影响扫描）；
- 增量/续扫跳过分支也记 `record_skipped(..., "incremental_already_scanned")`；
- 正常执行结束记 `record_run(target, engine_name, findings=..., duration=...)`；
- 所有记账调用各自包 `try/except` ⇒ **异常零传播**。

## 为什么这样修

- "同口径"是核心：两条路径必须写**同一张表、同一套字段**，否则覆盖率数字仍然不可比。
- 旁路 + 异常零传播 = 账本是**观察者**，不是参与者；它挂了只影响可观测性，不影响扫描结果。
- 增量跳过也要记 `record_skipped`：否则"被跳过的"和"没跑过的"在账本里无法区分，
  又会产生新一轮误判。

## 原文摘录（迁移前逐字）

`src/vulnclaw/ai/v100/phases/phases_executor.py:1963`：

```python
    # 2026-09-20 修复（覆盖度记账缺口，实测 27 个全局引擎被误判 never_ran）：
    # 目标级引擎走**本路径**（`engine.scan`），此前完全**不记账** ⇒ coverage 只有 32 row
    # 而实际 pick 执行 41 个，`gaps` 把 websocket_security 这类"已发现 websocket_cswsh"的
    # 引擎也判成 never_ran。此处补齐与 `_execute_engine_check` 同口径的旁路记账（异常零传播）。
```
