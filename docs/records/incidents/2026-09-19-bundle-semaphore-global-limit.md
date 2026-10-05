# 2026-09-19 bundle 信号量被缓存成"全扫描闸门"

- **原始位置**：`src/vulnclaw/ai/v100/phases/phases_executor.py:1324`（`_execute_engine_bundle`）、`src/vulnclaw/config/settings.py:58`（`bundle_engine_concurrency` 字段注释）
- **结论（半句"为什么"）**：`Semaphore(2)` 被缓存到 orchestrator **实例上** ⇒ 语义从注释原意"每个 bundle（参数）内部限 2"变成"整个扫描全局限 2"，10 个 worker 实际只有 2 个在干活。

## 现象（真扫实证，watchdog D1.1）

- **526 个** bundle 子协程**全部卡在同一行** `async with bundle_sem`；
- 队列推进仅约 **3 任务/分钟**；
- 外层看着是"并发正常（10 worker）"，实际吞吐被一个实例级信号量掐死。

## 根因

```python
bundle_sem = getattr(self, "_bundle_engine_semaphore", None)
if bundle_sem is None:
    bundle_sem = asyncio.Semaphore(2)
    self._bundle_engine_semaphore = bundle_sem   # ← 缓存到实例
```

原意是"每个 bundle 内部并发 ≤2"（保护弱目标），但把信号量挂到**实例属性**上以后，作用域从"单个 bundle"升级为"整个扫描"——所有 bundle 共享同一个 2 计数器。

## 反例 / 不这么做会怎样

- 若把限值简单改成"每 bundle 新建一个信号量"，则全局并发会退化为 `worker × bundle_size`，对 `initial_qps=3` 的弱目标不友好。
- 若直接删信号量，则失去"对目标更稳"的全局闸门语义。

## 修法

1. **显式化**为可配置上限 `BUNDLE_ENGINE_CONCURRENCY`，默认 **4**（比原值放宽一档）；
2. **保留"全局闸门"语义**（不做 per-bundle），只把硬编码 2 改成可调值；
3. 安全性论证：HTTP 请求仍受 `core/utils._global_rate_limit`（=RPS）二次约束，**调大不会突破 RPS 口径**。

## 为什么这样修

- 瓶颈是"实例级缓存"造成的**语义漂移**，不是"2 这个数值不对"；因此修法重点是**把隐含语义写明并显式化**，而不是调参。
- 保留全局闸门 = 对目标更稳（本项目对公网生产目标的纪律：不因内部并发调优而对目标加压）；同时用 RPS 限流兜底，使"调大"不产生合规风险。

## 原文摘录（迁移前逐字）

`src/vulnclaw/ai/v100/phases/phases_executor.py`：

```python
    # 2026-09-19：上限改为可配置（`BUNDLE_ENGINE_CONCURRENCY`，默认 4）。原实现硬编码 2 且
    # 缓存到实例 ⇒ 从"每 bundle 限 2"变成"全扫描限 2"，真扫实测 526 个子协程卡在下方
    # `async with bundle_sem` 一行、队列推进仅约 3 任务/分钟（watchdog D1.1 实证）。
    # 保持"全局闸门"语义（对目标更稳），只把 2 放宽为可调值；HTTP 仍受 RPS 全局限流二次约束。
```

`src/vulnclaw/config/settings.py`：

```python
    # bundle 引擎检查的**全局**并发上限（2026-09-19 显式化）。
    # 背景：`phases_executor._execute_engine_bundle` 把 `Semaphore(2)` 缓存到 orchestrator 实例上，
    # 语义从注释原意"每个 bundle（参数）内部限 2"变成"整个扫描全局限 2" ⇒ 真扫实测 526 个
    # bundle 子协程全卡在 `async with bundle_sem` 一行（watchdog D1.1），10 个 worker 实际只有
    # 2 个在干活，队列推进约 3 任务/分钟。此处显式化为可调上限，默认 4（比原值宽松一档）。
    # 安全性：HTTP 请求仍受 `core/utils._global_rate_limit`（=RPS）二次约束，调大**不会**突破 RPS 口径。
    bundle_engine_concurrency: int = Field(4, alias="BUNDLE_ENGINE_CONCURRENCY")
```
