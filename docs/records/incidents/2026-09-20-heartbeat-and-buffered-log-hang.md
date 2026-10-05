# 2026-09-20 "长静默期"被当成卡死（MemoryHandler 缓冲 + 心跳语义缺失）

- **原始位置**：
  - `src/vulnclaw/core/logger.py:233`（`flush_logs`）
  - `src/vulnclaw/core/utils.py:1005`（`seconds_since_last_request`）
- **结论（半句"为什么"）**：文件侧日志是 `MemoryHandler(capacity=50)`，而**收尾阶段（AI 分析 / PoC 生成 / 报告渲染，约 10 分钟）本来就不发目标请求** ⇒ 日志不足 50 条不落盘、请求计数也不动 ⇒ 用户看到"0 字节日志 + 10 分钟无请求"，合理地判定为"扫描卡死"，而它其实在正常收尾。

## 现象

真扫实证：收尾约 10 分钟内

- `logs/scan_*.log` 看着像 0 字节（缓冲没被冲出来）；
- 进度心跳里"距最近一次请求"持续增大 ⇒ 无法区分"正常收尾"与"真卡死"。

## 根因

两个"看不见"叠加：

1. 文件 handler 是 `MemoryHandler(capacity=50)`（瓶颈 6 优化的产物），**不足 50 条不 flush**；
2. 缺少"当前在干什么"的正信号 —— 只有"距上次请求多久"这一个负信号。

## 反例 / 不这么做会怎样

- 为了可见而取消 MemoryHandler ⇒ 回退瓶颈 6 的 I/O 优化，长扫描下写日志变成热点；
- 只加"心跳打印"而不提供"距上次真实请求"的量化 ⇒ 仍然无法程序化区分正常收尾与卡死（自动化看门狗用不上）。

## 修法

- `flush_logs()`：在**心跳 / 阶段边界**处显式 flush，保证"正在干什么"随时可见；任一 handler flush 失败一律静默（绝不影响主流程）；
- `seconds_since_last_request()`：给出"距最近一次**真实发出**的 HTTP 请求过了多少秒"，把"正常收尾（按设计不发请求）"与"真卡死"分开。

## 为什么这样修

- 保留 MemoryHandler 的性能收益，只在**语义边界**（心跳/阶段切换）付一次 flush 成本；
- 两个函数是"看得见"的两个互补面（日志侧 + 请求侧），都不改变扫描行为。

## 原文摘录（迁移前逐字）

`src/vulnclaw/core/logger.py`：

```python
def flush_logs() -> None:
    """立即把缓冲中的日志刷入文件（**长静默期可见性**用）。

    2026-09-20 踩过的坑：文件侧是 ``MemoryHandler(capacity=50)``（瓶颈6 优化），
    收尾阶段（AI 分析 / PoC 生成 / 报告渲染，约 10 分钟）日志记录不足 50 条 ⇒
    ``logs/scan_*.log`` 看着像 0 字节、用户以为扫描卡死（真扫实证）。
    心跳/阶段边界处调用本函数，保证"正在干什么"随时可见。失败一律静默。
    """
```

`src/vulnclaw/core/utils.py`：

```python
def seconds_since_last_request() -> float:
    """距最近一次**真实发出**的 HTTP 请求过了多少秒。

    用途：进度心跳（`scan_main._run_scan_with_exit_cleanup`）。收尾阶段（AI 分析 /
    PoC 生成 / 报告渲染）按设计不发目标请求 —— 这个数字把"正常收尾"与"真卡死"分开
    （实测踩坑：10 分钟无请求 + 日志被 MemoryHandler 缓冲 ⇒ 用户以为扫描卡死）。
    """
```
