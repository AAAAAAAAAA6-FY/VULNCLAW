# 2026-09-16 参数级 finding 丢失 `engine` 归属

- **原始位置**：`src/vulnclaw/ai/v100/phases/phases_executor.py:2302`（param 级命中进 `_pending_verify` 前）
- **结论（半句"为什么"）**：本路径的 finding **不经过 `_add_finding`**（`result` 直接进 `_pending_verify` 待验证队列），而 `engine` 字段原本只在 `_add_finding` 里补 ⇒ 这些 finding **从不携带归属**，实测 8090 报告里 **45/105 无归属**，其中 XSS / SQLi 等正来自本路径。

## 现象（实测）

一份 105 条 finding 的报告里，**45 条没有引擎来源归属** —— 无法追溯是哪条检测线产出的，
也就无法做"该引擎是否可靠"的复盘与抑制。

## 根因

归属字段的补齐**挂在错误的假设上**：假设所有 finding 都会流经 `_add_finding`。
而参数级命中走的是"直接进待验证队列"的快路径，绕过了那个唯一的补字段点。

## 反例 / 不这么做会怎样

- 改成"由引擎自己保证填 `engine`"：87 个引擎逐一改，漏一个就重现本事故，且无法验证覆盖率。
- 用 `result["engine"] = engine_name`（不带 default）：会**覆盖引擎自报值**，
  破坏那些刻意标注来源的引擎（例如标记成 `source` 与 `engine` 不同的情形）。

## 修法

```python
result.setdefault("engine", engine_name)
```

放在进队列之前，**`setdefault` 幂等、不覆盖引擎自报值**。

## 为什么这样修

- `setdefault` 而非赋值：归属补齐是**兜底**不是**改写**，引擎自报值优先级更高。
- 补在"进队列之前"而不是"出报告时"：待验证队列、去重键、验证层都会读 `engine`，
  越早补齐，下游（含本文件下方 growth 账本抑制的快照 `dict(result)`）看到的数据越一致。

## 原文摘录（迁移前逐字）

`src/vulnclaw/ai/v100/phases/phases_executor.py:2302`：

```python
            # 2026-09-16 修复：param 级 finding 的 engine 归属。本路径**不经过**
            # _add_finding（result 直接进 _pending_verify 待验证队列），原先从不携带
            # engine 字段 → 报告里这些 finding 无来源归属（实测 8090 报告 45/105 无归属，
            # 其中 XSS/SQLi 等正来自本路径）。此处统一补齐；setdefault 幂等，
            # 不覆盖引擎自报值。
```
