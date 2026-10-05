# 2026-09-18 治理能力链（`resolve_capability`）全项目零调用 ⇒ 降级靠硬编码

- **原始位置**：`core/tool_governance.py:402`、`modules/recon.py:1023`、`:1069`
- **结论（半句"为什么"）**：`resolve_capability` 此前**没有任何调用点**（死代码）⇒ 所谓"能力降级"实际是调用方**自己硬编码的回退顺序**，治理目录里的 candidates 声明对调度零影响。

## 现象

治理目录（`core/data/tool_directory.yaml`）里精心维护的 `capabilities` / `candidates` 候选链，
改了之后**运行时行为没有任何变化**。

## 根因

`resolve_capability` 从未被调用 —— 它只是被写出来了（`tool_governance.py:402` 把它接进快照时才发现）。
调度侧走的是"单点分派 + 硬编码回退"。

这正是 `2026-09-11-declared-not-wired.md` 的同型缺陷在**治理层**的重演：
声明 ≠ 接线，且因为"没有错误、没有异常"，缺陷**长期不可见**。

## 修法

1. `tool_governance.py:402`：把 `resolve_capability` **接进快照**；
2. `recon.py:1069`：由「单点分派 + 硬编码回退」改为「**治理能力链驱动的真降级**」；
3. `recon.py:1023`：这是能力链**第一次真正参与调度**。

## 为什么这样修

- 治理目录是本项目工具治理的**唯一权威**（`AGENTS.md` 第三节写明）。能力链若不被调度读取，
  整个"声明驱动"的设计就是空转 —— 与 `declared-not-wired` 的根因完全一致，故处置方式也一致：
  **接进真实调用点**，而不是补文档。
- 改动后「改 yaml 即改行为」，治理目录才真正成为权威。

## 原文摘录（迁移前逐字）

`core/tool_governance.py:402`：

```python
        # 2026-09-18：把 `resolve_capability` 接进快照 —— 此前它**全项目零调用点**（死代码），
```

`modules/recon.py:1023`（上下文行）：

```python
        ⚠️ 2026-09-18：这是**能力链第一次真正参与调度**（此前 `resolve_capability`
```

`modules/recon.py:1069`：

```python
        # 2026-09-18：由「单点分派 + 硬编码回退」改为「治理能力链驱动的真降级」：
```
