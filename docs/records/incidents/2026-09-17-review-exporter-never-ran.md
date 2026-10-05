# 2026-09-17 `review_exporter` 全项目零调用（同步调用 async ⇒ 拿到 coroutine）

- **原始位置**：`src/vulnclaw/core/review_exporter.py:32`（`export_review_manifest`）
- **结论（半句"为什么"）**：`ScanContext.get_review_clues_sorted()` 是 **async**（`core/context.py:345`），而原实现是**同步直接调用** ⇒ 拿到的是 **coroutine 对象**（truthy）⇒ `if not clues` 永远不成立，紧接着 `len(clues)` / 迭代 coroutine ⇒ `TypeError`。这解释了它为何全项目零调用：**任何接线都会立刻崩**。

## 现象

该导出函数从未被任何链路调用过 —— 看起来是"没人接"，实际是"接了就崩"，所以没人敢接。

## 根因

同步/异步边界没对齐，而且失败形态极具迷惑性：

```
clues = scan_context.get_review_clues_sorted()   # 得到 coroutine，不是 list
if not clues:        # coroutine 是 truthy ⇒ 判断永远为假，不会走早退
    ...
len(clues)           # TypeError: object of type 'coroutine' has no len()
```

**coroutine 的 truthiness 掩盖了类型错误**，错误直到下一行才暴露，且看起来像"数据有问题"而不是"调用方式有问题"。

## 反例 / 不这么做会怎样

- 把 `export_review_manifest` 改成 `async def` ⇒ `await` 传染到扫描收尾路径，导出这一"收尾动作"被迫依赖事件循环；
- 在同步函数里 `asyncio.run(...)` ⇒ 收尾阶段可能已在循环内，会抛 `RuntimeError`。

## 修法

改为**同步直读**已收集的 `review_clues`，并用同样的排序规则（优先级 → 时间戳）在同步侧排序。

## 为什么这样修

- 导出属于**扫描收尾路径**，不该为它引入事件循环依赖或 `await` 传染；
- 排序规则与 async 版保持一致 ⇒ 产物不变，只是拿数据的方式变了。

## 原文摘录（迁移前逐字）

`src/vulnclaw/core/review_exporter.py`：

```python
    # 2026-09-17 修复（本模块此前**从未成功执行过**）：
    # `ScanContext.get_review_clues_sorted()` 是 **async**（core/context.py:345），
    # 而原实现是同步直接调用 → 拿到的是 **coroutine 对象**（truthy），
    # 于是 `if not clues` 永远不成立，紧接着 `len(clues)` / 迭代 coroutine → TypeError。
    # 这解释了它为何全项目零调用：任何接线都会立刻崩。
    # 改为**同步直读**已收集的 `review_clues` 并用同样的排序规则（优先级 → 时间戳）——
    # 导出属于扫描收尾路径，不该为它引入事件循环依赖或 await 传染。
```
