# 2026-09-16 / 17 settings 幽灵字段：被读取但从未声明

本文件合并**同一型缺陷**的三处注释：`config/settings.py:206`（`ai_probe_enabled`）、`:375`（sandbox 三字段）、`:765`（`orchestrator_max_concurrent`）。

- **原始位置**：`src/vulnclaw/config/settings.py:206`、`:375`、`:765`
- **结论（半句"为什么"）**：这些名字在代码里被 `getattr(settings, "xxx", 默认值)` 读取，但 `settings.py` **从未定义**过对应字段 ⇒ 实际**永远落到硬编码兜底值**，用户通过环境变量**完全无法调整**（实测 `getattr(settings, 'orchestrator_max_concurrent', None)` 返回 `None`）。

## 现象（实测）

| 字段 | 读取点 | 表现 |
|---|---|---|
| `ai_probe_enabled` | `engines/base.py::_ai_probe`（`getattr(settings, "ai_probe_enabled", True)`） | 恒为 `True`，**无法关闭** ⇒ fixture / benchmark 会触发真实 LLM 调用 |
| `sandbox_enabled` 等 | P3 的 `sandbox_run`（`getattr` 默认值读取） | 沙箱**实现存在但永远关闭**（与 `agent_coordinator_enabled` 同型陷阱） |
| `orchestrator_max_concurrent` | `phases_executor.py::_execute_with_limiting`、`core/target_capacity_probe.py::compute_adaptive_budget`（均 `getattr(..., 10)`） | 恒为硬编码 `10`，`--concurrency` 之外的路径调不动 |

## 根因

**读取先于声明**：调用方用 `getattr(settings, name, 默认值)` 这种"先跑起来再说"的读取方式，
而声明方（`settings.py`）没有被同步更新。`getattr` 兜底把"字段不存在"**静默降级**成"用默认值"，
既不报错也不告警。

## 反例 / 不这么做会怎样

- 直接改成 `settings.xxx`（不兜底）：字段一旦真缺失就 `AttributeError` ⇒ 崩溃。
  但反过来说，这也是**唯一能让缺失立刻暴露**的方式 —— 本项目的取舍是：
  **先补声明，再逐步收紧读取**（`tests/test_core_imports.py` 里的 getattr 棘轮守的就是这个）。
- 保留 `getattr` 兜底、只补声明：可以，但兜底值必须与 `Field` 默认值**一致**，
  否则又是一处"注释/兜底/声明三分裂"。

## 修法

把三处补成**正式字段**，默认值与历史行为一致（零行为变更）：

```python
ai_probe_enabled: bool = Field(True, alias="AI_PROBE_ENABLED")
sandbox_enabled: bool = Field(True, alias="SANDBOX_ENABLED")
sandbox_backend: str = Field("local", alias="SANDBOX_BACKEND")
sandbox_image: str = Field("alpine:latest", alias="SANDBOX_IMAGE")
orchestrator_max_concurrent: int = Field(10, alias="ORCHESTRATOR_MAX_CONCURRENT")
```

`orchestrator_max_concurrent` 的实际生效优先级链（`phases_executor.py`）：
`--concurrency` 显式指定 > `--adaptive` 探测推荐 > 容量探测 `get_safe_concurrency()` > 本默认值。

## 为什么这样修

- **默认值与历史行为一致**是前提：本次补声明**不改行为**，只把"隐式的常量"变成"可配置的字段"，
  回归风险为零。
- `ai_probe_enabled` 补字段的**直接动机**是离线/测试可显式关闭 —— 说明幽灵字段的危害不止
  "调不动"，还包括"在 CI / fixture 里触发真实外调（烧钱 + 不可复现）"。
- 三处同型说明这是**模式**不是笔误 ⇒ 规则应是"新增 `getattr(settings, ...)` 读取前先声明"。

## 原文摘录（迁移前逐字）

`src/vulnclaw/config/settings.py:206`：

```python
    # 2026-09-16 补登：此前 `engines/base.py::_ai_probe` 一直是
    # `getattr(settings, "ai_probe_enabled", True)` 读取该开关，但 settings 里**从未定义**
    # 过这个字段 → 实际恒为 True，**无法关闭**。补上正式字段（默认 True，与历史行为一致），
    # 使离线/测试环境可显式关闭，避免 fixture 与 benchmark 触发真实 LLM 调用。
    ai_probe_enabled: bool = Field(True, alias="AI_PROBE_ENABLED")
```

`src/vulnclaw/config/settings.py:375`：

```python
    # 注：这几个字段此前从未定义，而 P3 的 sandbox_run 用 getattr 默认值读取，
    # 导致沙箱"实现存在但永远关闭"——与 agent_coordinator_enabled 同型陷阱。
    sandbox_enabled: bool = Field(True, alias="SANDBOX_ENABLED")  # 总开关（默认开：local 进程隔离沙箱，后端不可用自动降级）
    sandbox_backend: str = Field("local", alias="SANDBOX_BACKEND")  # local / docker
    sandbox_image: str = Field("alpine:latest", alias="SANDBOX_IMAGE")
```

`src/vulnclaw/config/settings.py:765`：

```python
    # ⚠️ 2026-09-17 补录：代码里已有两处引用它 ——
    #     ai/v100/phases/phases_executor.py::_execute_with_limiting
    #     core/target_capacity_probe.py::compute_adaptive_budget
    #   均为 `getattr(settings, "orchestrator_max_concurrent", 10)`，
    #   但本文件**从未定义该字段** ⇒ 实际永远落到硬编码兜底 10，
    #   用户无法通过环境变量调整（实测 `getattr(settings, 'orchestrator_max_concurrent', None)`
    #   返回 None）。现补为正式字段。
    #   实际生效的优先级链（phases_executor.py:268）：
    #     --concurrency 显式指定 > --adaptive 探测推荐 > 容量探测 get_safe_concurrency() > 本默认值
    orchestrator_max_concurrent: int = Field(10, alias="ORCHESTRATOR_MAX_CONCURRENT")
```
