# 2026-09-18 字典键名重复（F601）与 `__all__` 误列（F822）

- **原始位置**：
  - `src/vulnclaw/core/context.py:384`（`get_summary` —— 键名 `total_urls` 重复）
  - `src/vulnclaw/core/verification_gateway.py:681`（SARIF properties —— 键名 `verified` 重复）
  - `src/vulnclaw/modules/vuln_scanner/oob_interactsh.py:97`（`__all__` 误列它模块符号）
- **结论（半句"为什么"）**：三处都是"**写了但被静默覆盖 / 取不到**" —— 字典字面量里的重复键**后者覆盖前者**（ruff F601），`__all__` 里列了不属于本模块的符号则让 `import *` 直接抛 `AttributeError`（ruff F822）。共同特点是：**不报错、不崩溃，值悄悄没了**。

## 现象与根因

| 位置 | 现象 | 根因 |
|---|---|---|
| `core/context.py:384` | `len(self._responses)` 的值在汇总里**永远读不到** | 字面量里先写 `"total_urls": len(self._responses)`，下方又有 `"total_urls": self.total_urls` ⇒ 后者覆盖前者，前者**静默丢弃** |
| `core/verification_gateway.py:681` | 派生值 `f.get("verified")` 在 SARIF properties 里**恒被规范字段覆盖** | 同上：先写 `"verified": <派生>`，下方 G 组规范字段又写 `"verified": bool(f.get("verified"))` ⇒ 后者胜 |
| `modules/vuln_scanner/oob_interactsh.py:97` | `from oob_interactsh import *` 抛 `AttributeError` | `__all__` 误列 `run_arjun` / `run_nuclei_async` / `run_ffuf_async` —— 这三个**不属于本模块**（分别在 `cve_nuclei` / `directory_ffuf`）。全仓检索确认无任何调用方引用它们 |

## 反例 / 不这么做会怎样

- 直接删掉被覆盖的那一项 ⇒ 丢信息（那一项本来是想传出去的派生值）；
- 直接改被覆盖方的语义（让后者读前者）⇒ 改变既有读取方行为，风险面扩散到报告/导出链路。

## 修法

三处统一用"**改名保留**"而不是"删除"：

- `core/context.py`：`"total_urls"` → `"responses_count"`（**新增键**，既有读取方行为不变）；
- `core/verification_gateway.py`：派生值改名 `"status_verified"`（既有 `"verified"` 保持原语义）；
- `oob_interactsh.py`：`__all__` 收敛为本模块真实导出的两个符号 `get_interactsh_domain_async` / `get_interactsh_poll`。

## 为什么这样修

- 三处都是**加键 / 收窄 `__all__`**，不删任何既有键 ⇒ 零下游行为变更；
- F601 / F822 属于"静态可查但运行时必静默"的缺陷类别，靠 ruff 常驻检查比靠 review 可靠。

## 原文摘录（迁移前逐字）

`src/vulnclaw/core/context.py`：

```python
        return {
            # 2026-09-18 修复（F601）：此处原键名也是 "total_urls"，与下方 self.total_urls 重复
            # ⇒ 后者覆盖前者，len(self._responses) 的值被静默丢弃。改名为语义准确的
            # responses_count（新增键，不改变任何既有读取方的行为）。
            "responses_count": len(self._responses),
```

`src/vulnclaw/core/verification_gateway.py`：

```python
            "properties": {
                # 2026-09-18 修复（F601）：此处原键名 "verified" 与下方 G 组规范字段
                # "verified": bool(f.get("verified")) 重复 ⇒ 一直是后者覆盖前者。
                # 派生值改名为 status_verified 予以保留，既有读取方行为不变。
                "status_verified": f.get("status") == "verified",
```

`src/vulnclaw/modules/vuln_scanner/oob_interactsh.py`：

```python
# 2026-09-18 修复（F822）：原 __all__ 误列 run_arjun / run_nuclei_async / run_ffuf_async
# —— 这三个并不属于本模块（分别在 cve_nuclei / directory_ffuf），会让
# `from oob_interactsh import *` 抛 AttributeError。全仓检索确认无任何调用方引用它们。
__all__ = [
    'get_interactsh_domain_async',
    'get_interactsh_poll',
]
```
