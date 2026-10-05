# 2026-09-20 / 21 "待确认"与"疑似"被措辞顶成 verified，混进"已验证"口径

- **原始位置**：
  - `src/vulnclaw/core/models.py:153`（OOB 待确认不得当已验证）
  - `src/vulnclaw/core/models.py:162`（"疑似"型 finding 不得被 AI 措辞顶成 verified）
- **结论（半句"为什么"）**：下游把 `verdict` 写成 `confirm`、`ai_verdict` 写成"真实漏洞"，这些**措辞字段**会顶着 `verified=True` 把证据不足的 finding 抬进"已验证"口径 —— 而人工复核证明它们**全是误报**：OOB 那条目标零回调；CRLF 那条只是加个怪参数后整页都变了（`diff_ratio 0.986`，与被测漏洞无关）。

## 现象

两条实证（均为人工复核判误报）：

| finding | 实际证据 | 被抬成 verified 的原因 |
|---|---|---|
| SSRF 盲打（OOB 待确认） | `oob_pending=True / oob_success=False / confidence=low`；复核证明**目标零回调** | 下游写 `verdict=confirm`、`ai_verdict="真实漏洞"` |
| CRLF（`CRLF注入-疑似(基础CRLF)`） | 纯 diff 分支，`diff_ratio=0.986` —— 加个怪参数后整页都变了，与被测漏洞无关 | 同上：`ai_verdict=真实漏洞` / `verdict=confirm` |

## 根因

`verified` / `reproduced` 是由**多个信号推导**出来的，其中混进了"措辞类"字段（`verdict` / `ai_verdict`）。措辞是**结论的载体**，不是**证据的来源** —— 让它反过来参与推导，等于自己证明自己。

- 待确认（OOB pending）= 证据**尚未到位**，任何下游派生都不得把它升级为验证/复现成功；
- 疑似 = 证据不足，措辞不能替代**原生信号**（`oob_success` / `rule_hit` / 各 verify/repro 信号键 / `blind_repro == confirmed`）。

## 反例 / 不这么做会怎样

- 只在引擎侧不产出"疑似" ⇒ 丢失一类信号（疑似是有价值的线索，只是不该被当作结论）；
- 改成"AI 说真就真" ⇒ 把误报率直接交给模型措辞风格，不可控（实测两条都是这么进的）。

## 修法

在本函数里加两道**硬约束**（在措辞字段参与推导之前短路）：

```python
_oob_pending = bool(f.get("oob_pending") or f.get("oob_waiting"))
if _oob_pending and not oob_success:
    verified = False
    reproduced = False

_suspicious = "疑似" in str(f.get("type") or "")
_native_signal = bool(oob_success or rule_hit or ...)
if _suspicious and not _native_signal:
    verified = False
    reproduced = False
```

## 为什么这样修

- 两处都是**只往下压、不往上抬**（只把 `verified` / `reproduced` 置 False）⇒ 不会把真 finding 误升，也不会丢 finding（finding 仍在，只是不进"已验证"口径）；
- 判据用的是**原生信号**而不是措辞 ⇒ 与"措辞不能自证"这条原则一致。

## 原文摘录（迁移前逐字）

`src/vulnclaw/core/models.py`：

```python
    # 2026-09-20 硬约束（人工复核实证）：**OOB 待确认**（已注入、未回调）绝不等于
    # "已验证/已复现"。起因：一条 `oob_pending=True / oob_success=False / confidence=low`
    # 的 SSRF 盲打待确认 finding，因下游把 `verdict` 写成 confirm、`ai_verdict` 写成
    # "真实漏洞"，被本函数判成 verified=True 进了"已验证"口径（复核证明目标零回调，是误报）。
    # 语义：待确认 = 证据尚未到位，任何下游派生都不得把它升级为验证/复现成功。
    _oob_pending = bool(f.get("oob_pending") or f.get("oob_waiting"))
    if _oob_pending and not oob_success:
        verified = False
        reproduced = False
    # 2026-09-21 硬约束（实测）：**"疑似"型 finding 在无任何原生信号时不得被 AI 措辞顶成
    # verified**。起因：CRLF 引擎的纯 diff 分支产出 `CRLF注入-疑似(基础CRLF)`（diff_ratio
    # 0.986 —— 加个怪参数后整页都变了，与被测漏洞无关），verify 阶段却写成
    # ai_verdict=真实漏洞 / verdict=confirm ⇒ verified=True 混进"已验证"口径（人工复核为误报）。
    # 语义：疑似 = 证据不足；措辞（ai_verdict/verdict）不能替代原生信号。
```

---

## 闭环状态复核（2026-10-04，**追加**；上文历史事实一字未改）

**结论：已闭环。但不是一次闭环 —— 2026-09-21 之后出现过一次「二次回归」，本次才真正补齐。**

| 时间 | 状态 | 证据 |
|---|---|---|
| 2026-09-20 / 21 | G 组**渲染口径**（`core/models.py`）已加两道硬约束 | `core/models.py:159-162`（OOB 待确认）、`core/models.py:168-177`（疑似型）；当时已有 `tests/test_core_imports.py:1670` / `:1398` 钉住 |
| 2026-09-21 ~ 2026-10-04 | **二次回归（本次修复的真问题）**：**第二套口径** `core/finding_schema.py`（schema v1 语义口径，报告链路经 `core/report_generator.py:811 apply_schema_inplace` 消费）**完全没有**这两道约束，其 `verification_signals()` 仍按 `verdict` / `ai_verdict` 措辞推导 | 修复前实测：`oob_pending=True` + `verdict=confirm` + `ai_verdict=真实漏洞` ⇒ G 组 `verified=False`，而 schema 口径给 `status=verified`、`verification.verified=True`（`signals=['verdict','ai_verdict']`）；CRLF 疑似型同样 `status=verified` |
| 2026-10-04 | **已修**：`verification_signals()` 入口加同样两道守卫 | `core/finding_schema.py:387-390`（守卫本体）、`:358-371`（`_has_native_verification_signal`，判据与 G 组 `_native_signal` 同口径） |

**为什么守卫放在 `verification_signals()` 而不是 `compute_detection()`**：
`detection.verification` 与 `verification.verified` 都由 `verification_signals()` 单独产出
（后者经 `build_verification()`），只在 `compute_detection()` 里拦会出现"五档说没验证、
verification 视图却说已验证"的新矛盾。

**当前保障该语义的全部代码（唯一权威）**

- G 组渲染口径：`core/models.py:159-162`、`core/models.py:168-177`
- schema v1 语义口径：`core/finding_schema.py:387-390`（+ 判据 `:358-371`）

**钉住该语义的测试**

- `tests/test_core_imports.py:1670 test_oob_pending_never_marked_verified`（G 组）
- `tests/test_core_imports.py:1398 test_suspicious_finding_needs_native_signal`（G 组）
- `tests/test_finding_schema.py::TestWordingIsNotEvidence`（schema v1，7 例；含跨口径一致性
  断言 `test_matches_g_group_caliber`，以及"`verdict`/`ai_verdict`/`confidence` 字段一字不改、
  证据文本仍在、只是不进已验证口径"的语义断言）

### 顺带登记（**未修**，潜在加固点，非当前活跃缺陷）

`verification_method` 里只要含 `oob` 子串，G 组（`core/models.py:135`）与 schema v1
（`_OOB_METHOD_TOKENS`）都会直接判"带外实锤"，从而让 `oob_pending` 守卫失效
（实测：`oob_pending=True` + `verification_method=oob_probe` + 零回调 ⇒ 两套口径都报 OOB 实锤）。
**实测当前无活跃调用路径**：`ai/v100/phases/phases_verify.py:555/558` 只在真收到回调后才写
`oob_callback` / `oob_engine_confirmed`；`core/exploit_verify.py:584` 的 `oob_no_callback`
恒与 `exploitable=False` 一起返回，到不了 `phases_verify.py:545` 的透传分支。
判据本身也已被 `tests/test_finding_schema.py::TestDetectionIndependence::test_verification_method_tokens`
显式断言为设计行为，故本次**不改**；
若将来新增会写 `verification_method` 的 OOB 路径，须同步复查此处。
