# 「类似问题」全仓排查报告

> 日期：2026-10-28
> 触发：用户要求"完成剩余所有任务之后查看有没有类似的问题"
> 方法：**三轮扫描器迭代**（每轮都发现上一轮口径错误）+ 抽验 + RED 对照
> 本文只写**可核对**的结论；被推翻的中间结论也保留（否则下一个人会重犯）

---

## ① 我修过哪三类缺陷（排查的靶子）

| 类 | 真实案例 | 判据 |
|---|---|---|
| **A 判据恒真** | `_chain_upload`：`bool(text) and (not ctype or "text/html" in ctype or "text/plain" in ctype)` —— 6 场景 RED 中 5 个为真，只排除空 body ⇒ 91 份报告里 31 条 High 误报 | 谓词在"错误输入"下也为真 |
| **B 死代码** | `correlate_findings`：300+ 行、6 个单元测试全绿、生产**零调用** | 有测试但生产零调用 |
| **C 守卫假绿** | 我的防篡夺守卫第一版 `assert isinstance(x, bool)` —— 篡夺后仍是 bool ⇒ 拦住不 | 断言在正确/错误实现下都成立 |

---

## ② A 类（判据恒真）：**未发现第二个** ✅

扫描形态：`bool(X) and (not Y or A in Y or B in Y)`（AST 级，非文本匹配）。

结论：**零命中**。`_chain_upload` 是孤例。

> 这是本轮最"干净"的结论：那个恒真谓词不是某个模式的代表，它就是个孤立的手滑。

---

## ③ B 类（死代码）：**45 条**，其中 1 条是我自己引入的

### 3.1 扫描器两次翻车（必须先讲，否则数字不可信）

| 版 | 口径 | 结果 | 为什么错 |
|---|---|---|---|
| v1 | 只搜 `src/` | **300+** | 漏掉 `scripts/` 与 CLI 入口 ⇒ `interop` 的 CLI 子命令等全被误报 |
| v2 | 补了 scripts/入口，但**跳过自身文件** | **286** | `resolve_source_origin` 在 `adjudication.py:630` **同文件内**被调用，却报零调用 |
| v3 | 认"**有测试但生产零调用**"（= `correlate_findings` 真实形态） | **45** | — |

**抽验证据**（v2 的 4 个样本全部是误报）：
- `contract_for_action` — 被 `tests/` 调用（公开 API）
- `resolve_source_origin` — **同模块 `adjudication.py:630` 调用**
- `batch_targets` — 被 `tests/test_sp18_archive.py` 调用
- `severity_from_score` — **同模块 `cvss.py:145` 调用** + tests

⇒ **教训：扫描器必须先抽验再报数字。** 286 这个数字我一开始差点当成结论。

### 3.2 v3 的 45 条要分层看（不是都一样危险）

| 层 | 例子 | 判断 |
|---|---|---|
| **测试辅助/重置钩子** | `reset_coverage_ledger`（被 `conftest.py` 用）、`disable_local_oob`、`reset_injections`、`reset_capacity`、`reset_ssrf_pin_cache` | **正常**：测试专用 API，本就不该被生产调用 |
| **只读查询/诊断** | `injection_count`、`http_request_count`、`rule_stats`、`schema_gap_summary`、`read_suppressed_audit` | **正常**：诊断/观测 API，按需调用 |
| **公开扩展点** | `unregister_handler`、`add_rule`、`uninstall_plugin`、`targets_cover` | **正常**：插件/扩展 API，当前用户尚未使用 |
| **可能真有问题** | `chain_proof.claim_fingerprint` | **确认有缺陷**（见 3.3） |

⇒ 45 条里**只有 1 条是真缺陷**。其余是"API 存在、当前无人调用"，不是自欺。

### 3.3 真缺陷：两套判据指纹并存（我自己引入的）

**实测**：

```
chain_proof.claim_fingerprint(claim_id, predicate_version)   # 只覆盖 2 字段，生产零调用
hypothesis.fingerprint_predicate(...)                        # 覆盖 scope+claim+alternatives+两判据+obligations
```

`claim_fingerprint` 的覆盖不足**恰好是 gpt-6-astra 第二轮批评过的那个漏洞**：

> "只用 `claim_id + predicate_version` 不够。否则同一个判据版本被不同 `scope`
> 或不同义务集合复用时，可能误继承旧见证。"

我在 `chain_proof` 里先写了弱版，后来在 `hypothesis` 里按 Astra 的修正写了强版，
**弱版没删** ⇒ 留着就会被误用。

**处置**：
1. `claim_fingerprint` 加完整废弃说明（含 Astra 原话与正确替代）
2. 新增守卫 `test_deprecated_fingerprint_is_not_used_by_production` ——
   一旦有生产代码引用它，守卫红
3. 新增守卫 `test_strong_fingerprint_covers_more_than_two_fields` ——
   用**同一 claim_id/version、不同 scope** 证明强指纹变、弱指纹不变

**RED 验证**：把 `hypothesis.propose` 改成调用弱指纹 ⇒ 守卫失败（已验证）。

---

## ④ C 类（守卫假绿）：8 处，其中 2 处是我自己的

### 4.1 我的两处（已修）

| 位置 | 原断言 | 问题 | 改为 |
|---|---|---|---|
| `test_hypothesis_wiring.py:64` | `assert isinstance(out.get("reportable"), bool)` | 篡夺后仍是 bool | 与 `evaluate_four_legs` **独立重算**结果逐字比对 |
| `test_hypothesis_wiring.py:166` | `assert isinstance(out["reportable"], bool)` | 同上 | ①断言 verdict 在**取值域**内 ②与关闭时逐字比对 |

### 4.2 其余 6 处（判断：不是同类问题）

| 位置 | 断言 | 为什么不算 |
|---|---|---|
| `test_component_osv_ingest.py:57` | `d2 is not None and d2["status"] == "skipped_existing"` | **已断言取值** |
| `test_external_agent_bridge.py:135` | `"severity" in item["malformed_fields"]` | 检查"字段被标记为畸形"，语义正确 |
| `test_idor_four_leg.py:1120` | `"reportable" in joined` | **源码文本级**守卫（检查实现结构），后面还有更强的 `_hold(` return 断言 |
| `test_symbolic_core.py:174` | `got["status"] in ("paid", "pending")` | **已断言取值域** |
| `test_tool_wiring_regressions.py:1559` | `isinstance(res, dict) and "confirmed" in res` | 偏弱但**真被拦时会抛异常**（`pytest.raises` 语义），仍能发现；且 `confirm` 从不调闸门（已核） |

⇒ 只有我自己的 2 处是真同型问题，已修并 RED 验证。

---

## ⑤ 结论

| 类 | 是否有第二个同类真缺陷 | 证据 |
|---|---|---|
| A 判据恒真 | **无** | AST 扫描零命中 |
| B 死代码 | **有 1 个**：两套指纹并存（我自己引入） | 已废弃弱版 + 2 条守卫 + RED |
| C 守卫假绿 | **有 2 个**：我自己的形状断言 | 已改为取值断言 + RED |

**最重要的元结论**：三类缺陷里，"我自己新写的代码"贡献了 B 的 1 个和 C 的 2 个。
新代码引入同类缺陷的概率**不比老代码低** —— 所以守卫必须**与新功能同时交付**，
而且**必须做 RED 对照**（本轮我连做三版假绿守卫才做对）。

---

## ⑥ 复现

```powershell
python _runtime_cache/_scan_v3.py          # B 类：45 条（有测试但生产零调用）
python _runtime_cache/_scan_precise.py     # A/C 类
python -m pytest tests/test_chain_no_dead_branch.py tests/test_hypothesis_wiring.py -q
```
