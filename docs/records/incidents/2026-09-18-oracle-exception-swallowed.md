# 2026-09-18 oracle 抛异常被静默吞掉 ⇒ 真竞态伪装成 FN

- **原始位置**：`src/vulnclaw/engines/sequence_engines.py:161`（并发序列 / 竞态判定的 oracle 调用处）
- **结论（半句"为什么"）**：runner 的异常保护把 oracle 的 `TypeError` **吞掉** ⇒ 该响应被跳过 ⇒ 成功数 <2 ⇒ **真竞态被报成「无竞态」**（真 bug 伪装成 FN）。

## 现象

目标确实存在并发竞态（重复发放/超发），但引擎报"无竞态"。

## 根因

竞态判定是**计数式**的：`successes` 达到 2 次以上才继续判定。而 oracle（业务成功判据函数）
一旦抛异常，原实现进入 `except` 后**什么都不做**，等价于"这次响应不存在"：

```python
try:
    if oracle(st, text):
        successes.append((st, text))
except Exception:
    pass            # ← 原实现：静默吞掉
```

⇒ 只要 oracle 在 ≥2 个响应上抛错，成功数就永远凑不够 2 ⇒ 恒定输出"无竞态"。

## 反例 / 不这么做会怎样

- 把异常当成"业务成功"：会**制造误报**（把判定失败当成超发成功），比漏报更糟。
- 直接向外抛出、中断扫描：违反"绝不中断主流程"纪律，一个 oracle 的 bug 拖垮整轮。
- 只 `logger.debug`：默认级别不可见 ⇒ 与"静默吞掉"等价（这正是本事故的形态）。

## 修法

**仍不计为成功**（避免误报），但必须留下**可诊断痕迹并计数上报**：

```python
except Exception as exc:  # noqa: BLE001
    oracle_errors += 1
    logger.warning(
        f"sequence_chain: oracle 判定异常（该响应未计入成功数）: "
        f"{type(exc).__name__}: {exc}"
    )
    continue
```

## 为什么这样修

- 三件事分开做：**不计成功**（防误报）+ **warning 级日志**（可诊断）+ **计数上报**（可度量）。
  只做其中一件都会退化成另一种失败模式。
- 用 `logger.warning` 而不是 `debug`："默认不可见"是这类缺陷能长期存在的**直接原因**，
  与 `2026-09-19-exception-attribution-provider.md` 里的第 ③ 条后果同源。
- `oracle_errors` 计数让"有多少响应没被判定"变成**可观测指标**，下次不必靠人工复现来发现。

## 原文摘录（迁移前逐字）

`src/vulnclaw/engines/sequence_engines.py:161`：

```python
                # 2026-09-18：oracle 抛异常**不能静默吞掉**。历史事故同型 —— runner 的
                # 异常保护把 oracle 的 TypeError 吞掉 ⇒ 该响应被跳过 ⇒ 成功数 <2 ⇒
                # 真竞态被报成"无竞态"（**真 bug 伪装成 FN**）。
                # 仍不计为成功（避免误报），但必须留下可诊断痕迹并计数上报。
```
