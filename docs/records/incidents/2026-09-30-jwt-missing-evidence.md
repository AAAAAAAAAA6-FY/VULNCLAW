# 2026-09-30 JWT 早退分支产出「有 finding 无证据」

本文件合并**同一事故**的两处注释：`engines/auth_token_engines.py:172`（早退路径）与 `:412`（统一兜底）。

- **原始位置**：`src/vulnclaw/engines/auth_token_engines.py:172`、`:412`
- **结论（半句"为什么"）**：`Invalid JWT Format`（非 3 段时早退）、`JWT 解码失败`、`JWT 分析异常` 三条 path 都**跳过了原先写在 `try` 末尾的证据汇总** ⇒ 产出「有 finding 但 `evidence` 为空串」的记录：生产报告证据率被拉低，且基准的 `--strict-evidence` **无法把该 finding 归因到声明的分支（恒判 FN）**。

## 现象

- 报告里存在 `severity=Info` 但 `evidence=""` 的 JWT 记录；
- 严格证据口径下这些记录被判成 FN（假阴性），即"声称能检出的能力，实际没被承认检出"。

## 根因

证据汇总写在 **`try` 块的末尾**（正常路径的最后一步），而三条**早退/异常**路径
（`return analysis`、异常后落到 `except` 再 return）都在到达末尾之前就离开了函数。

⇒ "补证据"这件事被放在了**只有一条路径会经过**的位置。

## 反例 / 不这么做会怎样

- 在每个早退点各写一遍证据汇总：三条路径 × 相同逻辑 ⇒ 必然分叉（本项目已有"两份实现分叉"的教训）。
- 只在早退点补、不动正常路径：正常路径若将来新增早退又会漏，且两处格式可能不一致。
- 让下游在渲染时补默认证据：为时已晚 —— `--strict-evidence` 的归因发生在**报告之前**，
  且下游补的证据无法表达"是哪个分支判的"。

## 修法

统一挪到 **`return` 之前**补齐（对正常路径而言与原逻辑完全等价）：

```python
if not analysis['evidence'] and analysis['vulnerabilities']:
    vuln_types = [v['type'] for v in analysis['vulnerabilities']]
    vuln_summary = ", ".join(vuln_types)
    analysis['evidence'] = f'发现 {len(vuln_types)} 个问题: {vuln_summary}'
```

另在 `Invalid JWT Format` 早退处也显式写上证据（该分支 `return` 更早，兜底够不到它）。

## 为什么这样修

- 放在 `return` 之前是**唯一能覆盖所有路径**的位置：无论从哪条路走到出口，都会经过。
- `if not analysis['evidence']` 的条件式补齐保证**不覆盖**已存在的证据
  （与"只补不覆盖"纪律一致）。
- 早退处仍显式写一份：该分支在兜底代码**之前**就 `return` 了，两者不是重复而是互补。

## 原文摘录（迁移前逐字）

`src/vulnclaw/engines/auth_token_engines.py:171`：

```python
            # 早退路径同样必须带证据：否则报告里是「有 finding 无证据」，且严格口径
            # 无法把该 finding 归因到本分支（会记 FN）。2026-09-30 修。
            analysis['evidence'] = '发现 1 个问题: Invalid JWT Format'
```

`src/vulnclaw/engines/auth_token_engines.py:412`：

```python
        # 证据兜底（2026-09-30 修）：`Invalid JWT Format`（非 3 段时早退）、`JWT 解码失败`、
        # `JWT 分析异常` 三条 path 都跳过了原先写在 try 末尾的证据汇总 ⇒ 会产出
        # 「有 finding 但 evidence 为空串」的记录：生产报告证据率被拉低，且基准的
        # `--strict-evidence` 无法把该 finding 归因到声明的分支（恒判 FN）。
        # 统一挪到 return 前补齐，对正常路径而言与原逻辑完全等价。
```
