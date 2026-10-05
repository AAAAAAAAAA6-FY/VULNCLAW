# 2026-09-18 AI 验证「调用失败」被当成「判定为否」

本文件合并**同一事故**的两处注释：`ai/v100/phases/phases_verify.py:944`（短注）与 `:971`（主注释）。

- **原始位置**：`src/vulnclaw/ai/v100/phases/phases_verify.py:944`、`:971`
- **结论（半句"为什么"）**：原实现在模型返回 `Exception` 时 `append(False)`，把**调用失败**当成一张**反对票** ⇒ `required_votes=2` 时只要 2 路里挂 1 路，真漏洞的得票上限就只剩 1，被静默压成 `confirmed=False` —— **漏报真洞**。

## 现象

多模型投票验证里，某一路 provider 超时/报错 ⇒ 该 finding 判定为 `confirmed=False`，
即使另一路明确判"是漏洞"。

## 根因

与本项目 `multi_agent_verify_batch` 的既有纪律**自相矛盾**：

| 情形 | 既有纪律 | 本处原实现 |
|---|---|---|
| 无标记 | 反对票 | 反对票（一致） |
| **调用失败** | **弃权** | **反对票**（矛盾） |

"没说话"被记成"投反对"。

## 反例 / 不这么做会怎样

- 把失败也算成"同意"：误报率上升，更糟。
- 直接丢弃该路、不计数：日志里看不出"有几路没说话"，排查时无法区分"2 路都说不是"
  与"1 路说不是 + 1 路挂了"。
- **必须显式区分三态**（同意 / 反对 / 弃权），并且弃权要**可见**。

## 修法

```python
logger.debug(f"模型 {provider_key} 未产出有效判定（计弃权）: {result}")
abstained += 1
vote_rows.append({"provider": provider_key, "is_vuln": None,
                  "abstained": True, "error": type(result).__name__})
continue
```

- `is_vuln = None` + `abstained: True` + `error: <异常类名>` 三件套；
- 单独计 `abstained` 计数，供后续判定与日志使用。

## 为什么这样修

- `None` 而不是 `False`：三态必须能在数据结构里区分开，否则下游又会重新退化成二值。
- 带上 `error` 类名：调用失败的原因（超时 / 限流 / 解析失败）**本身就是排查线索**，
  丢掉它等于丢掉一半诊断信息。
- 与 `multi_agent_verify_batch` 对齐：同一项目里"弃权"只能有一种语义。

## 原文摘录（迁移前逐字）

`src/vulnclaw/ai/v100/phases/phases_verify.py:944`：

```python
                # ⚠️ 返回异常 = **弃权**（不计票），不再按 False 计成反对票（2026-09-18 修）。
```

`src/vulnclaw/ai/v100/phases/phases_verify.py:971`：

```python
                # 2026-09-18 修正：原实现在此 append(False)，把"调用失败"当成"判定为否"
                # 的**反对票** —— 与本项目 multi_agent_verify_batch 的既有纪律
                # （无标记=反对票，**调用失败=弃权**）自相矛盾。后果：required_votes=2 时
                # 只要 2 路里挂 1 路，真漏洞的得票上限就只剩 1，被静默压成
                # confirmed=False（**漏报真洞**）。
```
