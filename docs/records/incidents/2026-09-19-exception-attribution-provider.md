# 2026-09-19 引擎自身 bug 被记到 LLM 供应商头上

- **原始位置**：`src/vulnclaw/ai/v100/phases/phases_executor.py:28-39`（`_PROVIDER_HINT_TOKENS` 与归因白名单）
- **结论（半句"为什么"）**：`_execute_engine_check` 的兜底 `except` 曾**无条件**调用 `rate_limiter.record_failure(model, 500, err)` / `_record_model_result(False)` / `balancer.record_result(success=False, 500)` ⇒ 任何**引擎自身**的 `TypeError`/`KeyError` 都被当成供应商 500，实测 **12 次引擎崩溃全部冒充供应商 500**。

## 现象

- `.err` 日志里刷出「模型 glm-x 返回 500 错误」，而供应商侧**一切正常**；
- "模型/供应商不稳"的排查结论因此失准；
- 且因为只有 `logger.debug`，默认日志级别下**完全不可见**。

## 根因（三层后果）

1. **连坐**：该模型 QPS ×0.7 连打折、失败计数累加；
2. **误导**：排查方向被引向"供应商不稳"，真实原因（引擎响应契约不符）被掩盖；
3. **不可见**：只有 debug 级日志，默认跑法下无人发现。

## 反例 / 不这么做会怎样

- **一律不归因供应商**：真供应商故障（限流/5xx）就无人记账 ⇒ 模型健康度与退避机制失效。
- **用黑名单**（列出"哪些异常不是供应商错"）：引擎异常种类无穷，黑名单永远列不全 ⇒ 漏网即连坐。
- **只看 HTTP 状态码**：`payload 500 bytes` 这类引擎异常会被误判 —— **错误方向的误判同样有害**
  （把目标侧网络问题算成供应商故障并压低 QPS）。

## 修法：白名单归因 `_looks_like_provider_error(exc)`

只有命中以下特征才归因供应商，其余一律**不动 LLM 侧记账**：

1. `_PROVIDER_HINT_TOKENS`：限流/配额（`rate limit` / `quota` / `too many requests`）、
   LLM 客户端自报文案（`api error` / `模型返回空` / `content_filter` / `invalid api key`…）、
   网关/连接层（`bad gateway` / `gateway timeout` / `connection reset`…）、
   供应商主机/接口名（`zhipu` / `dashscope` / `chat/completions` …）；
2. `_PROVIDER_STATUS_RE`：HTTP 状态码**必须与 HTTP/API 语境词同现**
   （`(?:http|status|api|error|错误|返回|响应|code)\D{0,16}(?:408|429|500|502|503|504)`）；

`False` ⇒ 只记引擎指标 + coverage，**不碰 LLM 侧**；守"绝不中断主流程"纪律不变。

## 为什么这样修

- **白名单而非黑名单**：可枚举的是"供应商可能说什么"，不可枚举的是"引擎可能怎么崩"。
- 状态码要求**语境词同现**：单看数字会把 `500 bytes` 之类的字面量误判成 5xx，
  这是从"错误方向"堵住同类误判。
- 不归因时**仍然记账到引擎侧**：既保留可观测性（不是静默吞掉），又不污染供应商健康度。

## 原文摘录（迁移前逐字）

`src/vulnclaw/ai/v100/phases/phases_executor.py:28`：

```python
# ============================================================
# 异常归因（2026-09-19）：引擎自身 bug 不得记到 LLM 供应商头上
# ============================================================
# 事故背景：`_execute_engine_check` 的兜底 except 曾**无条件**调用
#   rate_limiter.record_failure(model, 500, err) / _record_model_result(False) /
#   balancer.record_result(success=False, 500)
# 于是任何**引擎自身**的 TypeError/KeyError（例如响应契约不符）都会：
#   ① 把该模型 QPS ×0.7 连打折、累加失败计数（`.err` 里刷出"模型 glm-x 返回500错误"）；
#   ② 让"模型/供应商不稳"的排查结论失准（实测 12 次引擎崩溃全部冒充供应商 500）；
#   ③ 因为只 `logger.debug`，默认日志级别下**完全不可见**。
# 归因判据采用**白名单**：只有确属 LLM/HTTP 层特征才归因供应商；其余一律不碰
# LLM 侧记账（守"绝不中断主流程"纪律不变）。
```
