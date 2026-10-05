# 2026-09-20 复现 URL 里不含 payload（证据链断裂）

- **原始位置**：`src/vulnclaw/ai/v100/orchestrator_findings.py:39`（`_build_repro_url`）
- **结论（半句"为什么"）**：`finding["method"]` 常是引擎的**检测手法标记**（`oob_ssrf` / `oob_dns` / `crlf` …），**不是真实 HTTP 动词**；旧实现"见非 GET 就 `return url`" ⇒ 报告的 curl / `reproduction.url` 里**不含 payload**，照抄根本无法复现。

## 现象（人工复核实证）

SSRF 那条 finding 的复现命令只有 `GET /` + Cookie —— 没有外带地址、没有任何载荷，
**抄下来跑一遍什么都不会发生**。

## 根因

`method` 字段被**复用**成两种语义：

1. 真实 HTTP 动词（`GET` / `POST` / …）；
2. 引擎的检测手法标记（`oob_ssrf`、`oob_dns`、`crlf`…）。

`_build_repro_url` 按语义 ① 解读，遇到语义 ② 就走进"`method != GET` ⇒ 原样返回 URL"的分支。

## 反例 / 不这么做会怎样

- 把"未知 method"直接当 POST 处理：会拼出一个**从没发过**的请求体，同样是假复现。
- 不注入 payload、只保留 URL：等于把"证据"降级成"位置"，复核者无法判定真假，
  报告的可交付性直接失效（本项目把 reproduction 当作一等公民）。

## 修法

```python
if method not in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"):
    method = "GET"          # 引擎检测手法标记 → 按 GET 复现
```

即：**真实 HTTP 动词白名单之外**的方法一律按 GET 语义注入 payload
（走 `core.utils.build_attack_url(base, param, payload, query)`）。

## 为什么这样修

- 用**白名单**而不是黑名单/前缀判断：引擎未来新增任何手法标记（`oob_xxx`、`race_xxx`…）
  都自动落入"按 GET 复现"，不需要同步维护一张"哪些标记算 GET"的表。
- 绝大多数注入型检测本来就是 GET 参数注入，按 GET 拼出的 URL 与引擎当时的实际请求**一致**。
- 只在 `not param or not payload or method != "GET"` 时才原样返回 —— 保留"确实没法拼"的退路。

## 原文摘录（迁移前逐字）

`src/vulnclaw/ai/v100/orchestrator_findings.py:39`：

```python
        """2.1: 构造复现 URL（GET 语义下把 payload 注入目标参数）。

        2026-09-20 修复（证据链断裂，人工复核实证）：`finding["method"]` 常是引擎的
        **检测手法标记**（`oob_ssrf` / `oob_dns` / `crlf`…），不是真实 HTTP 动词。
        旧实现见非 "GET" 就 `return url` ⇒ 报告的 curl / reproduction.url 里**不含 payload**
        （SSRF 那条的复现命令只有 `GET /` + Cookie），照抄根本无法复现。
        现：真实 HTTP 动词表之外的方法一律按 GET 语义注入，保证复现命令自带载荷。
        """
```
