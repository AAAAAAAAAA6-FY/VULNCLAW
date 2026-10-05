# 2026-09-21 OAuth 引擎一轮 12 条系统性误报

本文件合并**同一事故**的两处注释：根因（`auth_token_engines.py:791`）与直接产出点（`auth_token_engines.py:958`）。

- **原始位置**：`src/vulnclaw/engines/auth_token_engines.py:791`（`discover_endpoints`）、`:958`（`test_state_missing`）
- **结论（半句"为什么"）**：SPA 大站的兜底页对**任意猜测路径**都返回 200 ⇒ 原判据 `status in (200,400,405) or 'oauth' in text` **全中**，"OAuth 授权端点"全线误判，下游再产出 12 条 `Medium / confidence=high` 的假 finding。

## 现象

一轮报告里 **12 条** OAuth 相关 finding 全是误报。

## 证据（实测）

- 12 个猜测路径全返回兜底首页；
- `/oauth/authorize` 与 `/authorize` 响应体 **sha256 完全相同**；
- 且与"故意瞎编路径"的响应**仅差 1B**。

## 根因（两处叠加）

### ① `discover_endpoints`：判据过宽

```python
if status in (200, 400, 405) or 'oauth' in text:   # 原实现
```

SPA 兜底页让"任意路径 + 200"成立 ⇒ 全部被当成 OAuth 端点。

### ② `test_state_missing`：只检查 URL 里有没有 `state`

```python
if 'state' not in params or not params['state']:   # 原实现
    return {..., 'severity': 'Medium', 'confidence': 'high', ...}
```

"任何被误判为端点的 200 猜测路径"都**既没有 `state`、也没有 `response_type`/`client_id`** 的兜底页 URL ⇒ 天然满足"缺 state" ⇒ **每一条误判端点都稳定产出 1 条假 finding**。

## 反例 / 不这么做会怎样

- 只修 ① 不修 ②：误报从"端点级"降为"finding 级"，但只要还有一条误判端点，就会产出一条假 `Medium/high`；
- 只修 ② 不修 ①：端点列表仍被污染，后续所有基于端点的检测（`test_scope_elevation` 等）继续跑在兜底页上，浪费流量且可能触发新误报；
- **必须双重防护**。

## 修法

### ① 端点认定改为"语义标记 + 非兜底页"双条件

必须**同时**满足：

1. 响应体内出现 OAuth 语义标记（真授权端点的**错误页**也会带这些）：
   `response_type` / `client_id` / `redirect_uri` / `grant_type` / `invalid_client` / `unsupported_response_type` / `authorization_endpoint`；
2. 不是 SPA 兜底页（与"不存在路径"基线同签名 ⇒ catch-all ⇒ 判为不存在）。

### ② `state` 判定前先验"授权请求形状"

```python
if not (params.get('response_type') or params.get('client_id')):
    return None          # 非授权请求，直接不产出 finding
```

理由：**真实授权请求必然带 `response_type` 与 `client_id`**；两者都缺 ⇒ 这不是一次授权请求。

## 为什么这样修

- ①用"语义标记"而不是"关键词 `oauth`"：兜底页 JS 里天然会出现 oauth 字样（同 `2026-09-21-info-leak-spa-catch-all.md` 里的 `browserPinError` 同型问题），关键词判据在 SPA 上**结构性不可靠**。
- ②的判据（`response_type` / `client_id`）来自 OAuth 规范本身，是**协议级**信号，不依赖目标实现细节。
- 两处形成**双重防护**：即使 ① 漏了一条，② 也不会产出 finding。

## 原文摘录（迁移前逐字）

`src/vulnclaw/engines/auth_token_engines.py:791`：

```python
                # 2026-09-21 修复（一轮 12 条系统性误报的**根因**）：
                # 原判据 `status in (200,400,405) or 'oauth' in text` 在 SPA 大站上**全中** ——
                # 12 个猜测路径全返回兜底首页（实测 /oauth/authorize 与 /authorize 响应体
                # sha256 完全相同、且与"故意瞎编路径"仅差 1B）⇒ 全被当成"OAuth 授权端点"。
                # 现在必须同时满足两条才认定为端点：
                #   ① 响应体内出现 OAuth 语义标记（真授权端点的错误页也会带 response_type 之类）；
                #   ② 不是 SPA 兜底页（与"不存在路径"基线同签名 → catch-all，判为不存在）。
```

`src/vulnclaw/engines/auth_token_engines.py:958`：

```python
        # 2026-09-21 修复（本轮 12 条误报的**直接产出点**）：原实现**只检查 URL 里有没有 state**，
        # 于是"任何被误判为端点的 200 猜测路径"都会拿到一条 `Medium / confidence=high` 的
        # 「OAuth State 参数缺失」——既没有 state 也没有 response_type/client_id 的**兜底页 URL**
        # 天然满足"缺 state"。真实授权请求必然带 response_type 与 client_id；两者都缺 ⇒ 这不是
        # 一次授权请求，直接不产出 finding（与 discover_endpoints 的语义校验形成双重防护）。
```

## 补充：共用探测器的来源（`core/catch_all.py`，第 2 波外置）

上面两处的"非兜底页"判定统一走 `core/catch_all.py`。该模块 docstring 原本内联了本事故的
逐字证据（第 2 波外置到此，代码里只留链接 + 用法/红线纪律）：

`src/vulnclaw/core/catch_all.py`：

```python
"""SPA catch-all 探测：区分「真存在的路径」与「SPA 兜底页」。

为什么需要（2026-09-21，用户质疑"不可能没有真实漏洞"的排查副产品）：
  `OAuthEngine.AUTHORIZE_PATHS` 的 12 个**猜测路径**在 SPA 大站上**全部返回 200**，
  且响应体与"故意瞎编的不存在路径"几乎逐字节相同（实测 pornbox）：

      /zzz-not-exist-99431   200  3497B  sha256=7d5906b51874
      /oauth/authorize       200  3496B  sha256=14d1497da139
      /authorize             200  3496B  sha256=14d1497da139   ← 与上一个完全相同

  两个"OAuth 端点"响应体**逐字节一致**，全文也不含 `response_type` / `client_id`
  ⇒ 它们只是 SPA 的兜底首页。而 `discover_endpoints` 的判据是 `status in (200,400,405)`
  ⇒ 12 条路径全部被当成"OAuth 授权端点"，再由 `test_state_missing` 各产出一条
  **「OAuth State 参数缺失」(Medium/high)** ⇒ 一轮 **12 条系统性误报**，
  把报告和注意力全占满（本轮 22 条报告里 12 条出自这一个根因）。
```

**留在代码里的纪律**（不外置）：为每个 host 取一次"随机不存在路径"的响应基线
（status/长度/sha256/类型），TTL 缓存；候选响应与基线同签名即判 catch-all；
**fail-open 红线** —— 任何异常都返回 `False`（宁可不判定，也绝不误杀真 finding），
网络请求一律短超时 + 单次、不重试。
