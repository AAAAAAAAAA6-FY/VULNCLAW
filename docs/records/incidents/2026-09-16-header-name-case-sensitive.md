# 2026-09-16 / 19 HTTP 头名大小写敏感 ⇒ 判据静默失效

本文件合并**同一根因**的两处注释：`ai/v100/orchestrator.py:352`（CDN/WAF 打分）与
`engines/mobile_engines.py:186`（HSTS 检测）。

- **原始位置**：
  - `src/vulnclaw/ai/v100/orchestrator.py:352`（2026-09-19 修复）
  - `src/vulnclaw/engines/mobile_engines.py:186`（2026-09-16 修复）
- **结论（半句"为什么"）**：`async_get` 返回的是 `dict(resp.headers)`，aiohttp **保留服务端原始大小写**，而 **HTTP/2 下头名一律小写** ⇒ 原先 `headers.get('Server')` 恒为 `None`、小写 WAF 名单也命中不了 ⇒ CDN(+20/+15) 与 WAF 头(+5) 分支**静默失效**、HSTS 检测**误报「缺少 HSTS」**。

## 现象

- 目标抗压探测得分恒低 ⇒ **档位永远落到最保守档**（扫描被无谓限速）；
- 明明返回了 `Strict-Transport-Security` 的 HTTPS API 被报「缺少 HSTS」。

## 根因

HTTP 头名**语义上大小写不敏感**（HTTP/1.1 与 HTTP/2 一致），但：

- HTTP/1.1 通常发 `Server` / `Strict-Transport-Security`（首字母大写）；
- HTTP/2 **强制小写**；
- aiohttp 原样保留服务端发来的写法 ⇒ 用**固定大小写字符串** `get` 必然时灵时不灵。

## 反例 / 不这么做会怎样

- 用大小写不敏感的 dict 替换全局 headers 对象：改动面大，且会丢失原始写法（审计/取证需要原样）。
- 同时尝试多种写法（`get('Server') or get('server')`）：每加一个头就要写两遍，
  且仍覆盖不了 `SERVER` —— 属于"靠穷举碰运气"。

## 修法

在**读取点**统一转小写键，只在本地副本上做：

```python
_h = {str(k).lower(): v for k, v in (headers or {}).items()}
cf_ray  = _h.get('cf-ray', '')
server  = _h.get('server', '')
x_powered = _h.get('x-powered-by', '')
```

```python
_hdrs = {str(k).lower(): str(v) for k, v in headers.items()}
hsts = (_hdrs.get("strict-transport-security") or "").strip()
```

打分权重与档位阈值**完全不变**（纯读取方式修正，零行为变更）。

## 为什么这样修

- 只改读取、不改数据：原始 headers 可能还要用于日志/取证，**不许就地改写**。
- 本地副本一次性构造：比"每个头都试几种写法"更短也更可靠。
- 两个不同子系统（目标抗压打分 / 移动端 HSTS）踩的是**同一个坑**，说明这类缺陷会随新判据持续复现
  ⇒ 凡读响应头都必须先归一。

## 原文摘录（迁移前逐字）

`src/vulnclaw/ai/v100/orchestrator.py:352`：

```python
            # 头名大小写归一（2026-09-19 修复）：`async_get` 返回 `dict(resp.headers)`，
            # aiohttp 保留服务端原始大小写；HTTP/2 下头名一律小写 → 原先
            # `headers.get('Server')` 恒为 None、WAF 小写名单也命中不了 → CDN(+20/+15) 与
            # WAF 头(+5) 分支**静默失效**，score 恒低 → 档位永远落到最保守档。
            # 统一转小写键查询（打分权重与档位阈值完全不变）。
```

`src/vulnclaw/engines/mobile_engines.py:186`：

```python
                    # 2026-09-16 修复：header 名大小写不敏感（HTTP 语义）。原实现用小写
                    # 精确 get，遇到普通 dict（key 为标准写法 Strict-Transport-Security）
                    # 会取不到 → 误报"缺少 HSTS"。
```
