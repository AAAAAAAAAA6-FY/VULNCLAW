# 2026-09-12 vulnspec 两处"我方载荷被当成对方证据"的误报（外部测试集实测）

- **原始位置**：
  - `src/vulnclaw/core/vulnspec/runner.py:565`（转义判定漏 `'` → `&#39;`）
  - `src/vulnclaw/core/vulnspec/builtin.py:309`（GraphQL 内省：只搜 `__schema` 字样）
- **结论（半句"为什么"）**：两处的判据都**只看"字符串在不在响应里"**，而响应里出现该字符串有两种可能 —— ① 目标真的输出了它；② **把我们发出去的 payload 原样回显了**。外部测试集实测证明 ② 会稳定制造误报。

## 现象与根因

| 位置 | 误报形态 | 根因 |
|---|---|---|
| `runner.py:565`（XSS 转义判定） | 载荷 `'><svg/onload=alert(1)>` **明明已被转义**，却被判"未转义" ⇒ 误报 XSS | 构造"转义变体"时**漏替换单引号** `'` → `&#39;`，于是匹配不到真实响应里的转义形态，只能落回"payload 原样出现 ⇒ 未转义"的分支 |
| `builtin.py:309`（GraphQL 内省） | 回显型服务（如 `httpbin /get`）把我们发的 `{__schema{types{name}}}` **原样回显** ⇒ "我方载荷的回显"被判成"内省开放" | 只搜 `__schema` **字样**，不认内省响应的 **JSON 键形态** |

## 反例 / 不这么做会怎样

- 只补 `'`、`&#39;` 这一类 ⇒ 部分实现还会转成 `&apos;` / `&quot;` 混用，仍需容错（故修法里保留了多形态兜底）；
- GraphQL 判据改成"响应是 JSON 且含 `__schema`" ⇒ 仍能被回显型服务满足（httpbin 返回的正是 JSON）；必须认**键形态**（`"__schema":` 带冒号、且 `require_content_type: json`）。

## 修法

- 转义判定：构造转义变体时补上 `'` → `&#39;`，并容错 `&apos;` / `&quot;` 混用；再兜底"payload 的每个元字符都能找到实体形式"。
- GraphQL 内省：`detect` 改为只认**内省响应的 JSON 键形态**：

```python
"detect": {"type": "regex",
           "patterns": [r'"__schema"\s*:', r'"__typename"\s*:', r'"queryType"\s*:'],
           "require_content_type": "json"},
```

## 为什么这样修

- 两处共同的修法方向是"**判据从'字样'升级为'结构'**" —— 字样会被回显命中，结构不会；
- 不降低灵敏度：真实未转义 / 真实内省开放仍然命中，只是不再被"我方回声"骗到。

## 原文摘录（迁移前逐字）

`src/vulnclaw/core/vulnspec/runner.py`：

```python
        # 转义实体版本出现 -> 已转义（不可执行）。
        # 实测坑（2026-09-12）：早期漏替换单引号 `'` → `&#39;`，
        # 于是 `'><svg/onload=alert(1)>` 这类载荷明明被转义却被判"未转义"而误报 XSS。
        escaped_variant = (payload.replace("&", "&amp;").replace("<", "&lt;")
                                  .replace(">", "&gt;").replace('"', "&quot;")
                                  .replace("'", "&#39;"))
```

`src/vulnclaw/core/vulnspec/builtin.py`：

```python
        # ⚠️ 只认**内省响应的 JSON 键形态**（"__schema": / "__typename": / "queryType":），
        # 不能只搜 __schema 字样：真实误报（2026-09-12 外部测试集实测）——
        # 回显型服务（如 httpbin /get）会把我们发出去的 payload `{__schema{types{name}}}`
        # 原样回显，于是"我方载荷的回显"被误判成"内省开放"。
        "detect": {"type": "regex",
                   "patterns": [r'"__schema"\s*:', r'"__typename"\s*:', r'"queryType"\s*:'],
                   "require_content_type": "json"},
```
