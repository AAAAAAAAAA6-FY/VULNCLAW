# 2026-09-20 LDAP 误报源：短泛词 + 子串匹配 ⇒ 客户端解析失败被报成注入

- **原始位置**：`src/vulnclaw/engines/input_injection_engines.py:415`（`LDAP_ERROR_INDICATORS`）
- **结论（半句"为什么"）**：原表里有 `AD`、`other`、`unknown`、`busy`、`directory`、`unavailable` 这类**短/泛词**，而判定是 `indicator in text_lower` **子串匹配** ⇒ 任何含 `ad` 的普通文本都会命中（实测「**Bad** status line: Expected dot: b'HTTP/2 200 OK'」因为 `Bad` 里的 `ad` 被当成 LDAP 错误特征）⇒ 一次**客户端解析失败**被报成「LDAP注入(通配符-全部匹配)」。

## 现象（真扫实证）

客户端 HTTP 解析失败的错误文本被报成一个 LDAP 注入 finding。

## 根因

**短词 + 子串匹配** 的组合是误报放大器：

- `ad` 是英语里极高频子串（`Bad` / `Load` / `Header` / `read` …）；
- 判定写的是 `indicator in text_lower`，不是词边界匹配；
- 结论建立在"响应里出现了某厂商/某错误名"上 —— 但匹配到的是**别的单词的一部分**。

## 反例 / 不这么做会怎样

- 只把短词删掉、不加词边界处理：将来有人再加一个短词（很自然，比如 `ldp`、`sasl`）⇒ 原样复发。
- 只改判定为词边界、保留短词：`AD` 作为独立词出现时仍然高频（HTML 里 `ad`、`class="ad"` 常见）⇒ 仍然误报。
- 完全依赖错误码：部分 LDAP 实现只回文案不回码 ⇒ 漏报。

## 修法

1. **只保留 LDAP 专有特征 + 成对错误码**：

```python
LDAP_ERROR_INDICATORS = [
    "ldap", "Active Directory", "directory service", "LDAPException",
    "javax.naming", "com.sun.jndi", "UnboundID",
    "Novell", "eDirectory", "OpenLDAP",
    "LDAP_ERROR",
    "invalid DN", "invalid search filter", "bad search filter",
    "entry not found", "continuation reference",
    "size limit exceeded", "time limit exceeded",
    "strong authentication required", "confidentiality required",
    "unwilling to perform", "result code",
]
```

2. 短词交给 `_has_ldap_error` 的**词边界**处理。

## 为什么这样修

- "专有性"是这里的唯一有效判据：`ldap` / `javax.naming` / `UnboundID` / `eDirectory` 这类字符串
  **不会**偶然出现在普通响应里；而 `ad` / `other` / `busy` 会。
- 多词短语（`"directory service"`、`"invalid search filter"`）即使做子串匹配也足够特异
  —— 长度本身就是过滤器。
- 保留一条"短词走词边界"的通道：不是所有有效特征都长，词边界是短词的**准入条件**而非替代品。

## 原文摘录（迁移前逐字）

`src/vulnclaw/engines/input_injection_engines.py:415`：

```python
    # 2026-09-20 治理（真扫实证的误报源）：原表里有 "AD"、"other"、"unknown"、"busy"、
    # "directory"、"unavailable" 这类**短/泛词**，而判定是 `indicator in text_lower`
    # 子串匹配 ⇒ 任何含 "ad" 的普通文本都会命中（实测 "**Bad** status line:
    # Expected dot: b'HTTP/2 200 OK'" 因为 "Bad" 里的 "ad" 被当成 LDAP 错误特征，
    # 于是一次**客户端解析失败**被报成 "LDAP注入(通配符-全部匹配)"）。
    # 现只保留 LDAP 专有特征 + 成对错误码；短词交给 `_has_ldap_error` 的词边界处理。
```
