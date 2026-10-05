# 2026-09-16 TLS 引擎的两个方法被错放到 DNS 引擎类里

本文件合并**同一型缺陷**的两处注释：`engines/net_tls_dns_engines.py:64`（`_version_rank`）与 `:80`（`_finding`）。

- **原始位置**：`src/vulnclaw/engines/net_tls_dns_engines.py:64`、`:80`
- **结论（半句"为什么"）**：两个方法原先只存在于 `DnsSecurityEngine`（`_version_rank` 在 line ~2745），`TlsSecurityEngine` 里没有 ⇒ `self._version_rank` / `self._finding` 直接 `AttributeError` ⇒ `tls_legacy_only` 检测**从未工作过**（漏报），**TLS 全部 finding 均无法产出**。

## 现象

- TLS 相关能力（`tls_legacy_only` 等）从不产出 finding；
- 日志里是 `AttributeError`，而不是"检测通过/未通过"。

## 根因（同型缺陷两处）

本模块由大文件拆分而来（TLS 与 DNS 原在同一文件），拆分/搬移时把**两个类共用的私有方法**
只留在了其中一个类里：

| 方法 | 原位置 | 调用方 | 后果 |
|---|---|---|---|
| `_version_rank` | 只在 `DnsSecurityEngine`（~2745 行） | `TlsSecurityEngine.scan()` | `AttributeError` ⇒ `tls_legacy_only` 从未工作 |
| `_finding` | 只在 `DnsSecurityEngine` | `TlsSecurityEngine` | `AttributeError` ⇒ TLS 全部 finding 无法产出 |

## 反例 / 不这么做会怎样

- 用 `getattr(self, "_finding", None)` 兜底调用：异常变 `None` ⇒ **静默不产出**，
  比 `AttributeError` 更难发现（连日志都没有）。
- 把方法复制一份到两个类里：两份实现必然分叉（本项目已有"两份实现分叉"的教训）。

## 修法

把两个方法补回 `TlsSecurityEngine`（各自的类内实现，语义与 DNS 侧一致）：

```python
@classmethod
def _version_rank(cls, version: str) -> int:
    return cls._VERSION_RANK.get(str(version).strip(), -1)

@staticmethod
def _finding(url, ftype, title, severity, cvss, description, evidence, remediation) -> Dict:
    return {...}
```

## 为什么这样修

- 两个方法都只依赖**类常量 / 入参**，不依赖实例状态 ⇒ 放哪个类里都行，
  但**用到它的类必须有一份**。
- `-1` 作为未知版本的秩：保证"未知"排在 `SSLv2` 之前，比较运算不会把未知当成"高版本"。
- 同型缺陷一次出现**两处**说明这是"搬移漏项"而非"设计取舍" ⇒ 修完应回头检查
  该模块是否还有其它只存在于单侧的共用方法。

## 原文摘录（迁移前逐字）

`src/vulnclaw/engines/net_tls_dns_engines.py:64`：

```python
        # 2026-09-16 修复：该方法原先被错放到 DnsSecurityEngine（line ~2745），
        # 导致 scan() 调 self._version_rank 直接 AttributeError →
        # tls_legacy_only 检测从未工作过（漏报）。
```

`src/vulnclaw/engines/net_tls_dns_engines.py:80`：

```python
        # 2026-09-16 修复：同 _version_rank，原实现也只存在于 DnsSecurityEngine，
        # TlsSecurityEngine 调 self._finding 会 AttributeError（TLS 全部 finding 均无法产出）。
```
