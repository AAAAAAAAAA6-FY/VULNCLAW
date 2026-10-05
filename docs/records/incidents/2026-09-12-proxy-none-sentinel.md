# 2026-09-12 `proxy=None` 与"没传 proxy"被写成同一件事 ⇒ 直连重试仍在走坏代理

- **原始位置**：`src/vulnclaw/core/utils.py:1883`（`async_get` 代理解析）
- **结论（半句"为什么"）**：旧写法 `proxy or settings.proxy or 池` 让 **显式传 `proxy=None`**（调用方的意思是"这次明确要直连"）与"没传"**走同一条路** ⇒ `async_get(url, proxy=None)` 依旧走配置代理 —— 于是 `phases_recon` 的"直连重试"兜底实际还在用**同一个坏代理**重试，等于根本没兜底。

## 现象

真实目标上表现为**静默零结果**：代理不可用时，兜底重试分支发出的请求同样经该代理，全部失败，且因为"已经重试过了"不再有别的路径。

## 根因

`None` 与 `0` / `""` 一样是 falsy，用 `or` 串联会把它**吞掉**。而在"是否使用代理"这个语义上，`None` 是一个**有意的三态值**：

| 传入 | 语义 |
|---|---|
| 不传 | 用默认（settings.proxy / 代理池） |
| `proxy=None` / `""` | **明确直连** |
| `proxy="http://..."` | 用指定代理 |

## 反例 / 不这么做会怎样

- 用 `if "proxy" in kwargs` 判断 ⇒ 与 `**kwargs` 透传给 aiohttp 的其它参数耦合，容易漏判 `proxy` 的默认值；
- 让调用方传 `proxy=False` 之类的哨兵字符串 ⇒ 类型不直观，且会漏进 aiohttp 参数。

## 修法

用**私有哨兵对象** `_UNSET` 做三态判别：

```python
_sentinel = kwargs.pop('proxy', _UNSET)
if _sentinel is _UNSET:
    proxy = settings.proxy or _pool_active_proxy()
else:
    proxy = _sentinel or None   # 显式 None / "" → 直连
```

（另有硬规则：`127.0.0.1` / `localhost` 一律不走代理。）

## 为什么这样修

- 哨兵是**对象身份比较**（`is`），不受 falsy 影响，语义无歧义；
- 调用方签名完全不变 ⇒ 既有调用点零改动，只是行为终于符合书写者的意图。

## 原文摘录（迁移前逐字）

`src/vulnclaw/core/utils.py`：

```python
    # 代理解析：必须区分"**没传** proxy"与"**显式传 None**（明确要直连）"。
    # 踩过的坑（2026-09-12）：旧写法 `proxy or settings.proxy or 池` 会让
    # `async_get(url, proxy=None)` 依旧走配置代理——于是"直连重试"（phases_recon 的
    # 兜底）实际还在用同一个坏代理重试，等于没兜底。真实目标上表现为静默零结果。
    _sentinel = kwargs.pop('proxy', _UNSET)
    if _sentinel is _UNSET:
        proxy = settings.proxy or _pool_active_proxy()
    else:
        proxy = _sentinel or None  # 显式 None / "" → 直连
```
