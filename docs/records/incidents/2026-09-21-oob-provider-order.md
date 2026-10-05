# 2026-09-21 OOB 通道顺序：dnslog.cn 实测不可达，webhook.site 可达

- **原始位置**：`src/vulnclaw/core/oob_channel.py:735`（`_resolve_domain` 的 provider 顺序）
- **结论（半句"为什么"）**：本环境实测 **dnslog.cn 超时不可达**、而 **webhook.site 可达** ⇒ 把 webhook 置于 dnslog 之前；顺序对不可用的通道**零成本**（各自都有自己的失败短路/缓存），不换顺序则是"每次都先去撞一堵墙"。

## 现象

`provider="auto"` 时，原顺序会先尝试 dnslog ⇒ 在本环境每次都要等它超时才轮到下一个 ⇒ OOB 域名解析慢且经常整体失败（连带 OOB 型检测变成"假阴性"）。

## 根因

provider 顺序是按"通用性"排的，没按**本环境实测可达性**排。而各通道的失败处理是独立的（各有短路/缓存），所以调整顺序**不会**带来正确性风险，只影响"先试谁"。

## 反例 / 不这么做会怎样

- 直接把 dnslog 移除 ⇒ 换环境（dnslog 可达、webhook 不可达）后又少一路，属于把环境特性写死进代码；
- 改成并发探测所有通道取最快 ⇒ 会同时向多个第三方服务注册域名，出站面变大且难以解释。

## 修法

在 `auto` 链路里把 webhook 分支放到 dnslog 分支**之前**；`provider` 显式指定时行为不变。

## 为什么这样修

- 各通道失败彼此独立（有自己的短路/缓存）⇒ 换顺序是**零风险**改动；
- 保留全部通道 ⇒ 环境变化时只调顺序/配置，不改代码。

## 原文摘录（迁移前逐字）

`src/vulnclaw/core/oob_channel.py`：

```python
        # 2026-09-21：webhook.site 置于 dnslog 之前 —— 本环境实测 dnslog.cn 超时不可达，
        # 而 webhook 可达；顺序对不可用的通道**零成本**（各自有自己的失败短路/缓存）。
        if self.provider in ("auto", "webhook"):
```
