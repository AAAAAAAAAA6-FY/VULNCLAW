# 2026-09-20 裸会话不带代理 ⇒ 流量绕过 Burp（且心跳把"工具在跑"报成"没有请求"）

- **原始位置**：`core/utils.py:990`（`active_proxy`）、`:1041`（`mark_network_activity`）、`modules/recon.py:1580`、`:1761`、`:1793`、`modules/collectors.py:262`
- **结论（半句"为什么"）**：自建 `aiohttp.ClientSession()` **不继承** `.env PROXY` ⇒ 那部分流量直连公网、Burp 里完全看不到；而心跳只统计平台自己的 aiohttp 客户端 ⇒ 外部工具在跑被报成"尚未发出请求"。

## 现象

- 归档里出现**直连公网 IP** 的请求（同一轮里既有走 Burp 的、也有直连的）；
- Burp 代理历史里近 1 小时 **2131 条流量**，而平台心跳写着"尚未发出请求"。

## 根因（两条）

### ① 自建会话不走配置代理

`settings.proxy` 只有在**平台自己的 `_http_request`** 里被读；调用方若 `aiohttp.ClientSession()` 裸建会话，
请求直接出网：

```python
# 错：裸会话，不带代理
async with aiohttp.ClientSession() as s:
    ...
```

后果不只是"Burp 里看不到"，还**拿不到 Burp 的容错/可视化**（重试、历史、issue 收割全部缺失）。

### ② 心跳只统计平台自己的客户端

`mark_network_activity` 的调用点原本只挂在 `_http_request` 上，而 katana / httpx / nuclei / ffuf
**不走**该函数 —— 它们同样是对目标的真实请求，却不被计入 ⇒ "工具正在跑"被误报成"没有请求"，
与 `2026-09-20-heartbeat-and-buffered-log-hang.md` 叠加后表现为"卡死 + 零请求"。

## 修法

1. **自建会话必须显式传代理**：调用方取 `active_proxy()` 并传进每次请求（`recon.py` 三处 `_px = _active_proxy()`、
   `collectors.py:262` 同）；
2. **`mark_network_activity()` 覆盖外部工具**：工具发起请求时也要打时间戳。

## 为什么这样修

- 代理出口是**合规与可观测性**的公共基础设施，不能靠"调用方记得传"——但本项目存在大量裸会话场景，
  改造面太大 ⇒ 折中为"在 `active_proxy()` 的 docstring 里写死纪律 + 逐个调用点补 `_px`"。
- 心跳覆盖外部工具是**零成本**的：不需要改工具本身，只需在 `run_tool` 侧打点。

## 原文摘录（迁移前逐字）

`core/utils.py:990`：

```python
# ============================================================
# 请求活性心跳 + 代理出口（2026-09-20，真扫实证驱动）
# ============================================================
```

`core/utils.py:1009-1015`（`active_proxy` docstring）：

```python
    """当前生效的代理（``settings.proxy`` 优先，其次代理池）。

    **自建会话**的调用方（裸 ``aiohttp.ClientSession()``）必须显式把它传进每次请求：
    2026-09-20 真扫实证，多处裸会话不带代理 ⇒ 那部分流量绕过 Burp（归档里出现直连
    公网 IP 的请求），既在 Burp 里看不到，也拿不到 Burp 的容错/可视化。
    """
```

`core/utils.py:1036-1043`（`mark_network_activity` docstring）：

```python
    """把"平台发起了一次对目标的网络活动"记到心跳时间戳上。

    **覆盖外部工具**（katana / httpx / nuclei / ffuf …）：它们不走 ``_http_request``，
    但同样是对目标的真实请求。不记的话心跳会显示"尚未发出请求"，把"工具正在跑"
    误报成"没有请求"（2026-09-20 真扫实证：Burp 代理历史里近 1 小时 2131 条流量，
    而心跳写着"尚未发出请求"——因为只统计了平台自己的 aiohttp 客户端）。
    """
```
