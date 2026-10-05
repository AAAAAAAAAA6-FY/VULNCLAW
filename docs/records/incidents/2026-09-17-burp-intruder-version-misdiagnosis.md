# 2026-09-17 Burp Intruder「桥未加载」误诊（实为桥版本过低）

- **原始位置**：`src/vulnclaw/ai/burp.py:356`（`get_intruder_support`）
- **结论（半句"为什么"）**：`run_intruder` 在非 200 时只能返回 `None`，上层据此**统一**报「Burp 未运行或未加载 bridge 1.1.0+」—— 但真实原因常常是**桥已加载且工作正常，只是版本低**（1.0.8 只有 `/vulnclaw/{ping,scan,status}` 三个路由，`/vulnclaw/intruder` 是 1.1.0 才新增的）。二者修复动作完全不同，**混为一谈会把用户引向错误方向**。

## 现象

Intruder 模糊测试不可用，平台提示「需在 Burp 里加载扩展桥」，而用户**明明已经加载了**。

## 证据（实测）

- 反查 `vulnclaw-bridge-1.0.8.jar` 的 class 常量：只有 `/vulnclaw/ping`、`/vulnclaw/scan`、`/vulnclaw/status` 三个路由；
- `/vulnclaw/intruder` 是 **1.1.0 才新增**的；
- 本仓库 `thirdparty/burp-bridge/` 内只提供 **1.0.8** 的 jar。

## 根因

`run_intruder` 的失败路径**没有信息量**：HTTP != 200 一律 `return None`。调用方拿不到失败原因，
只能拼一条"最可能"的提示文案，于是把两种截然不同的状态压缩成一个结论。

## 反例 / 不这么做会怎样

- 两种状态的**修复动作互斥**：
  - 桥未加载 → 要装扩展（Burp → Extender 加载 jar，并浏览一次目标产生心跳）；
  - 桥版本过低 → 要**升级 jar**。
- 报文误导用户去重装/重载一个已经正常工作的扩展 ⇒ 排查时间被浪费，且用户会开始怀疑诊断本身。

## 修法

新增 `get_intruder_support()` 诊断层，按 `get_bridge_status()` 读到的 `status.json.version`（桥自身写入）分四态：

| reason | 含义 | 提示动作 |
|---|---|---|
| `bridge_not_loaded` | 桥目录下无 `status.json` | 加载 jar + 浏览目标产生心跳 |
| `version_unknown` | `status.json` 未写 `version` | 无法确认是否含 intruder 路由 |
| `version_too_low` | `< 1.1.0` | 升级 jar；**明确告知桥本身工作正常**，代理历史/审计采集不受影响，仅 Intruder 不可用 |
| `ok` | `>= 1.1.0` | — |

版本解析 `_parse_bridge_version`：不可解析返回**空元组**（比任何版本都小），不抛错。

## 为什么这样修

- 判据取自**桥自己写入**的 `status.json.version`，而不是猜 HTTP 状态码 —— 状态码只能说明"这次调用没成"，
  说明不了"为什么没成"。
- `version_too_low` 的文案里**显式写出"代理历史/审计采集不受影响"**：避免用户以为整个桥坏了而重做一遍接入。

## 原文摘录（迁移前逐字）

`src/vulnclaw/ai/burp.py:356`：

```python
        """诊断 burp_intruder 是否真的可用，区分「桥未加载」与「桥版本过低」。

        为什么需要这层诊断（2026-09-17 实测事故）：
          `run_intruder` 在 HTTP != 200 时只能返回 None，上层据此统一报
          "Burp 未运行或未加载 vulnclaw-bridge.jar 1.1.0+" —— 但真实原因常常是
          **桥已加载、工作正常，只是版本低**：`vulnclaw-bridge-1.0.8.jar` 里
          （实测其 class 常量）只有 `/vulnclaw/{ping,scan,status}` 三个路由，
          `/vulnclaw/intruder` 是 1.1.0 才新增的。二者修复动作完全不同
          （一个要装扩展，一个要升级 jar），混为一谈会把用户引向错误方向。

        判据来自 get_bridge_status() 读到的 status.json.version（桥自身写入）。
        """
```
