# 2026-09-20 MSF 环境缺失被伪装成"模块执行未成功"

- **原始位置**：`src/vulnclaw/deepsec/msf_rpc.py:177`（`run_exploit`）
- **结论（半句"为什么"）**：MSF 是"依赖外部环境的危险能力"，缺 msgpack / 凭据 / msfrpcd 时原实现让 `_call` 返回 `{}` ⇒ 上层把它解释成"**模块执行未成功**"，而真相是"**这条能力根本不可用**" —— 两者处置完全不同：前者会重试/换模块，后者应该直接登记 unavailable 并停止尝试。

## 现象

环境不具备 MSF 条件时，日志/结果里出现的是"exploit 未成功"，看起来像是目标打不动；排查方向被引到 payload / 目标上，而不是"本机没装 msgpack / 没配 `MSF_RPC_PASSWORD` / msfrpcd 没起"。

## 根因

"不可用"与"执行失败"共用了同一个返回形态（空结果 + `success: False`），没有独立的信号区分。对**依赖外部环境的**能力，这个区分是必须的：环境缺失不是"再试一次能好"的问题。

## 反例 / 不这么做会怎样

- 只加日志不改返回 ⇒ 上层仍按"失败"处置（重试/换模块），浪费时间且可能重复触发危险动作审批；
- 直接抛异常 ⇒ 打断扫描主流程（MSF 只是可选能力，不该有这个破坏力）。

## 修法

显式标记 unavailable，并给出**具体原因**：

```python
if not self.enabled:
    reason = ("未安装 msgpack（pip install msgpack）" if not HAS_MSGPACK
              else "未配置 MSF_RPC_PASSWORD" if not self.password
              else "本次扫描内已因凭据错误禁用")
    self._mark_unavailable(reason)
    return {"success": False, "unavailable": True, "module": module,
            "error": f"[UNAVAILABLE] MSF RPC 不可用：{reason}"}
```

`is_available()` 失败时同样处理（`msfrpcd 未连通/登录失败`）。

## 为什么这样修

- `unavailable: True` 是一个**可机读**的独立信号 ⇒ 上层能立刻停止尝试，不再把环境缺失当成战术失败；
- `[UNAVAILABLE]` 前缀与沙箱危险动作拒绝（见 `2026-09-18-danger-mode-docker-isolation.md`）同口径 ⇒ 全平台"不可用"有统一识别方式；
- 权限门卫（`guard.require_approval("msf_exploit", ...)`）仍在**最前面** ⇒ 不可用标记不会绕过审批。

## 原文摘录（迁移前逐字）

`src/vulnclaw/deepsec/msf_rpc.py`：

```python
        # 2026-09-20：MSF 同样属"依赖外部环境的危险能力"——缺 msgpack/凭据/msfrpcd 时
        # **显式标记 unavailable**，而不是让 _call 返回 {} 后伪装成"模块执行未成功"。
        if not self.enabled:
            reason = ("未安装 msgpack（pip install msgpack）" if not HAS_MSGPACK
                      else "未配置 MSF_RPC_PASSWORD" if not self.password
                      else "本次扫描内已因凭据错误禁用")
            self._mark_unavailable(reason)
            return {"success": False, "unavailable": True, "module": module,
                    "error": f"[UNAVAILABLE] MSF RPC 不可用：{reason}"}
        if not await self.is_available():
            reason = f"msfrpcd 未连通/登录失败（{self.host}:{self.port}）"
            self._mark_unavailable(reason)
            return {"success": False, "unavailable": True, "module": module,
                    "error": f"[UNAVAILABLE] MSF RPC 不可用：{reason}"}
```
