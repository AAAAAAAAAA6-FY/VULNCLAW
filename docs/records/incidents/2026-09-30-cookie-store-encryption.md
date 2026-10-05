# 2026-09-30 Cookie 落盘：非 Windows 恒为明文

- **原始位置**：`src/vulnclaw/config/settings.py:78`（`cookie_store_encrypt`）
- **结论（半句"为什么"）**：Windows 走 DPAPI（当前用户密钥、无需自管密钥），而**非 Windows 的 DPAPI 不可用** ⇒ `core/utils.py::encode_cookie_store` 此前**恒为明文**（源码注释写明是"兼容优先"的取舍，不是漏做）；但落盘登录态是高价值目标，**明文即等于会话可被同机进程/备份读取**。

## 现象

非 Windows 环境下，`_runtime_cache/cookies/*.json` 是**明文**登录态。

## 根因

加密实现**绑定了平台能力**：

- Windows：DPAPI（`CryptProtectData`），密钥由系统按当前用户管理；
- 其它平台：**没有等价的零配置 API** ⇒ 原实现直接放弃加密，注释里写"兼容优先"。

⇒ "兼容优先"在安全语境下等价于"明文优先"，而这一点在开关出现前**没有任何显式声明**。

## 反例 / 不这么做会怎样

- 非 Windows 一律 fail-closed（拒绝落盘）：本机开发与 CI 直接不可用，属于自伤。
- 要求用户自管一个全局密钥：与 DPAPI 的"零配置"体验不一致，且密钥分发本身成为新问题。
- 加密失败就硬失败：一轮扫描跑到一半因为装不上 `cryptography` 而崩掉，不可接受。

## 修法

新增开关 `cookie_store_encrypt`（默认 `True`）：

- 置 `True` 时：非 Windows 改用 **Fernet**，密钥文件权限 `0600`、落在 cookies 目录；
- 与 DPAPI **复用同一个** `__vulnclaw_encrypted__` 信封 ⇒ **解码侧无需区分平台**；
- 依赖 `cryptography`；未安装/失败一律**降级明文**并 `debug` 日志，**绝不硬失败**。

已知代价（预期取舍）：**密钥文件丢失 = 已加密 cookie 不可恢复**（与 DPAPI 换用户同理）。

## 为什么这样修

- 复用同一个信封是关键：否则解码侧要判断"这份是 DPAPI 还是 Fernet"，
  而判断依据（当前平台）与加密时的平台可能不同（跨平台拷贝/备份场景）⇒ 必然出错。
- 降级明文而非硬失败：落盘 cookie 是**扫描能力**的输入，让加密问题变成扫描中断
  是**把可用性押在可选依赖上**。
- 代价显式写出来：不可恢复这件事必须让人在开启前就知道，而不是恢复失败后才知道。

## 原文摘录（迁移前逐字）

`src/vulnclaw/config/settings.py:78`：

```python
    # Cookie 落盘加密开关（2026-09-30 新增）。
    # 背景：Windows 走 DPAPI（当前用户密钥、无需自管密钥）；**非 Windows 的 DPAPI 不可用** ⇒
    #   `core/utils.py::encode_cookie_store` 此前恒为明文（源码注释写明是"兼容优先"的取舍，
    #   不是漏做）。但落盘登录态是高价值目标，明文即等于会话可被同机进程/备份读取。
    # 置 True 时：非 Windows 改用 **Fernet**（密钥文件 0600，落在 cookies 目录），
    #   与 DPAPI **复用同一个** `__vulnclaw_encrypted__` 信封 ⇒ 解码侧无需区分平台。
    # ⚠️ 代价：密钥文件丢失 = 已加密 cookie 不可恢复（与 DPAPI 换用户同理），属预期取舍。
    #    依赖 `cryptography`；未安装/失败一律**降级明文**并 debug 日志，绝不硬失败。
    cookie_store_encrypt: bool = Field(True, alias="COOKIE_STORE_ENCRYPT")
```
