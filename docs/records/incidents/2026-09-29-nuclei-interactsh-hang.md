# 2026-09-29 nuclei 卡死在 interactsh OOB 注册（「扫描卡死」第二层根因）

- **原始位置**：`src/vulnclaw/modules/vuln_scanner/cve_nuclei.py:736`
- **结论（半句"为什么"）**：nuclei 启动时会向 **interactsh OOB 服务端**注册客户端；本环境到境外 interactsh 不通 ⇒ 卡在 `178.128.212.209:443`（projectdiscovery OOB）的握手上：进程活着、一个目标请求都不发，平台侧看起来就是"卡死"。

## 现象（真扫实测）

- 进程**活着**，CPU `78s` 只 `+0.7s`（几乎不动）；
- **一个目标请求都不发**（靶机 CPU ≈ 0.2s、零请求）；
- 平台侧：整轮扫描在 recon 阶段白等。

## 证据

```text
卡在 178.128.212.209:443（projectdiscovery OOB）的握手上
```

> 这是继 `2026-09-19-nuclei-missing-template-dir.md`（缺 `-t`）之后的**第二层**根因：
> 修好 `-t` 之后，nuclei 能找到模板了，但仍然卡在启动阶段的 OOB 注册上。

## 根因

nuclei 默认在启动时**主动向 interactsh 服务端注册**一个客户端（用于 OOB 型模板的回连检测）。这是**启动路径上的同步网络调用**：境外不可达时，握手会长时间阻塞。

## 反例 / 不这么做会怎样

- **危害不只是慢**：本机 `.env` 的 `NUCLEI_RUN_TIMEOUT=20000`（≈5.5 小时）会让整轮扫描在 recon 阶段白等到天荒地老 —— 症状被放大成本项目历史上最典型的一次"扫描卡死"排查。
- 若把超时调小：OOB 型模板本来能跑的会变成"偶发失败"，掩盖真实原因。

## 修法

开关 `NUCLEI_NO_INTERACTSH=1` ⇒ 传 `-no-interactsh` 跳过注册。

```python
if bool(getattr(settings, "nuclei_no_interactsh", False)):
    args.append("-no-interactsh")
```

**代价（明示）**：放弃 OOB 型模板（本环境本来也没有可用的 OOB 通道，见"本机已知外部限制"）。

## 为什么这样修

- 用**显式开关**而不是无条件追加 `-no-interactsh`：在 interactsh 可达的环境里，OOB 型模板是有价值的，不应为本地环境牺牲；
- 诊断路径记录在案：**"恒超时 + 0B"的根因是分层的**（缺 `-t` → `-t` 不递归 → interactsh 注册卡死），排查时必须逐层验证，不要在第一层修好后认为已解决。

## 原文摘录（迁移前逐字）

`src/vulnclaw/modules/vuln_scanner/cve_nuclei.py`：

```python
        args.append("-disable-update-check")
        # 2026-09-29（真扫实测定位「扫描卡死」第二层根因）：nuclei 启动时会向 **interactsh
        # OOB 服务端**注册客户端。本环境到境外 interactsh 不通 —— 实测 nuclei 卡在
        # `178.128.212.209:443`（projectdiscovery OOB）的握手上：进程活着、CPU 78s 只 +0.7s、
        # **一个目标请求都不发**（靶机 CPU≈0.2s、零请求），平台侧看起来就是"卡死"。
        # 危害不只是慢：它会让整轮扫描在 recon 阶段白等（.env 的 NUCLEI_RUN_TIMEOUT=20000s）。
        # 开关 NUCLEI_NO_INTERACTSH=1 ⇒ 传 `-no-interactsh` 跳过注册（代价：放弃 OOB 型模板）。
```
