# 2026-09-18 trivy 写死 ver=0.59.1 —— 该 tag 只发布源码包、没有任何二进制资产

- **原始位置**：
  - `src/vulnclaw/core/utils.py:2384`（下载条目表）
  - `src/vulnclaw/core/data/tool_directory.yaml:44`（治理清单 `trivy.ver`）
- **结论（半句"为什么"）**：`v0.59.1` 这个 tag **只发布了源码包**（`releases/expanded_assets/v0.59.1` 仅返回 `archive/refs/tags/*.zip|tar.gz`）⇒ 下载 URL 无论怎么拼都是 404（3 轮 × 3 镜像全失败）⇒ `--probe` 报 MISSING、二进制长期缺失。

## 现象

- 三轮下载、三个镜像源全部 404；
- 平台自检 `--probe` 报 `MISSING`，治理清单里 trivy 却一直"已声明"。

## 根因

版本号是**照旧抄**的，没有核对该 tag 是否真的发布了**二进制资产**。GitHub release 可以有 tag + 源码包但无二进制资产，两者在 API 上都能查到，只是不在 `assets` 里。

## 反例 / 不这么做会怎样

- 只改下载 URL 模板 ⇒ 模板本身是对的（`trivy_<ver>_windows-64bit.zip`），改模板会把其它版本也弄坏；
- 换个"看起来最新"的版本号而不实测 ⇒ 同样的坑会换个版本号重演（故必须实测资产是否存在）。

## 修法

改用 **0.74.0**：实测为 latest 且**确认存在** `trivy_0.74.0_windows-64bit.zip`；下载成功后 `trivy --version` 实测 `RC=0 / Version 0.74.0`。两处（下载条目表 + 治理清单）同步改。

## 为什么这样修

- 只换版本号、不动命名模板 ⇒ 零结构变更；
- 治理清单与下载表**两处同步**是硬要求，否则"声明的版本"和"实际下载的版本"会再次分裂。

## 原文摘录（迁移前逐字）

`src/vulnclaw/core/utils.py`：

```python
    {
        "name": "trivy",
        # ⚠️ 2026-09-18 修正：原为 0.59.1 —— 该 tag **只发布了源码包、没有任何二进制资产**
        # （实测 releases/expanded_assets/v0.59.1 仅返回 archive/refs/tags/*.zip|tar.gz），
        # 于是下载 URL 无论怎么拼都是 404（3 轮 × 3 镜像全失败）。
        # 资产命名模板本身是对的（`trivy_<ver>_windows-64bit.zip`），故只需改用真实发版的版本号。
        # 0.74.0 为实测 latest 且确认存在 `trivy_0.74.0_windows-64bit.zip`。
        "ver": "0.74.0",
```

`src/vulnclaw/core/data/tool_directory.yaml`：

```yaml
  trivy:
    capability: sast
    # ⚠️ 2026-09-18 修正：下载条目原写 ver=0.59.1 —— 该 tag **只发布源码包、无二进制资产**
    # （实测 releases/expanded_assets/v0.59.1 仅返回 archive/refs/tags/*），
    # 于是下载恒定 404、二进制长期缺失（--probe 报 MISSING）。
    # 改用 v0.74.0（实测存在 trivy_0.74.0_windows-64bit.zip）→ 已下载成功，
    # `trivy --version` 实测 RC=0 / Version 0.74.0。
    ver: "0.74.0"
```
