# 2026-09-19 nuclei「恒超时 + 输出 0B」根因：从不传 `-t`

- **原始位置**：`src/vulnclaw/modules/vuln_scanner/cve_nuclei.py:655`
- **结论（半句"为什么"）**：`scan_main` 会把 `HOME`/`USERPROFILE` 重定向到 `_runtime_cache/tools`，而 nuclei 的**默认**模板目录是 `~/nuclei-templates` ⇒ 目录不存在，nuclei 退化为"联网找/更新模板并静默等待"，直到被工具超时杀掉。

## 现象

- 平台侧：`⏱️ [Tool] nuclei 超时 (240s)` + `输出文件为空，跳过解析`；
- **5/5 目标复现**；
- 实测（`USERPROFILE` 已重定向 + 不传 `-t`）：`>75s` **零输出**。

## 根因

代码**从不传 `-t`**。于是：

1. nuclei 使用自身默认模板目录 `~/nuclei-templates`；
2. 但本项目为了让工具沙箱化，把 `HOME`/`USERPROFILE` 重定向到 `_runtime_cache/tools`；
3. 该目录下没有 `nuclei-templates` ⇒ nuclei 认为需要**联网获取/更新**模板；
4. 本环境到 GitHub 不通 ⇒ 静默等待（不报错、不退出、不输出）直至被 tool timeout 杀掉。

## 反例 / 不这么做会怎样

- 这不是"慢"，而是**永不产出**：超时后输出文件为空，平台只能跳过解析 ⇒ 整条 CVE/模板检测线形同不存在。
- 如果只调大超时（本机 `.env` 曾设 `NUCLEI_RUN_TIMEOUT=20000`），只会把"卡死 75s"变成"卡死 5.5 小时"，症状看似缓解、实质更糟。

## 修法

1. 显式解析并传 `-t <模板目录>`（相对路径按**项目根**解析，用 `vulnclaw.paths.PROJECT_ROOT`）；
2. 追加 `-disable-update-check`，阻断每次运行的更新探测（本环境到 GitHub 不通，只会白等/panic）；
3. 模板目录不可用时 **fail-closed**：直接 `return []` 并告警，绝不空跑。

## 为什么这样修

- 根因是"环境变量重定向 vs 工具默认路径"的组合缺陷，**必须在调用侧把路径写死**，不能依赖 `HOME`。
- `-disable-update-check` 是配套的：即使传了 `-t`，nuclei 仍可能每次启动去探测更新，在本环境同样是白等。
- fail-closed 而非 fallback：模板缺失时"少测"优于"报告说测过了"。

## 原文摘录（迁移前逐字）

`src/vulnclaw/modules/vuln_scanner/cve_nuclei.py`：

```python
    # 2026-09-19 修复（"nuclei 恒超时 + 输出 0B"根因）：此前**从不传 `-t`**，nuclei 便用
    # 自身默认模板目录（`~/nuclei-templates`），而 scan_main 会把 HOME/USERPROFILE 重定向到
    # `_runtime_cache/tools` ⇒ 目录不存在 ⇒ nuclei 退化为尝试联网找/更新模板并静默等待，
    # 直到被 tool timeout 杀掉。实测（USERPROFILE 已重定向 + 不传 -t）：>75s **零输出**，
    # 平台侧表现即 `⏱️ [Tool] nuclei 超时 (240s)` + `输出文件为空，跳过解析`，5/5 目标复现。
    # 修法：显式解析并传 `-t <模板目录>`（相对路径按项目根解析），并加 `-disable-update-check`
    # 阻断每次运行的更新探测（本环境到 GitHub 不通，只会白等/panic）。目录不可用则 fail-closed。
```
