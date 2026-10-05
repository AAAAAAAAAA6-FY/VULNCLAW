# 2026-09-27 `NUCLEI_RUN_TIMEOUT` 曾为 20000（≈5.5 小时）

- **原始位置**：`src/vulnclaw/config/settings.py:151`（`nuclei_run_timeout`）
- **结论（半句"为什么"）**：此处曾为 **20000 秒（≈5.5 小时）**，与注释/测试声明的 240s 严重不符 ⇒ nuclei **单次即可吃满整个深度侦察预算**（`DEEP_RECON_TIMEOUT_S=600`）⇒ 实测表现为「API 端点 0 / 目录 0 / 只剩首页素材」，即**扫描不全**。

## 现象（实测）

深度侦察结束后：`API 端点 0`、`目录 0`、`只剩首页素材` —— 预算被 nuclei 一步吃光，
后续步骤（JS 收割 / 端口 / 目录）全部没跑。

## 根因

配置值 20000 与**两处声明**不一致：

1. 字段上方注释写的是「默认放宽到 240s」；
2. 测试里声明的也是 240s。

⇒ 只有 `Field` 的默认值是对的（错的那一个），且没有任何一致性校验。

> 附：`.env` 里的 `NUCLEI_RUN_TIMEOUT=20000` 是**惰性残留、零行为影响** —— 消费点已被上游封顶：
> `phases_recon.py` 的 `min(它, deep_recon_nuclei_timeout_s=240)`，以及 `cve_nuclei.py` 的
> `max(timeout, min(2*timeout, 它))` 且上游封顶 120。

## 反例 / 不这么做会怎样

- 只改注释、不改值：注释与值继续分裂，下一个人信注释 ⇒ 继续踩。
- 只改值、不留说明：20000 这个数字会让人以为是"刻意放宽"，可能被人改回去。
- 靠"预算会兜底"而不修：预算兜底只能**截断**，截断后 nuclei 交白卷（见
  `2026-09-21-nuclei-deep-recon-throughput.md`），等于白烧 600s。

## 修法

```python
nuclei_run_timeout: int = Field(240, alias="NUCLEI_RUN_TIMEOUT")
```

并保留"曾为 20000 + 后果"的说明（本文件即该说明的外置形态）。

## 为什么这样修

- 240s 与注释/测试**三方对齐**：一致性本身就是价值 —— 分裂的配置比"不够优"的配置危害大得多。
- 保留后果描述而不是只留新值：让人知道"放大这个值会发生什么"，
  避免为了"让 nuclei 跑完"而把它再调大（那正是本事故的成因）。

## 原文摘录（迁移前逐字）

`src/vulnclaw/config/settings.py:150`：

```python
    # 单目标 Nuclei 运行超时（秒）：SPA 大站 120s 跑不完 CVE 模板，默认放宽到 240s
    # 2026-09-27 修正：此处曾为 20000（≈5.5 小时），与注释/测试声明的 240s 严重不符。
    # 后果：nuclei 单次即可吃满整个深度侦察预算（DEEP_RECON_TIMEOUT_S=600），
    # 实测表现为"API 端点 0 / 目录 0 / 只剩首页素材"——即扫描不全。改回 240s。
    nuclei_run_timeout: int = Field(240, alias="NUCLEI_RUN_TIMEOUT")
```
