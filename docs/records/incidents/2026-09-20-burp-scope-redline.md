# 2026-09-20 Burp 提交越界（**合规红线**）

- **原始位置**：`src/vulnclaw/modules/recon.py:1840`（`import_to_burp`）、`src/vulnclaw/ai/v100/phases/phases_executor.py:371`（`_collect_burp_candidates`）
- **结论（半句"为什么"）**：两处都只判"端点是否合法"，**不判 scope** ⇒ 页面/JS 里的外域绝对 URL 被提交给 Burp Scanner，Burp 随之外审了 scope 外资产。

## 现象（两个独立入口，同一根因）

| 入口 | 实测证据 |
|---|---|
| `recon.import_to_burp` | ddfcontent 一轮里出现 **google.com 的 issue** |
| `executor._collect_burp_candidates` | 把 `https://www.google.com/robots.txt`、`https://hwnds.ddfstatic.com/...` 提交给了 Burp Scanner |

**这是合规红线**：扫描器把不属于授权范围的第三方资产送进了 Burp 的审计队列，Burp 随之外审 scope 外资产。

## 根因

- `_is_valid_endpoint` 只回答"这看起来像不像一个端点"，**不回答"这在不在授权范围"**；
- 而页面/JS 天然会引用外域（第三方 CDN、统计脚本、外链），这些 URL 会被提取成"端点"；
- 提交给 Burp Scanner 后，**审计动作由 Burp 执行**，平台侧不再有二次校验点。

## 反例 / 不这么做会怎样

- 危害不是"多几条误报"，而是**法律层面越界**（本项目刑法 285/286 的合规约束）。
- "后续在报告里过滤掉越界 issue"是不够的——**外审请求已经发出去了**，不可回收。

## 修法

**在两个提交点都加 scope 门**，且都采用 **fail-closed（对提交而言）** 方向的既有机制：

1. `recon.import_to_burp`：追加 E5.1 白名单校验 `url_in_scope`；越界只计数 + 告警，**不提交**。
   - 白名单未配置时 `url_in_scope` 放行 = 旧行为（保持"未配置就不改变现状"）。
   - `url_in_scope` 校验**自身异常时放行**（不阻断既有链路）——因为该路径的既有语义是"尽力导入"，而 scope 的主要保障来自 `ALLOWED_SCOPE` 配置。
2. `phases_executor._collect_burp_candidates`：复用平台既有 **D2 硬约束** `_engine_task_target_allowed`，逐条过滤；命中 `ALLOWED_SCOPE` 或主域/子域才放行。
   - 此处是 **fail-closed**：判不了就不提交。

## 为什么这样修

- 复用平台**已有的**两道 scope 机制（E5.1 / D2），而不是新写一套判断 —— 避免出现第二套 scope 语义（本项目历史上"两套口径不一致"已多次造成长期掩盖，见 `2026-09-20-nuclei-template-not-recursive.md`）。
- 两处语义差异（一个放行、一个 fail-closed）是**故意的**：`import_to_burp` 是"尽力而为"的辅助路径，`_collect_burp_candidates` 是 Burp 扫描主入口。

## 守卫

`tests/test_burp_integration.py`（"砖 6"）：**提交给 Burp 的候选必须过 scope**（2026-09-20 合规红线）。

## 原文摘录（迁移前逐字）

`src/vulnclaw/modules/recon.py`（`import_to_burp` docstring）：

```
        2026-09-20 修复（合规红线）：原来只判 `_is_valid_endpoint`，**不判 scope** ⇒
        页面/JS 里的外域绝对 URL（如 google.com / 第三方 CDN）也会被提交给 Burp，
        Burp 随之外审 scope 外资产（实测 ddfcontent 一轮出现 google.com 的 issue）。
        现追加 E5.1 白名单校验（`url_in_scope`；未配置白名单时放行=旧行为）。
```

`src/vulnclaw/ai/v100/phases/phases_executor.py`（`_collect_burp_candidates` docstring）：

```
    2026-09-20 修复（**合规红线**）：本函数原样接受 `js_endpoints`/`apis` 里的**绝对 URL**，
    而页面/JS 会引用外域（实测 ddfcontent 一轮里把 `https://www.google.com/robots.txt`、
    `https://hwnds.ddfstatic.com/...` 提交给了 Burp Scanner ⇒ Burp 去审计了 scope 外资产）。
    现复用平台既有 D2 硬约束 `_engine_task_target_allowed`（fail-closed：命中
    ALLOWED_SCOPE 或主域/子域才放行）逐条过滤，越界只记日志、**不提交**。
```
