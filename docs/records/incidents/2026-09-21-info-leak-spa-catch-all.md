# 2026-09-21 info_leak 一轮 9 条**全是误报**（SPA catch-all）

- **原始位置**：`src/vulnclaw/engines/input_content_engines.py:788`
- **结论（半句"为什么"）**：SPA 站对**任意未知路径**都返回同一份兜底页，因此"路径猜测 + 200 + 关键词"这一类判据在本站**结构性全中**；既然该响应与"不存在的路径"逐字节一致，任何"此文件存在/泄露"的结论都不成立。

## 现象

一轮报告里 **9 条 `info_leak` 全部是误报**。

## 证据（本轮实测）

以下路径与**随机瞎编路径**的响应体 **sha256 完全相同**（均 `200 / 3496B / text/html`）：

```text
/.git/logs/HEAD   /error.log   /access.log   /debug.log   /logs/*   /var/log/error.log   /robots.txt   /sitemap.xml
```

兜底页 JS 里天然含 `browserPinError`、`cookieError` 等字样 ⇒ 本方法下游**所有**"路径猜测 + 200 + 关键词"判据全中：

- 目录列表 / 敏感数据 / `.git` / `.env` / 备份 / 日志 / `robots` / API 文档。

## 根因

关键词判据在 SPA 上**结构性不可靠**：兜底页本身就会包含大量"看起来像证据"的字符串（错误处理代码、i18n 文案、埋点名）。一旦站点对未知路径返回 catch-all 页，"200 + 关键词"就退化为"常数成立"。

## 反例 / 不这么做会怎样

- 若逐条收紧关键词：兜底页的字符串来自打包产物，**不可枚举**（换一个构建就变），属于治标；
- 若只在 `.git` / `.env` 等高风险路径上关掉判据：会**真的漏掉**这些路径的真实泄露。

## 修法

在**所有分支之前**加**单一收口点**：

```python
from vulnclaw.core.catch_all import is_catch_all
if await is_catch_all(test_url, status=status, body=text, session=session):
    continue
```

- 与 OAuth / 密码重置 / 后台暴露三条线**同一道门**（`core/catch_all.py`）；
- 判定**不可用时放行**（**fail-open**，绝不误杀真 finding）。

## 为什么这样修

- **单一收口点**：catch-all 是"站点级属性"，不是"某个判据的细节"。放在所有分支之前统一挡掉，避免每新增一条判据就漏一次。
- **fail-open 而非 fail-closed**：判据不可用（网络异常、基线取不到）时，宁愿保留原判据（可能误报）也不能吞掉真 finding —— 因为这是**内容类**检测，误报有报告层兜底，漏报不可恢复。
- 判据本身是"与不存在路径逐字节一致" ⇒ **零假阳性**（比关键词判据强得多）。

## 原文摘录（迁移前逐字）

`src/vulnclaw/engines/input_content_engines.py`：

```python
                # ===== 2026-09-21 收口：SPA 全捕获（catch-all）闸门（**单一收口点**）=====
                # 事故：一轮报告里 9 条 info_leak **全部是误报** —— SPA 站对**任意未知路径**都返回
                # 同一份兜底页（本轮实测：`/.git/logs/HEAD`、`/error.log`、`/access.log`、
                # `/debug.log`、`/logs/*`、`/var/log/error.log`、`/robots.txt`、`/sitemap.xml`
                # 与随机瞎编路径的响应体 **sha256 完全相同**、均 `200 / 3496B / text/html`），
                # 而兜底页 JS 里天然含 `browserPinError`、`cookieError` 等字样 ⇒ 本方法下游所有
                # "路径猜测 + 200 + 关键词"判据（目录列表 / 敏感数据 / .git / .env / 备份 /
                # 日志 / robots / API 文档）**全中**。
                # 既然该响应与"不存在的路径"逐字节一致，任何"此文件存在/泄露"的结论都不成立 ⇒
                # 在**所有分支之前**统一挡掉（与 OAuth / 密码重置 / 后台暴露三条线同一道门，
                # 见 `core/catch_all.py`）；判定不可用时放行（fail-open，绝不误杀真 finding）。
```
