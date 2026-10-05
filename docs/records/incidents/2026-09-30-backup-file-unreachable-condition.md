# 2026-09-30 备份文件泄露判据恒不可达（High 分支从未产出）

- **原始位置**：`src/vulnclaw/engines/input_content_engines.py:878`
- **结论（半句"为什么"）**：原条件＝后缀在 `(.bak/.old/.backup/.swp/~)` **且** 路径含 `.php/.ini/.conf`，而 `SENSITIVE_PATHS` 里的备份项只有 `/backup.zip`、`/old.tar.gz`、`/backup.sql` 等 —— **没有一条同时满足两个条件** ⇒ 候选恒为空，这个 `High` 分支**从未产出过任何 finding**。

## 现象（fixture 分支审计实测）

`BACKUP_PATH_CANDIDATES = []` ⇒ 该分支零产出。

## 根因

判据用的是 **AND 连接的两个"备份"语义**，但它们描述的是**两类不同的备份**：

| 备份类型 | 形态 | 例子 |
|---|---|---|
| 源码/配置的副本 | 原文件名 + `.bak` / `.old` / `.swp` / `~` | `config.php.bak` |
| 打包归档 | 独立文件名，带 `.zip` / `.tar.gz` / `.sql` | `/backup.zip`、`/backup.sql` |

原判据要求两者**同时**成立，而打包归档不带 `.php/.ini/.conf` 子串 ⇒ 整个候选集为空。

## 反例 / 不这么做会怎样

- 直接把 AND 改成 OR：SPA catch-all 的 200 HTML 壳会让 `/backup.zip` 这类路径恒"存在"
  ⇒ **大面积误报**（正是 `2026-09-21-info-leak-spa-catch-all.md` 的形态）。
- 只放宽后缀、不加内容校验：同上。
- 删掉这个 High 分支：丢掉一类真实且高价值的泄露面。

## 修法

**分两类判定**：

1. 源码/配置的备份副本 ⇒ 沿用原判据（后缀 + 路径特征）；
2. 备份归档（`.zip` / `.tar.gz` / `.sql`）⇒ 额外要求**响应体具备备份内容特征**，
   以此避开 SPA catch-all 的 200 HTML 壳误报。

## 为什么这样修

- 分类而不是放宽：两类备份的"证据"本来就不同 —— 副本靠文件名推断，归档必须靠内容确认。
- 给归档加内容校验是**必需的**，不是可选的：这类短路径（`/backup.zip`）恰好是 SPA 兜底页
  最容易"假装存在"的形态，没有内容校验就必然误报。
- 保留 High 档：备份归档泄露通常直接给出源码/数据库，危害配得上 High。

## 原文摘录（迁移前逐字）

`src/vulnclaw/engines/input_content_engines.py:878`：

```python
                    # 备份文件泄露（2026-09-30 修：原判据恒不可达）
                    # 原条件＝后缀在 (.bak/.old/.backup/.swp/~) **且** 路径含 .php/.ini/.conf，
                    # 但 SENSITIVE_PATHS 里的备份项只有 /backup.zip、/old.tar.gz、/backup.sql 等
                    # —— 没有一条同时满足两个条件 ⇒ 候选恒为空，这个 High 分支**从未产出过
                    # 任何 finding**（fixture 分支审计实测 BACKUP_PATH_CANDIDATES=[]）。
                    # 现分两类判定：源码/配置的备份副本沿用原判据；备份归档（.zip/.tar.gz/.sql）
                    # 额外要求响应体具备**备份内容特征**，避免 SPA catch-all 的 200 HTML 壳误报。
```
