# 2026-09-17 tomnomnom 系 URL 分支被误删（理由是错的）

- **原始位置**：`src/vulnclaw/core/utils.py:2698`（`_tp_download_url` 的 tomnomnom 分支）
- **结论（半句"为什么"）**：本分支当天早些时候被误删，理由是"只服务 assetfinder" —— **该判断是错的**：`waybackurls` 的 owner 同样是 tomnomnom，删掉它会让 waybackurls 的下载 URL 规则失效（被 `tests/test_tool_health.py::test_waybackurls_tomnomnom_rule` 当场抓住）。本分支按 `{repo}` 拼 URL，**与具体工具无关**，属通用规则。

## 现象

- 删除后 `test_waybackurls_tomnomnom_rule` 立即报红；
- waybackurls 的下载 URL 无法生成 ⇒ 该工具永远装不上（而它与 assetfinder 是否下线毫无关系）。

## 根因

按"**哪个工具在用**"而不是"**这条规则覆盖什么**"来判断分支的存废：

```
owner == "tomnomnom"  →  命名规律 <repo>-<os>-<arch>-<ver>.<ext>
```

这条规则覆盖的是 **owner**，不是 assetfinder 一个工具。assetfinder 下线只是减少了它的一个使用者。

## 反例 / 不这么做会怎样

- 顺着"只服务 assetfinder"的理由继续精简 ⇒ 会把整条 tomnomnom 规则删掉，waybackurls / gau / gospider 等同一 owner 的工具全部装不上；
- 反过来"不敢删任何分支" ⇒ 死规则堆积（本例的正确判据是：**看分支的条件键，而不是看谁在调用**）。

## 修法

恢复该分支（原样），并在分支上方写下"为什么不能删"的理由与反例测试名。

## 为什么这样修

- 恢复而不是重写 ⇒ 与历史行为逐字一致，不引入新的 URL 形态；
- 把"反例测试名"写进注释 ⇒ 下一个人想删时会先看到"有测试盯着"。

## 原文摘录（迁移前逐字）

`src/vulnclaw/core/utils.py`：

```python
    # -------- tomnomnom 系 --------
    # ⚠️ 2026-09-17 修正记录：本分支当天早些时候曾被误删，理由是"只服务 assetfinder"。
    # **该判断是错的** —— `waybackurls` 的 owner 同样是 tomnomnom，删掉它会让
    # waybackurls 的下载 URL 规则失效（被 tests/test_tool_health.py::
    # test_waybackurls_tomnomnom_rule 当场抓住）。本分支按 {repo} 拼 URL，**与具体工具无关**，
    # 属通用规则：assetfinder 下线完全不影响它，故恢复。
```
