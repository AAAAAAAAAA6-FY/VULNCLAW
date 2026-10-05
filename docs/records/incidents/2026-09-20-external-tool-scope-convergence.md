# 2026-09-20 外部爬虫的目标未过 scope ⇒ 越界扫描（合规红线）

- **原始位置**：`modules/recon.py:1287`、`:1437`、`:1635`、`:1762`、`:1960`
- **结论（半句"为什么"）**：katana / rad / gospider 的**目标来自子域枚举结果**且**不经过 E5 客户端** ⇒ 平台层的 scope 守门对它们无效，枚举出的 scope 外子域会被真实爬取（**越界**）。

## 现象 / 风险

外部爬虫会对传入的每个 host 真实发起请求。若某个枚举结果落在 `allowed_scope` 之外，
平台上所有 scope 守卫都不参与 ⇒ 直接扫到授权范围外资产（**合规红线**）。

## 根因

两条叠加：

1. **外部工具不走 E5 客户端**：`url_in_scope` / `EGRESS_ALLOWLIST` 的检查挂在平台自己的 HTTP 出口上，
   而 katana / rad / gospider 是**独立子进程**，自己发请求；
2. **目标来源是子域枚举**：枚举结果本身没有 scope 约束（尤其是赏金项目这种"scope 已固定"的场景，
   枚举出的子域**多数不在** scope 内 —— 见 `recon.py:607`）。

## 修法

每个外部爬虫的**调用入口**先把目标列表过一遍 `allowed_scope`：

- `recon.py:1287` katana / rad / gospider：目标先用 scope 过滤；
- `recon.py:1437` 端点必须落在 `allowed_scope` 内；
- `recon.py:1635` katana：不经过 E5 客户端 ⇒ 目标先用 scope 过滤；
- `recon.py:1762` 备用爬虫同样只碰 `allowed_scope` 内的主机；
- `recon.py:1960` rad：同样不经过 E5 客户端，目标先按 scope 过滤。

## 为什么这样修

- scope 守门**必须前置到目标生成处**，而不是依赖工具自己遵守：外部工具对"scope"没有任何概念。
- 与 `2026-09-20-burp-scope-redline.md` 是**同一条红线**的不同通道：那边是"提交给 Burp 的 URL
  没判 scope"，这边是"喂给外部爬虫的 host 没判 scope"。共同教训：**凡是平台把目标交给外部组件
  的出口，都要独立判一次 scope**（外部组件不会继承平台的守卫）。

## 原文摘录（迁移前逐字）

`modules/recon.py:1287`：

```python
    2026-09-20（合规收敛）：外部工具 katana/rad/gospider 的目标来自子域枚举结果，
```

`modules/recon.py:1437`：

```python
        # 2026-09-20 **合规收敛**：端点必须落在 allowed_scope 内。
```

`modules/recon.py:1635`：

```python
        # 合规收敛（2026-09-20）：katana 不经过 E5 客户端 ⇒ 目标先用 scope 过滤，
```

`modules/recon.py:1762`：

```python
            # 2026-09-20 合规收敛：备用爬虫同样只碰 allowed_scope 内的主机
```

`modules/recon.py:1960`：

```python
        # 合规收敛（2026-09-20）：rad 同样不经过 E5 客户端，目标先按 scope 过滤。
```
