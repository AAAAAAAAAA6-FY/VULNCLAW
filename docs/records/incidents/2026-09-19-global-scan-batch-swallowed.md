# 2026-09-19 全局扫描"整批结果被吞"

- **原始位置**：`src/vulnclaw/ai/v100/orchestrator.py:1362`（`_add_finding`）
- **结论（半句"为什么"）**：`_add_finding` 的签名只有 `finding` 一个参数，而 `_execute_global_scan` 以 `_add_finding(r, engine_name)` **两参**调用 ⇒ `TypeError` 被外层 `except Exception` 吞成一句"全局扫描 xxx 失败"，并**中止该引擎本批全部结果入库**。

## 现象

生产日志实证：`cors` / `open_redirect` / `dns_security` 三个全局引擎报"全局扫描失败"，且**它们本批的所有结果一条都没进报告**。任何"有结果的全局引擎"都会中同一招。

## 根因

- 调用方（`_execute_global_scan`）按"结果 + 引擎名"两参调用，被调方（`_add_finding`）只接收一个位置参数；
- 异常发生在**循环内部**，被外层 `except Exception` 兜底吞掉 ⇒ 报错信息与真实原因（签名不匹配）无关；
- 该类 `except` 的容错设计本意是"单点异常不中断主流程"，此处却把**批量入库**变成了单点失败点。

## 反例 / 不这么做会怎样

- 只看日志会误判为"全局引擎本身跑失败"，从而去查引擎而不是查入库路径——**排查方向被错误的路由信息带偏**。
- 这类"实现方与调用方签名不一致"的缺陷，静态检查（ruff/pyflakes）不一定报出（可能因动态 getattr 调用而漏），只有真跑才暴露。

## 修法

把 `_add_finding` 改为**可选**第二形参 `source`，并按调用方原意回填 `finding["source"]`：

```python
def _add_finding(self, finding: Dict, source: str = ""):
    ...
    if source and isinstance(finding, dict):
        finding.setdefault("source", source)
```

**单参调用方行为不变**（向后兼容）。

## 为什么这样修

- 选择"加可选参数"而不是"改调用方传一个"：本项目里 `_add_finding` 的调用点很多，改签名是**加法**（零回归面），改调用点是**乘法**（每个调用点都要复核）。
- 与"入库前统一还原注入后 URL"同一个收口点（`_restore_finding_url`），因此顺带成为 `source` 的规范落点。

## 原文摘录（迁移前逐字）

`src/vulnclaw/ai/v100/orchestrator.py`：

```python
        # 2026-09-19 修复（全局扫描"整批结果被吞"）：`_execute_global_scan` 以
        # `_add_finding(r, engine_name)` 两参调用，而原签名只有 finding → TypeError 被
        # 外层 `except Exception` 吞成"全局扫描 xxx 失败"，并中止该引擎**本批全部**结果入库
        # （生产日志实证：cors / open_redirect / dns_security；任何有结果的全局引擎同样中招）。
        # 现改为可选 source 形参并按调用方原意回填 finding["source"]，单参调用方行为不变。
```
