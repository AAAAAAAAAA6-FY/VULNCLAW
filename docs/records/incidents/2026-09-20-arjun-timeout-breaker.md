# 2026-09-20 arjun 总超时太短 ⇒ 触发 ToolGov 熔断、全程零产出

- **原始位置**：`src/vulnclaw/modules/vuln_scanner/cve_nuclei.py:96`（`run_arjun_async` 的 `run_tool(timeout=...)`）
- **结论（半句"为什么"）**：总超时按 `timeout+30`（默认 60s）给，而 arjun 参数爆破要发**几百个请求**（`timeout` 是其中**单个 HTTP 请求**的上限，不是整轮上限）⇒ 必然超时 ×10 ⇒ ToolGov 连续失败熔断 600s，arjun 全程零产出。

## 现象

pornbox 真扫：`arjun 超时 (60s)` ×10 → ToolGov 熔断 600s → 参数挖掘这一路**一条参数都没拿到**。

## 根因

把"HTTP 单请求超时"当成了"工具总超时"。arjun 的 `-T` 是每个请求的上限，一轮要试几百个参数候选，总耗时是 `-T × 候选数` 量级；给 60s 等于每次都跑不完。

更糟的是失败不是"慢一点"，而是**被治理层熔断**：连续超时触发 ToolGov 的失败熔断（600s），此期间该工具直接不可用。

## 反例 / 不这么做会怎样

- 只把超时放宽到"感觉够用"的固定值（如 120s）⇒ 不同 `timeout` 配置下仍会失衡；
- 不做熔断规避、只重试 ⇒ 越重试越坐实熔断。

## 修法

单次总超时按单请求上限推导：`timeout = max(180, timeout * 4 + 60)`（默认约 180s），即"总预算随单请求上限同步放大"，并有 180s 地板。

## 为什么这样修

- 用**乘法**而不是加法常量，保证调大 `-T` 时总预算同步跟上，不会出现"配了更大单请求超时反而更容易整体超时"的倒挂；
- 地板 180s 保证在默认配置下不会因为小幅抖动就踩到熔断阈值。

## 原文摘录（迁移前逐字）

`src/vulnclaw/modules/vuln_scanner/cve_nuclei.py`：

```python
        result = await run_tool(
            "arjun",
            args=["-u", url, "-T", str(timeout), "-q", "-o", out_path],
            # 2026-09-20 修复（真扫实证）：原来 `timeout+30`（默认 60s）对参数爆破**太短** ——
            #   pornbox 真扫中 `arjun 超时 (60s)` ×10 → ToolGov 熔断 600s，argun 全程零产出。
            #   参数挖掘要发几百个请求（每个 -T 秒上限），故给足预算：
            #   单次总超时 = timeout(HTTP 单请求上限) × 4 + 60，默认约 180s。
            timeout=max(180, timeout * 4 + 60),
        )
```
