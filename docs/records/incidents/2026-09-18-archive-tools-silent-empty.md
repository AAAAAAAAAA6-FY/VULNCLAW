# 2026-09-18 公网归档工具"没拿到"被误当"目标没有"

- **原始位置**：
  - `src/vulnclaw/modules/recon.py:1527`（`_fetch_historical` docstring）
  - `src/vulnclaw/modules/recon.py:1547`（`_fetch_one_historical` / gau `--providers`）
- **结论（半句"为什么"）**：waybackurls / gau 依赖公网归档服务，**不可达时是 `rc=0 + 空 stdout` 静默返回空** —— 与"目标确实没有历史 URL"在返回形态上**完全无法区分**，历史上一律被当成后者。

## 现象

本环境 `web.archive.org` 不可达。此时：

- `waybackurls` / `gau` 跑完返回码 0、stdout 为空；
- 上层把这个空集并入"历史 URL 集合"，最终写进理由："目标无历史数据"；
- 用户看到的结论是"这个站没有历史端点"，而真相是"我们根本没连上归档源"。

gau 还有第二层：不带 `--providers` 时是**全源查询**，而 wayback 源不可达会让 gau **卡在不可达源上且返回空**，看起来同样像"目标没有历史 URL"（实测 `-h`：`wayback,commoncrawl,otx,urlscan`）。

## 根因

1. 工具的"失败"和"空结果"在进程层面没有区分信号（rc=0 且无 stderr）；
2. 平台侧只看了返回值，没有记录"这次到底执行成了没有"；
3. 默认 provider 集合里包含不可达源 ⇒ 可用源被不可用源拖死。

## 反例 / 不这么做会怎样

- 只在日志里打一行 "0 条" ⇒ 事后无法区分"没连上"和"真没有"，排查必然回到重跑一遍。
- 一刀切关掉 wayback 源 ⇒ 在归档可达的环境里反而丢了一路数据源（所以做成可配置，而不是写死）。

## 修法

- 三态记录：逐工具记录 `empty` / `error` / `missing`（`_log_tool_state`），`empty` 时告警文案明确写"数据源可能不可达（**不等于目标无历史数据**）"，`error` / `missing` 走 debug；
- 可用性汇总里显式列出，不再让"空"悄无声息地并进结果集；
- gau 默认 `--providers` 排除 wayback（见 `settings.gau_providers`），归档可达时用环境变量开回。

## 为什么这样修

- 三态是在**不改工具返回契约**的前提下补出的可观测性 —— 工具照跑、结果照并，只是多一条"这次算不算数"的账。
- `--providers` 做成配置而非硬编码，是让"环境不可达"与"策略不查某源"两件事分开处置。

## 原文摘录（迁移前逐字）

`src/vulnclaw/modules/recon.py`：

```python
    async def _fetch_historical(self, domain: str) -> Set[str]:
        """历史 URL 收集（waybackurls + gau）。

        ⚠️ 2026-09-18 加固：两者依赖公网归档服务（web.archive.org 等），不可达时
        会 **rc=0 + 空 stdout 静默返回空** —— 历史上因此把"没拿到"误当"目标没有"。
        现改为逐工具三态记录（见 `_log_tool_state`），并在可用性汇总中显式列出。

        注：此处**刻意写成两行显式调用**（而非 for 循环）—— 工具名保持字符串字面量，
        以支撑 `tests/test_tool_wiring_regressions.py` 的"声明 ↔ 接线"静态守卫。
        """
```

```python
        if tool == "gau":
            # 2026-09-18：gau 支持 `--providers`（实测 -h: wayback,commoncrawl,otx,urlscan）。
            # 不带该参数时全源查询 —— 而 wayback 源（web.archive.org）在多环境下不可达，
            # 会让 gau 卡在不可达源上且返回空（看起来像"目标没有历史 URL"）。
            # 默认排除 wayback（见 settings.gau_providers），归档可达时可用环境变量开回。
            _prov = str(getattr(settings, "gau_providers", "") or "").strip()
            if _prov:
                args += ["--providers", _prov]
```
