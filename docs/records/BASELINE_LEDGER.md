# 基准变更账本（Baseline Ledger）

> 治理来源：`docs/design/ANTI_REGRESSION_GOVERNANCE_PLAN.md` §2.1「E 的反向棘轮」
> 与机械验收表（T5）。棘轮守卫：`tests/test_baseline_change_guard.py`。

## 纪律：何时允许 re-bless 基线

1. **唯一合法入口**：`python scripts/bench_update.py --reason "<理由>"`。
   它跑一次 `benchmark.py --save`、对比新旧 TP/FN/FP/TN、追加 JSONL 账本条目。
   `--reason` 缺失 ⇒ 退出码 2，基线与账本都不会被碰。
2. **允许 re-bless 的情形**（必须附证据，写进 `--reason`）：
   - 修 **FP**（误报消除）：说明哪条判定从 FP 变 TN，附事故档案或 fixture 证据；
   - 修 **FN**（漏报修复）：说明哪条判定从 FN 变 TP，附事故档案或 fixture 证据；
   - fixture 集合增删导致 case 数变化：附对应任务/PR 说明。
3. **TP 数任何变化都是语义级变更**：`--reason` 就是显式确认记录；账本会记
   `tp_before / tp_after / tp_delta`。含糊理由（「更新基线」「让测试过」）视为无效。
4. **禁止**：无理由重存；手改 `tests/fixtures/benchmark_baseline.json` 绕过本入口；
   先改基线后补账本。棘轮守卫断言「基线 `total.TP` == 账本最后一条 `tp_after`」，
   绕过入口的手改会让两者失配而判红。

## 历史欠账（如实补记，不美化）

### 2026-11-01 HostHeaderEngine CDN 错误页误报修复 —— 直接重存基线，当时无任何变更记录

来源：`docs/design/ANTI_REGRESSION_GOVERNANCE_PLAN.md` §2.1，原文引述：

> 本轮的真实遭遇（未被记录）：11-01 修 `HostHeaderEngine` 的 CDN 错误页误报时，
> 基准必然变化。当时的处置是**直接重存 `benchmark_baseline.json`** ——
> 没有变更记录、没有理由、没有第二人确认。E 表面通过，实际是"重新定义了正确"。

事实口径：该次变更发生在本账本与 `scripts/bench_update.py` 存在之前，
**没有**变更记录、没有理由、没有第二人确认。账本第 1 条为 2026-11-02 补记的
历史欠账：`operator=manual_re_save_unrecorded`；`tp_before` 与各 delta 当时未留存
旧值，只能如实记 `null`；`tp_after` 取自现行基线。这一条不是合规操作的范例，
是反面教材——留在这里就是为了防止下一次「直接重存」。

## 变更账本（append-only JSONL；仅 `scripts/bench_update.py` 追加）

```jsonl
{"entry": 1, "kind": "backfill_historical", "timestamp": null, "date_known": "2026-11-01", "backfilled_at": "2026-11-02", "operator": "manual_re_save_unrecorded", "tp_before": null, "tp_after": 368, "tp_delta": null, "fn_after": 25, "fp_after": 0, "tn_after": 189, "fn_delta": null, "fp_delta": null, "tn_delta": null, "reason": "治理计划 §2.1 补记：11-01 修 HostHeaderEngine 的 CDN 错误页误报时直接重存 benchmark_baseline.json —— 无变更记录、无理由、无第二人确认，E 表面通过，实际是重新定义了正确。tp_before 与各 delta 当时未留存，如实记 null。", "benchmark_exit_code": null}
{"timestamp": "2026-11-02T12:48:01+08:00", "kind": "bench_update", "operator": "bench_update", "tp_before": 368, "tp_after": 368, "tp_delta": 0, "fn_after": 25, "fp_after": 0, "tn_after": 189, "fn_delta": 0, "fp_delta": 0, "tn_delta": 0, "reason": "task T5 落地，无基线内容变化", "benchmark_exit_code": 0, "entry": 2}
```
