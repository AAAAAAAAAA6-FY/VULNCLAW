# 分批批跑把正式报告覆盖成单批子集

- **日期**：2026-11-03
- **组件**：`scripts/predicate_mutation.py`（T4 判据级变异分析）、`docs/reports/PREDICATE_MUTATION.md`
- **影响面**：分析报告被覆盖：35082B / 9 节 → 5938B / 4 节，**五节分析内容（等价变异判定口径、宽集合抽样复核、存活项可解释性分档、LIKELY_GAP 再分档、KILLED 的判据强度）全部丢失**
- **是否影响线上**：否（脚本只在本机分析时运行，报告是 docs/ 下的生成物）

## 1. 症状

用条款③新口径重跑 171 个候选时，驱动脚本 `_runtime_cache/tmp/pm_recaliber.py` 分四批串行调用
`scripts/predicate_mutation.py --run --target ... --json ...`。四批跑完后：

```
docs/reports/PREDICATE_MUTATION.md   5938B   ← 只有最后一批（auxiliary_engines.py，22 候选）
_runtime_cache/tmp/PM_REPORT_BACKUP.md  35082B  ← 覆盖前的完整版（手动备份才救回来）
```

报告里只剩下 `## 总览` / `## 分组（规则族 / 算子 / severity）` / `## 变异明细` / `## 审计边界`
四节，且总览统计只有 22 行——**分批跑的最后一批**。

## 2. 根因（两层）

**第一层：`main()` 每次运行都无条件写正式报告。**

```python
REPORT.parent.mkdir(parents=True, exist_ok=True)
REPORT.write_text(render_report(rows, command), encoding="utf-8")
```

`rows` 是**本次运行**的候选集。分批跑时每批只带自己那一个目标文件，于是每批都把报告重写成
「本批子集」。四批跑完，留下的是最后一批。

**第二层：`--json` 给了错误的安全感。** `--json <path>` 的语义是「额外把本次结果落成 json」，
而不是「只输出到 json」。驱动脚本以为指定了 json 输出就不会碰正式报告——**没有任何开关表达
「这次别写正式报告」**。

深层问题是**产物的所有权没分清**：正式报告是「全量跑」的产物（`docs/reports/` 下、入库、
受 `tests/test_generated_reports_guard.py` 的新鲜度守卫约束），而分批驱动想要的是「原始数据」。
两者共用一个写入口，就必然互相覆盖。

## 3. 修法

1. **新增 `--no-report`**（`action="store_true", dest="no_report"`），help 直接写
   「分批驱动脚本必须用：否则每批都会把正式报告覆盖成本批子集」。
   `main()` 尾部改为：

   ```python
   report_written = False
   if not args.no_report:
       REPORT.parent.mkdir(parents=True, exist_ok=True)
       REPORT.write_text(render_report(rows, command), encoding="utf-8")
       report_written = True
   ```

   输出行相应变为 `REPORT=SKIPPED(--no-report)` 或 `REPORT=<rel>`，让调用方一眼看出报告有没有被写。
2. **`--json` 独立建目录**：`args.json.parent.mkdir(parents=True, exist_ok=True)`，
   避免「只写 json 时父目录不存在」变成新的静默失败。
3. **两条守卫用例**（`tests/test_predicate_mutation.py` 29 → 31）：
   - `test_no_report_keeps_the_official_report_untouched`：tmp_path 里放一份 sentinel 报告，
     `monkeypatch` 掉 `REPORT` / `_baseline_ok` / `_run_one` / `candidates`，跑
     `pm.main(["--run", "--no-report", "--json", ...])`，断言 `rc == 0`、**正式报告原字节不变**、
     json 已写。
   - `test_report_is_written_when_no_report_flag_is_absent`：不传 `--no-report` 时必须照旧写报告，
     且输出不含 `REPORT=SKIPPED`。**没有这一条，上一条会因「永远不写」而假绿。**
4. **实弹负向对照**（`_runtime_cache/tmp/negctl_no_report.py`）：把 `if not args.no_report:` 改成
   `if True:`，`test_no_report_keeps_the_official_report_untouched` 必须红。
   实测 `NEGCTL_RC=1 CAUGHT=True`、`AssertionError: --no-report 下正式报告被改写了：分批跑会把它
   覆盖成单批子集`、`RESTORE_SHA_MATCH=True`、`RESTORED_RC=0`。

## 4. 数据恢复

覆盖后没有 git 历史可依（报告是 untracked 文件），靠的是**跑之前手动做的那份备份**：
`_runtime_cache/tmp/PM_REPORT_BACKUP.md`（35082B，03:35:28）。
重建脚本 `_runtime_cache/tmp/pm_report_c3data.py` 从备份里搬运三节分析，再用新口径数据生成
「判据归因口径」「分批执行」「新旧口径对照」「KILLED 的落地证据」「不计入 kill 的 rc=1」五张表。
最终 45077B / 13 节。

**教训：生成物的备份不能靠"应该不会丢"。** 这次能救回来纯属运气（跑之前顺手 `cp` 了一份）。

## 5. 两个让排查变慢的坑（都不是本次事故的根因，但都真实发生过）

1. **pwsh `*>` 重定向产物是 UTF-16LE 带 BOM。** 重建脚本用 `read_text(encoding="utf-8")` 读日志，
   得到满屏 `\x00` 交错；正则**全部匹配不到且不抛异常**，`batch_meta()` 静默返回 `{}`，
   分批表基线列显示 `?`。修法是 `read_log_text()` 先嗅探 BOM
   （`\xff\xfe` → utf-16-le、`\xfe\xff` → utf-16-be、`\xef\xbb\xbf` → utf-8-sig）。
   **任何"用正则在日志上做统计"的脚本都必须先处理这一条。**
2. **对 CRLF 文件用 `read_text()/write_text()` 做「拆锚点 + 恢复」会把行尾归一化成 LF。**
   负向对照脚本第一版就是这么写的，`RESTORE_SHA_MATCH=False`（sha 从 `de3f8c5d…` 变成 `e172d5a6…`），
   文件内容语义没变但字节变了。改写必须用 `read_bytes()/write_bytes()`。

## 6. 为什么这样修（而不是别的方案）

- **不选「按文件名分流」**：例如让 `--json` 自动推断不写报告。隐式规则会在下一次新增输出格式时
  再次出错，且调用方看不出自己触发了什么。
- **不选「写前比对候选总数」**：只在本批候选数 < 已有报告时跳过。这是事后补救：真跑全量时
  候选数刚好也可能变少（等价判定变严格就会），届时又会静默跳过。
- **选「显式开关 + 双守卫」**：开关名直接表达意图（`--no-report`），守卫同时锁「该不写时不写」
  和「该写时照写」两个方向，负向对照证明守卫会红。

## 7. 关联

- 同型事故（同一个脚本）：`2026-11-03-predicate-mutation-unparse-polluted-source-tree.md`
  —— 那次是**改源码**没有回滚保护，这次是**改生成物**没有覆盖保护。共同点：
  **脚本对一个比自己生命周期长的产物做了写操作，却没把「谁拥有它」写进接口。**
- 覆盖账本：`REGRESSION_COVERAGE.md` 已登记（资产 `tests/test_predicate_mutation.py`）。
