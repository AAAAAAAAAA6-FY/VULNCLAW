# 阶段耗时台账：端到端闭合 + 台账自己撒谎（2026-10-06 第二轮）

> 接续 `PHASE_BREAKDOWN_20261006.md`。那一轮结论是
> **「代码写了、守卫有了、变异 36/36 过了，但从没人见过它出现在真实报告里」**
> ⇒ 按项目自己的标准（没端到端见过的能力不算活着），记为**待闭合**。
>
> **本轮把它闭合了 —— 并且在闭合过程中发现台账本身在撒谎。**

---

## 一、复核指控的三条，逐条核实

| 指控 | 核实结论 |
|---|---|
| 埋点只覆盖一部分 | ✅ **成立，且比指控更严重**（见下） |
| 端到端两次都没跑通 | ✅ 成立，且**根因已定位**（见第三节） |
| `unattributed_pct` 99.9% 无法解释 | ✅ 成立；真实报告跑出来后是**另一种更坏的情况** |

---

## 二、埋点缺陷：不是"只覆盖 verify"，是**整个 DAG 模式全空**

复核说"可能只落了 2–3 个"。实测更严重：

```
$ grep -n "add_duration\|install_on_report" src/vulnclaw/runners/scan_runner.py
1266:    _ptimer = _PhaseTimer()                                  ← 建
2453:            _ptimer.add_duration("ai_orchestrate", ...)       ← 唯一埋点
2728:        if not _install_pb(report, _ptimer):                  ← 挂
```

**唯一埋点在 `else:` 分支里**（非 DAG）。而 `scan_runner.main_async` 里：

```
1617:  if args.dag:      ← DAG 走这条
...
2421:  else:             ← 埋点挂在这条
2427:      report = await run_v100_scan(...)
2453:      _ptimer.add_duration("ai_orchestrate", ...)
```

⇒ **跑 `--dag` 时四阶段全部 0 秒**，而报告里照样有 `phase_breakdown`
⇒ **"看起来有台账，实则一个数都没有"**
⇒ 与 `RUNTIME_ARCHIVE_BLOWUP_20261006.md` 同型（报告说归档了、实际 `files` 未传⇒ 恒为 0）。

### 修复：用**已算好的真实数据**，零额外开销

关键发现：DAG 路径本来就有真实耗时——`scheduler._build_profile()` 逐节点记了
`duration_ms` + `type`，只是**没人把它喂进台账**。

```python
# phase_timer.py
DAG_TYPE_TO_PHASE = {
    "recon": "recon", "recon_sub": "recon", "recon_alive": "recon", ...
    "attack": "ai_orchestrate", "exploit": "ai_orchestrate", ...
    "verify": "verify", "report": "report",
}

def absorb_dag_profile(self, dag_profile) -> int:
    """把 dag_profile.nodes[*].duration_ms 折算进各阶段。"""
```

`scan_runner` 在 `report["dag_profile"] = results["dag_profile"]` 之后调用。

**⚠️ 一条不能省的细节**：`duration_ms is None` 表示节点**从未跑完**（未开始/被取消）
⇒ 必须 `continue` 跳过。**当 0 计入 = 把"没跑"说成"跑了但 0 秒"**（M39 锁住）。

---

## 三、端到端两次超时的**真实根因**（复核要求找的钥匙）

不是"靶标太重"，是**两条配置下限**：

```python
# orchestrator._recompute_phase_budget
_inner = float(settings.deep_recon_timeout_s or 600)
_floor_seed = max(_floor_seed, _inner + 300.0)   # ← 这里
```

`.env` 实测值：

| 变量 | `.env` 值 | 作用 |
|---|---|---|
| `DEEP_RECON_TIMEOUT_S` | **1200** | 内层超时 |
| `RECON_BUDGET_FLOOR_S` | 1500 | 外层地板 |

⇒ `max(1500, 1200+300) = 1500s` ⇒ **recon 阶段最少跑 25 分钟**。
**无论靶标多小、profile 多轻，都降不下来。**
⇒ `timeout 420` / `timeout 500` 必然超时 —— **两次失败不是台账的问题，是这个下限。**

🔑 而且首次 env 覆盖只设 `RECON_BUDGET_FLOOR_S` **无效**（日志仍打 1500），
必须**同时**压 `DEEP_RECON_TIMEOUT_S`（因为上面那个 `max`）。

### 最小工作量启动配方（本次实测有效）

```bash
ALLOWED_SCOPE=127.0.0.1 \
RECON_BUDGET_FLOOR_S=40 DEEP_RECON_TIMEOUT_S=40 \
PROFILE_SCAN_TIMEOUT_S=120 PHASE_TIMEOUT_MIN_S=60 \
  python scan.py -t http://127.0.0.1:18997/ --profile low-noise --max-tasks 3
```
⇒ 489 秒跑完，报告落盘。**全程只用 env 覆盖，未改`.env` 一行。**

---

## 四、⛔ 闭合时撞到的真问题：台账自己在撒谎

**真实报告（`_runtime_cache/reports/report_...18997...json`）实测值**：

```json
{
  "total_seconds": 489.0,
  "phases": {
    "recon":          {"duration_seconds": 0.0,   "calls": 0},
    "ai_orchestrate": {"duration_seconds": 490.44, "calls": 1},
    "verify":         {"duration_seconds": 0.0,   "calls": 0},
    "report":         {"duration_seconds": 0.0,   "calls": 0}
  },
  "measured_seconds": 490.44,
  "coverage_pct": 100.3,
  "unattributed_pct": 0.0        ← ⛔⛔⛔
}
```

### 两个问题

**① `unattributed_pct: 0.0` 是彻头彻尾的假安慰**

读起来像"489 秒**全部解释清楚了**"。而真相是
**recon/verify/report 三个阶段根本没埋点**，
`ai_orchestrate` 一个阶段就把总数盖过去了（490.44 > 489.0）。

**帮凶是 `phase_timer` 自己这一行**：

```python
unattributed = round(max(0.0, total - measured), 2)   # ← 把矛盾夹成 0
```

阶段之和**超过**总耗时是**自相矛盾**，是"两处计时口径不一致"的信号，
⇒ 该报警。`max(0.0, ...)` 把它变成 0
⇒ **`unattributed_pct` 在最该报警的时候，报了最好的消息。**

这与"未执行伪装成已执行但无发现"是**完全同型**的错误，
只是方向相反：那个把"没做"说成"做了"，这个把"没测清"说成"解释完了"。

**② `coverage_pct: 100.3` 数学上不可能**（覆盖率 > 100%）

同样是①的衍生症状。它其实在说"你把总时间算了两遍"。

### 修复：让台账**不许撒谎**

| 新字段 | 作用 |
|---|---|
| `unattributed_seconds` | **带符号**（不再 `max(0.0,...)` 夹） |
| `over_attributed_seconds` | 超量部分非空 ⇒ 明示"口径矛盾" |
| `unmeasured_phases` | **列出压根没被计时的阶段** |
| `fully_attributed` | "是否真的完整解释"的布尔判据 |

⇒ 现在同一份数据会诚实报成：
`unattributed_seconds: -1.44` / `over_attributed_seconds: 1.44` /
`unmeasured_phases: ["recon","verify","report"]` / `fully_attributed: false`

**判据确立：宁可直接说"没测出来"，也不要把未测量说成零耗时。**

---

## 五、守卫与变异

`tests/test_phase_breakdown.py`：**19 项全绿，0 跳过**

新增 11 项（`③`/`④`/`⑤` 三节），关键几条：

- `test_dag_mode_also_gets_real_phase_numbers` —— DAG 模式必须有真实数字
- `test_dag_profile_with_all_null_durations_reports_zero_not_fake` —— 未执行 ≠ 0 秒
- `test_snapshot_survives_missing_elapsed_seconds` —— 缺 `elapsed_seconds` 不许全 None
- `test_unmeasured_phases_are_reported_not_silently_zero`
- `test_over_attribution_is_not_clamped_to_zero`
- `test_real_report_on_disk_contains_phase_breakdown` —— **真报告**（不再 skip）
- `test_real_report_breakdown_is_not_self_contradictory`

### 变异 **10/10 KILLED**（M37~M46）

新增 M44~M46 专打第四节那三个"撒谎字段"：
夹掉超量 / 删 `unmeasured_phases` / `fully_attributed` 恒真
⇒ **全部 KILLED**。

### 顺带修掉一个"假绿"守卫

`test_real_report_on_disk_contains_phase_breakdown` 原指向 `ROOT/reports`，
而真实落盘在 **`_runtime_cache/reports/`** ⇒ **它一直在 skip，从未断言过任何东西**
⇒ 与"守卫看起来在、实际什么都没查"同型。已修正为真实路径。

---

## 六、⚠️ 本轮撞见的**授权范围越界**（P0，如实上报，**未擅自改**）

第二次运行（未钉 scope）时，靶标是 `127.0.0.1:18997`，日志出现：

```
[22:50:33] [D2] 引擎目标域硬约束 ON: 主域=127.0.0.1 scope=['signup.ticketmaster.com']
[22:51:19] HTTP Request: GET https://signup.ticketmaster.com/_next/image "HTTP/2 400"
[22:51:21] HTTP Request: GET https://signup.ticketmaster.com/_next/image?q=%27+OR+%271%27%3D%271-- "HTTP/2 403"
```

⇒ **35 条请求打到了 `signup.ticketmaster.com`（第三方生产站），带 SQL 注入 payload。**

`.env` 的 `ALLOWED_SCOPE=signup.ticketmaster.com` 让 `url_in_scope()` 放行，
而 `[D2] 硬约束`只把 scope **打印**出来、**未据此剔除任务**。

> ⛔ **按纪律未擅自修改**：`ALLOWED_SCOPE` 与出站范围涉及授权边界，
> 属于用户明确保留的决策项。**仅上报，不动。**
> 处置建议：把 `[D2]` 从"打印 scope"升级为"按 scope 剔除任务"，
> 并明确 `ALLOWED_SCOPE` 是**授权上限**而非**默认目标池**。
>
> 本轮后续所有运行均以 `ALLOWED_SCOPE=127.0.0.1` 钉死回环 ⇒ **实测 0 条越界**。

---

## 七、结论

| 项 | 状态 |
|---|---|
| 端到端 | ✅ **已闭合** —— 真实报告含 `phase_breakdown`，实测数值已取到 |
| DAG 模式全空 | ✅ 已修（复用 `dag_profile` 真实耗时，零开销） |
| 台账撒谎（`max(0.0,...)`） | ✅ 已修（带符号 + `over_attributed` + `unmeasured_phases`） |
| e2e 守卫一直 skip | ✅ 已修（路径 `reports/` → `_runtime_cache/reports/`） |
| 守卫 / 变异 | ✅ 19 项全绿 / **10/10 KILLED** |
| 两次端到端超时的根因 | ✅ 已定位（`DEEP_RECON_TIMEOUT_S+300` 硬地板，非靶标问题） |
| **授权范围越界** | ⛔ **P0 待用户决策，本轮未改** |

### 还有一件没做完的事（不假装）

**recon / verify / report 三阶段在非 DAG 路径上仍无埋点**
⇒ 真实报告里它们仍是 0，靠 `unmeasured_phases` 诚实标注。
现在台账**说对了**，但**还没测全**。
⇒ 下一步应给非 DAG 路径补这三段墙钟（与 DAG 的 `absorb_dag_profile` 并行存在）。