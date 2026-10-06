# 阶段耗时台账（phase_breakdown）—— 2026-10-06

> 目标：回答那个**答不出来就必须答**的问题 ——
> 「28.5 分钟里，各阶段各占多少？那三项配置（`ENABLE_PORT_SCAN` 等）慢在哪？」

---

## 一、为什么必须做（实测依据）

| 事实 | 数值 | 来源 |
|---|---|---|
| 一次真实扫描总耗时 | **1708 s（28.5 分钟）** | A/B 实验 OFF arm |
| AI 调用节流 | 70 次 × 2.0 s = **140 s（8.2%）** | `rate_limiter.success_requests = 70` |
| **剩余归属未知** | **1568 s（26 分钟）** | 报告里**只有** `elapsed_seconds` |

⇒ 🔑 **「AI 节流是瓶颈」已被实测推翻**（只占 8.2%，调到 0.2 s 也只省 2 分钟）。
⇒ 但「26 分钟花在哪」**至今无人能答** —— 而这正是三项配置决策的前提。

---

## 二、为什么不能靠现有台账（实测）

| 台账 | 位置 | 为什么不够 |
|---|---|---|
| `elapsed_seconds` | 报告顶层 | 只有一个总数，无阶段划分 |
| `dag_profile.nodes[].duration_ms` | `dag/scheduler.py:218` | **只在 DAG 路径下有**；实测本次报告里 `dag_profile` **不存在** |
| `performance`（rate_limiter / local_filter / smart_queue / balancer） | `phases_report.py:688` | ⚠️ **由 v100 编排内部组装**，只覆盖 `run_v100_scan()` 那一段 |

实测那次扫描走的是 **v100 路径**（`total_tasks: 19 / processed_tasks: 19`），
不是 DAG ⇒ `dag_profile` 缺失 ⇒ 节点级计时完全没有。

⇒ scan_runner 前后的**环境准备 / cookie 获取 / scope 预检 / 侦察 /
报告生成落盘 / 经验回灌** —— 这些时间在任何现有台账里都不出现。

---

## 三、实现方案（只加观测，不改判定）

新增 `src/vulnclaw/core/phase_timer.py`，接入 `scan_runner.main_async`：

```
performance.phase_breakdown = {
  "total_seconds": 1708.0,
  "phases": {
    "recon":           {"duration_seconds":…, "calls":…, "pct_of_total":…},
    "ai_orchestrate":  {…},   # run_v100_scan（引擎调用 + AI 决策）
    "verify":          {…},
    "report":          {…}
  },
  "measured_seconds": …,
  "unattributed_seconds": …,   # ← 故意暴露
  "unattributed_pct": …,       # ← 故意暴露
  "timer_errors": []
}
```

### 四个设计决定（都不是随手做的）

**① `unattributed_seconds` / `unattributed_pct` 必须显式报出**

若不报，"阶段耗时加起来对不上总耗时"这件事就会被藏起来
⇒ **本次事故的形态正是"看起来有 `elapsed_seconds`、实际 26 分钟失踪"。**
把它做成一个字段，任何"台账覆盖率不足"都会立刻可见。

**② 四个阶段恒定列出**（没跑的也列 `0.0 / calls = 0`）

只列"跑了的阶段"时，读者分不清「另外三个真的没耗时」与「它们根本没被计时」
⇒ 后者就是本次事故。
**"未计时"必须与"耗时为 0"区分开。**

**③ 挂载必须早于报告落盘**

晚于落盘 ⇒ 台账会被压进归档 zip（见 `RUNTIME_ARCHIVE_BLOWUP_20261006.md`），
读者打开报告时看不到它 ⇒ **等于没有**。

**④ 计时器绝不改变主流程控制流**

阶段内异常**照常向上传播**（吞掉就等于改了行为），
但耗时仍要记录 —— 排障最需要的信息就是"炸在哪一步、那步花了多久"。

---

## 四、守卫（`tests/test_phase_breakdown.py`，8 项）

### 行为口径（6 项，测 `PhaseTimer` 本身）

| 守卫 | 锁什么 |
|---|---|
| `test_snapshot_has_all_required_fields` | 含 `unattributed_*`（缺了就等于把 26 分钟藏起来） |
| `test_all_four_phases_always_present` | 四阶段恒定出现 ⇒ 未计时 ≠ 耗时为 0 |
| `test_unattributed_is_computed_not_hidden` | 差额必须被真的算出来 |
| `test_timer_survives_exception_in_phase` | 异常**照常抛**且耗时仍记 |
| `test_install_on_report_never_raises` | `None`/`[]`/`str` 都不得抛（台账不该让扫描失败） |
| `test_install_creates_performance_when_absent` | 非 DAG 路径没有 `performance` 段时要能创建 |

### 接线口径（2 项，**AST 判定，不用字符串匹配**）

| 守卫 | 锁什么 |
|---|---|
| `test_scan_runner_wires_timer_and_installs_before_dump` | `_PhaseTimer()` 实例化 +至少一处埋点 + `install_on_report(report, …)` |
| `test_install_happens_before_report_json_dump` | 挂载行号 < 报告落盘行号 |

> 🔑 **为什么不能用 `'phase_breakdown' in src`**：
> 那类文本匹配会被**注释里的同名字符串**满足 ⇒ 假绿。

---

## 五、变异验证（新增 M32~M36）

```
M32_phase_timer_swallows_exception   计时器吞掉阶段内异常（改变主流程控制流）
M33_drop_unattributed_fields         台账不再报 unattributed
M34_phase_breakdown_install_removed  不再挂载台账（建了但不进报告）
M35_phase_marks_removed              去掉全部埋点（台账恒为全 0）
M36_phases_always_listed_removed     未计时阶段不再列出
```

⚠️ 变异脚本已扩到 **36 条 × 6 守卫文件，单轮约 40 分钟，必须后台跑**。

---

## 六、⚠️ 本轮踩的坑（都是自己造成的，写下来防重犯）

### ① `scan_runner.py` 上做埋点极易破坏结构

`main_async` 有 **1800 行**，代码行之间夹**大量空行**。
首版用「整块缩进 + 包 `with`」⇒ **连续 3 次 `IndentationError`**：

- 一次把 `try:` 直接删掉
- 一次把 `add_duration` 插进了 `if` 语句之后
- 一次块边界算错（`except` 没包进去）

⇒ 🔑 **可靠做法**：
- **不要重缩进整块**，用 `add_duration()` 手工计时
  （`_t0 = perf_counter()` + 调用后累加）—— 只动 2 行、不改调用形态；
- 按行号插之前**必须 `ast.parse` 校验**；
- 用**内容匹配**（`l.strip() == 'try:'`）而非固定偏移
  —— 偏移量会随前面的编辑漂移（本轮因此错位 3 次）；
- 一次插坏就**立刻 `git checkout --` 重来**，别在坏状态上继续修。

### ② 守卫用 AST 找 `import ... as 别名` 才不会假红

`main_async` 里写的是
`from vulnclaw.core.phase_timer import install_on_report as _install_pb`
⇒ AST 里看到的是**别名** `_install_pb`
⇒ 用原名 `install_on_report` 找会**漏掉真实接线**
⇒ 守卫报红，但接线是好的（"存在性口径"的**反向**错误）。

⇒ 正解：先在 `ImportFrom` 里找 `asname`，再按别名找调用。

### ③ 变异锚点必须用「内容匹配 + 逐行构造」

写 M32 锚点时连续失败 4 次（缩进凭感觉 / `finally:` 后多写了内容 /
`replace` 匹配不上）⇒ 最后用**按行索引 + 断言命中唯一**才稳定。

⇒ 🔑 这与 MEMORY 里已有的两条一致：CRLF 归一化、按内容取真实文本。
**同一条纪律要在所有变异脚本里统一执行，不能靠"记得"。**

---

## 七、还没验证的部分（如实标注，**不假装成功**）

### ① 端到端**两次都未跑通**

| 尝试 | 靶标 | 结果 |
|---|---|---|
| 第 1 次 | `http://127.0.0.1:18999` | `timeout 420` ⇒ 停在 `[8/10] 静态端点收割`，**报告未生成** |
| 第 2 次 | `http://127.0.0.1:18998` | `timeout 500` ⇒ 停在多轮迭代（`⛔ 迭代未发现新端点`），**报告未生成** |

⇒ **台账是否真进了报告，尚未实测。**
（对照：代码路径已验证到位—— 计时器实例化 +埋点 + 挂载三处齐全，
守卫用 AST 逐项确认；缺的只是"真实报告里有这个字段"这一句。）

⚠️ 这两次失败**不是台账的问题**，是本地靶标上完整扫描流程
（含多轮迭代 + 静态端点收割）跑不完 420/500 s。
⇒ 与 2026-10-06 那次 A/B 实验的发现一致：
**ON arm 45 分钟未完成**，说明本地靶标上的扫描本来就重。

⇒ **待验证项**（按优先级）：
1. 用 `--profile low-noise` 或更小的靶标跑通一次，确认真实报告里有 `phase_breakdown`
   >🔴 **2026-10-07 订正**：原文此处写 `--profile safe`，**该档位不存在**（写这一行的人
   > 大概是被同名的 `SCAN_PROFILE=safe` 带偏了）。`--profile` 最轻档是 `low-noise`。
   > 原文保留在上，仅档位名订正 —— 这条待办本身是对的，只是照抄会直接失败。
2. 拿到 `unattributed_pct` 的真实数值 —— 它会直接回答
   「四阶段覆盖了多少、剩下多少仍未解释」
3. 有了台账再重做那三项配置的 A/B（本次未做）

> ✅ **2026-10-07 第1 项已完成**（第 2/3 项仍未做）。
>
> 配方（**不设任何 recon env**，靠档位上界即可收敛；`.env` 全程未改）：
>
> ```bash
> ALLOWED_SCOPE=127.0.0.1 PROFILE_SCAN_TIMEOUT_S=120 PHASE_TIMEOUT_MIN_S=60 \
> ./venv/Scripts/python.exe scan.py -t http://127.0.0.1:18997/ \
>   --profile low-noise --max-tasks 3 --no-proxy --no-passive
> ```
>
> 实测：`[deadline] recon 阶段预算 = 120s`（生产默认是 **1500s**），
> 内层 `DEEP_RECON_TIMEOUT_S` 由 1200s 自动收到 60s；
> 报告落盘 `_runtime_cache/reports/report_*18997*.json`，`performance.phase_breakdown` 有值。
>
> 这同时验证了 P1-2 的修复（见
> `incidents/2026-10-07-recon-floor-inner-timeout-coupling.md`）：
> **只压`RECON_BUDGET_FLOOR_S` 无效**（被 `max(inner+300)`顶回）这条也再次得到印证。

### ② 变异 36 条需重跑确认

首跑在磁盘写满那轮被中断过；本轮待结果。