# 2026-10-05 失败根因审计读不到输入时静默报 0 且 exit 0

- **原始位置**：`scripts/failure_rootcause_audit.py:33`（`_latest_report`）、
  `:38`（`_load` 的 `except → return []`），行号相对基线 `5ecef1d`
- **结论（半句"为什么"）**：`_load()` 用 `except Exception: return []` 把
  "路径不存在 / 不可读 / JSON 损坏"**降级成"报告里 0 条 finding"**，
  而该脚本唯一职责就是失败根因分析 ⇒ 它可以在**什么都没读到**的情况下
  输出 `FINDINGS=0` + `STABILITY={"findings":0,...}` + **exit 0**，
  读者/下游会理解成"本轮扫描无异常"。

## 现象

传入一个**不存在**的报告路径：

```powershell
python scripts/failure_rootcause_audit.py --report "C:\definitely\does\not\exist.json"
```

实测输出（注意它把不存在路径的 basename 当报告名印了出来）：

```
REPORT=exist.json FINDINGS=0
| severity | count |
| type | count |
LOW_CONF=0 DUPLICATE=0
STABILITY={"findings": 0, "critical": 0, "high": 0, "low_conf": 0, "duplicate": 0}
exit=0
```

第二处同源问题：`_latest_report()` 用 `glob(REPORTS / "*.json")`（**不是** `report_*.json`）。
归档轮转后活目录只剩 `coverage.json` / `needs_review_*.json` 等**非报告** JSON，
它们会被当成"最新扫描报告"选中 —— 统计的是一份根本不是报告的产物。

## 根因

同一语义在本仓有**两套实现，一响一哑**：

| 位置 | 行为 |
|---|---|
| `scripts/detect_regression.py:106` | `raise FileNotFoundError(...)` —— **响亮** |
| `scripts/failure_rootcause_audit.py:38` | `except Exception: return []` —— **静默** |

违反铁律 11 的"区分『没发现』vs『调用失败』"与铁律 6 的"静默失败优先"。

## 反例 / 不这么做会怎样

- **保持静默**：CI/人把它当"稳定性指标"，`findings: 0` 会被读成"扫描很干净"，
  而真实情况可能是"报告压根没找到"。这正是本项目最高频的缺陷家族
  （参见 `2026-09-18-verify-call-failure-counted-as-no.md`：调用失败被当成一张反对票）。
- **改成 `assert`**：会让"没跑过扫描"这种**正常**情形也变成崩溃。
  没有报告是合法状态，应当**明确说没找到**（`NO_REPORT_FILE`），而不是报 0。
- **只改 `_load` 不改 glob**：仍会去统计 `coverage.json`，只是从"静默 0"
  变成"响亮地统计错文件"，问题没解决。

## 修法

1. `_latest_report()` 收窄为 `glob(REPORTS / "report_*.json")`
   —— 与其余消费方同口径；找不到就返回 `None`（上层已有 `NO_REPORT_FILE` 分支）。
2. `_load()` 去掉兜底 `except`，让异常**原样抛出**。
3. `main()` 接住并**响亮失败**：打印 `LOAD_FAILED <path>: <异常类型>: <消息>`，
   **返回退出码 2**（与 `NO_REPORT_FILE` 的 0 区分开）。

修后实测：

```
LOAD_FAILED C:\definitely\does\not\exist.json: FileNotFoundError: [Errno 2] ...
exit=2
```

无参数且活目录无报告时：`NO_REPORT_FILE (先跑一次扫描以产生报告)` / exit 0（合法状态）。

## 为什么这样修（而不是别的写法）

- **退出码三态**：`0` = 正常读完（含"报告里确实 0 条"）、`2` = 读不到/读坏、
  `NO_REPORT_FILE` 也走 0 但**有明确文本**。文本才是判据，退出码只做粗分流
  （本仓既有纪律："只断言退出码会误判"，见 `test_output_persist_guards.py` 文件头）。
- **不引入静默降级**：写不出主产物/读不到主产物必须让上层看见。

## 守卫

- `test_rootcause_audit_ignores_non_report_json` —— tmp 目录只放 `coverage.json` /
  `needs_review_*.json`，断言 `_latest_report()` 返回 `None`；
- `test_rootcause_audit_load_fails_loudly` —— 断言 `_load(不存在路径)` 抛异常，
  且 `main()` 返回非 0 并打印 `LOAD_FAILED`。

变异验证：glob 退回 `*.json` ⇒ 第一条红；`_load` 恢复 `return []` ⇒ 第二条红（均实测 KILLED）。

---

## 追加（同日补修）：上面那轮修复**并没有**堵住主路径的静默零

**来源：2026-10-05 外部交叉验证**（Claude Code + `glm-5.3`，只读对抗任务）。原始判断：

> `_load` 只读 `findings`/`results`，而归档报告把列表存在 `vulnerabilities` 下
> ⇒ **a real, valid report still yields `FINDINGS=0` + exit 0**。
> The F-003 fix only made *unreadable* files loud; **the silent-zero survives on the primary path**.

**已实测复现**（取 `reports_archive.zip` 里一份真实报告）：

```
真实报告 report_https___www_pornbox_com_...json
  'vulnerabilities' -> 117        <- 扫描器实际写的键
  'findings'        -> MISSING
  'results'         -> MISSING
_load() 返回: 0 条                -> FINDINGS=0 + exit 0
```

**这恰恰是本文件"修法"一节自己点名的铁律 12**（同一语义 ≥2 套实现 ⇒ 只修第一处＝假闭环）
—— 写这段的人（本轮审计方）自己又犯了一次：只修了"文件读不到"，
没检查"**读到了但读错键**"。

### 补修

`_load` 的键顺序改为 `vulnerabilities` → `findings` → `results`，
与 `detect_regression.py` / `engine_audit.py` 对齐（它们本来就是 `vulnerabilities` 优先）。

修后实测：

```
_load() 返回: 117 条
脚本输出: REPORT=real_sample.json FINDINGS=117
```

### 补的守卫

`tests/test_output_persist_guards.py::test_rootcause_audit_reads_vulnerabilities_key`
—— 构造 `{"vulnerabilities": [2 条]}` 的报告，断言 `_load` 读出 2 条、
且 `main()` 输出 `FINDINGS=2`。
变异验证：从键列表里删掉 `vulnerabilities` ⇒ 守卫必须红（已实测 KILLED）。

### 教训（写进方法，不只写进档案）

**"读不到"有两种形态，只堵第一种是假闭环：**

| 形态 | 本轮是否修到 |
|---|---|
| 文件不存在 / 不可读 / JSON 损坏 | ✅ 第一次修复已覆盖（响亮 `LOAD_FAILED` + exit 2） |
| **读到了，但键不对 / 结构不匹配** | ❌ 第一次修复**漏掉**，靠外部交叉验证才发现 |

⇒ 守卫必须**同时**覆盖两种：一个测"读不到要响"，一个测"读得到的要真的读出来"。
