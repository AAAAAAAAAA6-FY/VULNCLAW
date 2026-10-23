# 交接目录全面排查报告（只读）

> 触发：DSH 转交 17 份任务书 + 三条留底说明，并要求"全面排查问题"。
> 方法：只读取证 —— 盘目录、算指纹、**独立复现** DSH 的关键结论、做文件冲突交集分析。
> 时间：2026-10-11 08:46 · 仓库根 `C:\Users\39624\Desktop\pentest_platform`

---

## 一、盘出来的 4 个问题（按严重度）

### 🔴 1. `CODEBUDDY_WIRING_VISIBILITY.md` **已经落盘了**，DSH 说"还在跑"

| 项 | DSH 的盘点 | 我的实测 |
|---|---|---|
| 存在性 | ❌ "还差 1 份，subagent `b081fcf3` 仍在跑" | ✅ **已存在**：85,478 B / 07:19 落盘 |
| sha256 | — | `29ff435053c8e425…` |

⇒ **目录实际是 18 份 `CODEBUDDY_*.md`（含 `BACKLOG`），"17 份已齐 + 还差 1 份"这个说法已经过时。**
⇒ 批次 C 的 4 份（`GUARD_REPAIR` / `AI_ROUTING` / `WIRING_VISIBILITY` / `REPORT_ROBUST`）**全部到位**，可以开跑。

### 🔴 2. `CODEBUDDY_AI_ROUTING.md` 的**指纹对不上**（差 36 KB）

| 项 | DSH 报的 | 我的实测 |
|---|---|---|
| 大小 | 67,343 B | **103,697 B**（差 **36,354 B**） |
| 时间 | 10-11 07:02 | **10-11 07:05** |
| sha256 | — | `4de7843d71513d82…` |

时间线吻合 ⇒ **DSH 记的是 07:02 的中间态，07:05 又被追加了 36 KB**。
现盘版本 **1,413 行**，含完整附录 A–E（术语 / 权威指纹 / 出具方实测证据 / 诚实边界），是**完整定稿版**。

⚠️ **影响**：如果 DSH 按 67,343 B 那份验收，会与实际交付对不上 —— **请以 `4de7843d…` 这份为准**。

### 🔴 3. 批次 C 四份之间**文件严重重叠**（DSH 的"串行顺序"不足以解决）

两两交集（`src/` 与 `tests/` 级，已排除 `docs/reports/` 生成物）：

| 组合 | 重叠文件 |
|---|---|
| GUARD_REPAIR × AI_ROUTING | `ai/core.py`、`ai/v100/provider_balancer.py`、`scan_main.py`、`test_core_imports.py`、**`test_defect_i_payload_none_cap.py`**、**`test_tool_wiring_regressions.py`**、`test_sp23_tier_router.py`、`incidents/INDEX.md` |
| GUARD_REPAIR × WIRING_VISIBILITY | `config/settings.py`、`modules/recon.py`、`test_core_imports.py`、`test_tool_wiring_regressions.py` |
| GUARD_REPAIR × REPORT_ROBUST | `core/utils.py`、`scan_main.py`、`test_core_imports.py`、`test_tool_wiring_regressions.py` |
| AI_ROUTING × WIRING_VISIBILITY | `core/logger.py`、`engines/metamorphic_engines.py`、`test_batch1_disclosure_guards.py`、`test_core_imports.py`、`test_tool_wiring_regressions.py` |
| AI_ROUTING × REPORT_ROBUST | `scan_main.py`、`test_core_imports.py`、`test_tool_wiring_regressions.py` |
| WIRING_VISIBILITY × REPORT_ROBUST | `test_core_imports.py`、`test_tool_wiring_regressions.py` |

⚠️ **`test_tool_wiring_regressions.py` 被全部 4 份点名** —— 那份里有
`_SCRIPTS_SUBPROCESS_BASELINE = 36`（**零余量**）与 `_DEVTOOL_ALLOWLIST`。
四份各自都可能新增 `scripts/` 下的变异脚本 ⇒ **每一份做完都必须重新验证基线**，
否则第一份交完后第二份一跑就红，且红在"不是自己改的文件"上（极难定位）。

⇒ **建议**：批次 C 每份之间增加一步「跑一次 `test_tool_wiring_regressions.py`
+ `test_core_imports.py`」，作为进入下一份的**准入**。

### 🔴 4. 批次 C 与我**已落地但未提交**的批次 A/B 改动**直接冲突**

| 任务书 | 与我未提交改动的重叠 |
|---|---|
| `AI_ROUTING` | **`src/vulnclaw/engines/llm_security_engines.py`**、**`tests/test_p3_batch2.py`**、 `incidents/INDEX.md` |
| `WIRING_VISIBILITY` | **`src/vulnclaw/core/scan_profiles.py`**（我刚加了 `ad-assessment`）、 **`tests/test_profile_and_recon_budget.py`**（我刚改了比较集合） |
| `GUARD_REPAIR` | `incidents/INDEX.md`、`docs/reports/TEST_GAP.md` |

⇒ **这是最危险的一条**：批次 A/B 尚未提交，工作区里已有一批改动。
若此时开跑批次 C，`AI_ROUTING` 会动 `llm_security_engines.py`、
`WIRING_VISIBILITY` 会动 `scan_profiles.py` ⇒ **两份的验收"改动范围"判据全部失真**
（分不清哪几行是哪一单改的）。

#### ⇒ 我的建议（需你裁决）
**先把批次 A/B 提交**，再开批次 C。理由：
- 提交后每份的 `git diff` 能精确归因，符合本仓"改动范围收敛"的验收纪律；
- 批次 A/B 的验收（定向 + 变异 8/8 与 5/5、8/8）**已全部通过**，具备提交条件；
- 唯一顾虑是你说过"等 DSH 独立验收" ⇒ 若你要先看改动前后对比，**那就先别开批次 C**（两者只能选一）。

---

## 二、DSH 三条留底的**独立复验**（不采信转述）

### ✅ 留底 1：P2-6 准入门槛 —— **完全复现，逐项吻合**

我自建探针 `_runtime_cache/verify/_probe_p26_gate.py`，用**无根**（多条并列 `<Event>`）的
真实 `wevtutil /f:xml` 形态跑 `parse_windows_events_xml`：

```
无根（wevtutil 真实形态：多条并列 <Event>，没有根）
     事件数 |     解析条数
       1 |        1
       2 |        0
       3 |        0
      10 |        0

对照：自补 <Events> 根（现在仓库测试就是这么干的）
       1 |        1
       2 |        2
       3 |        3
      10 |       10
```

⇒ **1→1 / 2→0 / 3→0 / 10→0 与 DSH 报的完全一致。**

**我多跑了一组对照，把根因钉得更死**：自补根后 10→10 全部正常
⇒ **不是解析逻辑坏，是"输入形态假设"错**（`ET.fromstring` 要单根 vs 实际无根）。
两个叠加原因均已核实：
- `src/vulnclaw/modules/forensics/host_collector.py:199` 用 `ET.fromstring`
- `src/vulnclaw/core/tool_registry.py:765 _STDOUT_LIMIT = 5000`
- 测试假绿的原因也核实：`tests/test_forensics_collector.py:48` **自己写了 `<Events>` 根**

⇒ **DSH 的结论成立**：P2-6 可以先做分析层，但真要用必须先另开 P0 单修采集器。

⚠️ 一处**路径修正**：DSH 写的是 `host_collector.py:199`，真实路径是
**`src/vulnclaw/modules/forensics/host_collector.py`**（不是 `src/vulnclaw/forensics/`）。

### ✅ 留底 3：`REPORT_ROBUST` 的 §11 —— **存在且完整**

- `## §11 ⚠️ 执行前必读：R3 的"七个站点"清单**已知不完整（写作者自曝）**` 在 **第 1003 行**
- 内含 DSH 说的全部要素：
  - **16 个函数 / 116 处** `X.get(...)`（逐字命中）
  - `render_html` 崩在 `report_generator.py:947`
  - `generate_markdown_report` 崩在 `:1490`（经 `_is_pending_review`）
  - `_partition_findings` 正确架构
  - 一份带行号的**补充清单**（`_is_pending_review` 一处修好救 `:909`/`:952`/`:1490` 三个调用点）
- 自检器 `_runtime_cache/verify/_selfcheck_report_robust.py` **存在**（16,521 B）

⇒ 这条**不会漏读**（我已在开工前定位到它）。

### ⚠️ 留底 2：转交顺序 —— 有两点要修正

1. **`WIRING_VISIBILITY` 已到位**，批次 C 四份齐全（见问题 1）。
2. **`AI_ROUTING` 请改用 `4de7843d…`（103,697 B）那份**（见问题 2）。

---

## 三、顺带盘的其它事实

### 交接目录全量指纹（18 份）

| 文件 | 字节 | sha256 前 16 | 落盘时间 |
|---|---:|---|---|
| CODEBUDDY_AI_ROUTING.md | 103,697 | `4de7843d71513d82` | 10-11 07:05 |
| CODEBUDDY_BACKLOG.md | 12,688 | `bcdddc19ff035c65` | 10-11 06:43 |
| CODEBUDDY_GUARD_REPAIR.md | 90,130 | `718a309d91dcb07b` | 10-11 06:56 |
| CODEBUDDY_L3_LIVENESS.md | 64,454 | `a391dd283381d0fd` | 10-11 06:49 |
| CODEBUDDY_LLM_KB_GATE.md | 47,235 | `593a33d1331443f1` | 10-11 05:55 |
| CODEBUDDY_LLM_TOP10.md | 85,872 | `a26234cbee48bdbb` | 10-11 06:35 |
| CODEBUDDY_P0_GAP_CLOSURE.md | 83,985 | `45165f47eb2dbca3` | 10-10 01:57 |
| CODEBUDDY_P0_REPAIR.md | 56,644 | `9c5fd8239c84b6d7` | 10-10 13:41 |
| CODEBUDDY_P1_AD_PATH.md | 61,792 | `0a110e7a32c1643a` | 10-11 06:42 |
| CODEBUDDY_P1_MOBILE.md | 55,710 | `401161b9486f7dde` | 10-11 05:00 |
| CODEBUDDY_P2_FORENSICS.md | 126,484 | `e4965f44a6924558` | 10-11 07:02 |
| CODEBUDDY_P2_FUZZ.md | 141,205 | `442320bdbe4577e8` | 10-11 06:52 |
| CODEBUDDY_P2_OT.md | 135,158 | `a82621bf34312d09` | 10-11 06:57 |
| CODEBUDDY_P2_RE_DEEP.md | 77,733 | `adcfff53aec93414` | 10-11 06:55 |
| CODEBUDDY_R3_FIX.md | 19,735 | `17a37e301e5d4b0a` | 10-10 22:35 |
| CODEBUDDY_RE_DISASM.md | 52,157 | `71572f0e7e119c2a` | 10-10 00:18 |
| CODEBUDDY_REPORT_ROBUST.md | 58,728 | `e4ad494cca2a1e90` | 10-11 06:59 |
| CODEBUDDY_WIRING_VISIBILITY.md | 85,478 | `29ff435053c8e425` | 10-11 07:19 |

### ✅ 未被 DSH 分批表点名的 5 份 —— **已查明归属（我上一版判"无人认领"是错的）**

`P0_GAP_CLOSURE`（83,985）、`P0_REPAIR`（56,644）、`P1_MOBILE`（55,710）、
`R3_FIX`（19,735）、`RE_DISASM`（52,157）

**答案在 `CODEBUDDY_BACKLOG.md:193`（逐字）**：

> **历史任务书**（已完成，保留备查）：`CODEBUDDY_P1_MOBILE.md`、`CODEBUDDY_P0_REPAIR.md`、
> `CODEBUDDY_P0_GAP_CLOSURE.md`、`CODEBUDDY_RE_DISASM.md`、`CODEBUDDY_R3_FIX.md`

⚠️ **更正**：我上一版把这 5 份判为"无人认领、需裁决"，是**漏读了 BACKLOG 这一行**。
它们已有明确定位：**历史已完成，保留备查**，不需要裁决。

⇒ **重要连带结论**：`P1_MOBILE` 就在这一行里 ⇒ **批次 B 实际只有 B1（`P1_AD_PATH`）一单**，
而 B1 我已交付完成 ⇒ **批次 B 已完结**。

> **我这次犯的错值得记下来**：判定"某物无人认领"之前，没先确认权威索引里有没有写。
> 这和"声明≠接线"是**同族的反向错误** —— 那一族是"声明了没接线"，我这次是
> **"没找到声明 ⇒ 断言没有声明"**。二者都是**用"我看到的"代替"实际存在的"**。

---

---

## 三之二、对 DSH 收尾汇报里**两条新警告**的独立复验

### ✅ 警告「无效 KILLED」—— **机制完全证实，且能量化**

`scripts/_mut_verify_batch1.py` 的 M8/M10/M12 是无效 KILLED。我实测了机制：

| 检查 | 结果 |
|---|---|
| batch1 是否含语法自检（`ast.parse` / `SyntaxError`） | **命中 0 次** ⇒ 无 |
| 对照：我自己写的 `_mut_verify_swallow_signal.py` | 命中 2 次 ⇒ 有 |
| M12 变异体原文 `'ifnot env.is_file" in src,'` 的 `ast.parse` | **语法非法**：`unterminated string literal` |
| 语法坏文件让 pytest 的退出码 | **2** ⇒ 收集失败，与断言失败**同样非 0** |

⇒ **结论成立**：变异体语法非法 ⇒ pytest 收集失败（exit≠0）⇒ 被误记为"KILLED"。
这正是 `_TASKBOOK_STANDARD.md §4` 禁止的（KILLED 必须来自**断言失败**）。

⚠️ **连带影响（比 DSH 说的更广）**：凡是引用 M8/M10/M12 作为"守卫有牙"证据的结论都不可信 ⇒
**`_mut_verify_batch1.py` 的历史 9/9 KILLED 至少要扣掉这 3 条**。
⇒ 建议：批次 C 的 `GUARD_REPAIR` 之外，**另开一单**给 batch1 补语法自检并复跑。

### ✅ 警告「AI_ROUTING 的 R1 坑」—— **两条都核实成立**

1. **`logger.py:168` 控制台 handler 是 INFO**：
   ```python
   # 控制台处理器（INFO 级别）
   console_handler = logging.StreamHandler(sys.stderr)
   console_handler.setLevel(logging.INFO)
   ```
   ⇒ `logger.debug` 在生产**确实是 no-op** ⇒ 照原样落地，修复**测试能过、人看不见**。
   ⚠️ 这条与我今天修的批次 A/B 直接相关：我在 `ad_enum_engine.py` 用 `logger.warning`（可见），
   但**历史代码里大量 `logger.debug` 的"失败信号"都是不可见的**（本仓头号缺陷族"静默"）。

2. **`orchestrator_models.py:275/291` 是同一逻辑的第二份实现**：
   实测两处都是 `await self.balancer.get_client()` + `result = await client.ask(...)` 的同型结构
   ⇒ AI_ROUTING 只改 `orchestrator.py` 的话，**这条路径仍走旧逻辑**。
   ⇒ 建议转交时明确要求"顺手核第二份"或至少在报告里登记为未覆盖。

### 📌 由此得出的通用判据（建议进 `_TASKBOOK_STANDARD.md`）

> **任何"失败信号"如果走 `logger.debug`，等于没有信号** ——
> 因为本仓控制台 handler 级别是 INFO。
> 判"可观测"时，必须查 handler 级别，不能只看"有没有写 logger"。

---

## 四、我做的操作边界

- **全程只读**：未改任何 `src/` / `tests/` / `docs/` 下的受控文件。
- 新建的 3 个一次性探针全部放在 `_runtime_cache/verify/`（该目录不进版本库）：
  - `_probe_p26_gate.py`（复现 P2-6 门槛）
  - `_probe_batch_c_conflicts.py`（文件冲突交集分析）
  - `_index_ad.py`（上一轮批次 B 的 INDEX 登记，已完成）
- 本报告落 `docs/records/HANDOFF_AUDIT_20261011.md`（**新增文档**，会在工作区显示为未跟踪）。
- 新增探针 `_probe_invalid_killed.py`（复现无效 KILLED 机制），同样在 `_runtime_cache/verify/`。

## 五、待你裁决

1. **先提交批次 A/B，还是先开批次 C？**（问题 4，两者只能选一）
2. **`AI_ROUTING` 以 `4de7843d…`（103,697 B）为准** —— 请同步给 DSH 更正他的指纹记录。
3. ~~那 5 份无人认领的任务书什么状态？~~ ⇒ **已自行查明并更正**：BACKLOG:193 标为
   "历史任务书（已完成，保留备查）"，**不需要裁决**（见"三、最后一节"）。
4. **批次 C 每份之间是否加"跑 `test_tool_wiring_regressions.py` + `test_core_imports.py`"作为准入**（问题 3）？
