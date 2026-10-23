# 文档整理报告（2026-10-11）

> 目标：把 `docs/` 下 186 份 md 精练到可用的程度 —— **该合并的合并、确认过期的删/归档、
> 更重要的是把"写完就没人找得到"的档案登记进索引**。
>
> 全程遵守项目纪律：删除前先核实引用关系；改动测试文件必须与删除动作**同时**做
> （守卫是双向断言）。

## 一、结果总览

| 项 | 整理前 | 整理后 | 变化 |
|---|---|---|---|
| `docs/` 下 md 总数 | 186 | 184 | −2（删 6 / 新增 4） |
| **孤立文档**（全仓零引用） | 54 | **31** | **−43%** |
| 孤立文档字节 | 456,201 B | 239,123 B | **−217 KB** |
| 事故档案索引覆盖率 | 92 / 111 | **111 / 111** | **+19** |

守卫：**116 tests / 0 failures / 0 errors**（`test_generated_reports_guard` +
`test_regression_evidence_guard` + `test_core_imports`）。

## 二、⭐ 最高价值的一步：19 份事故档案补登记

这才是"整理"的真正目的 —— **不是删文件，是让文件可被找到**。

**整理前**：`docs/records/incidents/` 下有 **111 份**事故档案，
而 `INDEX.md` 只登记了 **92 份** ⇒ **19 份躺在磁盘上没人找得到**，
包括这些核心证据：

- `2026-10-08-nondeterminism-confirmed.md` —— 测试套件非确定性
  （同代码 88→1、72F→0F）
- `2026-10-07-regression-evidence-recycled.md` —— junitxml 被归档收走，
  事后不可复核
- `2026-09-22-archive-roll-capacity.md` —— 归档跨轮膨胀，用户清过 **70 GB**
- `2026-10-07-multi-vendor-redundancy-is-fake.md` —— 多厂商冗余是「假冗余」
- `2026-09-19-n2-5xx-retry-sqli-miss.md` —— 5xx 被当瞬时故障重试 ⇒ SQLi 漏报

⇒ 这些恰好是本项目头号缺陷族（**静默失效 / 假绿**）的实测证据。
没进索引 = 后人无法在动手前查到 ⇒ 同类缺陷会重复发生。

**整理后**：111 / 111 全部登记。登记行的「原始位置」与「一句话结论」
由 `_runtime_cache/verify/_gen_index_rows.py` **从档案正文抽取**（不手抄），
其中 8 条被自动抽成正文碎片的结论列，由人工按档案原意改写（**不改事实**）。

## 三、合并（新建 4 份）

| 新文件 | 合并了什么 | 大小 | 为什么合并 |
|---|---|---|---|
| `docs/records/REGRESSION_CREDENTIALS_INDEX.md` | **15 份**回归凭证 | 10,221 B | 原件一字不动，但索引给出时间线总表 + 逐份 sha256（可事后复核）。放在 `records/` 而非 `reports/` ⇒ 不触发报告守卫的分类检查 |
| `docs/records/FIXTURE_HEALTH_HISTORY.md` | `FIXTURE_HEALTH_[123].md` | 6,653 B | `FIXTURE_HEALTH.md` 是**生成物**、每次跑都被重写 ⇒ 只能反映"最后一次"。三份快照 + 当前值构成演进曲线：**cases 144→145→168→583，BAD 7→16→19→0/1** |
| `docs/design/DESIGN_BACKLOG.md` | 两份极小草案（452 B / 614 B） | — | 都是未实施草案，且 `design_mcp_server.md` 引用的 `core/registry.py` **已改名**为 `core/tool_registry.py`。合并时标注了「实施前必须核实」 |
| `docs/records/archive/README.md` | 归档区政策 | — | 说明什么进归档、为什么不删、怎么恢复 |

## 四、删除（6 份，内容已并入合并文档）

| 文件 | 大小 | 依据 |
|---|---|---|
| `docs/reports/FIXTURE_HEALTH_1.md` | 867 B | 已并入 `FIXTURE_HEALTH_HISTORY.md` |
| `docs/reports/FIXTURE_HEALTH_2.md` | 1,705 B | 同上 |
| `docs/reports/FIXTURE_HEALTH_3.md` | 1,992 B | 同上 |
| `docs/reports/FIXTURE_HEALTH_TPL.md` | 248 B | **探针产物**（cases=7 的玩具样本，零诊断价值） |
| `docs/design/design_chain_of_thought.md` | 452 B | 已并入 `DESIGN_BACKLOG.md` |
| `docs/design/design_mcp_server.md` | 614 B | 同上 |

### ⚠️ 删除必须与守卫改动同时做

`tests/test_generated_reports_guard.py` 的 `_HANDWRITTEN` 里原有上述 4 个
`FIXTURE_HEALTH_*.md` 条目。该守卫是**双向断言**：

```
missing      = 已入库的 − 已分类的   必须为空
stale_entries = 已分类的 − 已入库的   必须为空
```

⇒ **只删文件不改守卫**会因 stale_entries 而红；**只改守卫不删文件**会因 missing 而红。
本轮已同步移除，并在原处留下说明注释（防止后人重新登记）。

## 五、归档（5 份，约 187 KB）

移到 `docs/records/archive/`，**内容一字未改**，可 `git mv` 复原。

| 文件 | 大小 | 生成日期 | 归档依据 |
|---|---|---|---|
| `TASKLIST_BEYOND_STRIX.md` | 139,412 B | 2026-08-31 | 146 项规划，已被 `CODEBUDDY_BACKLOG.md` 的批次体系取代 |
| `OPTIMIZATION_ROADMAP.md` | 11,695 B | 2026-08-30 | 18+ 任务进度表，已过期 |
| `TASKLIST_2046_ROADMAP.md` | 9,910 B | 2026-09-14 | 同上 |
| `GAP_CLOSURE_PLAN.md` | 12,660 B | 2026-10-10 | 对应任务书 `CODEBUDDY_P0_GAP_CLOSURE.md` 已被标为「历史任务书（已完成）」 |
| `2026-10-04-audit-handoff.md` | 13,306 B | 2026-10-04 | 一次性交接，结论已被后续批次吸收 |

**归档判据（写入 `archive/README.md`）**：① 已被取代 ② 全仓零引用 ③ 有历史价值 ——
**三条同时**。只满足 ①② 而无 ③ 的 ⇒ 直接删除，不进归档区（避免归档区变成新垃圾场）。

## 六、⚠️ 未整理的部分（如实说明）

| 项 | 状态 | 为什么不动 |
|---|---|---|
| **15 份回归凭证** | 全部保留 | 总共仅 41 KB，且失败态那几份是**非确定性**的对照证据（`72F+10E` → 紧接着 `0F`）。已建索引，不再需要翻找 |
| `.codebuddy/memory/` 27 份 / **1.4 MB** | 未动 | 这是 AI 工作记忆层。规则要求「30 天前的日志蒸馏进 `MEMORY.md` 后删除」，最早的 `2026-09-18.md` 距今 **23 天**，**未到线**。提前删会丢失未沉淀的结论 |
| `docs/records/2026-10-05/06` 那批诊断报告 | 未动 | 快照式分析，虽已被后续覆盖，但每份都有独立诊断价值，且删除收益远小于风险。**列为下一步候选** |
| `docs/LAB_INTEGRATION.md`、`docs/design/roadmap_v102.md` | 未动 | 孤立但内容有效，待确认是否仍有参考价值 |

## 七、🔴 顺带发现：一个文件占 2.7 GB（**待裁决**）

整理过程中盘点出**比所有 md 加起来还大 2 倍**的占用：

```
_runtime_cache/verify/_pre_rewrite_backup.bundle   2,791,858,446 B (2.6 GiB)
```

- 创建时间：**2026-10-11 01:54**
- 内容：**96 个 ref**，全部形如 `refs/agents/<uuid>/checkpoints/turn/<N>`
  ⇒ 这是 **AI agent 工具的 checkpoint 快照**，不是项目分支
- `git ls-files` 未入库；`.gitignore:2` 已忽略 `_runtime_cache/`
- 不含当前 HEAD（`50c0d57a`）的 ref head

**⇒ 我没有删。** 理由：2.7 GB 删除不可恢复，且它可能是某个 agent 工具的回滚凭据。
**判断上大概率可删**（`_runtime_cache` 按设计就是可丢弃区、它是 agent 快照而非项目资产、
当前 HEAD 不在其中），但这是你的机器，请你自己确认后处理。

## 八、复现用的探针（都在 `_runtime_cache/verify/`，已 gitignore）

| 脚本 | 用途 |
|---|---|
| `_probe_docs_inventory.py` | 文档引用关系盘点（孤立/被引用/疑似重复） |
| `_probe_cred_table.py` | 15 份凭证的关键数字全表 |
| `_probe_index_coverage.py` | 事故档案 INDEX 覆盖率（本次发现 19 份漏登记） |
| `_gen_cred_index.py` | 生成凭证索引（数据从原件抽取） |
| `_gen_fixhealth_history.py` | 生成 fixture 健康度历史（数据从原件抽取） |
| `_gen_index_rows.py` | 生成 INDEX 登记行（**只输出不落盘**，供人工审核） |
| `_apply_index_rows.py` | 落盘登记行（幂等，已登记的跳过） |

## 九、⚠️ 一个既存噪声（本轮**没有**改）

整理前基线跑出 **2 个失败**，均来自 `tests/test_layout_guard.py`：

```
test_no_pycache_in_root_or_scripts
test_no_runtime_cache_or_pycache_in_src
```

原因：`src/` 与 `scripts/` 下存在 `__pycache__`。核实：`.gitignore:7-8` 已忽略
`**/__pycache__/`、`git ls-files` 命中 **0** ⇒ 纯本地运行产物，**不是跟踪文件**。

⇒ 这是「跑一次测试就会重新出现」的环境噪声，**本轮未擅自改守卫**。
要彻底消除需另开一条（要么守卫排除 gitignore 项，要么测试后统一清理）。
