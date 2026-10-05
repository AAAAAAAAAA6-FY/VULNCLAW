# 2026-10-05 报告归档后消费方"只读活目录" ⇒ 命中统计恒零、KEEP 恒 0

- **原始位置**：`src/vulnclaw/core/utils.py:1780`（归档执行）、`src/vulnclaw/core/utils.py:1526`（归档策略表）、
  `scripts/engine_audit.py:109`（消费方，行号相对基线 `5ecef1d`）
- **结论（半句"为什么"）**：归档轮转把冷 `report_*` **全量**收进 `reports/reports_archive.zip`
  （活文件保护窗口默认 1h），而消费方**只 glob 活目录、无一实现 zip 回退** ⇒ 归档后
  `engine_audit` 的"近扫描命中"列全为 0、"保留"分类**恒为 0**；而归档策略自己承诺
  "**不丢任何过程内容**、需要时解开即用"。**数据在，只是没人去读。**

## 现象

跑 `scripts/engine_audit.py` 得到：

```
ENGINES=96 CANDIDATE=73 NOSAMPLE=23 KEEP=0
命中统计参考报告：(无报告)
```

但同一时刻：

```
live_report_json     = 0
archived_report_json = 13      # reports_archive.zip 内，最新 2026-10-04 12:34
```

## 根因

归档**在每次扫描启动时**执行（`core/utils.py:1507` docstring），判据是
`_is_live(p) = (now - mtime) < live_grace_s`（默认 3600s）—— **超过 1 小时的历史报告一律算冷文件**。
报告分支把 `_cold()` 收到的**全部**文件塞进 `stale` 并 `_zip_into(reports_archive.zip)`，
**不留活文件**。而消费方只 glob 活目录。

**五个消费方，`zipfile` / `reports_archive` 命中数全部为 0**（实测）：

| 消费方 | 后果 |
|---|---|
| `scripts/engine_audit.py:112` | 命中统计失效 ⇒ `KEEP` 恒 0 |
| `scripts/run_code_audit.py:50` | 取不到最新报告 |
| `scripts/detect_regression.py:101` | **响亮失败**（`raise FileNotFoundError`）—— 唯一安全的那个 |
| `dashboard/server.py:625` | 面板"最近报告"为空 |
| `core/mcp_server.py:1605` | MCP 报告列表为空 |

## 反例 / 不这么做会怎样

- **不管它**：`engine_audit` 是引擎去留决策的输入，而 `MEMORY.md` 铁律 13 明写
  "去留凭 fixture + 检出率基线"——这条基线在此机制下**取不到**，报告会以"全零命中"
  的形态给出"保留：0"，读者极易理解成"没有一个引擎有效"。
- **改成"归档后干脆报错退出"**：过度反应。归档是**有意的容量管理**
  （见 `2026-09-22-archive-roll-capacity.md`），正常路径，不该让盘点失败。
- **只改 `engine_audit` 一处**：违反铁律 12（同一语义 ≥2 套实现 ⇒ 只修第一处＝假闭环）——
  其余四个消费方会继续静默降级。

## 修法

`scripts/engine_audit.py::load_recent_hits` 改为**活目录 + 归档一起取最新**：

1. 活目录：按 `os.path.getmtime` 排序（原逻辑不变）；
2. 归档：读 `reports_archive.zip` 内的 `report_*.json` 条目，用**文件名里的
   `YYYYMMDD_HHMMSS` 时间戳**排序（zip 条目 mtime 不可信）；
3. 两路合并后取最近 n 份；归档来源在报告头标注 `(archived)`。

另附带一处**归档侧发现的重复**：`_zip_into` 对**重复归档**的同一文件会加 `<epoch>_`
前缀再写一份（实测同一份报告在 zip 里以 `report_...` / `1791088476_report_...`
两种名字共出现 3 次）⇒ 不去重会让 `--reports 3` 实际只分析 1 份不同报告。
故按"去掉 `^\d+_` 前缀"的规范名去重（保留最新那一份）。

## 为什么这样修（而不是别的写法）

- **不删归档、不改 `live_grace_s`**：归档是刻意的容量策略，缺陷在消费端不在生产端。
- **不落盘解压**：`z.read()` 直接读进内存即可，避免又产生一份会被归档的冷文件。
- **去重放在排序之后**：必须先按时间倒序，才能保证"保留最新那一份"。

## 守卫

`tests/test_output_persist_guards.py::test_engine_audit_reads_archived_reports`
（tmp 目录里只放一个 zip，断言命中数 > 0、重复变体不被重复计数、标签带 `(archived)`）。
变异验证：去掉归档读取分支 ⇒ 守卫必须红（已实测 KILLED）。

---

## 追加（同日，A 方案落地）：**全部 5 个消费方**都已接归档，并抽出共用 helper

**触发**：2026-10-05 外部交叉验证的第二条发现——本档案自己在上一节写了
"5 个消费方此**前无一**实现 zip 回退"，却**只修了 `engine_audit` 一个**，
仍属铁律 12 的"只修第一处＝假闭环"。
它同时指出另外两处我没覆盖的：**滚动归档** `reports_archive.<n>.zip`
（`_roll_if_oversize` 会产生，见 `utils.py:1693`）与归档读取的 **`except: pass`**
（修复自身引入的静默失败）。

### 新增共用 helper（`core/utils.py`，唯一实现）

| 函数 | 职责 |
|---|---|
| `iter_report_archives(reports_dir)` | 列出**全部**归档 zip（含 `reports_archive.<n>.zip`） |
| `list_archived_report_names(reports_dir)` | 列出归档内的报告条目名；**归档损坏会告警**，不静默 |
| `read_archived_report_text(reports_dir, name)` | 按**裸条目名**读原文；**拒绝任何路径片段**（防退化成任意成员读取） |

三个消费方一律走这三个函数 —— 避免再造第 N 套 glob 口径。

### 五个消费方的最终状态

| 消费方 | 处理 |
|---|---|
| `scripts/engine_audit.py` | ✅ 上一轮已接；本轮补**滚动归档** + 归档损坏可见告警 |
| `src/vulnclaw/core/mcp_server.py`（`report.get`） | ✅ 接归档；**保持原有 fail-closed 语义**（只有归档里确实存在该 scan_id 才返回，绝不跨扫描兜底），返回体加 `"archived": true` |
| `src/vulnclaw/dashboard/server.py`（`_get_scans` / `_load_report`） | ✅ 列表补归档条目（标 `archived: true`，scan_id = 条目名去 `.json`）；加载器按 scan_id 子串到归档里找 |
| `scripts/run_code_audit.py` | ✅ 活目录为空时显式报出"归档里有 N 份"，与"扫描真没产出"可区分 |
| `scripts/failure_rootcause_audit.py` | ✅ `_latest_report` 已收窄为 `report_*.json`；活目录为空时响亮印 `NO_REPORT_FILE`（**不假装有报告**，语义正确） |

### 验证

- `py_compile` × 4 文件 ✅ ｜ `ruff check` ✅
- helper 实测打真实归档：`archives=['reports_archive.zip']` / **13 份** / 首条读出 1,163,524 字节 / `../<条目名>` 返回 `None`（路径防护生效）
- **受影响的现有测试 144 个全绿**（`test_mcp_server` / `test_output_persist_guards` /
  `test_report_format_consistency` / `test_report_severity_consistency` / `test_txt_report_integrity`）
- 新守卫 `test_report_archive_helpers_find_rolled_and_reject_paths`

### 教训

**"档案写明了缺陷面"不等于"缺陷已修"**。本档案第一节就写清了 5 个消费方，
但修复只覆盖 1 个 —— 分工应是：**审计方给完整清单，修复方逐个核销清单**，
而不是"挑一个最明显的改掉"。清单式缺陷必须**逐项打勾**。
