# 2026-10-05 引擎集合三套口径（96 / 87 / 86）污染引擎去留决策

- **原始位置**：`scripts/engine_audit.py:31,59,138`（AST 口径）、
  `src/vulnclaw/engines/__init__.py::ENGINE_REGISTRY`（权威口径）、
  `scripts/engine_registry_check.py:38-64,200`（带 `is_engine_class()` 过滤的 AST 口径），
  行号相对基线 `5ecef1d`
- **结论（半句"为什么"）**：同一个"引擎集合"有**三套**独立推导 —— AST 无过滤口径 **96**、
  注册表 `len(ENGINE_REGISTRY)` **87**、AST+`is_engine_class` 过滤 **86** ——
  而 `MEMORY.md` 铁律 13 明写"引擎数 `len(ENGINE_REGISTRY)` 现取"。
  报告却把 AST 口径当权威印成"盘点引擎总数：96"，其中 **8 项根本不是引擎**。

## 现象

```
scripts/engine_audit.py          -> ENGINES=96
len(ENGINE_REGISTRY)             -> 87     <- 铁律 13 认定的权威
scripts/test_coverage_audit.py   -> ENGINES=87
scripts/engine_registry_check.py -> ENGINES=86
```

逐项差异（实测，数学自洽：**87 − 6 + 15 = 96**）：

- **AST 多出 15 项**，其中非引擎实体 7 个：
  `BaseEngine`（基类）、`CaseInsensitiveDict`（数据结构）、
  `Playbook` / `PlaybookAction`（IR 数据类）、`WAFBypass`、`AntiScanDetector`、`_ProbeEngine`（私有辅助）；
  另有 `playbook_gen`（有 `name` 属性但未注册）。
- **6 个真引擎在 AST 口径里"消失"**（被以**类名**计数）：
  `api_version` ↔ `APIVersionEngine`、`deep_chimera`、`parsing_shadow`、
  `state_chain`、`symbolic_logic`、`websocket_security`。

## 根因

`iter_engine_classes()` 只做"扫 `engines/*.py` 取类的 `name` 属性"，**没有"这是不是引擎"的判据**；
`engine_registry_check.py` 有 `is_engine_class()`，`engine_audit.py` 没有 ⇒ 两套 AST 口径又分裂一次。

危害是**叠加的**（与 `2026-10-05-report-archive-consumers-blind.md` 不是同一个 bug）：

`load_recent_hits()` 的命中数按 finding 的 `engine/source/type` 字段（即**注册名**）统计，
而报告的行是按**类名**建的 ⇒ 那 6 个引擎**即使修好了归档读取也永远 join 不上命中数**，
永远显示"近扫描命中 0"。

## 反例 / 不这么做会怎样

- **只修归档、不修口径**：命中列会出现"部分能 join、部分恒 0"的**混合态**，
  比全 0 更难发现 —— 看起来像"这几个引擎真的没命中"。
- **在 `engine_audit` 里再写一套 `is_engine_class`**：那就变成第四套口径，
  继续违反铁律 12。
- **把非引擎实体留着不管**：报告会给 `BaseEngine` / `CaseInsensitiveDict` 逐条出
  "保留 / 需补样本"建议，直接污染去留决策。

## 修法

`scripts/engine_audit.py` 新增 `select_engines(ast_engines)`：
**集合与排序键一律用 `ENGINE_REGISTRY` 的注册名**，AST 只用于取行数/类名做展示。
返回 `(engines, dropped_ast, registry_only)` 三元组，并在报告头部印出：

```
引擎集合口径：`ENGINE_REGISTRY`（87 个） ｜ AST 口径多出且已剔除：15 个
            ｜ 仅有注册名、无 AST 信息：api_version, deep_chimera, parsing_shadow,
              state_chain, symbolic_logic, websocket_security
```

## 为什么这样修（而不是别的写法）

- **以注册表为唯一真源**：这是铁律 13 已经拍过的口径，不需要新发明。
- **不删 `iter_engine_classes()`**：它的行数/复杂度信息仍然有用，只是不再决定集合。
- **保留"仅有注册名"分支**：注册表里有、AST 扫不到的条目不能被静默丢掉，
  否则又是一次"两个口径各丢各的"。

## 守卫

两条**成对**的守卫（缺一即为"覆盖错觉"）：

- `test_engine_audit_engine_set_matches_registry` —— 锁 `select_engines()` 的**语义**；
- `test_engine_audit_engine_selection_wired_in_main` —— 锁 `main()` 的**接线**
  （AST 断言 `engines` 必须经 `select_engines()` 赋值）。

⚠️ **实测教训**：只写第一条时，把 `main` 里的调用点退回 AST 口径，**守卫仍然全绿
（SURVIVED）** —— 守住了实现，没守住接线。补第二条后才 5/5 KILLED。
另：接线断言必须处理**元组解包**目标（`engines, a, b = select_engines(...)`），
只匹配 `ast.Name` 会让守卫在干净代码上恒红（本次踩过并已修正）。
