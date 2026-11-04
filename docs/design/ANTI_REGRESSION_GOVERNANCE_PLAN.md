# 抗回归治理计划（"修一个坏一个"）

> **状态：待实施（2026-11-02 立项）**
> **来源**：两轮独立模型咨询 + 本仓真实事故复盘。
> **本文档只描述"怎么防"，不描述"防住了没有"** —— 每条任务都带机械验收标准，
> 未通过验收的一律记「未闭环」，不得写成「已治理」。
>
> 新建理由：`docs/design/` 下已有 `GENERALIZATION_ANTI_OVERFIT.md`（泛化防过拟合）
> 与 `RESPONSE_PROVENANCE_CONTRACT.md`（响应来源契约），但**没有任何文档负责
> "判据语义与声明不符"这一类缺陷的治理** —— 而这类缺陷是本仓历史上误报的最高来源。

---

## 一、问题定义

本仓反复出现的不是"代码写错了"，而是**规则的实现判的是一种观察，而 finding 的 `type`
声称的是另一种结论**。两者是必要不充分关系，所以代码"看起来没错"、测试也全绿。

### 1.1 标本（已修，作为本计划的验收靶）

`src/vulnclaw/engines/input_business_engines.py`（原 L704 区段）：

```python
responses = await asyncio.gather(*[post(target) for _ in range(10)])
success = sum(1 for r in responses if r.status == 200)
if success >= 2:
    findings.append({"type": "业务逻辑-竞态条件(库存超卖)", "severity": "Critical"})
```

它判的是"该端点允许并发调用"，`type` 声称的是"存在库存超卖"。任何正常 REST 端点
10 并发拿到 2 个 200 都完全成立。严重度标了 **Critical**。

### 1.2 同类未修清单（7 处 `needle in haystack` 型弱判据）

`auxiliary_engines.py:509`、`deep_chimera.py:282`、`framework_zero_day_engines.py:310`、
`input_business_engines.py:450`、`llm_security_engines.py:338`、
`web_advanced_engines.py:427`、`web_xss_engines.py:434`

共同缺陷：`needle` 出现在**转义形式**（`&lt;script&gt;`）、**日志回显**、
**模板占位符**、**JSON 转义串**里时同样命中。

### 1.3 实测规模（2026-11-02 AST 统计，`_runtime_cache/tmp/emit_stats.json`）

| 指标 | 数值 |
|---|---:|
| `findings.append` / `results.append` 调用点 | **112**（另 29 处 `type` 是动态表达式） |
| 涉及引擎文件 | **46** |
| 不同的 `type` 字面量 | **80** |
| severity 分布 | Medium 33 / High 31 / Low 14 / **Critical 11** / Info 6 / 小写变体 2 |
| 发射点最多的文件 | `http_engines.py` 20、`input_content_engines.py` 20、`input_business_engines.py` 19、`auth_token_engines.py` 18、`net_tls_dns_engines.py` 16 |

> ⚠️ **小写 `severity` 变体（`low` / `medium`）是既存缺陷**：`_severity_rank` 类函数若按
> 大写字面量比较，这 2 条会被当成未知严重度。归入 T2 一并治理。

---

## 二、现有六道机制及其已知盲区

| 代号 | 机制 | 实际防住的 | **明确的盲区** |
|---|---|---|---|
| **A** | 共享事实层 `classify_origin()` + 响应模板聚类 | 同一份响应被多个引擎各自解读 | 只接入 **2/96** 引擎；无强制点，第 3~96 个永远不会主动接 |
| **B** | 单一事实源（`is_shared_cacheable()` + AST 禁复辟） | **同一判据重复推导**导致口径分裂 | 完全不覆盖"推导本身错" |
| **C** | 行为差异样本（只有新实现判对、旧实现必判错） | 接线断开（如 `ImportError` 被 `except Exception` 吞） | 只证明"判得不同"，**不证明新路径真的被执行** |
| **D** | 负向对照（破坏被保护对象 → 守卫必须变红） | 守卫空过 | 一次只验**一种**破坏方式 |
| **E** | 零基线锚定（583 案 `TP/FN/FP/TN` 逐项不变） | 重构悄悄改变结论 | **方向盲**：保护错误与保护修复力度相同 |
| **F** | 契约先行（冻结字段/封闭枚举/语义） | 并行实现的接口漂移 | 契约停在**字段形状**，不覆盖判定语义 |
| **F′** | **已存在的"证据规则沉淀层"** `core/evidence_rules.py`（502 行 / 8 条规则 / 41 项测试 / 已接线 `phases_verify._technical_signal_present`） | 让"什么算硬证据"从代码常量变成可存储、可复算、可审计的数据 | **⚠️ 它沉淀的是正则，不是证据**：`EvidenceRule` 14 个字段里**没有任何证据种类字段**，判定核心是单条 `pattern` 正则对 `evidence` 文本匹配。种子规则 `xss.echo_payload.v1` 的 pattern 就是 `(<script|onerror\s*=|onload\s*=|javascript:)` —— **"响应里出现 `<script` 即算 XSS 证据"**，与 §1.2 那 7 处弱判据是**同一形态**，只是被"可审计"包装了一层。**它是本计划要治理的缺陷的制度化，不是治理手段。** |

### 2.1 E 的反向棘轮（本次咨询暴露的最重要一条）

E 的判据是"逐项不变即通过"。于是：

- 修一个 **FN**（漏报）⇒ 基准变化 ⇒ **红**
- 修一个 **FP**（误报）⇒ 基准变化 ⇒ **红**

**它对我们最想做的两件事施加同等阻力。** 保守做法就会变成"别改判据，改了要重存基准"，
最终形成「**基准驱动开发**」而非「**语义驱动开发**」。

> 本轮的真实遭遇（未被记录）：11-01 修 `HostHeaderEngine` 的 CDN 错误页误报时，
> 基准必然变化。当时的处置是**直接重存 `benchmark_baseline.json`** ——
> 没有变更记录、没有理由、没有第二人确认。E 表面通过，实际是"重新定义了正确"。
> **这正是 T5「基准变更账本」要解决的问题。**

### 2.2 F′ 的实测状态（本节结论来自 2026-11-02 现场核查，非推断）

核查方法与结果：

| 核查项 | 实测结果 | 结论 |
|---|---|---|
| `EvidenceRule` 有无证据种类字段 | 字段仅 `rule_id/vuln_type_key/name/pattern/scope_fields/negate/status/source/source_scope/origin/severity_hint/created_at/verified_at/notes`，**`required_kinds` 类字段不存在** | **不是证据契约，是正则关键词库** |
| 是否接线 | `phases_verify.py:332` `_rl = _rule_library_signal(vuln)` → `if _rl is not None: return _rl`；`_technical_signal_present` 被 L72、L2482、L2653 调用，**在验证主路径上** | **确实接线了**（此前一轮 grep 口径过窄误判为"零调用"，已修正） |
| 沉淀层是否真的沉淀过 | 种子 6 条 / 盘上 8 条 ⇒ **确实新增 2 条**（`cmdi.echo_uid.v1`、`cmdi.no_sample.v1`） | 沉淀通路**工作过** |
| 自证闸门是否工作过 | 种子内 `origin="ai_proposed"` 的规则**一条都没有**（升级后的两条已在下游文件里，种子本身不含 ai_proposed） | **无法证明闸门行使过**，样本太小 |
| 规则库是否入库 | `_runtime_cache/rules/evidence_rules.json` 命中 `.gitignore:2 _runtime_cache/` | **规则库不入库 ⇒ 换机器即丢失**，沉淀无法跨环境累积 |

**为什么这条必须记在计划里**：`xss.echo_payload.v1` 的 `source_scope="external"` 且
`status="verified"`，pattern 是 `(<script|onerror\s*=|onload\s*=|javascript:)`。
它会把「响应体里出现 `<script`」判定为**存在 XSS 技术信号**，进而让
`_plan_for_severity` 把 `Low`/`Info` 提升为 `do_http_verify=True / do_exploit=True`。
这与 §1.2 的 7 处弱判据**是同一形态**，区别只在于它被写进了"可审计的规则库"。
**可审计不等于正确**：一条错判据进了规则库并标 `verified`，会比写死在代码里更难被推翻
（因为它看起来有 status、有 source、有 verified_at）。

→ **T2 的正确做法不是新造契约层，而是把 `evidence_rules` 的判定核心从
`pattern: 正则` 升级为 `required_kinds + evidence_predicate`**，并保留它已有的
`status/source/source_scope/origin` 治理字段（那些是对的）。T2 的验收标准据此修改。


---

## 三、新增机制（G / H / I / J / K）

### G. 发射瓶颈点 `core/emitter.py`（**最高 ROI，优先做**）

> 来源：咨询二 §5。A–F 都在「验证变更」，**没有任何一个"让非法状态不可表示"的结构机制**。
> findings 现在是 112 个点各自 `append`，契约、来源策略、severity 治理**无处安放**。

```python
# src/vulnclaw/core/emitter.py —— 全仓唯一 finding 出口
def emit(engine: str, draft: FindingDraft, ev: EvidenceBundle) -> EmitResult:
    c = CONTRACTS.get(draft.type)
    if c is None:
        return EmitResult.REJECT("unregistered_type")          # 新 type 必须先登记契约
    if missing := [k for k in c.required if k not in ev.kinds]:
        return c.on_missing(missing)                            # REJECT / CAP / REVIEW
    for rule in c.forbidden_if:
        if rule.matches(ev):
            return EmitResult.REJECT(rule.name)
    if SEVERITY_RANK[draft.severity] >= SEVERITY_RANK["High"] and ev.origin != "application":
        return EmitResult.DOWNGRADE(reason="origin_not_application")
    return EmitResult.OK(draft)
```

配套 **AST 守卫**：`src/vulnclaw/engines/**` 下不得出现 `findings.append` / `results.append`
（白名单只有 `core/emitter.py` 自身）。守卫必须 AST 化 —— 本项目已有两次 `re.search` 扫文本
被注释行骗过的前科（`docs/records/incidents/*guards-text-matching*`）。

**这一个点同时给 T2 的契约装上牙齿、强制激活 A（证据包必经 core 组装）、
把 severity 从"引擎自由变量"变成"治理输出"。**

### H. Finding 证据契约（T2 的数据结构）

> 2026-11-02 修正：以下是**改造后**的数据结构，落地位置是已存在的
> `src/vulnclaw/core/evidence_rules.py`（已有 `status/source/source_scope/origin/verify_rule`
> 治理字段，保持不变），**不是**新 YAML 目录。原稿的 `docs/contracts/findings/*.yaml`
> 方案已作废 —— 见 §8。

```python
# src/vulnclaw/core/evidence_rules.py —— 在现有 dataclass 上增两个字段
@dataclass
class EvidenceRule:
    rule_id: str
    vuln_type_key: str                 # 已有：归一的漏洞类型键
    name: str                          # 已有
    status: str = STATUS_PROPOSED      # 已有：proposed → verified → retired
    source: str = ""                   # 已有：样本来源（哪次实测）
    source_scope: str = SCOPE_LOCAL_LAB # 已有：local_lab / external
    origin: str = "human"              # 已有：human / ai_proposed
    # ---- 新增：判定核心 ----
    required_kinds: Tuple[str, ...] = ()   # 必须齐备的证据种类，如
                                          # ("origin_is_application", "evidence_is_unescaped")
    evidence_predicate: str = ""       # 可复算纯函数名（受限白名单），如
                                          # "unescaped_reflection"
    # ---- 降级：原判定核心，改为可选辅助 ----
    pattern: str = ""                  # 正则；**单独命中不再构成技术信号**
```

`claim` / `excluded_cases` / `severity_basis` 不新增字段，写进已有的 `notes`（人读）
—— 它们不进判定，没必要做成结构化字段增加维护面。

**关键纪律（来自咨询一 §1）**：契约必须由**实现者之外的人**审查。
实现者把当前分支条件直接翻译成契约，通常只是把同一个错误复制了一遍。

### I. 判定原子覆盖（比"代码覆盖率"更接近真相的度量）

现有 583 案全绿说明的是"**代码路径被走过**"，不是"**判据前提被双向行使**"。

```python
atoms = extract_boolean_atoms(engine_ast)   # ['r.status == 200', 'success >= 2', ...]
for fx in corpus:
    for atom, val in traced_run(engine, fx):
        cov[engine][atom][val] += 1

blind = [a for a in atoms if len(cov[engine][a]) < 2]
# 恒 True        → 语料没有该条件的反例（该判据在基准中零区分力）
# 恒 False/未执行 → 该分支从未被行使，"全绿"对它毫无意义
```

**竞态引擎在旧基准下会直接显示"判据原子从未执行"** —— 这张表把"583 全绿"翻译成可审计的
覆盖事实。

升级版（咨询一 §2）：谓词向量取 `T/F/U/NA` 四值（**`U`=未知、`NA`=不适用，且短路未执行
不得记成 `F`**），6 个条件最多 64 组合可完整枚举；规模变大时退化为 MC/DC + t-wise。

### J. 判据变异测试（度量"基准的判别力"）

对判据做**定向变异**，跑基准，看能否杀死：

| 变异算子 | 目标缺陷 |
|---|---|
| `>=` → `>` | 阈值 off-by-one |
| 字面包含 → 转义后包含 | `payload in text` 型弱判据（§1.2 那 7 处） |
| 删除 origin 分类 | A 层未生效 |
| 去掉基线比较 | 回放/回显误判 |
| 存在 → 全部 | 量词错误 |

**必须防的四个坑**（咨询一 §2.3）：
1. **等价变异**（改了代码但语义没变）⇒ 单独统计，不计入 kill rate
2. **无关原因杀死**（测试红了但不是因为目标断言）⇒ 杀死必须命中目标断言，不能只看进程退出码
3. **变异过于浅显** ⇒ 高 mutation score 可能只说明抓得住低级错误
4. **单一总分掩盖分布** ⇒ 按**规则族 / 变异类型 / severity** 分组报告

### K. 变形测试（metamorphic / property-based）

> 来源：咨询一 §5（第七种机制），咨询二 §5 亦有。

围绕规则声明定义"变了什么内容，判定应保持还是翻转"：

- **语义保持变换**（转义、日志回显、模板占位符、JSON 包装）⇒ **不得**产生新 finding
- **语义改变变换**（真正注入共享状态写入）⇒ finding **必须**按契约翻转
- 并发类：生成"接受并发请求但无不安全共享写入"的对照

这一层防的正是 A–F 全漏的那一类：**测试集没想到某个误报形态**。没有重复代码（B 无对象）、
没有重构（C 无对象）、没有既有守卫（D 无对象）、基准没有该类反例（E 通过）、
契约漏写该情形（F 无对象）—— 变形测试通过**系统性地产生契约附近的等价输入**来找这个空白。

---

## 四、任务清单

工期按**校准系数 1.5×** 估算（本仓实测：CachePoison 接入预估 30min 实际 45min；
benchmark 守卫预估 30min 实际 60min）。

### T1 · 发射瓶颈点 `core/emitter.py` + AST 守卫

| 项 | 内容 |
|---|---|
| 产出 | `src/vulnclaw/core/emitter.py`；`tests/test_emitter_guard.py` |
| 改动面 | 新增 1 文件；**112 个 append 点逐步迁移**（先迁移 Critical/High 的 42 个） |
| 机械验收 | ①AST 扫描 `engines/**` 无 `findings.append`（白名单 emitter 自身）②负向对照：在 engines 下加一处 `findings.append` ⇒ 守卫必红 ③`unregistered_type` 对现有 80 个 type 全量扫描，输出待登记清单 ④迁移后 583 案 `TP/FN` 逐项不变 |
| 工期 | **4–6 h**（含 42 点迁移） |
| 依赖 | 无。**最先做** |

### T2 · Finding 证据契约（先覆盖 Critical/High）

> **2026-11-02 现场核查修正**：不新建 `core/finding_contract.py`。
> 直接改造已存在的 `core/evidence_rules.py` —— 它已有 502 行、41 项测试、
> 已在 `phases_verify` 主路径上、且已有 `status/source/source_scope/origin/verify_rule()`
> 一套治理字段（这些是对的，要保留）。**缺的只有判定核心**：把 `pattern` 单正则
> 换成 `required_kinds + evidence_predicate`。

| 项 | 内容 |
|---|---|
| 产出 | 改造 `src/vulnclaw/core/evidence_rules.py`：`EvidenceRule` 增 `required_kinds: Tuple[str,...]`、`evidence_predicate: str`（可复算的纯函数名或受限表达式）；`pattern` 降级为**可选**的辅助字段；种子 6 条规则全部改写（`xss.echo_payload.v1` 必须补 `origin_is_application` + `evidence_is_unescaped` 两个 kind，否则保留现有误报） |
| 不新建 | 不建 `core/finding_contract.py`、不建 `docs/contracts/`（避免第三套并行实现 —— 本项目已因此失败两次） |
| 机械验收 | ①`unregistered_type` 对 80 个字面量 type 全量扫描，输出待登记清单 ②severity 小写变体（`low`/`medium`）清零 ③`required_kinds` 未齐备的 finding **不得**通过 `match_rules`（负向对照：`<script>` 出现在 `origin=edge` 响应里 ⇒ 必须**不**命中）④`xss.echo_payload.v1` 在 example.com 的 CDN 错误页上**不**命中（真值来自 11-01 事故档案）⑤规则库改为入库路径（`docs/rules/` 或 `_runtime_cache` 之外的受版本控制位置），否则沉淀换机器即丢 |
| 工期 | **6–8 h** |
| 依赖 | **无**（2026-11-02 修正：`evidence_rules` 已独立接在 `phases_verify` 主路径上，改造它不需要先有 emitter。原稿写"依赖 T1"是把两个不同的判定层混为一谈 —— `emitter` 管"一条 finding 能不能发出去"，`evidence_rules` 管"一份证据算不算技术信号"，可并行） |

### T3 · 判定原子覆盖度量

| 项 | 内容 |
|---|---|
| 产出 | `scripts/predicate_coverage.py` + `docs/reports/PREDICATE_COVERAGE.md` |
| 机械验收 | ①46 个引擎文件全部输出 `T/F/U/NA` 向量 ②报告列出「恒 True / 恒 False / 从未执行」三类盲区计数 ③**短路未执行不得记成 F**（负向对照：构造一个短路用例，断言向量含 `U` 而非 `F`） ④竞态引擎必须显示"判据原子从未执行"（标本的可证伪性） |
| 工期 | **5–7 h** |
| 依赖 | 无（可与 T1 并行） |

### T4 · 判据变异测试

| 项 | 内容 |
|---|---|
| 产出 | `scripts/predicate_mutation.py` + 分组报告 |
| 机械验收 | ①5 类变异算子全部实现并各自有单测 ②等价变异单独计数 ③杀死必须命中**目标断言**（负向对照：制造一个"因无关原因失败"的测试，断言它**不**计入 kill）④按规则族/变异类型/severity 三层分组输出 ⑤对 7 处 `needle in haystack` 引擎，`字面包含→转义后包含` 变异必须被**杀死**（现在必存活 —— 这是本任务的靶） |
| 工期 | **6–8 h** |
| 依赖 | T3（共用 AST 谓词抽取） |

**现场核查（2026-11-03，执行后实测）**：
- 条款⑤「对 7 处 `needle in haystack`，`字面包含→转义后包含` 变异必须被杀死（现在必存活）」——
  实测**前提不成立**：`escape_literal_membership` 在这 7 处的左操作数都是不含 `& < > " '` 的
  纯字面量或其循环绑定（如 `for deny in ('no-store','private',…)` 、
  `any(kw in text.lower() for kw in SUCCESS_KEYWORDS)`），`html.escape` 对它们是**恒等函数**，
  变异后源码语义完全不变 ⇒ 它们从来不是有效测量，只能记 `EQUIVALENT`，不能进存活率分母。
  这个判定本身有两处漏判需要靠测出来（`ast.For` 之后的 `ast.comprehension`；相对路径
  `ValueError: is not in the subpath of`），修正后等价数 35→50→**70/171**。
- 条款③「杀死必须命中**目标断言**」——**已补机制（2026-11-03 二次核查）**：
  `_run_one` 不再只看退出码，改为 `parse_failure_sites()` 解析 `--tb=line`：
  失败点落在 `tests/` 记 `KILLED`；落在 `src/` 记 `KILLED_UNRELATED`（只是把被测代码炸了）；
  解析不出失败点记 `KILLED_UNATTRIBUTED`（保守不认）。并且每次 `--run` 先在**未变异**
  源码上跑一遍 kill 测试（`_baseline_ok()`），基线红则整批记 `BASELINE_RED`。
  负向对照（`_runtime_cache/tmp/negctl_t4_clause3.py`，拆真源码 + sha256 恢复）
  三条全红：归因判据恒真 / 拆掉基线闸门 / 拆掉解析。守卫用例见
  `tests/test_predicate_mutation.py`（`test_killed_requires_the_failure_to_land_in_tests`、
  `test_unparsable_failure_is_not_counted_as_killed`、`test_baseline_red_blocks_the_whole_batch`、
  `test_parse_failure_sites_separates_tests_from_src`、
  `test_parse_failure_sites_ignores_lines_without_exception_marker`、
  `test_report_documents_clause_three_semantics`）。
  **注意**：`docs/reports/PREDICATE_MUTATION.md` 里现有的 171 行数据生成于机制补齐之前，
  仍是旧的单退出码口径；其中 2 个 KILLED 经人工逐条回溯确认命中目标断言
  （`tests/test_xss_context.py:26 assert 'body' == 'attr'`、
  `:56 assert False is True`），报告里已按「历史数据另说」单列披露，未声称新口径下的 KILLED 数。
- 条款④三层分组已实现（规则族 / 算子 / severity），见 `docs/reports/PREDICATE_MUTATION.md`。
- 宽集合复核：按 `(规则族, 算子)` 各取 1、共 12 个高危存活项，用 8 个测试文件复跑
  **0/12 翻转** ⇒ 不是"只配了一个测试文件"造成的假象，但"未翻转"也不等于"测试足够"。

### T5 · E 拆分重构：TP 硬锁 + FP 方向 + 基准变更账本

| 项 | 内容 |
|---|---|
| 核心 | 把「逐项不变」拆成**两个方向不同**的门槛 |
| 设计 | **硬门槛**：`TP` 逐项锁死，任何 TP 回归即红<br>**软门槛**：`FP` 方向变化必须逐条标注理由 + 人工 re-bless，写入**基准变更账本**<br>**前置条件**：基线自身必须先通过良性语料零容忍检查（有 FP 的基线无资格做锚） |
| 产出 | `scripts/bench_update.py`（唯一允许改基线的入口，强制填理由）+ `docs/records/BASELINE_LEDGER.md` |
| 机械验收 | ①直接改 `benchmark_baseline.json` 被判红（负向对照：绕过 `bench_update.py` 手改 ⇒ 守卫必红）②账本每条含 `who/why/tp_delta/fp_delta` ③补记 11-01 HostHeaderEngine 那次变更（当时无记录，作为首条历史欠账）④`--save` 必须经 `bench_update.py` |
| 工期 | **3–4 h** |
| 依赖 | 无 |

### T6 · C 补执行见证（spy_on）

| 项 | 内容 |
|---|---|
| 问题 | 差异样本只证明"判得不同"，没证明**新路径真的被执行** |
| 设计 | ```with spy_on(shared_layer) as calls: run_engine(fixture)```<br>```assert calls.count("is_shared_cacheable") >= 1``` |
| 机械验收 | ①所有"委托共享层"的接点都配执行见证 ②负向对照：把调用改成 `except Exception: pass` 吞掉 ⇒ 见证断言必红 ③**必须能复现历史事故**：还原 `ImportError` 场景 ⇒ 见证报 0 次调用 |
| 工期 | **2–3 h** |
| 依赖 | 无 |

### T7 · 变形测试（Hypothesis）

| 项 | 内容 |
|---|---|
| 产出 | `tests/test_metamorphic_findings.py` |
| 机械验收 | ①语义保持变换（转义/日志回显/模板占位符/JSON 包装）**不产生新 finding** ②语义改变变换按契约翻转 ③失败样本自动缩减到可复现输入 ④~~必须先复现 7 处弱判据（现在必红），修完转绿~~ → **改为闸门行为实证 + 负向对照**（见下方"条款④现场核查"） |
| 工期 | **5–7 h** |
| 依赖 | T2（契约定义"应保持还是翻转"） |

**条款④现场核查（2026-11-03，执行时逐行实读）**：`§1.2` 列的 7 处弱判据**当前全部已带 weak7
三层闸门**（层1 来源分类 / 层2 负基线 / 层3 转义判别），清单是立稿时状态，立稿后已被修过而计划
未同步。逐处坐标：`auxiliary_engines.py:529`（闸门 `:532`）、`deep_chimera.py:300`（闸门 `:152-186`）、
`framework_zero_day_engines.py:310`（该行是**正确的负向排除**，判据在 `:316`，闸门 `:319-338`）、
`input_business_engines.py:450`（层2 `:452-454` + 层1 `:455-473`）、
`llm_security_engines.py:338`（判据 `:336-337`，降级 `:339-343`）、
`web_advanced_engines.py:427`（层2 自含 + 层1 `:434`）、`web_xss_engines.py:434`（层1 `:438-441`）。
⇒ 「先红后绿」不可执行也不可伪造（这 7 处从来没有裸奔过），改为给每处闸门补**行为实证 + 负向对照**：
移除该闸门的判定条件后同一夹具必须翻转。已落 `tests/test_metamorphic_findings.py` 6 个用例
（`test_ib_status_manipulation_origin_gate` / `test_fw_log4shell_origin_gate` /
`test_llm_probe_endpoint_origin_gate` / `test_wa_prototype_pollution_verify_gate` /
`test_dc_deep_chimera_origin_and_escape_gates` / `test_dc_sieve_violations_rejects_unreproducible_and_baseline_hits`），
5 处实弹负向对照（拆真源码 + sha256 恢复）全部翻红。

### T8 · 事故 → fixture 流水线

| 项 | 内容 |
|---|---|
| 价值 | 11-01 类事件从"人肉复盘"变成"自动进基准" |
| 设计 | 每个确认的线上 FP ⇒ 自动生成反例 fixture（`verdict=negative`）+ 良性假设条目 |
| 机械验收 | ①给定一份事故档案模板，脚本能生成对应 fixture 骨架 ②生成的 fixture 在**未修复**的引擎上必红 ③11-01 的 CDN 错误页案自动回放通过 |
| 工期 | **3–4 h** |
| 依赖 | T5（fixture 变更要有账本） |

### T9 · LLM 排序解释层（最后做）

| 项 | 内容 |
|---|---|
| 边界 | **所有规则结果在调用 LLM 前已确定**；LLM 只能排序和解释，**不得删除、改 type、改 severity、新增 finding** |
| 接口 | `RankRequest{findings:[FindingIn]}` → `RankResponse{status: ok|uncertain, items:[RankedItem]}`` |
| 硬门槛（**安全底线，任一不满足即回滚**） | finding 保留率 **100%**；证据 ID 保留率 **100%**；模型改写 type/severity/接受拒绝 **0 次**；无证据断言 **0 次** |
| 降级规则 | 超时/不可用 ⇒ 保留原 finding + 确定性默认排序（按 severity、rule_id、finding_id）<br>schema 不合/ID 不匹配/遗漏证据 ⇒ **整批拒绝**模型输出 + 记录错误<br>返回 `uncertain` ⇒ 视为 abstain，走默认<br>解释引用不存在的证据 ⇒ 拒绝该次输出，**不得**把无依据解释展示成事实 |
| 正收益度量 | 排序 `NDCG@k` / 审阅者成对偏好 / 找到有用结果的时间 / 解释引用可核验率，**相对原有确定性排序**做盲测对照并给置信区间。不能只统计"用户点了模型推荐项" |
| 工期 | **6–8 h** |
| 依赖 | T2 + T3（契约与覆盖是前置；否则是在错误事实上做"解释"，越解释越有说服力地错） |

**接线现场核查（2026-11-03，执行时 AST 全扫）**：初版落地只有「实现 + 测试」，
`src/` 里 `rank_findings_shadow` / `evaluate_ranking` **零个生产调用点**，CLI 也没有任何入口
——正是 `§8` 记录的「声明≠接线」病理第三次（前两次 `ai_probe_enabled`、`default_rule_dir`）。
已补 `src/vulnclaw/cli.py::_run_rank` + `rank shadow|evaluate` 子命令（白名单 + parser + dispatch），
真跑能输出 `ShadowRankResult`，并落 `tests/test_rank_wiring_guard.py` 8 条守卫（生产调用点必须在
`cli.py`、白名单/分支必须存在、`normalize_vulns` 体内与 `report_generator.py` 整体禁调 ranker、
负向对照改真文件后必须判红）。**生产排序路径一行未改**（`core/model_disclosure.py:220-245`
`never_delegated` 明示结论落库与报告排序永不委托模型）。

### T10 · 影子判据（归因 + 并行候选，2026-11-03 落地）

> 立项来源：用户提问「真实扫描中发现问题但要在扫描完成后才修复生效，就要重启扫描，
> 不低效吗？能不能赋予扫描时工作的 AI 一点权限自己识别、按规则判断、并能修改文件？」
> 结论是**不给改文件权限**，改给「观察 + 归因」的能力。

| 项 | 内容 |
|---|---|
| 产出 | `src/vulnclaw/core/shadow_predicate.py`（380 行）、`scripts/shadow_attribution_report.py`（344 行）、`tests/test_shadow_predicate.py`（45 点）、`tests/test_shadow_attribution_report.py`（26 点） |
| 三层 | **L1 归因**（扫描时只写 `_runtime_cache/attribution/predicate_attribution.jsonl`，不碰代码）→ **L2 影子判据**（同一次调用里并行算旧判据和候选判据，直接得到「改了这处哪些 finding 会消失/新增」）→ **L3 离线聚合**（`shadow_attribution_report.py` 出报告 + 定向 fixture + `predicate_mutation.py --run` + `benchmark.py` Δ0 才允许人改代码） |
| 开关 | `SHADOW_PREDICATE_ENABLED`（默认开，`0/false/no/off` 才关）、`SHADOW_PREDICATE_DIR`（账本目录） |
| 首个接点 | `src/vulnclaw/engines/web_xss_engines.py` 的 `_is_xss_reflected` 层 3（`onerror=` 形态） |
| 机械验收 | ①生产值逐字节不变（改前/改后 8 个样例 `primary_unchanged: true`）②候选判据抛异常只降级、绝不外抛 ③降级**不计入**分歧率 ④影子调用点必须是**裸语句**（AST 断言不得被赋值使用）⑤观察者不得写入 `src/`（AST 检查写目标白名单） |

**为什么是「先抽取再观察」**：层 3 原来是内联在 `_is_xss_reflected` 里的 `for word in (...)`
循环。若把影子调用直接塞进那个循环，回滚观察代码就会连生产判定一起改。做法是先把循环
**逐字搬**成有名字的方法 `_layer3_handler_hit(text_lower, payload)`，再在调用点后面加一条
裸语句 `self._shadow_layer3(text, payload, hit)` —— 回滚观察只需删这一行，生产逻辑一个字不动。
`tests/test_shadow_predicate.py::TestLayer3ExtractionIsFaithful` 用 AST 钉住词表必须逐字是
`onerror / onload / onmouseover / onfocus / ontoggle`（改词表属于判据变更，必须走变异测试）。

**首个实测分歧（说明这套东西真的能看到东西）**：文本节点里的 `onerror=`（例如
`<p>onerror=alert(1)</p>`）当前生产判据**判命中**（它只检查 `word + '=' in text_lower`），
候选判据要求事件处理器落在**标签属性位** ⇒ 判不命中。这正是 2026-11-01 那类
「回显 ≠ 注入」误报的一个可机检形态。

**口径边界（必须一起读）**：
1. 影子判据**不评价哪套更对**。`divergence_rate` 高只说明两套判据不一致，与哪套正确无关。
2. 采样默认 `RECORD_SUMMARY`（分歧/降级 + 每 200 次一条汇总），**不是全量**。
   断言「记录数」前先确认采样档位——落地时我把 8 个样例中 1 条真分歧记成了"应该 2 条"。
3. 多进程并发写 jsonl 可能行交错（每行仍完整）；单进程 append-only 是安全的。
4. 它治的是「判据写错」，治不了「判据要测的东西本身没想到」（那是 T7 变形测试的活）。
5. **不给扫描期改文件权限**：`scripts/predicate_mutation.py` 就是反面教材——它靠
   `try/finally` 恢复源码，一旦被 SIGKILL（实测被 pytest 全局 timeout 杀掉）就留下未回滚变异。
   真实扫描里更糟：**AI 改代码那一刻扫描结果就不再可信**，分不清后半程 finding 是哪套判据产生的。

---

## 五、优先级与总工期

**若只有 20 小时**（咨询一 §6 的结论，此处按本仓规模校准）：

| 序 | 任务 | 工时 | 机械验收要点 |
|---:|---|---:|---|
| 1 | **T1** 发射瓶颈点 | 4–6h | AST 守卫零直写 + `unregistered_type` 清单 |
| 2 | **T5** E 拆分 | 3–4h | 手改基线必红 + 变更账本 |
| 3 | **T2a** 先给 Critical(11) + High(31) 建契约 | 6–8h | 42 点全部可追溯证据 |
| 4 | **T3** 原子覆盖 | 5–7h | 恒 True/恒 False 盲区清单 |
| — | **合计** | **18–25h** | 校准后 ≈ **27–37h** |

**完整九项**：4–6 + 6–8 + 5–7 + 6–8 + 3–4 + 2–3 + 5–7 + 3–4 + 6–8 = **40–55 h**，
校准后 ≈ **60–83 h**（约 8–11 个工作日），另加每轮全量 pytest 44 min × 3 轮。

**不做 B/A 的扩张**：A 从 2/96 扩到 96 需要逐引擎判据审计，成本远高于 T1/T2，
且 T1 落地后 A 会被**强制**激活（证据包必经 core 组装），届时扩张才有意义。

---

## 六、这套机制**防不住**什么（必须如实记录）

1. **契约本身写错**：T2 的后置断言能防「finding 没有要求的证据」，防不住「断言本身是错的」。
   唯一缓解是**独立审查**（非实现者）+ T7 变形测试反推。**缓解不是消除。**
2. **原子谓词定义错**：T3 覆盖再高也可能是"很整齐地测错误的东西"。
3. **不可达/等价变异误判**：T4 的等价变异识别本身可能出错，导致 kill rate 虚高或虚低。
4. **真实语料缺失**：全部机械验收都在 mock 世界上完成。11-01 已证明 **fixture 全绿 ≠ 真实零误报**。
   本机真实语料只有 `example.com` 一个站点，且 **OOB 类检出能力完全无法验证**
   （`interactsh` 连不上，`连续失败 240 次降级 600s`）。
5. **LLM 层的正收益未证明**：T9 的 `NDCG@k` 需要人工标注，本仓目前**没有标注语料**。
6. **本计划自身的验收标准由我提出**：没有第二方独立评审 T1–T9 的验收标准是否足够。

---

## 七、与既有文档的关系

| 文档 | 关系 |
|---|---|
| `docs/design/RESPONSE_PROVENANCE_CONTRACT.md` | 本计划的 **A 层**契约，T1 会让它从"只接入 2 个"变成"强制必经" |
| `docs/reports/ENGINE_PROVENANCE_AUDIT.md` | 77 条判据审计（High 23 / Medium 46 / Low 8），是 **T2 契约的优先级输入** |
| `docs/design/GENERALIZATION_ANTI_OVERFIT.md` | 防"规则对 fixture 过拟合"，与本计划的 T3/T4/T7 互补 |
| `docs/records/incidents/2026-11-01-host-header-engine-cdn-error-page-false-positive.md` | T8 流水线的首个回放目标；T2 的 `xss.echo_payload.v1` 验收真值来源 |
| `docs/reports/FIXTURE_HEALTH.md` | T5 的「良性语料零容忍」会新增一类检查项 |
| `src/vulnclaw/core/evidence_rules.py`（模块 docstring） | **它自称"未来应改为查询本模块"的对象就是 `phases_verify._technical_signal_present`** —— 已完成接线（2026-10-24），但判定核心仍是正则，见 §2.2 |

---

## 八、本计划自身的已知失败史（防止第三次重犯）

本项目在"证据契约"这件事上已经失败过两次，两次都是**做出来了但没人用**：

| 次 | 时间 | 产物 | 失败形态 |
|---|---|---|---|
| 第 1 次 | 2026-09-16 前 | `settings.ai_probe_enabled` 自述意图「避免 fixture 与 benchmark 触发真实 LLM 调用」 | **声明 ≠ 接线**：`.env`/CI 全仓库从未设置过它，开关等于不存在（2026-10-01 才发现并补 `setdefault`） |
| 第 2 次 | 2026-10-24 | `core/evidence_rules.py` 502 行 + 41 项测试 | **判定核心错**：`default_rule_dir()` 少算一层 dirname ⇒ `load_rules()` 恒空、"接线看起来生效但永远走不到规则"，已修；但**修好后判定核心仍是单条正则**（见 §2.2） |

**本计划（第 3 次）的防重犯条款**：
1. **不新建并行实现**（T2 改为改造 `evidence_rules`，不再造 `finding_contract.py`）
2. **每个任务的第一条验收必须是"接线证明"**，不是"功能正确证明" —— 顺序反了就会重犯第 1 次
3. **判定核心必须能被反例打死**：T2/T4/T7 的验收都要求"在给定反例上必须变红"，只许绿不算过

