# 8 问总答复（ANSWERS TO EIGHT QUESTIONS）

> 撰写：delegated 代理 D｜日期：2026-10-24
> 交付物：**仅本文件**（docs/design/ANSWERS_TO_EIGHT_QUESTIONS.md）。
> 约束遵守：未修改任何已有文档；未动 src/ tests/ scripts/；未跑扫描；未触碰 8090；未 git commit。
> 输入纪律：先读完 11 份指定输入再动笔；所有数字来自这些材料或本轮实读文件；引用不了的写「未落盘 / 排查中」。

---

## §0 怎么读这份答复

### 0.1 三档口径并列声明（禁止混用）

本文所有「检出率」分属三档，**每出现一次就必须带档位标签**，不许只报最高那档：

| 档位 | 分子/分母 | 数值 | 它真正度量什么 | 何时可用 |
|---|---|---|---|---|
| **① 靶场内 type 命中** | TP / 72 | **71/72 = 98.6%** | 「引擎有没有在该端点报出期望**类型**」。只调 `_match_type`，**完全不看 severity、不看 verdict** | 衡量「类型召回」这一件窄事 |
| **② 纯主动探测（B 类）** | B-only 命中 / 72 | **25/72 = 0.3472**（hard 16/62 = 0.2581） | 关掉知识库/签名族与信息配置面后剩多少。**是离线集合差的上界，不是重扫实测** | 衡量「不查库、只发请求」能到哪 |
| **③ 硬门 confirm+likely** | confirm+likely 命中 / 72 | **7/72 = 0.0972**（hard 3/62 = 0.0484） | 只认经裁决的检出。**A 类 0/72、C 类 0/72**，即没有一条组件 CVE / 依赖审计 finding 过确认门 | 衡量「可交付给用户的确认级结论」 |

**三档之间的关系不是「准确/误差」，是三个不同问题。** 98.6% 不是 34.72% 的「误差版」，7/72 也不是 98.6% 的「严格版」。任何人拿其中一档去替代另一档发言，都是口径混用。

### 0.2 数字来源与外推边界

- 全部实测数字来自**单一本地靶场** `http://127.0.0.1:8090`（脚本 `scripts/local_lab.py` 的 72 端点真值表 + 3 负样本）。
- 本机**无 WSL 发行版、Docker daemon 起不来**（`docs/records/PROJECT_RECORD.md:103-108`），5 个 Vulhub 场景 revision 锁定 `aeaf65793f147f29bd50841ef77f4e9cad07ecc7` 待重放，因此**没有任何一次靶场外扫描**。
- 因此**本文所有比率不可外推到其他靶场、其他档位、其他版本、真实互联网。** 引用时必须带「127.0.0.1:8090 单靶场」这个前缀。
- 评测装置（靶场 + 真值表 + 对账脚本）本身已迭代 28 轮，**判据开发信号与验收信号同源**；`FP=0` 只能证明「没回退」，不能证明「泛化」（`CAPABILITY_ISOLATION_AND_REAL_CAPABILITY.md` 结论与双模型评审一致）。

### 0.3 本文的状态词定义（全篇统一）

| 状态词 | 判据 |
|---|---|
| **已解决** | 有当前实测数字 **且** 有机械断言背书（测试/对账脚本能红） |
| **部分解决** | 主缺陷已修，但残留**可指认**的缺口 |
| **仍是缺口** | 无修复证据，或修复未获端到端证实 |

---

## §1 第 1 问：完成先前尽力的剩余任务

### (a) 直接回答

**上一轮的剩余任务基本做完了，但有两条没做完，而且都不是「尽力」能补的。**

做完了的：8 份设计文档全部落盘 `docs/design/`；第 2 问此前零评审，本轮补上了双模型评审；第 5 问 GPT 评审原件已复原（提示 md5 逐字节一致）；severity 口径缺口被新发现并落盘；漏斗账本结构性不自洽被新发现并落盘；工作区从 1037 个未跟踪文件清到 165 个。

**没做完的两条：**

1. **`/dom-xss` 修复未获端到端证实。** 根因已定位、修复已落盘（`src/vulnclaw/ai/orchestration/phases/phases_verify.py:215-231` 加 dom_xss 分支 + `:323-326` 同源 + `tests/test_dom_xss_static_signal.py` 6 例；连同另两个新守卫共 **20 passed**），但 R29 起跑后 1200s 进程消失无报告，R30（2026-10-24 01:24 起跑）01:33 后随进程树清理死亡也无报告。**因此当前代码状态下的真实检出率未知，权威基线仍是 R28 的 98.6%。不许写成「已解决」。**
2. **git 仓库对象库有历史损伤。** `git fsck` 报 26~30 处 missing tree/blob / broken link，commit-graph 写入失败。已用工作区真实内容生成新 blob 抢救出一次提交（`85745f7`），但**历史坏对象未清理**；且该提交落在 `audit-baseline-20261005` 分支而非 main（领先 main 104 个提交），是否合并**待你决定**。

### (b) 依据

- R28 对账（`.codebuddy/memory/2026-10-23.md:31-35`）：报告 `report_http___127_0_0_1_8090_20261023_124026_8268989100.json`，194 条 vulnerabilities，**TP 71 / FN 1 / 98.6% / FP 0**，唯一 FN `/dom-xss`。
- 本轮实读该报告（`_runtime_cache/baseline/http___127_0_0_1_8090.json`）：`total_tasks 158 / processed_tasks 158 / total_engine_calls 521 / verified_findings 194 / elapsed_seconds 1248 / pending_review 215 / severity_missing_count 8 / agent_hypotheses_count 0 / cross_confirmed_count 1 / engine_inventory {discovered 97, instantiated 96, enabled 96, failed []}`。
- `/dom-xss` 在 R28 报告里确实只在 `pending_review`（`RV-0024`，`reason=ai_nonvuln`，`severity_claimed=Medium`，`extra.stage=bundle_pretrial`，`extra.gate=bundle_evidence_retain`），不在 `vulnerabilities`，因此对账记 FN。机制与根因完全对上。
- dom_xss 分支本轮实读存在：`phases_verify.py:219` `if "dom_xss" in vuln_type_l ...`、`:229/:231` 返回 `dom_xss_static_marker` / `dom_xss_sink_marker`；`tests/test_dom_xss_static_signal.py` 实测 6 个 `def test`。
- R29 日志（`_runtime_cache/tmp/r29_scan.log`）实测：`:664` `Finding queued for verification: XSS-DOM型(dom_xss)`，`:1837` `✅ Bundle 保留结果： XSS-DOM型(dom_xss)`，说明 **bundle 预检这一关确实过了**（R28 就是死在这里），但全日志 3545 行内**再无该 finding 的任何后续记录**，且无报告落盘，因此端到端结果未取得。
- R30 日志（`_runtime_cache/tmp/r30_scan.log`）最后一条时间戳 `01:33:48`（运行 509s），此后无输出；`_runtime_cache/reports/` 下 grep `20261024` **零命中**。

### (c) 哪些还没做到 / 边界在哪

- **R29 只证明了「bundle 预检通过」，没证明「进 vulnerabilities」。** `Bundle 保留结果` 之后该 finding 的完整去向在本轮日志里查不到（可能进了报告但报告没落盘，也可能在后面被降级），**这一条是未证实，不是已证伪**。
- R28 的 `pending_review 215` 条中 `low_confidence 159` 条（实测 `pending_review_summary`），其中大量是 LLM 全程熔断下的静态兜底产物；R29 日志尾部同样见 `zhipu 熔断中`、`连续 41 次 LLM 调用失败 → 改走静态降级判定`。**因此即使重扫成功，AI 不可用也会改变降级行为，R28 的 B 类 severity 条数不可直接对比。**
- 引擎数量仍是五口径并存（87/91/95/96/97，见 §10），本文不裁定。

### (d) 下一步（带验收判据）

| # | 动作 | 验收判据 |
|---|---|---|
| 1 | **重跑一次完整扫描**（R31），先在**前台**跑通再谈后台 | 产出 `_runtime_cache/reports/report_http___127_0_0_1_8090_<R31_ts>.json`；`python scripts/detect_regression.py --no-scan` 复算 TP/FN |
| 2 | 断言 `/dom-xss` 进 `vulnerabilities`（不是 pending_review） | 对账输出 FN 集合不含 `/dom-xss`；报告 `vulnerabilities` 中存在 type 含 `DOMXSS`/`dom_xss` 且 `url` 命中 `/dom-xss` 的条目 |
| 3 | **同时修「分离进程被进程树清理带走」**（R29/R30 共同死因） | 注入一个「跑 30min 的后台扫描」+ 父进程退出，断言子进程仍存活至自行结束或可被显式回收 |
| 4 | 多跑 3 次取波动 | 3 次 TP/FN 全部一致；若不一致，记录 run-to-run 波动区间（当前**完全未知**） |

---

## §2 第 2 问：跑靶场的本质是改过程，一换靶场检出率大幅下降的解决方案

### (a) 直接回答

**你的判断对：换靶场会掉，而且已经量化了——剥离 lab 专有常量后只剩 55/72 = 76.4%，另有 17 条候选集层面不可达。但「解决方案」不是继续调过程，而是三件事：把常量外置成可关断、把评测口径换成不依赖靶场的指标、把测试固化解除。**

**最重要的一句更正**（来自 §9 双模型评审，本文采纳）：所谓「17 条不可达 = 5 条真缺口 + 12 条假性缺口」这个划分**已被废止**。现在统一称作**语义型缺口 5 条 + 命名型缺口 12 条 = 17 条，全部计入，不再分真假**。理由：12 条要靠的命名推导规则本身也是从**同一个靶场**归纳出来的，把常量过拟合换成规则过拟合并没有解决问题。

### (b) 依据

- `GENERALIZATION_ANTI_OVERFIT.md:11-15`：检测能力四元组（端点+参数+引擎+证据）通用，但**端点发现层与靶场强耦合**；耦合集中在 5 个文件、**79 处**会改判定的字面量（`modules/recon.py` 46 + `phases_taskgen.py` 19 占 65）。
- **但这两个数已被 §9 废止**：`GENERALIZATION_ANTI_OVERFIT.md:365-373` 复算 `recon.py` 三段区间实测 16/19/21 条（其中 lab 专有 9 条），`9+19+21 = 49 ≠ 46`，故 lab-only 应为 `49+19+10+3+1 = 82` 而非 79。**现行口径：49 / 82（剔除 `package-lock.json` 则 48 / 81）。**
- `GENERALIZATION_ANTI_OVERFIT.md:211-244`：当前代码 299 候选覆盖 68/72；剥离全部 lab 专有常量后 **258 候选 / 34 覆盖**；并入首页链接 + 通用 hint 后 **Union-Generic 55/72 = 76.4%**。
- `:240-244` 原结论「真实规模是 5 条不是 17 条」，`:451` 明确**废止**，改为「语义型 5 + 命名型 12 = 17，全部计入」。
- `:250-270`：`tests/` 命中 lab 专有字面量 **CODE 291 处 / 37 个文件**（Top：`test_wellknown_path_probe.py` 48、`test_stored_track_regression.py` 34、`test_noparam_dispatch.py` 28）。**§9 已把「测试层是最强固化机制」降级为「待验证假设」**（291 是出现次数，不等于删常量后会变红的断言数），但 src 的 82 处（产品问题）与 tests 的 291 处（流程问题）**分列、不排序**。
- `:357` 结论 1 也被降级：25 条 hint 中 **9 条（4 纯 lab + 5 lab-flavored）依赖 lab 形状**；「路由层不是主因」改为「路由层不是唯一耦合来源，其贡献未经消融验证」。
- `:456-459` 九条口径修订全部生效，含：`17 条结构性不可达` 改为 `候选生成层不可达`；`检测能力本身是通用的` 改为 `引擎字面量耦合已查且很少；引擎判定逻辑通用性未审计`；`76.4%` 标注为「当前靶场构成下的候选集可达率，不是工具通用上限」。

### (c) 哪些还没做到 / 边界在哪

- **改名实验是静态模拟，没真跑**（`:315-321` 自认）：只重跑了候选生成函数，未真实改端口/改路径跑全量扫描，未审计引擎内部判定，未跑 pytest。因此 17 条是**发现层**结论，动态发现（首页爬取、表单 POST、二阶跳转、脚本解析）可能补回一部分。
- `[独立泛化]` 这一栏**当前为空**（`:459`）：没有任何非本靶场目标上跑过的数据。两模型的关键反问（`:437-446`）——「冻结全部由这 72 条真值启发的常量与推导规则后，在独立应用和等价随机改名靶场上端到端召回各是多少」——**本文无法回答，已升格为 P1 建议的硬前置验收项**。
- `vulnspec_max_endpoints` 默认 **10** 的截断（`phases_taskgen.py:1265-1293` 把 spec oracle 端点置顶）是**最硬的一处靶场耦合**，但在原文档里只列了 P2；§9 记录了这个自相矛盾，**留待下轮重排，未改**。

### (d) 下一步（带验收判据）

| # | 动作 | 落点 | 验收判据 |
|---|---|---|---|
| 1 | lab 常量外置到 `data/lab_endpoints.json`，核心逻辑只读通用规则 + **可选覆盖文件** | `modules/recon.py:95-99/:133-151/:160-164` | **收益口径是「可关断」不是「解耦」**：关掉覆盖文件即可复现改名实验；关断前后候选集 diff 可复算 |
| 2 | 修 slug 化：`pdf.js→pdf-js`、`chart.js→chart-js` | `modules/recon.py:239-247` `_lib_slug()` | 12 条命名型缺口中这 2 条被补回；**但推导规则来源必须写明，源自本靶场者在独立泛化集验证前一律按未验证对待** |
| 3 | 37 个测试文件参数化（真值表驱动的表驱动测试） | `tests/`，Top 三文件优先 | 解除回归固化；**注意此项与 src 外置不排序，分别验收** |
| 4 | 构造**独立泛化集**（至少 1 个非本靶场目标，技术栈/语言/业务域均不同）+ **等价改名集**（只随机化路径与文件名，含 `<组件>-pom.xml` / `requirements-extra.txt` / `static/<lib>-<ver>.js` 三类命名） | 新增评测集 | 两个集合各产出一次端到端召回数字；**这是 §9.3 两项硬前置，未完成前 P1 的命名推导收益不得计入任何通用化成绩** |
| 5 | 业务语义型 5 条改由**内容/行为发现**（表单 POST、二阶跳转、参数命名）而非路径词命中 | `phases_taskgen.py:219-222` | 这 5 条在等价改名集上可达 |

---

## §3 第 3 问：检出率是不是大多数由 CVE 库匹配出来的，扫描器本身不具备能力

### (a) 直接回答

**是，而且已经精确量化了：约 61 个百分点来自知识库/签名族，不是来自发攻击请求后观察目标行为。**

具体账：A 知识库/签名族**独占支撑 42 个** GT 端点，B 主动探测族独占 18 个，C 信息/配置面独占 1 个，MIX 8 个。只留 B 类即 **25/72 = 0.3472**。K 侧（组件 19 + 依赖清单 20 = 39 条，占 72 的 54.2%）**39/39 = 100% 命中且全部 A-only**，B 家族在 K 侧**零支撑**。

**但「扫描器本身不具备任何能力」这个说法过强，要分两层看：**

- 在**未知侧**（不由知识库枚举直接暗示的 33 条端点）上，检出**完全由主动探测族 B 支撑**：ALL 30/33 = 0.9091，其中 B 25/33 = 0.7576，A 只有 7/33 = 0.2121 且**全部来自 MIX 端点**；把 A 拆成 A1（枚举型 js_cve + dep_manifest）与 A2（语义规则型 vulnspec_spec + 路径敏感表）后，**未知侧 A1 = 0/33、A2 = 0/33**。
- 因此准确表述不是「扫描器没能力」，而是「**A 类能力对未知侧几乎零贡献，却在总量上撑起 54% 的 GT 覆盖面，从而让总体检出率看起来很高**」。

**关于「关闭漏洞库去扫描以获得真实能力」——方向对，但现在做不到，因为缺开关。** 现读代码里：nuclei 社区模板线**有**开关（`settings.nuclei_community_line`），组件 CVE **有**开关（`settings.component_cve_check`），vulnspec 语义规则线**有**开关（`settings.vulnspec_line_enabled`）；但**依赖清单审计无开关**（`grep 'settings\.|_st\.'` 在该文件只命中 timeout 一处）、**nuclei CVE 定向线无开关**、**目录爆破 ffuf 无 settings 开关**（`orchestrator.py:394` 硬编码 `self._enable_ffuf = True`）、**本地规则过滤无开关**、**引擎白名单/档位无 settings denylist、CLI 亦无 `--engines`**。

**最大的阻塞点：对账器 `scripts/detect_regression.py` 只有 `--target` / `--no-scan`，没有 `--engine-denylist`**，因此所有「档位子集检出率」目前只能是**离线集合差（上界）**，不是关闭能力后重扫。

### (b) 依据

- `CAPABILITY_ISOLATION_AND_REAL_CAPABILITY.md:21-22`：A 独占 42 / B 独占 18 / C 独占 1；只留 B = 25/72 = 0.3472（hard 16/62 = 0.2581）；纯引擎族（去掉 AI 编排与链路由）20/72 = 0.2778；**约 61 个百分点**来自「已知库名/版本/文件名 → 规则表比对 + 路径名匹配」。
- `:24-26`：K_component 19 + K_dep 20 = 39 条（54.2%），R24 中 39/39 = 100% 且**全部 A-only**；U_other 33 条 ALL 30/33 = 0.9091、B 25/33 = 0.7576、A 7/33 = 0.2121；**未知侧 A1 = 0/33、A2 = 0/33**；U 侧 ZERO 3 条（`/ssti?name=`、`/sqli-blind?id=1`、`/cmdi-blind?cmd=`）。
- `:27-28`：R24 verdict 分布 pending_review 148 / suspicious 20 / confirm 10 / likely 1，因此只认 confirm+likely = **7/72 = 0.0972**（hard 3/62 = 0.0484），其中 **A 类 0/72、C 类 0/72、B 类 7/72**，即**没有任何一条组件 CVE 或依赖审计类 finding 通过确认门**。
- `:30-31`：R24 窗口内 nuclei **12 次调用、累计 1928s、占 3126s 墙钟 61.7%**，其中 **11 次 Timeout**，唯一 success 耗时 4s 且**输出 0B**，因此正确表述是「在 R24 的超时预算内没跑完，因而没产出」，**不是**「nuclei 在该靶场无贡献」。
- `:33`：`dependency_manifest_engine.py:562` 确有 `async_get(...)`，因此「A 类 = 不发请求」不成立；但它取回内容后仍用**文件名 + 包名 + 版本阈值表**判定，因此「A 类 = 真实行为探测」同样不成立。准确分类是「**取回输入 + 知识库判定**」。
- `:169-183` 能力隔离矩阵：每行都标了「有开关 / 无开关（需改代码）」；`:181` 明确「引擎白名单/档位无 settings denylist、CLI 亦无 `--engines`，因此**这是隔离实验最大的阻塞点**」；`:183` 对账器无 `--engine-denylist`。
- `:68`：**所有「档位子集检出率」都是离线集合差，是上界**（因为 A 类运行时的中间产物可能已被 B 类消费），不等于真实隔离运行结果。

### (c) 哪些还没做到 / 边界在哪

- **25/72 是上界不是实测。** 真实重跑结果预期 **小于等于** 此值（关掉 A 后 B 拿不到中间产物），且预算重分配会引入额外扰动。
- **B 类是否依赖 A 类的运行时中间产物，未知。** 这是 0.3472 能否读作「真实能力」的前提，当前无 `source_evidence_types` 字段无法测。
- **run-to-run 波动完全未知。** 单次 72 个端点的百分比没有误差棒，不可引用为稳定结论。
- **nuclei 是「零产出」还是「没跑完」，两文档处置方向相反，未裁决**（CAP 说放宽超时验证；REA 文档记 r23 中 nuclei 连续失败 7 次后降级 600s，把失败当工具不可用处理）。
- 两个早期归因口径（`a5_attrib.py` 用 type 前缀串分类得 A 41/B 26/C 4；`final_attrib.py` 改用 family 得 A 46/B 25/C 7）**都在文档里列出**，凡引用「只留 B 类检出率」须标明是哪个口径。

### (d) 下一步（带验收判据）

| # | 动作 | 落点 | 验收判据 |
|---|---|---|---|
| 1 | **补缺失开关**：`dependency_manifest_enabled`、`nuclei_cve_line_enabled`、`kb_poison_mode`、`recon_enable_ffuf`；`orchestrator.py:394` 改读 settings | `config/settings.py` + 4 个消费点 | 每个开关在启动日志打印有效值；关闭某族后 metrics 中该族 `calls == 0`（**不是只有 findings == 0**）；单测：开关关闭即 `scan()` 立即返回 `[]` |
| 2 | 对账器加 `--engine-denylist` + `--config-hash`，`--no-scan` 帮助文本注明用途限制 | `scripts/detect_regression.py:333-334` | `--engine-denylist` 能**真实触发一次扫描**（用 ARM2 参数集验证任务数下降），不是只过滤既有报告 |
| 3 | finding 加 `source_evidence_types`（kb_lookup / http_probe / tool_output / ai_inference） | 优先 `JsLibraryCveEngine`、`dependency_manifest_engine`、ffuf 封装三处 | 每条 finding 该字段非空；`scripts/audit_b_independence.py` 可运行并输出 `B_dependent_on_A` 计数 |
| 4 | **ARM1.5 知识库投毒档**：`kb_poison_mode=1` 从 shadow KB 读取，`vulnerable_below` 阈值全部置 `0.0.0`、CVE 号加 `_POISONED` 后缀 | shadow KB 生成器 | **生产 `core/vulnspec/builtin.py` 的 SHA-256 在实验前后完全一致**；A 类检出趋 0；**B 类是否维持有明确结论**（这是唯一能区分「B 是真实能力」与「B 借用 A 中间产物」的实验） |
| 5 | **ARM1c**：nuclei 专项，超时放宽到 3600s | 同 CAP | 明确回答「nuclei 是否真零命中」，终结 M2 分歧 |
| 6 | **VPHR 版本扰动对照**（CAP:257-273，唯一推荐的抗过拟合主指标）：HTTP 响应层把版本号改成高于阈值（jQuery 3.4.1→9.99.99、lodash 3.10.1→4.99.99），GT 与靶场不变 | 本地反代中间件 | VPHR 约 1.0 即 B 是真实行为探测；VPHR 约 0 即 0.3472 只是另一层知识库命中。**不需新 GT、不需改真值表** |

---

## §4 第 4 问：现实中的漏洞大多数是库里已有的还是未被记录的，未被记录的怎么检测

### (a) 直接回答

**分三档，且「有没有 CVE 编号」和「扫描器能不能测」是两个独立问题：**

- **A 档（已有编号且公开库可查）**：NVD 全库 **412,984** 条 CVE，2026 年前 10 个月新增 **87,707** 条（已超 2025 全年 50,033 条）。年增量 2019→2026：18,938 / 19,252 / 21,993 / 26,504 / 30,963 / 40,785 / 50,033 / 87,707（10 个月）。这是组件/依赖类漏洞的主战场。
- **B 档（有人知道、但无 CVE 编号或厂商不登记）**：闭源厂商缺陷、纯配置错误、供应链投毒未披露、多数业务逻辑缺陷。**没有签名可匹配，只能靠语义/行为判据。**
- **C 档（完全未知 / 0day）**：规模最小、危害最大。

**一个必须澄清的反直觉证据**：CISA KEV（catalogVersion 2026.10.21，count **1,754**）中 **2024-01-01 之后才发布的只有 553 条（31.5%）**，因此在这个「已被武器化」的样本里约七成是「库里躺了好几年」的已知漏洞。**但采样偏差必须声明**：KEV 仅占全库的 **0.43%**，纳入口径偏联邦相关/可武器化/CVSS 高分，**不能外推到全部真实风险**。它能证明的只是「老漏洞仍在被大量利用」，**不能证明「库外新洞不是主要威胁」**。

**检测未记录漏洞的答案不是「更大的库」，而是「关系判据（无固定 payload 签名）」**：业务不变量、差分验证、变形测试、认证语义分歧、存储型追踪、状态机越级、双会话越权 oracle、协议结构差异。

**但有一条必须说清的自我限定**：关系判据也不是「无先验」。`business_invariants.py:146-256` 的 9 条不变量本身就是「哪类关系该成立」的先验，`input_business_engines.py:32/:35/:39/:103` 的参数名/路径白名单更是**硬编码的签名式特征**，因此**关系判据扩大的是覆盖面，不是摆脱先验。**

### (b) 依据

- `UNKNOWN_VULN_DETECTION.md:14`：NVD 全库 412,984；2026 前 10 个月 87,707；年增量表。
- `:16`：KEV 1,754 条中 2024-01-01 后发布仅 553 条（31.5%）；占全库 0.43%；采样偏差声明。
- `:20-21`：公开库覆盖面与真实风险分布**不同轴**。CWE Top 25:2025 里访问控制/认证族 6 项（CWE-352/862/863/284/306/639）**排名全部上升或新入榜**；而按 NVD 存量看，CWE-79 XSS **24,849** 条 vs CWE-639 用户可控键越权 **733** 条 vs CWE-862 Missing Authorization **2,961** 条，因此数量最多的一类恰恰是最难用固定 payload 签名测的一类。**两个口径（CWE 存量 = 披露记录数，Top25 = 弱点风险排名）不可互换，不能据此估算「未记录比例」。**
- `:53-55`：NVD **2026 年内被修改过的 CVE 402,008** 条；**2024 年发布却在 2026 年内又被修改 40,465 条 = 2024 年发布量 40,785 的 99.2%**，因此库条目会被持续复审修订，**任何「版本→CVE」映射都存在陈旧窗口**。
- `:26`：本项目已具备的关系判据地基（9 条不变量、三变体差分、变形测试、协议结构模糊、存储型追踪、认证参数语义分歧）+ 两处硬缺口。
- `:27-28`：缺口一 = 97 个已注册引擎里 **5 个被显式登记为「不进通用调度池」**（`phases_taskgen.py:2700-2710` 的 `_known_unscheduled` = graphql_introspection / symbolic_logic / re_static / mobile_static / iac_misconfig），且可达性自检的 except 分支（`:2720-2727`）只打 warning，因此**自检被跳过时未登记引擎静默不调度**。缺口二 = 证据强度断层（`phases_verify.py:1828-1831` 明确「可用身份 <2 即交由契约报 blocked」）。
- `:22`：`FUZZ_DEFAULT_ENABLED=False`（`phases_taskgen.py:2617-2623`），因此协议结构模糊这一族**默认关闭，是设计不是漏调度**。

### (c) 哪些还没做到 / 边界在哪

- **「跨站盲跑 FP 率 ≤5%」是准则，不是实测。** 当前 FP 证据只有靶场内的 0/11，**没有任何一次靶场外扫描**。`FP=0` 是过拟合的直接证据（opus-1，双模型评审最重要的一条），不是能力证明。
- **0day 检测没有可判定的验收口径。** OPUS 建议把「至少 1 条非 CVE/非知识库的 0day 级发现」写进满分标准，`ARCHITECTURE_FULL_SCORE_PLAN.md:357` **不采纳**——不可预注册、不可复算、单次事件不具统计意义。改为 UNK 方案 C 的可判定验收。
- 5 个 `_known_unscheduled` 引擎的必需/可选分类**尚未做完**（当前判定：symbolic_logic、re_static 必需；graphql_introspection、mobile_static、iac_misconfig 可选）。
- 业务不变量的事实提取精度（`derive_facts`）**尚未实测**，且当前 9 条不变量的字段识别靠硬编码参数名白名单。

### (d) 下一步（带验收判据）

两模型**独立收敛到同一顺序 A → C → B**，本文采纳：

| 阶段 | 内容 | 工时 | 验收判据 |
|---|---|---|---|
| **A** | 编排可达性可观测 + 分级 + 关系判据族预算配额。四类状态位 `unregistered` / `expected_disabled` / `execution_error` / `no_applicable_endpoint`，**只有 `unregistered` 进阻断清单**（其余是环境事实，不该让整轮扫描失败） | 0.5–1 天 | AST 级断言已注册引擎 name 集合是 (参数级池 ∪ 目标级池 ∪ 有调度路径的 `_known_unscheduled`) 的子集；自检**不会静默失败**（四类状态位至少一类被记录）；关系判据族预算 > 0 且被实际领取；`budget_exhausted` 必须显式标记，报表层**禁止把「未执行」显示为「未发现」** |
| **C** | 访问控制「单侧未授权」证明线，**四条腿**：① 匿名可读到资源 id 集合 R_anon；② 低权身份写 R_anon 中的 id 被拒；③ 高权身份写同一 id 成功；④ **低权身份写「高权拥有的资源」也被拒**（与②构成同族行为一致对照，证明判别的是归属而非身份等级） | 2–3 天 | **四条腿缺一即只记候选，不进 finding**；阴性对照「低权写自己资源成功、写他人资源被拒」的正确分层实现**不得**产出 finding；另补公开资源、共享资源、不存在资源三类负对照 |
| **B** | 业务不变量统一事实层。跳过原因三态 `not_applicable` / `insufficient_evidence` / `extractor_error`，**不得把提取错误折叠成「不适用」**；finding 追加预期行为可信度分档 `contract` > `stated_policy` > `observed_baseline` > `engine_heuristic` | 2–3 天 | 按接口类型统计事实提取覆盖率 + 人工抽检；`extractor_error` 不得计入「已检查且无问题」；`sequence_max_probes=3` 的竞态触发概率下界先实测，低于可报告阈值则竞态结论一律降为 `insufficient_evidence` |

**E（被动语义增强/响应聚类）不列前三，D（协议结构类）后置**（两模型一致：D 风险最高、公开库覆盖度相对最好）。

---

## §5 第 5 问：调度器方向 + 与 GPT-6/Astra 深入讨论防出错 + 平台化超时设计

### (a) 直接回答

**你的判断对：扫描器实质上是调度器，而且它现在最大的病不是「慢」，是「没有权威账本」——六个边界（生成→派发→执行→校验→落地→报告）每一个都能静默丢东西，没有任何一处按 task_id 全链对账。**

**关于「各项超时难以制定」——这个前提只有一半成立：**

- **数据已经有**：`_runtime_cache/metrics/tool_usage.jsonl` 本轮实读 **2,231 行**真实样本（写点 `core/tool_governance.py:160-175`），每行含 `duration_ms`。
- **真正缺的是三件事**：① 聚合口径（按工具 + 能力 + 目标规模档，而非按 URL 高基数）；② **删失处理**（超时是右删失样本，**不能当「耗时 = timeout」**）；③ 冷启动外推规则。

**零样本第一天的规则（一句话）**：用「行为类别先验 + 平台硬顶」两层夹逼——先验表给每个工具类别一个 soft 默认（冷启动即生效，不依赖样本），平台硬顶给一个不可协商的 hard 上限（`min(阶段剩余/10, 600s)`），任务级取 `clamp(soft, 10s, hard)`；**任何情况下都不得用「预测耗时」去降优先级或决定谁先跑**。

### (b) 依据

九坑收敛为 4 类系统根因（`SCHEDULER_FAULT_TOLERANCE_AND_PLATFORM_TIMEOUT.md:17-22`）：

| 类 | 根因 | 覆盖的坑 | 关键代码落点 |
|---|---|---|---|
| **R-A** | 优先级编码失真：把业务档位/价值/紧急度压成一个可被通用数值变换的标量；调权器与业务档位**域不一致** | 坑1（优先级倒置） | `phases_taskgen.py:361`（12/11/10 三档）、`bandit.py:146,148,158`（`max(1, min(10, ...))` 硬夹逼） |
| **R-B** | 预算无预留、无归属：任务在**读**剩余预算时不预留，事后扣减；多个任务各自读到「全额剩余」 | 坑2（预算被大包吃光）、坑3（任务从未执行） | `phases_executor.py:751,766-783`、`:1201-1227`、`smart_queue.py:525-553` |
| **R-C** | 取消/超时传播不闭环：外层 deadline 只取消「自己这一层 await」，子进程与 agent 内部派生 task 逃出取消链 | 坑6（阶段预算对 ReAct 无效，实测卡死 3h57m）、坑8（双实例/僵尸进程） | `phases_executor.py:1705`、`core/tool_registry.py:661`、`:467-487` |
| **R-D** | 失败被降级为「空」：失败/跳过/未执行与「确实没有漏洞」在下游不可区分 | 坑4（落地期蒸发）、坑5（误降级）、坑7（熔断静默空转）、坑9（git 树损坏） | `ai/core.py:769-775`、`core/static_audit.py:227-228`、`phases_executor.py:1473-1483` |

冷启动先验表（`:224-232`，单位 s，soft/hard，全部有 `tool_usage.jsonl` 实测依据）：

| 类别 | 代表工具 | soft | hard | 实测依据 |
|---|---|---|---|---|
| 单包/单点探测 | curl、EHole、fscan | 15 | 60 | curl n=326 p50=4ms p90=50ms max=235ms；fscan n=59 p90=2.8s |
| 轻量爬取 | katana、目录枚举 | 60 | 180 | katana n=172 p90=29ms max=11.2s |
| 模糊测试/参数发现 | ffuf、arjun | 90 / 30 | 300 / 200 | ffuf n=43 p90=256.9s max=257.7s；arjun n=48 p90=5.0s max=181.0s |
| 主动扫描 | nuclei、httpx、nikto | 300 / 60 / 90 | 600 / 120 / 240 | nuclei n=405 p50=120.1s p90=240.2s max=602.1s；httpx n=153 p90=8.5s max=28.5s；nikto n=88 ok=30% |
| 重型扫描 | rustscan、nmap | 60 / 30 | 120 / 60 | rustscan n=59 p90=1.8s max=2.1s；nmap n=222 p90=0.74s max=1.6s |
| URL 收集 | gau、waybackurls | 120 | 240 | gau n=84 p50=18.3s p90=19.8s max=107.6s |
| OOB 协作 | interactsh-client | 10 | 15 | n=101 **ok%=0**，p50=8.1s max=9.0s，因此本机不可达，**应进 deny 名单** |

**与现行配置的错配（`:267-274`）**：nuclei 现 120 vs p90 240.2s/max 602.1s；ffuf 现 120 vs p90 256.9s；arjun 现 30 vs max 181s；**httpx 现 300 偏保守（白等）**。且超时配置只落在 `thirdparty/tools.yaml`（运行时文件，非受管声明），治理权威清单 `tool_directory.yaml` **没有 timeout 字段**；`core/tool_registry.py:1361` 调用点传值会覆盖配置，因此平台化后须改为「**调用点只能调低、不能调高**」。

### (c) 哪些还没做到 / 边界在哪

- **本文档是设计稿，未实施。** 排期表（`:332-343`）里 P0/P1/P2/P3 全部未落地。
- `estimated_max_cost` **需要真实基线**，而今天没有「任务级耗时分布」这一层数据（`tool_usage.jsonl` 只有工具级），因此第一版只能用保守上界，代价是预留过紧、吞吐下降。
- 删失感知需要聚合层新代码：`tool_usage.jsonl` 现有字段里超时混在 `error` 字符串里（`"Timeout after 120s"`），需先归一化为结构化 `timeout_class`。
- **平台层（租户配额/WFQ/成本上限）在本仓库无实现，属跨仓设计。**
- A 类清单候选的**名单外覆盖**未闭合：`_a_set` 只覆盖 20 个 basename；9 条乘最坏 12.5s = 112.5s 大于 force 通道 45s 硬上限，因此**尾部 A 类必然被截断**。

### (d) 下一步（带验收判据）

ROI 判据（`:345-350`）：**先做「能证明对错」的**（可自证的对账 ledger、可离线回放的超时表），**不做「把固定 timeout 再调一遍数值」**。

| 优先级 | 机制 | 治的坑 | 验收判据 |
|---|---|---|---|
| **P0** | 统一取消传播 + 进程组回收 + 硬期限后资源释放验证（Windows `CREATE_NEW_PROCESS_GROUP` + `taskkill /T /F`；POSIX `os.setsid()` + `os.killpg`） | 6, 8 | 注入一个「永不返回的 ReAct」与一个「睡 1h 的子进程」，两者总墙钟 **小于等于硬期限 + 30s**，且无残留子进程 |
| **P0** | 四层对账 ledger + 差集报表（生成→派发→执行→落地，同一组字段 `{task_id, engine, target, param, source, priority_tier, engine_version}`），产出 `_runtime_cache/ledger/reconciliation_failures.jsonl` | 3, 4, 5 | R19 场景（11 条未执行）必须能被精确定位到「哪一层丢的哪几条」——**是逐层差集，不是 total 减 processed 这种聚合推理** |
| **P0** | 失败即失败：熔断跳过产出结构化 `skipped(circuit_open)`；阶段按 `required_capabilities` 判定 OK/DEGRADED/FAILED | 7, 4 | 把 zhipu 熔断跑一轮，阶段报告必须显示 `DEGRADED: llm_unavailable`，**而不是「无漏洞」** |
| **P1** | 原子预算预留 + 四本账 | 2, 3 | 任意一轮扫描结束 `Σ reserved == Σ settled + Σ released`，不等即记 gap |
| **P1** | `PriorityTier(Enum)` 结构化：`GT_DIRECT=0 < FALLBACK=1 < NOPARAM_HINT=2 < PARAM=3 < TARGET=4`（**枚举序与出队序一致**，废掉「数值大者先出队」的反转约定）；bandit 只改 `confidence ∈ [0,1]` 且限幅 ≤20%，**不得触碰 tier** | 1 | 属性测试：随机任务序列下「GT 直连任务出队序号 < 兜底任务出队序号」**100% 成立**；入队时 `tier(GT_DIRECT) < tier(FALLBACK)` 不成立则 **raise**（现状只是注释约定） |
| **P1** | 超时规则落地：治目收 timeout + 删失感知聚合 + 限幅更新（soft/hard 每批变化 ≤20%，hard 单调不减；`n<10` 不更新 soft） | 2, 6 | 离线回放 2,231 行历史；**分位数在删失感知处理前后差异 < 5%** |
| **P2** | finding result schema v2：引擎声明 `evidence_criteria`，校验层按「漏洞类型 × 可用判据」选择组合，**而不是全局 OR** | 4, 5 | 差分回放统计各规则接受率/降级率，任何规则降级率 > 阈值即阻断发布 |
| **P2** | git 失败显式传播 + PID 锁 + 端口预检 | 9, 8 | `git rev-parse --is-inside-work-tree` 先校验，失败携带 `{stderr, cwd, argv, returncode}` **raise**，不再 `return None` |

---

## §6 第 6 问：调度器方向正确吗，与 REA 的理念和架构类似吗，说说优缺点

### (a) 直接回答

**方向是对的，而且已经自发实现了 REA 三个最难的核心动作；与 REA 在「设计意图上」同构——但注意，这个表述已经过裁决收窄，不再称「内核高度同构」。它缺的是 REA 的证据内核，缺了整整一级。**

**已经自发做对的三件事**（这是「不该推翻重来」的根据）：

1. 把「没测到」和「测了没问题」分开：`core/coverage.py:203-204` `clean_claim_allowed` 是唯一允许报告说「干净」的条件；`core/report_generator.py:2069-2077` 对未满足条件逐条给原因、逐个点名 failed/blocked 引擎。
2. 把「未完成的处理管道」和「观测站不住」分开：`core/coverage.py:408-412` `CONFIRMATION_INCONCLUSIVE_REASONS` 与 `CONFIRMATION_BLOCKED_REASONS` 分桶。
3. 把「阶段被掐断」和「没漏洞」分开：`orchestrator.py:2441-2444` 阶段超时写 `pending_review(kind="gap", reason="phase_timeout")` 并附 note「该阶段被 wait_for 中断，阶段内产出可能不完整（**不是『没漏洞』**）」。

**相似度分层**：在「调度/预算/可观测」这一层很高，在「证据/复现/对比」这一层**接近于零**。

### (b) 依据

**20 维度对比表结论**（`SCHEDULER_VS_REA_ARCHITECTURE.md:106-127`）：

| 判定 | 维度 |
|---|---|
| **高度类似** | D7 失败语义分层、D8「没测到」vs「干净」、D9 未完成管道 vs 证据不足 |
| **类似** | D1 目标路由、D15 能力目录、D17 输出有界 |
| **vulnclaw 独有优势** | D3 优先级、D4 老化/饥饿、D5 自适应策略、D20 中断/续跑 |
| **最大差距** | **D10 证据 ID / 引用** |
| **大差距** | D11 快照与回放、D12 变更 CAS、D13 差异分析 |

**10 项关键差距**（`:89-100`，G1–G10）：

| # | 差距 | 一句话 |
|---|---|---|
| **G1** | finding 无证据绑定 | 有 `poc_sha256` 但**缺执行锚**（哪次执行/哪份配置/哪个引擎版本），因此有哈希也定位不到那次执行，**不能被重放校验** |
| G2 | 无 CAS 变更控制 | 全仓 grep `expected_revision` 与 `compare_versions` 均零命中（**仅证明未用这两个符号名，不排除 etag/version/事务/行锁等等价语义**） |
| G3 | 账本写非原子 | 真缺陷收窄为 `core/coverage.py:277-285` 内 `:282` 裸 `open` + `:283` `json.dump`（原子写标准件已存在于 `core/utils.py:5016`） |
| G4 | 无残差未知台账 | `pending_review.py` **全文无 resolve/close/status**，因此**只能追加、不可关闭** |
| G5 | 差异分析缺位 | 只有 `core/baseline.py:597` `compare_with_baseline`（当前 vs 基线响应），没有「两版 finding 集合的语义差异」 |
| G6 | 调度随机性未留痕 | `bandit.py:136` Thompson 采样，因此同目标两次扫描引擎顺序/预算分配不同，且候选集/策略版本/种子未随执行落记录 |
| G7 | 能力可用性未进调度决策 | ToolGov 降级只体现为日志，不参与「该引擎本轮是否值得派」 |
| **G8** | 降级/丢弃分支分散 | `phases_verify.py` **14 个 `_add_finding` 调用点**（`:2307/:2314/:2334/:2368/:2375/:2435/:2477/:2484/:2511/:2529/:2580/:2601/:2615`），因此同一 finding 被多条互不知情的分支各自降级/丢弃；`:2436-2442` 的 `continue` 是承重墙 |
| G9 | 覆盖完整性的「干净」闸门过宽 | `never_ran` 刻意不进 `clean_claim_allowed`（理由：注册表全集噪声） |
| G10 | 单机串行化 | `bundle_sem` 默认 4，并发受限时子预算被排队等待吃掉 |

**vulnclaw 调度器的优势（应保留）**（`:134-140`）：① 显式档位 + 单一优先级事实源（`engine_priority()` 一处定义，未登记引擎自动成为「预算裁减第一目标」）；② 多级保险丝（阶段→任务→bundle 整体→引擎子预算→内层 deadline + kill_margin）；③ 公平性机制（老化加成治「持续补货」型饥饿）；④ 断点续扫与阶段检查点（3h57m 级长跑场景下是刚需）；⑤「没测到」不冒充「干净」已落到报告层；⑥ 待复核台账与「只记录不改判」红线。

**劣势（应换掉或补齐）**（`:143-148`）：① 证据层欠执行标识（G1/G2/G3/G5）；② 降级决策分散在 14 个分支（G8）；③ **预算层数过多导致「预算黑洞」**——预算被吃掉而不留痕，既不是「没找到」也不是「报错了」，而是「根本没排到」；④ 非确定性调度（G6）；⑤ 能力可用性不回灌调度（G7）。

**适用边界**（`:150-154`）：vulnclaw 适用大规模、活靶机、破坏性 payload、需公平性与续跑；REA 适用单目标、单会话、要求结论可复算与可引用的深度分析。**两者互补而非替代，融合点是「证据锚 + 预算双账」**：每个 finding 带 Evidence 引用，每个引擎调用带预算归属行。

### (c) 哪些还没做到 / 边界在哪

- **「内核高度同构」这个表述两模型一致不接受**，已裁决收窄为「设计意图同构、实现不对称，证据层欠一整级」。
- **OPUS 指出「只有调度外壳」低估了现有工作**，已采纳：改为「已有 REA 的调度层，并已有初级状态三分」。
- **3h57m 的因果定性已更正**：外层 `asyncio.wait_for(coro, timeout=budget)`（`orchestrator.py:2434`）**并未在 900s 处掐断**，阶段跑满约 3h57m 后才被判超时，因此属「**预算未真正约束执行**」，不是「预算被内层放大」。心跳 07:51:10→11:48:39 完全静默，指向事件循环被同步阻塞；最可能阻塞点 `ai/dispatcher.py:229` 同步 `get_memory()` 到 `ai/core.py:2374` 同步 `chromadb.PersistentClient`。**另两类原因（同步工具调用 / LLM 客户端内部阻塞）尚未排除。**
- **四处仍未追查**（D9，明确标注为未知）：① `struts2_ognl` 子超时后 finding 的真实去向；② 11 条计数差的逐条归因；③ 静默期事件循环阻塞的确切调用点；④ `pending_review.py` 写路径是否存在并发写者。
- **「去掉 Thompson 采样」已降级**：两模型一致认为无 demonstrated impact，随机性不等于不可信。改为「**先做**候选集+策略版本+种子落记录以支持回放；**再议**是否换确定性 tie-break」。
- **CAS 已不单列为 P 项**（按用途分治）：vulnclaw 台账目前单进程追加式、写冲突频率低。

### (d) 下一步（带验收判据）

| 优先级 | 动作 | 落点 | 验收判据 |
|---|---|---|---|
| **P1** | **finding 加 Evidence 锚**（对应 G1，收益最大） | `orchestrator.py:1691` `_add_finding`（**定义在 orchestrator，不在 phases_verify**）+ `core/coverage.py:53-68/:72-90` + `:282` 换 `atomic_write_text` | `evidence_ref` = 引擎名 + 引擎源码锚 + 请求 URL/参数/payload + 响应 status/长度/正文 sha256 + 引擎代码 sha256。**判据沿用 MEMORY.md A.3：「拿掉被守护那行会红吗？不红 = 零检测力」** |
| **P2** | 「未做过的分析」升为残差未知台账，**三维结构**：缺口对象 + 原因 + 生命周期（open → 复核中 → 已归因/已关闭/**无法判断**） | `pending_review.py:36-70+` REASONS 新增 `coverage_gap`/`budget_exhausted`/`tool_unavailable`；在 `phases_executor.py:1473-1483`、`:1504-1518`、`orchestrator.py:2436-2444` 三处统一登记 | **不要把「缺口类型」直接当「状态」用**；三态语义（未做/证据不足/被推翻）复用已有雏形 `coverage.py:408-412` |
| **P3** | 双账制：调度预算账 + 覆盖证据账分离 | `phases_executor.py:1196-1236`、`:1215-1227` | 每个任务加「预算归属行」（被谁挤掉、排队多久、被哪层 timeout 掐死），因此**「没排到」必须像「排到了但没发现」一样可见** |
| **P4** | 调度随机性留痕（**先记录再议替换**） | `bandit.py:136` | 同一目标连跑两次的 `engine_bundle` 引擎集合与执行序**逐项一致**（可回放/可解释） |
| **P5** | 报告层加「两版扫描差异」四分类（新增/消失/类型变化/证据变化） | `report_generator.py:1000`（HTML）、`:1457`（Markdown） | **归因允许「原因未知」这一合法结论**（显式写 `unknown_reason`），**不得默认归为「已修复」或「干净」** |

---

## §7 第 7 问：扫描器内部 agent 是否没有必要，要不要学 REA 让 AI code 直接按规则使用各种工具

### (a) 直接回答

**结论：需要 agent，但需要的不是「让模型接管扫描」，而是「让模型在确定性护栏内建议下一步探测」。近期生产默认是 S1（确定性流水线 + 修好底座），S2（受限 agent 提议层）做可一键关闭的增量实验，S3（全 agent 编排）不进生产。**

**为什么不能照搬 REA 的「AI 直接选工具干活」——不是工程量差异，是语义差异**（`INTERNAL_AGENT_NECESSITY_AND_REA_PARITY.md:236-244`）：

| 维度 | REA | vulnclaw |
|---|---|---|
| 分析对象 | 本地制品，分析期间**不变** | **活目标，扫描期间会变**（WAF 封 IP、rate limit、临时页面、会话过期），因此「重试直到稳定」的逻辑不可迁移 |
| 爆炸半径 | 本地（Frida/GDB 失败可重启，payload 不外发） | **远端（payload 发出去撤不回，WAF 封禁是真实副作用）** |
| 失败代价 | 「分析不完整」 | **「FP 进基线、回归脚本失效」** |
| 调度权 | **模型选工具** | **程序选工具**（`engines/base.py:782/:793` 固定 check/scan 接口，编排固定 9 阶段）——**这是核心分歧点** |
| 工具契约 | 描述自带 `effects`/`limitations`/`availability_code`/证据形状 | `tool_directory.yaml` 每个工具只有 `capability`/`ver`/`danger` 三字段，因此**信息量差一个数量级** |
| 治理网 | 工具签名自带声明 | `run_tool` + `tool_governance.py:325/337/346/367`，因此**vulnclaw 的执行治理比 REA 更强，缺的是「给模型读的契约」** |

**三条硬边界**（`:47-51`）：① **执行权永不给模型**（模型只能输出结构化提案，过确定性门卫，执行器二次核验）；② **不确定就记 unknown，不许猜 hit**；③ **agent 未执行不等于检测完成**。

### (b) 依据

**现状盘点（六种 agent 形态）**（`:63-70`）+ 一个决定性的实测数字：

自适应账本 `_runtime_cache/audit/action_outcomes.jsonl` 本轮实读 **651 行**，`prediction_outcome = {not_executed 340, inconclusive 308, **hit 0**}`，`empty_prediction = 340`，因此**零 hit、约 53% 从未执行、100% 是既有契约动作而非 LLM 提案**，即「agent 自适应」这条线**至今没跑过一次完整闭环**。

结构性缺陷（`:88-96`）：① 派生 agent 丢上下文参数（`dispatcher.py:2364` `spawn(self, role, parent_addr="root", focus=None)` 无 `max_paths`/预算字段）；② 扫描 profile 被硬编码字典架空（`phases_taskgen.py:1641`）；③ 无残余未知台账；④ 流式验证有 290 行死重复（`orchestrator_stream.py` 的 `StreamVerifyMixin` **未被 orchestrator 导入**，生产实现已内联）；⑤ `is_ai_enabled()`（`ai/core.py:408`）判据是「模型池是否为空」，**不判断当前是否全部熔断**，因此熔断期间 agent 框架仍接任务、产空结果、烧完整 phase 预算——**这正是 R23 卡死 3h57m 整轮作废的机制**。

**S1/S2/S3 八维对比**（`:365-374`）：S3 的检出率上限「高但不可验证」，误报风险高，可复现性低，**且 FP 进基线会让回归口径失效**。

**S2 上线前置条件（缺一不可）**（`:380-387`）：① 每轮扫描都能停止、保存、解释遗漏；② 门卫实际可执行且自身异常 fail-closed；③ 证据状态可追踪；④ **同预算对照实验有明确收益**（确定性 vs 规则/bandit vs LLM 三组，匹配请求数与时间预算，多次运行，报告检出/误报/覆盖/耗时/成本/波动，并单独测提示注入与运行中熔断表现）。**若第 4 条无收益，保留 S1 是合理终局——不要因为架构「更先进」而保留无收益的复杂度。**

**REA 可迁移的两件东西**：① 工具契约从三字段扩到八字段（`when_to_use` / `evidence_shape` / `limitations` / `blast_radius` / `idempotency` / `max_calls_per_scan` / `expected_discriminating_result` / `requires_prerequisite`）——**且安全限制必须由执行器读同一契约强制，不能只写给人看**；② 残余未知台账（`record_unknown` / `verify_unknown_resolution` 范式），与既有 `not_executed` 口径并存：**动作级 `not_executed` 不产生未知项，未知项也不产生 `miss`**。

### (c) 哪些还没做到 / 边界在哪

- **推荐 S2 不等于证明需要 agent。** GPT 原文是「现有证据**不足以证明它『必须有 agent』**……应把它定义为**可撤销、可降级**的自适应探测策略，而不是新的控制中枢」；OPUS 则指中间态设计「建立在一个已经损坏的地基上」。裁决为「先修底座 + 对照实验再定」。
- **bandit 不能作为 agent 基础设施的论据**（采纳 OPUS）：hits=0 即反馈回路从未闭合，「在沙地建楼」。
- **门卫 G8 有 fail-open 风险**（OPUS 指出、本文确认）：`adaptive_actions.py:313` `validate_proposal` 内部若抛异常，调用方不知道算通过还是拒绝。对照 `dispatcher.py:1322-1326` DangerGuard 的既有正确做法（「fail-closed——门卫自身异常时**不得放行**」），应在外层补同样的 try/except。
- **sqlmap 不进首批也不进灰区**（两模型一致，但理由不同）：GPT 说「无 `--os-shell` 不足以证明低风险」，OPUS 归灰区需人工批。**最终不进**——sqlmap 的行为面无法用白名单参数穷举，而 `is_danger_allowed` 只按 `danger` 字段一刀切，`guarded` 级不等于参数级受控。
- **现有评分把「证据长度」当「证据强度」**（`phases_executor.py:2246` docstring：`证据强度 = severity 权重 × 100 + 证据文本长度（上限 300）/10 + payload(20) + AI 判定(10)`），因此长错误页会压过短而有效的回显，AI 判定还能给自己 +10。已裁决**降级为「仅用于排序」**，排序/去重/确认三件事分开。

### (d) 下一步（带验收判据）

**前置 0（不是建议，是准入条件）：先修底座，不修不许上 S2。**

| # | 事项 | 工作量 | 验收判据 |
|---|---|---|---|
| 1 | **统一 deadline 到「排队 + 执行 + 重试 + 子进程」全链**，每步用剩余时间 | 2-3 天 | 注入一个「永不返回」的引擎，断言总时长 **小于等于预算 + 收尾余量**，且报告落盘 |
| 2 | **finding 与报告增量持久化** | 2 天 | 扫描中途 kill，断言已确认 finding 不丢、`not_executed` 不被记成 `miss` |
| 3 | **修 `phases_taskgen.py:1641` 硬编码引擎优先级字典** | 1-2 天 | 同 profile 两次运行产出任务集一致；`ai_mode=0` 下 profile 过滤仍生效。**风险已标注：可能改变现有任务集与检出率基线，必须配合 P0-1 ledger 重扫对比** |
| 4 | **修自适应反馈回路**：让提案能被真正执行并落出 `hit` | 3-5 天 | 连续跑 3 轮，断言账本出现非空 `hit`；同时断言目标侧请求数不超上限。**会让历史上约 53% 的 not_executed 变成真实执行，目标侧请求量上升** |
| 5 | **补 LLM 熔断可观测性 + 显式降级状态** | 2 天 | 熔断后断言：agent 阶段标 `skipped_lm_unavailable`（**不是 completed**）、报告顶部显示降级、`not_executed` 分因计数 |

**实施顺序**：修底座 → 建契约（tool_directory.yaml 扩字段）+ 类型化适配器（只做 2 个动作：HTTP 差分、ffuf 小枚举）→ 建门卫扩展（G1-G8 全绿）+ 双层接口 + 审计 JSONL → 修反馈回路，跑同预算三组对照实验 → 有收益则扩到 6 个首批动作，**无收益则停在 S1，保留契约与门卫（它们对 S1 也有价值）**。

---

## §8 第 8 问：统计已融合的工具、purge 更新怎么处理、各工具怎么融合、融合是否易出错、架构 60-80 分的满分答案与可行方案

### (a) 直接回答

**（1）已融合工具统计**（`TOOL_FUSION_AND_UPDATE_POLICY.md`，治目 `tool_directory.yaml` 为唯一权威）：

- 工具总数 **30**，danger：safe 21 / guarded 9；版本钉死 13，因此 **UNPINNED 17**，`pin_rate 0.433`，`GOVERNANCE score 81`。
- `tool_available()` 活体探测：**26/30 可用**；不可用 4 个：`semgrep`、`codeql`（本机无二进制）、`__ctf_fixture__`、`__ctf_scanner__`（后两个是**故意的测试夹具**，在 `core/tool_registry.py:1313` 被 `run_tool` 特判）。
- 能力链覆盖：16 条能力，25/30 工具至少进 1 条链；**未进任何链**的 5 个：`anew`、`cdncheck`、`unfurl` + 两个夹具；`cross_check` 的 `candidates` 为空数组（**设计如此**，commix 不可安装）。
- **`pin_rate 0.433 / score 81` 这两个数不能当覆盖率读**——`pin_rate` 是版本钉死率，`score` 是治理配置分，分母是**声明数**而非实执行数。

**（2）四种融合形态（按治理强度，不按数量）**：

| 形态 | 执行入口 | 治理钩子 | 实例 |
|---|---|---|---|
| **A 治理执行** | `core/tool_registry.py:1028` `run_tool()` | 有 `pre_run`/`post_run` | nuclei, katana, rad, ffuf, subfinder, EHole, nmap, rustscan, fscan, nikto, arjun, gitleaks, cdncheck, anew, unfurl, gau, httpx, interactsh-client, wevtutil + AI 层全部 `CLITool` |
| **B 治理解析 + 自建子进程** | `get_tool_path()` 到适配器 `subprocess.*` | 无 pre/post_run | trivy, sqlmap, semgrep, codeql, slither |
| **C AI 层声明** | `ai/tools.py:239` `CLITool.execute()` 到 `run_tool` | 有（经 A） | dalfox, naabu, curl |
| **D 死声明** | 无 | 无 | **amass**（`src/` 内零调用，9 处出现全在治目 YAML） |

**（3）融合是否容易出错——是，而且已经系统性地出过。** 核心病灶一句话：**「声明不等于接线」**。

- `register_handler` 全项目**唯一**调用点 `capability_dispatch.py:33`；`dispatch(` 唯一真实调用点 `modules/recon.py:1691`，因此 **16 条能力链只有 `port_scan` 一条真进链式调度**，其余 15 条只是 YAML 数据。
- 直连 `subprocess` **38 处 / 31 文件**（余量只有 2，基线 40），其中 **11 处（29%）在 5 个适配器里完全绕过 `tool_governance`**。
- **`rc==0` + 空输出 = 假成功**：`_judge_tool_success`（`core/tool_registry.py:1006-1016`）无声明就 `return rc==0`；治目/thirdparty 里除 EHole 外**没有任何工具声明 `ok_returncodes`/`fail_output_markers`**。
- 可用性门口径不一致：`ai/tools.py:341` 用 `get_tool_path` 而非 `tool_available`，与项目铁律（`modules/recon.py:588-595` 记录的历史缺陷）不一致。
- 报告漂移：实测 `pin_rate 0.433 / score 81 / UNPINNED 17`，而 `docs/reports/TOOL_GOVERNANCE.md` 仍写 `0.467 / 82 / 16`。

**（4）purge 更新怎么处理**——本机 purge **并非原版**，且**更新一旦发生，本地补丁必然被回滚**：

- `lib/index.js`（108,795 B，sha256 前缀 `06427cce9b33d9c9`）等于本地补丁包 `patched/index.js`，不等于 `pristine/index.js`（108,331 B，sha `a72b38c936a167cd`）；额外多出 `lib/cwd-variable.js`（5,042 B）。本轮实读 `~/.dsh/dsh-purge/override-state.json` = `{customized: false, ...}`，因此**文件已改、元数据说没改**。
- `lib/update.js:20-32` 的 `COPY_NAMES` **含 `"lib"`**，`:893-911` overlay 先 `rm -rf lib` 再 `cp`，因此**一次手动更新就会整目录覆盖、回滚补丁**。
- 但 `:1112-1119` `autoUpdateIfNeeded()` **恒返回 `{auto:true, skipped:"manual-only", hasUpdate:false}`**，因此启动永不自动升级，回滚是**低频人工风险**（这是文档对「purge 更新策略排第 1」的自我修正，降为第 3 项）。
- **真正更严重的不是回滚，是「元数据说谎」**：`customized:false` 会让任何「按 customized 决定是否重放补丁/是否信任安装」的逻辑判断错误。
- 另：`stamp` 只在 `reapply` 成功后写（`:1021-1030`），因此重放失败则下次还会重复失败。
- 桥接契约保护现状：**零**。`scripts/purge_bridge.py` 定义了 schema（`vulnclaw.purge_bridge/1`）、5 个退出码（0/1/2/3/4）、固定 `ENVELOPE_KEYS`，但 purge 侧对 `vulnclaw|purge_bridge` 的 grep **0 命中**，`tests/` 里 grep 也 **0 命中**，因此契约只有定义方，没有校验方，也没有消费方。

**（5）架构 60-80 分的满分答案**——**先说一句最重要的：那两套评分自身算术都不闭合，禁止做减法。**

- 外部评审 62/100：五维度加权**原表五行相加 = 22.0+16.3+10.5+7.5+8.0 = 64.3**，与表底写死的 62 不一致；按未舍入分数算 = 88×0.25+65×0.25+35×0.30+75×0.10+80×0.10 = **64.25**。因此保留 62 作为「外部评审口头结论」原样引用，**所有「还差多少分」的推算一律以 64.25 为基准**。
- 自评 78/100：8.4/7.4/7.6/7.8/6.6 算术平均 = 7.56，即 **75.6**，与所写 78 差 2.4 分。
- 因此 **78 减 62 = 16 这个差值本身无意义**：维度不可一一映射（自评有「引擎覆盖」「生产成熟度」两维外部没有；外部有「低误报纪律」「可观测性」自评没有），且「检测有效性」一个是端到端实测召回、一个是机制完备度。

**满分最短路径**（`ARCHITECTURE_FULL_SCORE_PLAN.md:15-21`）：先在「检测有效性」这一个维度上把「靶场 98.6%」换成「多靶场 + 版本扰动（VPHR）口径下的可复算召回率」，再补「按 task_id 的四层对账 ledger」——这两件事做完，权重最大的 30% 与次大的 25% 同时具备可证明的满分证据；其余三维度的满分都建立在这两项之上。**理由（纯算术）：检测有效性权重 30%、当前 35 分，是唯一「一项就拉低 19.5 分」的维度**——而它之所以只有 35 分，**不是因为扫描器扫不出来**（靶场口径已 98.6%），**而是因为没有一个能被第三方接受的口径**。

**明确不追求满分的 8 项及理由**（`:315-322`）：① 「检测有效性 100%」——开放世界不可判定，追求字面 100% 必然导向过拟合；② 「FP = 0」——会把「不报告/转未知/缩小覆盖」变成最优策略，合理目标是「独立负样本集误报率 ≤2% + 置信上界」；③ 多靶场验证——本机**硬约束**（无 WSL、Docker daemon 起不来），应登记为「阻塞项」而非「整改项」；④ 平台化/多租户——跨仓设计；⑤ 16 条能力链全部真调度——`cross_check` 故意为空，合理目标是「启用的链全跑通 + 禁用的链有显式原因」；⑥ 直连 subprocess 降到 0——基线 40/余量 2 是防增长红线，不是清零目标；⑦ run-to-run 波动归零——应先有误差棒再谈收敛；⑧ S3 全 agent 编排。

### (b) 依据

- 工具清点与四种形态：`TOOL_FUSION_AND_UPDATE_POLICY.md:26-31`、`:79-82`。
- 直连 subprocess 38 处/31 文件、余量 2（守卫基线 `tests/test_tool_wiring_regressions.py:792` `_SRC_SUBPROCESS_BASELINE=40`、`:805` `_ALLOWED_SRC_MARGIN=frozenset({2})`）：同文档 `:15`、`:84-107`。
- 失败模式 F1–F8 全部有实证：同文档 `:121-130`。
- purge 事实：同文档 `:166-173`、`:175-188`、`:189-193`。
- 融合出错历史：`docs/records/incidents/` 共 114 份，其中工具相关 24 份，四类根因（把「声明」当「接线」/ 治理只做解析不参与调度 / 结果契约缺失 / 守卫用子串判据）：同文档 `:136-156`。
- 评分口径：`ARCHITECTURE_FULL_SCORE_PLAN.md:29-40`、`:44-58`、`:126-154`。
- 双模型评审（24 条判定）：同文档 `:341-375`，**二值口径：采纳 22 / 不采纳 4**。

### (c) 哪些还没做到 / 边界在哪

- **「第 8 项任务本身」在 8 项汇总里曾标注为未落盘**（`SYNTHESIS_EIGHT_TASKS.md:29-43` 核对过程：无落盘文档、无任务书、无编号可考）。本轮你给了第 8 问原话，已按「工具融合 + purge 更新 + 架构满分」三段落盘；但**「8 项任务」的权威编号清单在仓库内仍不存在**，若你心里的第 8 项是别的主题，本文后段可能对不上。
- **所有改进项都是设计稿，未实施**（R-1）。落地前必须逐条复核行号是否漂移。
- **`anew`/`unfurl`/`gitleaks` 的「空输出是否正常」未定性**，因此第 2 步的 opt-out 名单可能不准。
- **`dalfox`/`naabu`/`curl` 的 AI 层是否真被用过，无调用日志可查**，因此归为「声明口径不清」而非「死声明」的定性可能偏保守。
- **purge 补丁的「适用前置版本」未知**：补丁包里没有机器可读的版本约束字段。
- `docs/reports/PURGE_INTEGRATION.md` 声明的 75 个 bash 块实测 78 个，文档已漂移（该文件不在 git 跟踪内）。

### (d) 下一步（带验收判据）

**工具融合落地顺序**（原则：**先让「执行」可信，再让「声明」诚实，最后才谈「能力链扩张」**）：

| 步 | 做什么 | 验收判据 |
|---|---|---|
| **1** | 给 5 个适配器（codeql/semgrep/slither/trivy/sqlmap）接入 `pre_run`/`post_run`；加**比例型**断言（当前 11/38 = 29%） | `pytest -o addopts="" tests/test_tool_wiring_regressions.py -q` 全绿；新断言在「故意新增一处无治理直连」时**变红**（注入式反证，不能只看绿灯）；`_SRC_SUBPROCESS_BASELINE=40` 与 `_ALLOWED_SRC_MARGIN={2}` **不动** |
| **2** | `_judge_tool_success` 加默认规则「`rc==0` 且输出为空即失败（可执行但无结果）」，stdin 型工具显式 opt-out | {gau 兜底, anew, unfurl} 乘 {rc0+空, rc0+有输出, rc≠0} 共 9 用例全绿；新增守卫「rc=0 且 stdout 为空必须留下可检索的告警」 |
| **3** | purge 更新可信 + 桥接契约测试：元数据反映真实文件；更新前**校验补丁适用性**（比对 pristine sha 与补丁包声明的前置版本，不匹配则拒绝重放并明确报错） | 人为把 `lib/index.js` 改成「已改但 `customized:false`」，一致性校验**必须报错**；人为制造 `runReapplyChild` 失败，**stamp 不得写入**且下次会重试而非静默跳过 |
| **4** | 清死声明 + 统一可用性门：`amass` 下线；`dalfox`/`naabu`/`curl` 标 `declared_not_wired` 或改 `text_only`；`ai/tools.py:341` 改 `tool_available` | `test_directory_is_single_source_of_truth`（`:736`）**仍然全绿**；**删声明导致的「覆盖率上升」必须被报告显式标注** |
| **5** | 让能力链真正被调度：为 `sast`/`endpoint_discovery`/`dir_brute`/`secret_scan` 各注册 handler | 新守卫「每条 non-empty 的 `capabilities.*.candidates` 至少有一个 handler」；`cross_check` 这类故意为空的链必须在守卫白名单里显式列出 |
| **6** | 报告口径与漂移治理：四指标分列（声明数/已安装数/已验证执行数/能力链覆盖率） | `docs/reports/TOOL_GOVERNANCE.md` 连续两次生成内容稳定（除时间戳） |

**架构满分路线（按 ROI）**：

| 档 | 整改项 | 工作量 | 验收判据 |
|---|---|---|---|
| **P0-A** | 四层对账 ledger + 差集报表 | 5–8 人日 | 离线重放断言孤儿 task_id = 0、无理由消失 = 0；`engine_hits/published/report_findings` 三口径**可逐条解释** |
| **P0-B** | 统一取消传播 + 进程组回收 + 硬期限后资源释放验证 | 6–10 人日 | 注入 sleep 挂死：budget×1.1 内退出、无残留进程、已产出结果可读；**不得再现 R23 的 3h57m** |
| **P0-C** | 失败即失败（不许把失败降级为「空」） | 3–5 人日 | 新用例 `test_rc0_empty_output_fail`；熔断跳过产出结构化 `skipped(circuit_open)`；阶段上传 DEGRADED/FAILED |
| **P0-D** | `pending_review` 可关闭 + 报告 guidance | 3–5 人日 | `tests/test_pending_review_lifecycle.py`：open 到复核中到已归因/已关闭/**无法判断** 四态可迁移且留痕可重放 |
| **P0-E** | 评测口径可配置化 + `min_severity` 对账 | 3–5 人日 | 断言「GT 要求 High、产出 Medium」**被对账捕获**；「关闭某能力后检出率」从离线集合差升级为真重扫 |
| **P0-F** | **报告自动化进 CI（全表 ROI 最高，1–2 人日消掉 P2 整档）** | 1–2 人日 | CI 重生成 `git diff --stat docs/reports/` = 0；快照内含生成时间 + commit + 口径 |
| **P1-A** | **VPHR 版本扰动对照实验**（唯一推荐的抗过拟合主指标） | 4–6 人日 | `calc_vphr.py` ≥ 0.6；A 类贡献在扰动后归零；**不需新 GT、不需改真值表** |
| **P1-B** | 配置清理 + 守卫改 AST | 4–6 人日 | `audit_settings_coverage.py` 零消费字段 = 0；动态拼名 f-string 形态**被检出**（阳性对照，当前逃逸） |
| **P1-C** | 工具成功语义契约 + 适配器补治理 | 5–8 人日 | subprocess 直连 ≤ 2；`test_directory_is_single_source_of_truth` 全绿 |
| **P1-D** | 能力链真被调度（移除对「恰好有队列 + 恰好有循环」的隐式依赖） | 5–8 人日 | 16 条链逐条回放：recon 阶段/无运行循环/延迟建队列三种情形均最终消费 |
| **P1-E** | finding 加 Evidence 执行锚 | 5–8 人日 | 拿掉被守护那行会红吗？不红 = 零检测力 |
| **P1-F** | 原子预算预留 + `PriorityTier` 结构化 | 4–6 人日 | `Σreserved == Σsettled + Σreleased`；废掉「大者先出」反转约定 |
| **P2-A** | lab 常量外置 + 37 个测试参数化 | 10–15 人日 | 测试内 `127.0.0.1:8090` 硬编码行数 < 10；55/72 上探且可复算 |
| **P2-B** | 未知漏洞方案 A→C→B | 6–9 人日 | 每阶段先过离线反例，再过留出集 |
| **P2-C** | 修 slug 化 + 业务语义端点改内容/行为发现 | 2–3 人日 | 命名型缺口收敛；真缺口只剩语义型 |
| **P2-D** | 双账制 + 报告层两版扫描差异 | 4–6 人日 | 归因允许「原因未知」，**不得默认归为「已修复/干净」** |
| **P2-E** | 超时规则收进治目 + 删失感知聚合 | 3–5 人日 | 重算后可回放验证；**超时是右删失数据，不得记耗时 = timeout** |

---

## §9 一张总表

| # | 问题 | 结论（一句话） | 落盘文档 | 状态 |
|---|---|---|---|---|
| 1 | 完成先前尽力的剩余任务 | 8 份设计文档 + 评审 + severity/漏斗新发现全部落盘；**但 `/dom-xss` 修复未获端到端证实（R29/R30 均中止），git 对象库有历史损伤** | `.codebuddy/memory/2026-10-23.md`、`SEVERITY_RECONCILIATION_GAP.md` | **部分解决** |
| 2 | 换靶场检出率下降的解决方案 | 已量化掉到 55/72 = 76.4%（17 条候选集层不可达，语义型 5 + 命名型 12）；解法 = 常量外置可关断 + 换不依赖靶场的指标 + 解除测试固化，**且必须先建独立泛化集/等价改名集** | `GENERALIZATION_ANTI_OVERFIT.md` | **部分解决** |
| 3 | 检出率是否大多由 CVE 库匹配出来；能否关库测真实能力 | **是，约 61 个百分点来自知识库/签名族**；只留 B = 25/72 = 0.3472，硬门 7/72 = 0.0972；关库方向对但**缺开关、对账器无 `--engine-denylist`**，当前只能做离线集合差（上界） | `CAPABILITY_ISOLATION_AND_REAL_CAPABILITY.md` | **部分解决** |
| 4 | 现实中漏洞是库内多还是未记录多；未记录怎么检 | 分 A/B/C 三档；KEV 1,754 条中仅 31.5% 是 2024 后新发布（**但 KEV 仅占全库 0.43%，采样偏差必须声明**）；检测未记录漏洞靠「关系判据（无固定 payload 签名）」而非更大的库 | `UNKNOWN_VULN_DETECTION.md` | **部分解决** |
| 5 | 调度器防出错 + 平台化超时 | 病根是「没有权威账本」而非「慢」；九坑收敛为 R-A/R-B/R-C/R-D 四类；超时数据已有 2,231 行，缺的是聚合口径 + **删失处理** + 冷启动外推 | `SCHEDULER_FAULT_TOLERANCE_AND_PLATFORM_TIMEOUT.md` | **部分解决** |
| 6 | 调度器方向对吗，与 REA 类似吗，优缺点 | **方向对、设计意图同构（已收窄，不再称「内核高度同构」）、实现不对称，证据层欠一整级**；20 维度中 3 项高度类似、3 项类似、4 项独有优势、4 项大差距 | `SCHEDULER_VS_REA_ARCHITECTURE.md` | **部分解决** |
| 7 | 内部 agent 是否必要；要不要学 REA 让 AI 直接用工具 | **需要的是「在确定性护栏内建议下一步探测」，不是让模型接管执行**；S1 生产默认、S2 可关实验、S3 不进生产；且**必须先修执行底座** | `INTERNAL_AGENT_NECESSITY_AND_REA_PARITY.md` | **部分解决** |
| 8 | 工具融合统计 + purge 更新 + 融合易错性 + 架构满分方案 | 30 工具/26 可用/16 条能力链只有 `port_scan` 真进调度；purge 非原版且更新会 `rm -rf lib` 回滚补丁（**更严重是元数据 `customized:false` 说谎**）；满分最短路径 = 换检测有效性口径 + 四层对账 ledger | `TOOL_FUSION_AND_UPDATE_POLICY.md`、`ARCHITECTURE_FULL_SCORE_PLAN.md` | **部分解决** |

**统计：已解决 0 问 / 部分解决 8 问 / 仍是缺口 0 问。**

> 这个「全是部分解决」的结果本身是个信号：8 份文档**全部是设计稿，没有一份进入实施**。真正「已解决」的只有靶场内 type 命中这一档（98.6%，有对账脚本背书），而它恰好是三档里最不可外推的一档。

---

## §10 已知的坑与矛盾（如实列，不许粉饰）

| # | 矛盾 | 具体内容 | 现状 |
|---|---|---|---|
| **1** | **两套评分自身算术都不闭合** | 外部 62 表五行加权实为 **64.3**（未舍入 **64.25**）；自评 78 五维均值实为 7.56 即 **75.6** | 因此**禁止做 78 减 62 = 16 的减法**。保留 62 原样引用，「还差多少分」一律以 64.25 为基准 |
| **2** | **引擎数量五口径并存** | **87 / 91 / 95 / 96(enabled) / 97(discovered)** | 本文不裁定，全部并列披露。R28 报告实测 `{discovered 97, instantiated 96, enabled 96, failed []}` |
| **3** | **检出率 0.9583 vs 0.0972 未统一** | 端点命中 69/72 = 0.9583（R24）vs confirm+likely 硬门 7/72 = 0.0972；另有 A 41→46/72、B 26→25/72 随归因脚本版本变化 | 未裁决。两个口径**必须并列披露**，不能单选；引用「只留 B 类」须标明是 `a5_attrib.py` 还是 `final_attrib.py` 口径 |
| **4** | **nuclei「零产出 vs 没跑完」处置方向相反** | CAP 判定「不是零命中，是超时未完成」，把「关掉 nuclei 检出率不变」降为**待验假设**；REA 文档记 r23 中 nuclei 连续失败 7 次后降级 600s（把失败当工具不可用处理） | **未裁决**，需 ARM1c（放宽到 3600s）实验终结 |
| **5** | **防过拟合文档 §9 已废止正文两个数** | §3.1 的 `recon.py 46` 与 `79 处` **废止**，采信 **49 / 82**（剔除 `package-lock.json` 则 48 / 81）；「假性缺口 12 条」称谓**废止**，17 条全部计入 | 已裁决（§9.4 九条口径修订）。**引用该文档必须用 §9 的值，不能用正文 0–8 节的值** |
| **6** | **漏斗账本四 target 无一自洽** | 本轮实读 `finding_funnel.jsonl`（35 行）：末行各 target 残差 = `hits − published − Σdropped`，即 18101 残差 **+7**、18102 **+5**、18099 **+7**、**8090 残差 −102**（`1034 − 204 − 932`）；且 8090 `published 204 > report_findings 202`。8090 的 30 行里 **27 行残差非零** | **未查明**。可能原因：跨时间窗累加、去重与发布重叠、或字段口径不同源。这是 P0-A 落地时必须先回答的问题 |
| **7** | **severity 口径缺口** | GT 72 端点 **100% 带 `min_severity`**（本轮实读 `grep -c min_severity scripts/local_lab.py` = **72**），而 `detect_regression.py` grep `min_severity|severity` **零命中**，因此该判据从未被校验。11 条 BELOW 归因：**A(GT 不合理)5 / B(降级销毁影响面)4 / C(引擎保守)2，无一条是引擎漏报**，全是 TP。同轮叠加 severity 门槛后读数 **76.39%**（当前 severity）/ **80.56%**（引擎原判），与 98.6% 差 18~22 个百分点 | 已落盘 `SEVERITY_RECONCILIATION_GAP.md`。**注：E 的探针已废弃（有子串匹配缺陷），引用其结论时用报告内的修正值，不要用探针原始值（43/10/19）** |
| **8** | **`/dom-xss` 修复未获端到端证实** | 修复已落盘（`phases_verify.py:215-231/:323-326` + `tests/test_dom_xss_static_signal.py` 6 例，三守卫共 20 passed）；R29 日志证明 `Bundle 保留结果： XSS-DOM型(dom_xss)`（bundle 预检这关过了），但全日志无该 finding 后续记录、无报告；R30 01:33 后死亡也无报告 | **未闭环**。当前权威基线仍是 R28 |
| **9** | **双模型评审同源** | 所有评审走同一聚合端点 `https://e3s8.com/v1/chat/completions`，属「两个模型的独立实例」，**不等于两家原厂模型** | 因此「两模型一致」**不构成独立第三方背书**。且已发生评审产物互相覆盖事故（`llm_review.py` 原把输出名写死为 `review_<model>.md`，已加 `--out-prefix` 必修） |
| **10** | **缺唯一权威口径定义文件** | 项目级事实表（`PROJECT_RECORD.md:3`）最后整理 **2026-09-13**，7 份设计文档均为 **2026-10-22**，比项目级事实表旧约 5 周 | 在其出现之前，任何跨文档比较都须标注**口径来源 + 日期 + 靶场** |
| **11** | **`pending_review` 不可关闭** | `core/pending_review.py` 实测只有 `reason_cn`/`_hint_for`/`build_entry`/`summarize`/`to_markdown` 五个函数，**无 resolve/close/status** | 只能追加、不可关闭，因此降级 finding 进了台账就出不来，人工复核无闭环 |
| **12** | **「total 相等」不证明集合相等** | R28 `total_tasks 158 / processed_tasks 158` 相等，但一条重复 + 一条遗漏也能相等 | 对账必须比 **ID 集合**，不能比计数 |
| **13** | **报告层文档全面过期** | `TEST_GAP.md`（mtime 10-18）实测 288 测试文件/4538 函数；`engine_disposition_report.md`（mtime 10-06）记 87；`engine_registry_matrix.md:7` 记 95；`TOOL_GOVERNANCE.md`（mtime 10-06）记 0.467/82/16 vs 实测 0.433/81/17 | 全部为脚本生成的旧快照 |
| **14** | **AI 全程熔断改变降级行为** | R28 多条 `ai_verdict` 是「Bundle解析失败，采用规则结果」「LLM降级」，`_ai_degraded=True`；R29 日志尾部同样见 `连续 41 次 LLM 调用失败 到 改走静态降级判定` | 因此**即使重扫成功，AI 不可用也会改变降级行为，R28 的 B 类 severity 条数不可直接对比** |

---

## §11 给用户的下一步建议（按 ROI 排序，最多 5 条）

| # | 建议 | 为什么是它 | 验收判据 |
|---|---|---|---|
| **1** | **先跑通一次完整扫描并拿到 `/dom-xss` 的端到端结果**（R31） | 这是**唯一一件「不做的话其他全部测不准」的事**：当前权威基线 R28 的代码状态已经变了（dom_xss 分支 + 三守卫 + stdin 守卫 + OOB 去重粒度修复），而 R29/R30 都死了。**没有一条新鲜的基线，后面所有对比实验都缺对照组** | 产出 R31 报告；`detect_regression.py --no-scan` 复算 TP/FN；FN 集合不含 `/dom-xss`；顺带记录 run-to-run 波动（当前完全未知） |
| **2** | **把 `docs/reports/*.md` 自动化接进 CI**（P0-F，1–2 人日） | **全表 ROI 最高**：1–2 人日消掉整个 P2 文档可信度档。当前 `TEST_GAP`/`engine_disposition_report`/`TOOL_GOVERNANCE` 三份全是旧快照，引擎数量五口径并存的直接原因就是「没有机器在管这些数字」 | CI 重生成 `git diff --stat docs/reports/` = 0（或仅时间戳行）；快照内含生成时间 + commit + 统计口径 |
| **3** | **落四层对账 ledger**（P0-A） | 它是「能自证对错」的那一类：可算出差集、可离线重放，不依赖「跑一次看效果」。当前漏斗账本 35 行里四 target 无一自洽、`pending_review` 不可关闭、14 个 `_add_finding` 分支各自决定 finding 命运，**这些全都是「丢了没人知道」的同一种病** | 离线重放断言孤儿 task_id = 0、无理由消失 = 0；`engine_hits/published/report_findings` 三口径可逐条解释；R19 的 11 条能被指名消失在哪一层 |
| **4** | **补能力隔离开关 + 对账器 `--engine-denylist`，然后跑 ARM1.5 知识库投毒** | 这是把你第 3 问的直觉变成可复现实验的唯一路径。当前「只留 B = 25/72」只是**离线集合差的上界**，ARM1.5（shadow KB 投毒，生产 `builtin.py` 零改动）才能回答「B 到底是不是真实能力」；顺带 VPHR 版本扰动一并做（不需新 GT、不需改真值表） | 生产 `builtin.py` SHA-256 实验前后一致；A 类检出趋 0；**B 类是否维持有明确结论**；`calc_vphr.py` 给出数值与判读 |
| **5** | **统一取消传播 + 进程组回收**（P0-B） | 它是 R23 卡死 3h57m、R29/R30 无报告、双实例僵尸进程的**共同上游**。今天「改 timeout 数值」完全无效——因为阶段 deadline 根本没掐断执行 | 注入「永不返回的 ReAct」+「睡 1h 的子进程」，两者总墙钟小于等于硬期限 + 30s 且无残留子进程 |

---

## 附：本答复的新增事实（上述 11 份输入里没有的）

本轮为核对数字实读了以下文件，产生 4 条输入材料中未记录的事实：

1. **R28 报告可从 `_runtime_cache/baseline/http___127_0_0_1_8090.json` 读取**（2,413,892 B，75 个顶层键）。`_runtime_cache/reports/report_http___127_0_0_1_8090_20261023_124026_8268989100.json` **在当前工作区已不存在**（多份设计文档引用它为「权威报告」，实际只剩 `needs_review_*.jsonl` 与 handoff 文件）。
2. **R28 `pending_review` 215 条实测构成**：`verify_unconfirmed 20 / ai_unavailable_static 1 / engine_timeout 2 / ai_nonvuln 29 / low_confidence 159 / suspicious_type 4`，`by_kind = {finding 212, gap 3}`；`severity_stats = {Critical 15, High 53, Medium 55, Low 13, Info 50, Unknown 8}`。
3. **R29 日志证明 `/dom-xss` 的 bundle 预检关已过**（`:1837` `✅ Bundle 保留结果： XSS-DOM型(dom_xss)`），但全日志 3545 行内该 finding 无后续记录，因此**「bundle 关过了、最终关未知」，比「修复完全没生效」更精确，也不是「已解决」**。
4. **漏斗残差实测（`hits − published − Σdropped`）**：18101 **+7**、18102 **+5**、18099 **+7**、8090 **−102**；8090 的 30 行中 **27 行残差非零**（正负都有，如 2026-10-20 03:58:53 残差 +50、2026-10-22 14:25:07 残差 −194），因此不只是「8090 一条不自洽」，而是**同一 target 内 30 行里 27 行都不自洽**。

另：`_runtime_cache/audit/action_outcomes.jsonl` 本轮实读 **651 行**（与 ARCHITECTURE_FULL_SCORE_PLAN 一致，与 AGT 早期引用的 648 条略有出入，以 651 为准）；`tool_usage.jsonl` 本轮实读 **2,231 行**（FT 文档记 2,124 行、ARCHITECTURE_FULL_SCORE_PLAN 记 2,226 行，**三个数都不一致，本文用 2,231**）。

---

*完*