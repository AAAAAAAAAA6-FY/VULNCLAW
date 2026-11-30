# 能力隔离与真实能力量化（Capability Isolation & Real-Capability Quantification）

- 作者：upload-miss（capability-isolation 角色）
- 日期：2026-10-22
- 数据基准：**R24** 全量扫描（scan_time 2026-10-22 14:25:08，elapsed 3126s，profile=standard）
- 权威报告：§_runtime_cache/baseline/http___127_0_0_1_8090.json§（冻结副本 §_runtime_cache/tmp/capiso/r24_frozen.json§，1456850 B）
- 权威归因脚本：§_runtime_cache/tmp/capiso/final_attrib.py§（输出 §final_attrib.txt§）
- 靶场真值：§scripts/local_lab.py:14-124§（EXPECTED_FINDINGS 72 条 + negatives 3 条）
- 对账判分器：§scripts/detect_regression.py§（§:133-149§ _match_type、§:182-211§ _component_slug_match、§:214-278§ _evaluate）
- 双模型评审原文：§_runtime_cache/tmp/capiso/review_gpt-6-astra.md§、§review_claude-opus-5-5.md§

> **数据源变更声明（重要）**：本文最初基于 R22（scan_time 2026-10-22 06:41:22，162 findings，检出率 69/72=95.83%）。
> R22 报告已被后续运行覆盖，**全盘递归搜索 §2026-10-22 06:41:22§ 在 §_runtime_cache/§ 下 0 命中**，即 R22 原始报告已无任何副本。
> 因此本文所有归因数字一律以 **R24** 重算；R22 数字仅在评审原文引用处作为历史出现。
> R24 与 R22 的检出率同为 69/72=0.9583，但 finding 总数 162→179、verdict 分布不同，不能混用。

---

## 1. 结论先行

1. **95.83% 的端点检出率不是「扫描器真实挖掘能力」的度量。** 按能力来源归因后：知识库/签名匹配族（A）独占支撑 **42 个 GT 端点**，主动探测族（B）独占 **18 个**，信息/配置面（C）独占 **1 个**。R24 侧只保留 B 类 finding 时，**端点检出率 25/72=0.3472（hard 16/62=0.2581）**；进一步只保留纯引擎族（去掉 AI 编排与链路由）为 20/72=0.2778。
   —— 换句话说：约 **61 个百分点** 的检出率来自「已知库名/版本/文件名 → 规则表比对 + 路径名匹配」，而不是发攻击请求后观察到目标行为。

2. **这个结论在「知识库侧 GT」上几乎是同义反复，必须看分层数字。** GT 里 19 条组件类 + 20 条依赖清单类共 **39 条（占 72 的 54.2%）**，它们按构造就是「把已知组件文件/清单文件放出来让人看」。这 39 条端点在 R24 里 **39/39=100% 命中，且全部为 A-only**。剔除这 39 条后，其余 **33 条「未知侧」端点的检出率是 30/33=0.9091，其中 B 家族 25/33=0.7576，而 A 家族只有 7/33=0.2121**；把 A 拆成 A1（枚举型：js_cve + dep_manifest）与 A2（语义规则型：vulnspec_spec + 路径敏感表）后，**未知侧 A1 = 0/33、A2 = 0/33**。
   —— 结论：**未知侧（不由知识库枚举直接暗示的）33 条端点，检出完全由主动探测族 B 支撑**。真正的风险不是「95.8% 全是假的」，而是「A 类能力对**未知侧**几乎零贡献，却在总量上撑起 54% 的 GT 覆盖面，从而让总体检出率看起来很高」。

3. **第二个更危险的事实：0.9583 里几乎没有经过裁决的检出。** R24 verdict 分布为 pending_review 148 / suspicious 20 / confirm 10 / likely 1。若只认 confirm+likely，端点检出率是 **7/72=0.0972（hard 3/62=0.0484）**，其中 **A 类 0/72、C 类 0/72、B 类 7/72**。
   —— 也就是说：目前**没有任何一条组件 CVE 或依赖审计类 finding 通过了确认门**。总体检出率 95.83% 建立在 148 条 pending_review 上。**「检出率」当前测的是「候选产出率」，不是「确认检出率」。**

4. **nuclei 不是「零命中」，是「超时未完成」。** R24 窗口（13:33–14:25）内 nuclei 共 **12 次调用、累计 1928s，占 3126s 墙钟的 61.7%**；其中 **11 次以 Timeout 结束**（599s / 240s / 120s×9 / 121s），仅 1 次 success=true 但耗时 4s 且输出 0B。报告侧 §nuclei_findings=0 / §nuclei_results=[] / §direct_findings=0§。
   —— 正确表述是「**在 R24 的超时预算内没有跑完，因而没有产出**」，**不是**「nuclei 在该靶场无贡献」。任何「关掉 nuclei 检出率不变」的说法都是未证伪的反事实（GPT 评审第 5 条、Claude 评审第 5 条都指向这里）。

5. **知识库不是纯离线查表，但也不等于主动探测。** 现读代码证伪了两条绝对化说法：§dependency_manifest_engine.py:562§ 确有 §async_get(base, session=session, timeout=settings.timeout, no_retry=True)§ —— 它发真实 HTTP 去取清单文件内容，所以「A 类 = 不发请求」不成立；但它取回内容后仍是用**文件名 + 包名 + 版本阈值表**判定（§core/vulnspec/builtin.py:505-535§ 组件表、§:640-708§ 后端依赖表），所以「A 类 = 真实行为探测」同样不成立。
   —— 准确分类应是「**取回输入 + 知识库判定**」，与 B 类的「取回输入 + 构造攻击载荷 + 观察目标行为响应」本质不同。

6. **R24 还有 3 条真 FN，且都不是知识库能救的：** §/ssti?name=§（同路径有 5 条 XSS 类 finding，类型串不匹配）、§/sqli-blind?id=1§（同路径 0 条 finding）、§/cmdi-blind?cmd=§（同路径 0 条 finding）。这 3 条恰好落在「主动探测族」的地盘上，说明**B 类自身的覆盖率也远没到 100%**。

7. **结论落到工程动作**：优先级最高的三件事都不是「关掉 nuclei」，而是
   （a）给 §dependency_manifest_engine§ 与 nuclei CVE 定向线补**独立运行时开关**（现在一个都没有，见 §3§）；
   （b）把归因脚本从临时目录**固化进 §scripts/§**，并把 verdict 过滤、来源集合、别名映射写进口径（§7§ 第 0 步）；
   （c）隔离实验**必须真实重跑**，§--no-scan§ 只能验报告读取逻辑，不能当实验结果。

---

## 2. TP 归因量化表

### 2.1 口径声明（先声明，再看数）

- **粒度**：§gt_id × finding 实例§，端点命中按 gt_id 去重（**不按 finding 条数计数**）。179 条 finding 落在 72 个 GT 端点上，62 条属独占支撑。
- **判分器复用**：URL 命中判定与 type 匹配**直接调用** §scripts/detect_regression.py§ 的 §_match_type()§（§:133-149§，双向子串 + §_syn§ 同义表）与 §_component_slug_match()§（§:182-211§，组件类允许 .js/.min.js 别名副本）。未重新实现任何判分逻辑。
- **家族（family）划分**（脚本内显式定义，非引擎名的直接复制）：

| 家族 | 判定规则 | 归类 |
|---|---|---|
| §js_cve§ | §source == "js_library_cve"§ | **A** |
| §dep_manifest§ | §source == "dependency_manifest"§ | **A** |
| §vulnspec_spec§ | §method§ 以 §vulnspec:§ 开头 | **A** |
| §secret_path_table§ | §source ∈ {source_code_leak, backup_file_leak}§ | **A** |
| §dir_brute§ | §source == "ffuf"§ | **C** |
| §local_filter§ | §source == "local_filter"§ | **C** |
| §engine_<name>§ | §engine§ 字段有值 | **B** |
| §ai_orchestrator§ | §source == "agent_coordinator"§ | **B** |
| §chain_router§ | §source == "chain_router"§ | **B** |
| §src_<source>§ | 其余有 source 的 | **B** |

- **CLASS 汇总**：§A = {js_cve, dep_manifest, vulnspec_spec, secret_path_table}§、§C = {dir_brute, local_filter}§、§B = 其余全部。
- **与早期口径的差异（必须披露）**：早期 §a5_attrib.py§ 用 type 前缀串分类（把「源码/环境变量泄露」整体算 A、把「发现目录」整体算 C），得到 A 41/72=0.5694、B 26/72=0.3611、C 4/72=0.0556；本文 §final_attrib.py§ 改用 family 后得到 A 46/72=0.6389、B 25/72=0.3472、C 7/72=0.0972。**两个口径都在此列出，结论方向一致（B 侧 26/72 或 25/72，即 36.1%~34.7%），差异来自 §dir_brute§ 与 §secret_path_table§ 的归类位置**。凡引用「只留 B 类检出率」时须标明是哪个口径。
- **不是实验**：以下所有「档位子集检出率」是**离线集合差**（在 R24 既有报告上按 family 过滤 finding 后重算命中端点集合），**不是关闭能力后重扫的结果**。它的数学含义是「若这些 finding 从未产生，端点命中集会变成什么」，是**上界**（因为 A 类运行时的中间产物可能已被 B 类消费）且**不等于**真实隔离运行结果。GPT 评审第 2 条对此的批评成立，本文接受并据此重命名指标（§5§）。

### 2.2 家族级 finding 计数（R24，TOTAL 179）

| 家族 | 条数 | 类 | 家族 | 条数 | 类 |
|---|---|---|---|---|---|
| dep_manifest | 37 | A | engine_cmdi | 4 | B |
| js_cve | 20 | A | engine_ssrf | 4 | B |
| dir_brute | 20 | C | engine_deserialization | 4 | B |
| ai_orchestrator | 15 | B | engine_sqli | 2 | B |
| secret_path_table | 13 | A | engine_lfi | 2 | B |
| engine_xss | 10 | B | engine_ldap | 1 | B |
| vulnspec_spec | 10 | A | engine_open_redirect | 1 | B |
| local_filter | 8 | C | src_cors | 1 | B |
| chain_router | 8 | B | src_shiro_rememberme | 1 | B |
| engine_nosql | 6 | B | unknown_playbook_engine | 1 | B |
| engine_file_upload | 6 | B | engine_xxe | 1 | B |
| | | | engine_struts2_ognl | 1 | B |
| | | | src_file_upload | 1 | B |
| | | | engine_idor | 1 | B |
| | | | src_cache_poison | 1 | B |

finding 级：A=80、B=71、C=28。
**注**：§rule_hit§ 字段在 179 条中 160 条为 false、2 条为 true ⇒ 该字段不是有效归因维度，已弃用。

### 2.3 端点级 CLASS 检出率

| 子集 | 全端点（分母 72） | hard 段（分母 62） |
|---|---|---|
| A | 46/72 = **0.6389** | 44/62 = 0.7097 |
| B | 25/72 = **0.3472** | 16/62 = **0.2581** |
| C | 7/72 = **0.0972** | 5/62 = 0.0806 |
| A+B | 68/72 = 0.9444 | 59/62 = 0.9516 |
| A+C | 51/72 = 0.7083 | 48/62 = 0.7742 |
| B+C | 27/72 = 0.3750 | 18/62 = 0.2903 |
| ALL | 69/72 = **0.9583** | 60/62 = 0.9677 |

命中端点 69 / 72；tier 分布 base 10 / hard 62。

### 2.4 「只留 B 类」= 25/72 = 0.3472（hard 16/62 = 0.2581）

即：关掉知识库匹配与信息配置面后，**检出率从 95.83% 掉到 34.72%，落差 61.1 个百分点**（hard 段从 96.77% 掉到 25.81%，落差 70.96 个百分点）。
**该数字是上界**，理由见 §2.1 末段与 §6（Claude 第 2 条 / GPT 第 2 条）。

### 2.5 GT 分层：知识库侧 K vs 未知侧 U（这才是抗过拟合的核心表）

| 分层 | 端点数 | ALL | A | B | C | B+C | A+B |
|---|---|---|---|---|---|---|---|
| K_component（组件类 GT） | 19 | 19/19 = 1.0000 | 1.0000 | 0/19 | 0/19 | 0/19 | 1.0000 |
| K_dep（依赖清单类 GT） | 20 | 20/20 = 1.0000 | 1.0000 | 0/20 | 0/20 | 0/20 | 1.0000 |
| **K 侧小计** | **39** | **39/39 = 1.0000** | 1.0000 | 0/39 | 0/39 | 0/39 | 1.0000 |
| **U_other（未知侧）** | **33** | **30/33 = 0.9091** | **7/33 = 0.2121** | **25/33 = 0.7576** | 7/33 = 0.2121 | 27/33 = 0.8182 | 29/33 = 0.8788 |

- K 侧 39 条**全部 A_only**（B 家族零支撑）。
- U 侧 33 条分布：A_only 3、**B_only 18**、C_only 1、MIX:A+B 2、A+B+C 1、A+C 1、B+C 4、**ZERO 3**。
- **U 侧 A1（枚举型 js_cve + dep_manifest）= 0/33；U 侧 A2（语义规则型 vulnspec_spec + 路径敏感表）= 0/33。**
- U 侧 ZERO 3 条：§/ssti?name=§、§/sqli-blind?id=1§、§/cmdi-blind?cmd=§。

**这张表的读法**：A 类在 U 侧的 7/33 全部来自 MIX 端点，且多为 A2 类型；A1 类型（组件/清单枚举）在 U 侧**一点贡献都没有**。也就是说 **A 类唯一的价值就是覆盖那 39 条按构造可枚举的端点**。

### 2.6 独占支撑端点清单

- **A-only 42 个**：20 个依赖清单文件（§Gemfile.lock§、§Pipfile.lock§、§composer.json§、§composer.lock§、§deps.json§、§deps-npm-extra.json§、§go.mod§、§gradle.lockfile§、§package.json§、§package-lock.json§、§poetry.lock§、§requirements.txt§、§requirements-extra.txt§、§requirements-more.txt§、§spring-pom.xml§、§fastjson-pom.xml§、§jackson-pom.xml§、§struts-pom.xml§、§yarn.lock§、§pom.xml§）+ 19 个 §/static/*§ 组件副本（angular / axios / bootstrap-3.3.7 / bootstrap-4.3.0 / chart / dompurify / handlebars / jquery / knockout / lodash / marked / moment / pdf / react / serialize-javascript / underscore / vue 等 17 个不同库）+ 3 个语义规则端点（§/guestbook?msg=hello§、§/notes?note=1§、§/api/order?price=100§）。
- **B-only 18 个**：§/cmdi?cmd=echo§、§/cors§、§/deser-dotnet?data=§、§/deser-php?data=§、§/deser-pickle?data=§、§/deser?data=x§、§/dom-xss§、§/idor?id=1&q=§、§/ldap?user=admin§、§/redirect?next=home§、§/secrets.js?q=§、§/shiro/app§、§/sqli?id=1§、§/ssrf-blind?url=§、§/ssrf?url=§、§/struts2/action?method=x§、§/upload?q=§、§/xxe?xml=§。
- **C-only 1 个**：§/actuator/env?q=§（「发现目录: actuator/env」，Info 级）。
- **MIX 8 个**：§/.env?q=§、§/.git/config?q=§、§/api/coupon?code=SAVE10§、§/nosql?q=1§、§/sqli-db2?id=§、§/xss-attr?q=§、§/xss-filter?q=§、§/xss?q=§。

### 2.7 verdict 过滤后的检出率（必须与 §2.3 并列阅读）

| 子集 | 全端点 | hard 段 |
|---|---|---|
| A | **0/72 = 0.0000** | 0/62 = 0.0000 |
| B | 7/72 = 0.0972 | 3/62 = 0.0484 |
| C | 0/72 = 0.0000 | 0/62 = 0.0000 |
| ALL | 7/72 = 0.0972 | 3/62 = 0.0484 |

verdict 分布：confirm 10 / pending_review 148 / suspicious 20 / likely 1。
**误报（命中 negatives 路径 §/safe§、§/safe-escaped?q=§、§/safe-param?id=1§）：0 条。**

### 2.8 知识库是否「过拟合到靶场」？——表覆盖面证据

- §core/vulnspec/builtin.py§ 组件阈值表共 **46 条签名**（AngularJS、Bootstrap、Chart.js、DOMPurify、Handlebars、React、Vue、axios、composer:guzzle、gem:nokogiri、go(KB)、go:x/text、jQuery、jQuery UI、lodash、marked、maven(KB)、maven:fastjson、maven:log4j-core、maven:log4j-core(gradle.lockfile)、maven:spring-core、moment、npm(KB)、npm:axios、npm:debug、npm:ejs、npm:express、npm:jsonwebtoken、npm:lodash、npm:lodash(package-lock)、npm:lodash(yarn.lock)、npm:minimist、npm:node-fetch、npm:ws、pdf.js、pip(KB)、pip:django、pip:django(Pipfile.lock)、pip:django(poetry.lock)、pip:jinja2、pip:pyyaml、pip:requests、pip:setuptools、serialize-javascript、underscore），后端依赖表 §:640-708§ 另有 30+ 条。
- GT §/static/*§ 共 **17 个不同库**，被表覆盖 **12 个**（axios, bootstrap, dompurify, handlebars, jquery, lodash, marked, moment, react, serialize-javascript, underscore, vue）；**表里另有 34 项 GT 完全没用到**（npm:express、npm:jsonwebtoken、pip:django、maven:log4j-core、go:x/text、composer:guzzle、gem:nokogiri 等）。
- ⇒ 表的覆盖面**超出**靶场 ⇒ 不能简单断言「纯为过拟合 GT 而写」。但覆盖广 ≠ 能力真实：判别必须靠 §4§ 的盲化实验，而不是靠表大小。

### 2.9 引擎运行指标（R24，§_runtime_cache/metrics/metrics_20261022_142514.json§）

- 顶层：target=http://127.0.0.1:8090、scan_duration_s=3132.8、total_engine_calls=497、total_findings=179、ai_cost_usd=0.0534。
- phase_timings：recon 855.86 / taskgen 30.59 / **scan 1746.15** / chain_router 2.67 / react_deep_dive 83.74 / agent_coordinator 1746.15 / verify 9.92 / report 6.56。
- engine_metrics 共 **76 个引擎**，字段 = {calls, hits, timeouts, errors, total_time}。
- 调度量最大：xss 52 / sqli 48 / ssti 45 / file_upload 38 / idor 37 / cmdi 37 / dependency_manifest 22 / deserialization 19。
- 命中最多：dependency_manifest 21 / xss 11 / file_upload 8 / nosql 7 / cmdi 7 / source_code_leak 6 / deserialization 5 / ssrf 4。
- 有超时的引擎：**ssti 8 次、ssrf 7 次、crlf 1 次**。§ssti§ 45 次调用 / 0 命中 / 8 次超时，而 §/ssti?name=§ 正是 3 条 FN 之一 ⇒ **调度量与产出严重脱节，且超时集中在真 FN 上**。
- 工具层（§_runtime_cache/metrics/tool_usage.jsonl§，窗口 13:33–14:25）：**nuclei 1928s（12 次调用，11 次 Timeout，1 次 success 但 4s/0B）**、ffuf 257s、gau 22s、nikto 4s、其余 <2s。工具总时长 2229.5s / 扫描墙钟 3126s。

---

## 3. 能力隔离矩阵

「关闭开关」列只写**现读代码中真实存在**的开关；不存在的一律标 **无开关（需改代码）**，这是矩阵最重要的信息。

| 能力族 | 提供者（file:line） | 关闭开关 | 影响的 GT | 关闭代价 |
|---|---|---|---|---|
| nuclei 社区模板线 | §phases_taskgen.py:1416-1433§ §_run_nuclei_community_line§ → §modules/vuln_scanner/cve_nuclei.py:235§ §run_nuclei_community_line§；模板健康 §cve_nuclei.py:171-187§（阈值 300） | **有**：§settings.nuclei_community_line§（§config/settings.py:171§，默认 True）；辅助参数 §nuclei_line_min_templates:173=300§、§nuclei_line_severity:177=critical,high§、§nuclei_line_endpoint_budget:175=10§、§nuclei_line_timeout:179=300§、§nuclei_community_timeout_cap:1699=120§、§nuclei_community_max_fail:1698=3§、§nuclei_batch_targets:1031=False§ | R24 **零独占 GT**（0 finding）；唯一潜在影响是下游 AI 编排的上下文 | **正收益**：R24 该线相关超时合计约 360s。**但不能断言检出率不变**（未跑完） |
| nuclei recon 深度线 | §phases_recon.py:642-690§ §recon_nuclei§（超时收敛 §:651-652§ = min(nuclei_run_timeout, 剩余预算, deep_recon_nuclei_timeout_s)） | **无独立开关**；只能压 §settings.deep_recon_nuclei_timeout_s:841=600§ / §nuclei_run_timeout:167=240§ 或走 §--no-deep-recon§ | 同上 | R24 该线 1 次 599s 超时，**占墙钟 19%**。压超时是最便宜的一次实验 |
| nuclei CVE 定向线 | §phases_executor.py:2271-2329§ §_execute_cve_scan§（§:2303§ §run_nuclei_async§，§:2323§ §source=cve_index_nuclei§） | **无开关（需改代码）** —— 见 §6 Claude-P2 | 零（GT 无 nuclei 专属端点） | R24 1 次 success/4s/0B + 约 10 次 120s 超时。改代码加开关后即可独立实验 |
| 组件 CVE（js_library_cve） | §engines/logic_leak_engines_2.py:392§ §JsLibraryCveEngine§（§:399§ name、§:445-449§ check 恒 None、§:490§ 与 §:879§ 两处闸门）；阈值表 §core/vulnspec/builtin.py:505-535§ | **有**：§settings.component_cve_check§（§settings.py:634§，alias §COMPONENT_CVE_CHECK§，默认 True） | **19 条 §/static/*§ 组件 GT（独占 19 端点）** | 关掉 ⇒ 全端点检出率至多 50/72=0.6944；K 侧 39→20/39=0.5128 |
| 依赖清单审计（dependency_manifest） | §engines/dependency_manifest_engine.py:57§ §DependencyManifestEngine§（scan 消费 §kwargs['endpoints']§；§:562§ §async_get(base, session=session, timeout=settings.timeout, no_retry=True)§） | **无开关（需改代码）** —— §grep 'settings\.|_st\.'§ 在该文件仅命中 §:562§ 一处，且只是 timeout | **20 条依赖清单 GT（独占 20 端点）** | 关掉 ⇒ K 侧 39→19/39=0.4872；§dependency_manifest§ 21 hits 全灭 |
| vulnspec 语义规则线 | §phases_taskgen.py:1327-1366§ §_run_vulnspec_line§（§:1333§ 闸门）；另 §phases_taskgen.py:1274-1277§ 读 §BUILTIN_SPECS§ 造任务；规则表 §core/vulnspec/builtin.py:21§ §_BUILTIN§（41 条，§:909§ §BUILTIN_SPECS§；§:501§ component_version_disclosure、§:544§ file_upload_point、§:598§ stored_xss、§:635§ dependency_manifest、§:739§ dom_xss、§:368§ missing_security_headers） | **有**：§settings.vulnspec_line_enabled§（§settings.py:792§，默认 True）；配额 §vulnspec_max_endpoints:793=10§、§vulnspec_request_budget:1702=60§ | /guestbook、/notes、/api/order（A-only 3 端点）+ §/.env?q=§、§/.git/config?q=§ 等 MIX | 10 条 vulnspec_spec + 13 条 secret_path_table 归因受影响 |
| 目录爆破（ffuf） | §phases_recon.py:757§ §recon_ffuf§（§:758§ 闸门、§:778§ found_dirs、§:779-787§ 逐条 emit Info finding）；预算 §settings.recon_ffuf_timeout_s:1864=600§、§recon_ffuf_concurrency:1863=20§ | **无 settings 开关** —— §orchestrator.py:394§ 硬编码 §self._enable_ffuf = True§ | /actuator/env（独占 1 端点） | R24 257s。C 族可关闭性差，需把 §_enable_ffuf§ 接到 settings |
| 本地规则过滤（local_filter） | §ai/orchestration/local_filter.py:224/239/254/269§ §source=local_filter§；调用 §phases_executor.py:3276§ quick_rule_check → §:3281§ | **无开关** | 0 独占，但 4 个 MIX 端点（/xss-attr、/xss-filter、/xss、/sqli-db2）依赖它 | 关掉对端点命中数影响有限，但会改变 B 类证据完整度 |
| AI 编排（agent_coordinator） | §source=agent_coordinator§ 共 15 条 finding | **无独立开关**；只能通过模型配置（model_stats: glm-4-flash 297 次 / qwen-plus 415 次） | /secrets.js?q=（独占 1 端点） | 档 3 去掉 AI 编排后端点检出率 22/72→20/72 |
| 链路由（chain_router） | §source=chain_router§ 共 8 条 finding | **无独立开关** | 0 独占（均 MIX） | 小 |
| 引擎白名单 / 档位 | §core/scan_profiles.py§：§:52§ PRIORITY_P0、§:137§ js_library_cve、§:148§ dependency_manifest、§:201§ _GENERIC_ENGINES、§:205§ engine_priority、§:454§ get_profile、§:476§ engine_allowlist_for、§:547§ apply_budget、§:534§ _drop_order；消费点 §phases_executor.py:16/1464§、§phases_taskgen.py:19/857-858/1796§ | **无引擎级 denylist/白名单 settings**；CLI 亦无 §--engines§（§src/vulnclaw/cli.py:732-893§） | 全部 | **这是隔离实验最大的阻塞点**：现成手段只有「新建一个 profile」 |
| bundle 预算 | §settings.max_engines_per_param:950=0§（0=不限）、§settings.crawl_bundle_max_engines:969=6§（safe 档 §:1069=4§）、§settings.engine_task_timeout_s:853=90§ | 三个都是 settings | 全部（调度形态） | 非能力隔离维度，属吞吐治理（见 docs/records/2026-10-21-bundle-cap-fix.md） |
| 对账器实验开关 | §scripts/detect_regression.py:333-334§ 仅 §--target§ / §--no-scan§ | **无 §--engine-denylist§** | — | 档位实验数字目前只能来自离线过滤，**不能来自真实重跑** |

---

## 4. 三档隔离实验设计（只设计，不跑）

### 4.0 前置条件（当前不满足，必须先补）

1. §scripts/detect_regression.py§ 增加 §--engine-denylist§ 与 §--config-hash§（记录本次运行的 settings/profile 快照哈希），并把 §--no-scan§ 明确标注为「仅验报告读取与阈值逻辑」。
2. §settings.py§ 补两个开关：§dependency_manifest_enabled§（§settings.py:634§ 附近）、§nuclei_cve_line_enabled§（§phases_executor.py:2271§ §_execute_cve_scan§ 首行消费）。日志必须打印每个开关的有效值。
3. §orchestrator.py:394§ 的 §_enable_ffuf = True§ 改为读 settings。
4. 归因脚本从 §_runtime_cache/tmp/capiso/final_attrib.py§ 固化为 §scripts/report_to_gt_attribution.py§（见 §7§ 第 0 步）。

### 4.1 实验臂定义

| 臂 | 变更 | 目的 |
|---|---|---|
| **ARM0 基线** | 无变更，重跑一次 | 量化 run-to-run 波动（当前完全未知，见 §5§） |
| **ARM1a** | 关 §nuclei_community_line§ | 社区模板线单独效果 |
| **ARM1b** | 关 recon 深度线（压 §deep_recon_nuclei_timeout_s§）+ §nuclei_cve_line_enabled§ | CVE 定向线单独效果（GPT 第 3 条要求拆臂） |
| **ARM1c** | §nuclei_no_timeout_probe§：只跑一次 nuclei 专项，超时放宽到 3600s | **验证 nuclei 是「未跑完」还是「真无产出」**（Claude 第 5 条）。此臂不产出正式检出率，只回答「nuclei 在该靶场是否真的零命中」 |
| **ARM2** | ARM1a+ARM1b 基础上再关 §component_cve_check=0§ + §dependency_manifest_enabled=0§ + §vulnspec_line_enabled=0§ | 去掉全部知识库/签名族 |
| **ARM2b** | ARM2 再关 §enable_ffuf=0§ + local_filter 旁路 | 去掉信息配置面 |
| **ARM3** | 只保留 B 类：profile 引擎集限定为 §scan_profiles.py:52§ P0 集合 + 关闭 AI 编排/chain_router/local_filter | 主动探测能力的下界 |
| **ARM3b** | ARM3 再去掉 §ai_orchestrator§ | 「纯引擎、无 AI 编排」 |
| **ARM1.5（新增，必做）** | **知识库投毒档**：§kb_poison_mode=1§，从 shadow KB 读取（生产 §builtin.py§ 不改动），把所有 §vulnerable_below§ 阈值改为 §0.0.0§（即永不命中）、CVE 号加 §_POISONED§ 后缀 | **区分「B 是真实能力」与「B 借用了 A 的中间产物」**。关引擎只能测「没有 A 时 B 还剩多少」，投毒档让所有引擎都跑、但 A 的 KB 匹配全部失效，才能检验 B 的独立性 |
| **ARM1.6（可选）** | **版本扰动对照**（Claude 第 4 条 VPHR）：在 HTTP 响应层把组件版本号改高于阈值（jQuery 3.4.1 → 9.99.99），GT 真值表与靶场不变 | 量化「版本号对检出的因果贡献」。需本地反代层，实现成本较高，建议排在 §7§ 之后 |

### 4.2 预期数字与预期 FN

| 臂 | 预期检出率（离线集合差作参考，非承诺） | 预期新增 FN |
|---|---|---|
| ARM0 | 69/72 = 0.9583（±run-to-run 波动，**当前未知**） | 现有 3 条：/ssti?name=、/sqli-blind?id=1、/cmdi-blind?cmd= |
| ARM1a/1b | **不可预测**（R24 中 nuclei 未跑完） | 未知；若 nuclei 真有产出则新增 FN |
| ARM1c | 不产出正式检出率 | — |
| ARM2 | 30/72 = 0.4167（hard 21/62 = 0.3387） | A-only 39 条 ⇒ 预期 FN ≥ 42 |
| ARM2b | 25/72 = 0.3472（hard 16/62 = 0.2581） | 再 + /actuator/env |
| ARM3 | 22/72 = 0.3056（hard 14/62 = 0.2258） | 再 + /secrets.js（AI 编排独占） |
| ARM3b | 20/72 = 0.2778（hard 13/62 = 0.2097） | 同 ARM3 再去掉 AI 独占 |
| ARM1.5 | A 类检出趋近 0；**B 类是否维持是本实验唯一判据** | 若 B 类检出同步下跌 ⇒ B 依赖 A 的中间产物，§2.4§ 的 0.3472 需整体下修 |

**预期检出率一栏必须这样读**：这些数字来自 §2.3§ 的离线集合差，是**上界**。真实重跑结果预期 **≤** 此值（因为关掉 A 后 B 拿不到中间产物），且预算重分配会引入额外扰动。

### 4.3 对账与可复现保证

- 对账：§python scripts/detect_regression.py --target http://127.0.0.1:8090 --engine-denylist <list> --config-hash <hash>§（新增参数），判分口径与 R24 完全一致（复用 §_match_type§ / §_component_slug_match§）。
- 可复现保证（缺一不可）：
  1. **配置哈希**：每次运行落 §_runtime_cache/reports/arm_<name>_<confighash>_<ts>.json§，报告内嵌 settings 快照哈希；
  2. **预算条件双口径**：分别跑「固定墙钟预算」与「固定工具预算」两种条件（GPT 第 5 条：省下 1928s 会改变后续预算分配）；
  3. **靶场快照哈希**：记录 §local_lab.py§ 源码 + 被投放的静态文件清单的 SHA-256；
  4. **重复运行**：每臂至少 3 次，报告均值与 95% 置信区间（72 个端点的单次百分比极不稳定，GPT 第 6 条）；
  5. **判分器版本固定**：§scripts/detect_regression.py§ 与 §scripts/report_to_gt_attribution.py§ 记录 git blob hash。

### 4.4 归档位置

**这两个脚本当前尚未创建**（本文只设计、不跑实验）：§run_isolation_arm.py§ 与 §audit_b_independence.py§ 计划落在 §_runtime_cache/tmp/capiso/§，且后者依赖 §source_evidence_types§ 字段落地后才可运行。临时脚本用完即删，不进仓库。

当前该目录**已存在**且被本文引用的证据文件：§r24_frozen.json§（R24 冻结报告）、§final_attrib.py§ / §final_attrib.txt§（归因脚本与输出）、§review_prompt.md§、§review_gpt-6-astra.md§、§review_claude-opus-5-5.md§。

---

## 5. 「真实能力」指标体系

### 5.1 命名与口径收紧（接受 GPT 第 4/5 条、Claude 第 4 条）

| 原拟指标 | 处置 | 新名 | 口径 |
|---|---|---|---|
| 已知漏洞检出率 | 保留但重命名 | **枚举侧枚举检出率 Enum-Recall** | 分母 = K_component(19) + K_dep(20) = 39；分子按 §_match_type§ 命中且 gt_id 去重。**必须与 §5.2 的未知侧指标分开报，不许相加成一个总数** |
| 未知漏洞检出率 | **改名**（当前无真正未知样本） | **留出集泛化检出率 HO-Recall** | 分组留出（按漏洞族 / 组件 / 端点模板），真值与判分器置于评测侧；只计扫描器返回的**可复核主动证据**（原始请求/响应） |
| 每能力族独立检出率 | 保留但改定义 | **家族召回 Family-Recall**（离线）/ **隔离臂召回 Arm-Recall**（重跑） | 前者是集合差（上界），后者才是隔离运行结果。**两者不可混称「检出率」** |
| 误报率 | 保留并补全 | **确认误报率 Confirmed-FPR** | 分子 = 命中 negatives（§/safe§、§/safe-escaped?q=§、§/safe-param?id=1§）且 verdict∈{confirm,likely} 的 finding；分母 = 全部 confirm+likely。R24 当前值 = 0/11。必须同时给出 pending_review 的处置策略 |
| 单端点耗时 | 新增维度 | **端点墙钟成本 Cost/EP** | 当前**不可得**（见 §5.3） |
| 每引擎 calls/hits/timeouts | 保留但加警告 | **引擎调度量 Engine-Load** | 只反映调度量，**不是能力**。必须与 Arm-Recall 并列解读 |

### 5.2 唯一推荐的「抗过拟合」指标：VPHR（版本扰动命中率）

来源：Claude 评审第 4 条，本文采纳并置于核心。

**定义**：§VPHR = (版本扰动后 B 类命中端点数) / (正常条件 B 类命中端点数)§

**构造**（不改靶场真值表、不改生产 KB）：
1. 在 HTTP 响应层（本地反代或 local_lab 应用层中间件）把组件/依赖响应里的版本号替换为高于 §builtin.py§ §vulnerable_below§ 阈值的值（如 jQuery 3.4.1 → 9.99.99、lodash 3.10.1 → 4.99.99）；
2. GT 真值表不变、靶场不变，只有被观测到的版本号变了；
3. 同配置跑两次（A 类开 / A 类关），按 §2.4§ 的 family 口径统计 B 类命中。

**判读**：
- A 类检出 → 趋近 0（KB 判定「不漏洞」）；
- B 类检出 **维持** ⇒ VPHR ≈ 1.0，B 是真实行为探测能力；
- B 类检出 **同步下跌** ⇒ VPHR ≈ 0，B 也在吃版本号线索，§2.4§ 的 0.3472 不是「真实能力」而是「另一层知识库命中」。

**为什么优于 HO-Recall**：不需要新 GT、不需要改真值表、可在现有靶场上跑、可与 §2.5§ 的 U 侧数字交叉验证。

### 5.3 现有 metrics 能支撑什么 / 缺什么

**能支撑**（§_runtime_cache/metrics/metrics_20261022_142514.json§）：
- 每引擎 §{calls, hits, timeouts, errors, total_time}§（76 引擎）⇒ 调度量分布、超时集中点（§ssti§ 45 calls/0 hits/8 timeouts 是典型反例）、引擎间耗时倾斜。
- §phase_timings§（recon 855.9 / scan 1746.1 / taskgen 30.6 / verify 9.9 / report 6.6）⇒ 阶段级预算分配。
- §model_stats§（glm-4-flash 297 / qwen-plus 415）⇒ AI 编排的调用结构。
- §tool_usage.jsonl§（tool / capability / success / duration_ms / error）⇒ **工具级墙钟**，可算出 nuclei 占 1928s/3126s = 61.7%。这是当前唯一能证明「nuclei 吃预算」的硬数据。
- §_runtime_cache/metrics/finding_funnel.jsonl§ / §confirmation_funnel.jsonl§ / §finding_lifecycle.json§ ⇒ 已有裁决漏斗，但 R24 的 §confirm 10 / pending_review 148§ 说明门基本没生效，需核对其阈值来源。

**缺什么**（必须新增，否则 §2.4§ 永远只是上界）：
1. **§scheduled / started / completed / timed_out§ 分层**：现在只有 calls + timeouts，无法区分「没派」与「派了没跑完」（GPT 第 6 条）。
2. **confirmed GT hits**：§hits§ 混了规则命中与 GT 命中，不可比较。需要「该引擎产生的 finding 中，有多少 gt_id 命中且 verdict≥suspicious/confirm」。
3. **per-endpoint 耗时**：现在只有 per-engine 聚合，无法算 Cost/EP，也无法回答「哪个能力单位收益最高」。
4. **evidence 来源标签**：finding 没有 §source_evidence_types§（kb_lookup / http_probe / tool_output / ai_inference）⇒ 无法写 §scripts/audit_b_independence.py§（Claude 第 1/2 条的前提）。这是**当前最关键的数据缺口**。
5. **run-to-run 波动与置信区间**：单次 run 的 72 分之几无统计意义。
6. **预算条件标识**：报告里没有「固定墙钟」还是「固定工具预算」，反事实无法对齐。

### 5.4 R24 已暴露的两个指标反例（写进验收标准）

- §ssti§：45 次调用、0 命中、8 次超时，而 §/ssti?name=§ 是真 FN。⇒ **calls/hits 会被调度量冒充**，必须与 Arm-Recall 并列。
- §dependency_manifest§：22 次调用 21 命中，但 21 条命中**没有一条通过 confirm**（§2.7 A=0/72§）。⇒ **hits 也会被「候选产出」冒充**，必须带 verdict 维度。

---

## 6. 双模型交叉评审与回应

评审命令（原文执行）：
§venv/Scripts/python.exe -P _runtime_cache/tmp/llm_review.py --prompt-file _runtime_cache/tmp/capiso/review_prompt.md --gpt-model gpt-6-astra --opus-model claude-opus-5-5 --max-tokens 4096§
产出：§review_gpt-6-astra.md§（9214 B，26.4 s）、§review_claude-opus-5-5.md§（11614 B，113.2 s）。提问原文见 §review_prompt.md§。

### 6.1 gpt-6-astra（6 条 + 5 条落地建议）

**G1｜A/B/C 不互斥，把「产出来源」当「检出原因」；应按 gt_id × finding 归因。**
→ **采纳**。本文 §2.1 已把粒度改为 gt_id × finding 实例并按 gt_id 去重；§2.3 同时给出单类、交集、并集三类数字，且 §2.5 用 K/U 分层取代「类别直接当因果」。
**驳回部分**：模型建议每个 GT 命中记录「gt_id + 引擎/阶段 + 原始证据 + 是否依赖本地知识库」——gt_id 部分已满足；「是否依赖 KB」需要 §source_evidence_types§ 才能实现，已列为 §5.3§ 第 4 项缺口与 §7§ 第 3 步。

**G2｜「36.1%」是离线集合差 ≠ 重扫检出率；污染源包括共享状态、别名副本、pending_review、去重、GT 多对一。**
→ **完全采纳**。本文把该数字统一表述为 **「只留 B 类 = 25/72 = 0.3472（hard 16/62 = 0.2581），且明确标注为上界」**（§1.4/§2.1 末段/§2.4）；verdict 过滤单独成表（§2.7）；两个口径（a5 vs final）差异在 §2.1 显式披露；§5.1 把「家族召回（离线）」与「隔离臂召回（重跑）」拆成两个指标名。

**G3｜三档实验缺「知识库盲化对照」；社区 nuclei 与 CVE 定向 nuclei 应拆独立臂。**
→ **完全采纳**。§4.1 增加 ARM1.5（知识库投毒）与 ARM1a/ARM1b/ARM1c 拆分。

**G4｜「未知漏洞检出率」易测成记忆/选择偏差，应改留出集泛化检出率 + 分组留出 + 只计可复核主动证据。**
→ **采纳**。§5.1 已改名 HO-Recall 并规定分组留出与证据门槛；§5.2 给出更可执行的 VPHR 作为主指标。

**G5｜nuclei 反事实推断最易错：省下 1439s 会改变预算分配；--no-scan 不能当实验结果。**
→ **完全采纳且已用新数据加强**。R24 窗口实测 nuclei **1928s/3126s = 61.7%**，远超 1439s；§4.3 强制「预算条件双口径 + 配置哈希 + 重跑」；§4.1 增设 ARM1c 专门验证「未跑完 vs 真无产出」。

**G6｜calls/hits 会被调度量冒充；需 scheduled/started/completed/timed_out/findings/confirmed GT hits 分层 + 置信区间。**
→ **采纳**。§5.3 列为缺口 1/2/5；§5.4 用 §ssti§（45/0/8）与 §dependency_manifest§（22/21/0 confirm）两个现成反例说明；§4.3 要求每臂 ≥3 次并报置信区间。

**落地建议 5 条**：①固化归因脚本 → §7§ 第 0 步采纳；②给 CVE 定向 nuclei 与 dependency_manifest 加独立开关 → §3§/§4.0 采纳（标注为需改代码）；③知识库盲化臂 → ARM1.5 采纳；④重跑而非离线删结果 → §4.3 采纳；⑤收紧指标名称 → §5.1 采纳。

### 6.2 claude-opus-5-5（5 条问题 + P1~P5）

**C1｜分类应以「证据溯源」为准而非引擎归属；举 3 个会翻转结论的情形；建议 finding 模型加 §source_evidence_types§。**
→ **采纳**（§5.3 缺口 4、§7§ 第 3 步）。三个情形逐条核验结果：
  - 情形 1「ffuf 归 C 却是 B 命中前提」：**无法证实也无法证伪**。R24 中 B-only 18 端点里没有端点的 family 组合含 §dir_brute§（唯一含 dir_brute 的组合是 §(ai_orchestrator, dir_brute, secret_path_table)§ 支撑的 1 个端点），因此**在本次数据上 ffuf 不是任一 B-only 端点的必要前提**；但这是相关不是因果，只能靠 ARM2b/ARM1.5 实测。
  - 情形 2「dependency_manifest 实际发 HTTP，A 类掺真实探测」：**成立**。§dependency_manifest_engine.py:562§ 确为 §async_get(...)§。修正后的表述见 §1.5§（A 类 = 「取回输入 + 知识库判定」）。
  - 情形 3「vulnspec 规则线可能触发外部工具」：**在 builtin.py 内不成立**。现读 §core/vulnspec/builtin.py§ 全文无 §nuclei§ / §subprocess§ / §requests§ 引用；规则执行体 §core/vulnspec/runner.py:514§ §_send§ 只走 §async_get/async_post§，探测方法为 §_probe_oob:461§、§_probe_header_only:159§、§_probe_idor:189§、§_probe_flow:223§、§_probe_dom_xss:268§、§_probe_biz:321§，即**真实 HTTP 探测但无外部工具**。因此 vulnspec 线的 A 归类保留，但须标注「含真实 HTTP 交互」。

**C2｜「36.1%」是上界（后处理过滤 ≠ 隔离运行，A 中间产物写在共享状态）；需 §scripts/audit_b_independence.py§ 用 evidence_chain 判 B_dependent_on_A。**
→ **采纳**。§2.1/§2.4 全部改为「上界」表述；§4.4 给出脚本骨架位置与**前置条件（§source_evidence_types§ 未落地前该脚本不可运行）**；模型给的判断在缺 evidence_chain 时只是猜测——本文明确写「在字段落地前，唯一可信数字只能来自真实隔离重跑」。

**C3｜必须加档 1.5 知识库投毒档（§kb_poison_mode§ + shadow KB，不改生产 KB）。**
→ **采纳**。§4.1 ARM1.5；实现约束补齐：shadow KB 阈值置 §0.0.0§ + CVE 号加 §_POISONED§ 后缀，**生产 builtin.py 零改动**，并要求投毒生效的运行时证据（日志断言 shadow KB 已被读取）。

**C4｜最优指标是 VPHR（版本扰动命中率），优于未知漏洞检出率。**
→ **采纳并置于 §5.2§ 作为主指标**；补充一条实现约束：版本扰动必须只改响应体、不改 GT 表与靶场路由，并在报告中记录被扰动的 URL 列表。

**C5｜档 1 结论错在「nuclei 零产出」实为超时未完成，应先跑无超时 nuclei 专项。**
→ **完全采纳，且 R24 数据完全支持**。§1.4/§4.1 ARM1c/§4.2 均已按「未完成」表述；实测 R24 11/12 次调用以 Timeout 结束，唯一 success 耗时 4s 且输出 0B。**「关 nuclei 检出率不变」在本文中不再作为结论，只作为待验假设。**

**落地 P1~P5**：P1 dependency_manifest 开关 → §3§/§4.0 采纳；P2 nuclei CVE 定向线开关（§_execute_cve_scan§ 首行消费）→ 采纳；P3 §source_evidence_types§ 字段（优先 §JsLibraryCveEngine§、§dependency_manifest_engine§、ffuf 封装三处填写）→ 采纳（§7§ 第 3 步）；P4 §detect_regression.py§ 加 §--engine-denylist§ 并改真实重跑 → 采纳（§4.0/§4.3）；P5 §kb_poison_mode§ + shadow KB → 采纳（ARM1.5）。

### 6.3 两模型共同指向、且本次新数据进一步坐实的一条

两家结论（本文 + GPT + Claude）在同一点上完全重合：**「总体检出率」这个指标在当前实现下不可作为能力度量**。新证据：R24 的 179 条 finding 里 148 条是 pending_review，confirm+likely 仅 11 条，对应确认检出率 7/72=0.0972（§2.7）。因此本文 §5§ 把所有能力指标都绑定 verdict 门槛与证据来源，而不是绑定 finding 计数。

---

## 7. 落地顺序与验收标准

| 步 | 内容 | 改哪些文件 | 验收标准 |
|---|---|---|---|
| **0** | 固化归因脚本 + 口径声明 | 新建 §scripts/report_to_gt_attribution.py§（从 §_runtime_cache/tmp/capiso/final_attrib.py§ 移入） | 对同一份 R24 冻结报告连续跑 3 次输出逐字节相同；能从逐 GT 明细重算出 §2.3§ 的 46/72、25/72、69/72；输出含 verdict 过滤前后两栏与来源 family 集合 |
| **1** | 补齐缺失开关 | §settings.py§：§dependency_manifest_enabled§、§nuclei_cve_line_enabled§、§kb_poison_mode§、§recon_enable_ffuf§；§engines/dependency_manifest_engine.py§ scan() 首行闸门；§phases_executor.py:2271§ §_execute_cve_scan§ 首行闸门；§orchestrator.py:394§ 改为读 settings | 每个开关在启动日志打印有效值；关闭某族后 metrics 中该族 §calls==0§（不是只有 findings==0）；单测：开关关闭 ⇒ scan() 立即返回 [] |
| **2** | 对账器加实验参数 | §scripts/detect_regression.py§：§--engine-denylist§、§--config-hash§；§--no-scan§ 帮助文本注明用途限制 | §python scripts/detect_regression.py --no-scan§ 在同一报告上输出与 §2.3§ ALL 行一致的 69/72；§--engine-denylist§ 能真实触发一次扫描（用 ARM2 参数集验证任务数下降） |
| **3** | finding 加证据来源标签 | finding 模型加 §source_evidence_types§；优先在 §JsLibraryCveEngine§、§dependency_manifest_engine§、ffuf 封装三处填写 | §report_*.json§ 中每条 finding 的该字段非空；§scripts/audit_b_independence.py§ 可运行并输出 B_dependent_on_A 计数 |
| **4** | 跑 ARM0/ARM1a/ARM1b/ARM1c | 实验驱动放 §_runtime_cache/tmp/capiso/run_isolation_arm.py§（不进仓库） | ARM1c 明确回答「nuclei 是否真零命中」；ARM0 的 run-to-run 波动有 3 次样本与 95% CI |
| **5** | 跑 ARM2/ARM2b/ARM3/ARM3b | 同上 | 每臂产出带 config 哈希的新报告；ARM3 结果与 §2.4§ 的 0.3472 比较，差异需逐端点解释 |
| **6** | 跑 ARM1.5（知识库投毒） | shadow KB 生成器 + §kb_poison_mode§ | 生产 §core/vulnspec/builtin.py§ 的 SHA-256 在实验前后完全一致；A 类检出趋 0；B 类是否维持有明确结论 |
| **7** | 指标上线 | §_runtime_cache/metrics/§ 写入器补 §scheduled/started/completed/timed_out§ 与 §confirmed_gt_hits§；报告内嵌预算条件标识 | 新指标可按 §2.4§ 与 §4.2§ 的表格自动出数；§ssti§ 这类「高 calls 零 hits」能被自动标红 |
| **8** | 版本扰动 VPHR（ARM1.6，可延后） | 本地反代中间件（不进仓库） | VPHR 有数值与判读结论；被扰动 URL 列表写入报告 |

### 7.1 明确的非目标

- 不在本文中关闭任何能力开关、不改 §src/§ 任何一行（本文是设计文档，实现见 §7§ 表）。
- 不重跑扫描、不启停靶场（R24 运行时 8090 已被占用）。
- 不把离线集合差数字改称「实验结果」。

### 7.2 本文未能回答、需要实验才能回答的问题

1. B 类（0.3472）里有多少依赖 A 类的运行时中间产物？⇒ 只有 ARM1.5 / §audit_b_independence.py§ 能回答。
2. nuclei 在无超时预算下是否真有产出？⇒ 只有 ARM1c 能回答。
3. R24 的 run-to-run 波动有多大？⇒ 目前**完全未知**，单次 72 端点的百分比不可引用为稳定结论。
4. 3 条 FN（/ssti、/sqli-blind、/cmdi-blind）是能力缺口还是任务调度/超时问题？§ssti§ 的 8 次超时提示后者，但未证实。
