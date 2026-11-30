# 未知漏洞检测：现状研究、分层现实分布与增强方案

> 文档类型：设计文档（docs/design/）
> 编写日期：2026-10-22
> 范围：只读代码盘点 + 公开数据取证 + 分阶段方案设计。本轮未修改 src/ 任何文件，本文是后续实施的设计输入。
> 数据采集脚本与抓取件在 _runtime_cache/tmp/（用完删除）；NVD/CISA/OWASP/CWE 数字均可按文中 URL 复核。

---

## ① 结论先行

**1. 现实中的漏洞分三档，「有没有 CVE 编号」和「扫描器能不能测」是两个独立问题。**

- **A 档（已有编号且公开库可查）**：NVD 全库 **412,984** 条 CVE（<https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1>，timestamp 2026-10-22）；2026 年前 10 个月新增 **87,707** 条，已超 2025 全年 50,033 条。年增量：2019→2026 为 18,938 / 19,252 / 21,993 / 26,504 / 30,963 / 40,785 / 50,033 / 87,707(10 个月)。这一档是「组件/依赖类」漏洞的主战场：前端与服务端库指纹（文件内容、manifest、lockfile）能稳定映射到版本，再映射到已知 CVE。本项目对应能力是 src/vulnclaw/engines/logic_leak_engines_2.py:392（js_library_cve）、同文件:834（backend_component_cve）、src/vulnclaw/engines/dependency_manifest_engine.py:57。
- **B 档（有人知道、但无 CVE 编号或厂商不登记）**：闭源厂商缺陷、纯配置错误、供应链投毒未披露、多数业务逻辑缺陷。没有签名可匹配，只能靠语义/行为判据。
- **C 档（完全未知 / 0day）**：规模最小、危害最大。关键反直觉证据：CISA KEV 目录（catalogVersion 2026.10.21，count **1,754**，<https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json>）中 **2024-01-01 之后才发布的只有 553 条（31.5%）**。即在这个「已被武器化」的样本里约七成是「库里躺了好几年」的已知漏洞。**采样偏差必须声明**：KEV 仅占全库 412,984 条的 0.43%，纳入口径偏联邦相关/可武器化/CVSS 高分，**不能外推到全部真实风险**；它能证明的只是「老漏洞仍在被大量利用」，不能证明「库外新洞不是主要威胁」。

**2. 「扫描器怎么检测未记录漏洞」的答案不是「更大的库」，而是「关系判据（无固定 payload 签名）」。**

- 公开库的覆盖面与真实风险分布**不同轴**。CWE Top 25:2025（<https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html>）里访问控制/认证族 6 项（CWE-352/862/863/284/306/639）排名全部上升或新入榜；注入/解析族 8 项。而按 NVD 存量看：CWE-79 XSS **24,849** 条 vs CWE-639 用户可控键越权 **733** 条 vs CWE-862 Missing Authorization **2,961** 条（<https://services.nvd.nist.gov/rest/json/cves/2.0?cweId=CWE-639&resultsPerPage=1> 等实测）。数量最多的一类，恰恰是最难用固定 payload 签名测的一类 —— 两个口径（CWE 存量 = 披露记录数，Top25 = 弱点风险排名）**不可互换**，此处只用来说明「关注度与可测性错位」，**不能据此估算「未记录比例」**。
- 逻辑/业务类缺陷没有稳定 payload 指纹，也更难被厂商登记为 CVE：CWE-639 存量低更可能反映**报告与归类障碍**，而不是风险低。
- 分工口径：**组件/注入族「库里已有」收益大（版本指纹 + payload 签名）；业务逻辑/访问控制族更多依赖不变量 + 差分 + 变形关系**。需注意关系判据并非「无先验」——9 条不变量（src/vulnclaw/core/business_invariants.py:146-256）本身是「哪类关系该成立」的先验，参数名/路径白名单（src/vulnclaw/engines/input_business_engines.py:32/:35/:39/:103）更是硬编码的签名式特征 ⇒ 关系判据扩大的是**覆盖面**，不是摆脱先验。

**3. 本项目已具备「关系判据（无固定 payload 签名）」能力的地基，但存在「编排可达性」与「证据链闭环」两处硬缺口。**

- 地基是真的：9 条业务不变量（src/vulnclaw/core/business_invariants.py:146-256）、差分验证三变体基线（src/vulnclaw/core/exploit_verify.py:410）、变形测试（src/vulnclaw/engines/metamorphic_engines.py:113）、协议结构模糊（src/vulnclaw/engines/protocol_fuzz_engine.py:1040）、存储型漏洞追踪（src/vulnclaw/engines/stored_tracker.py:161）、认证参数语义分歧（src/vulnclaw/engines/parsing_shadow.py:94）。
- 缺口一：**97 个已注册引擎里 5 个被显式登记为「不进通用调度池」**（src/vulnclaw/ai/orchestration/phases/phases_taskgen.py:2700-2710 的 _known_unscheduled = graphql_introspection / symbolic_logic / re_static / mobile_static / iac_misconfig）；可达性自检（src/vulnclaw/ai/orchestration/phases/phases_taskgen.py:2711-2719）的 except 分支（同文件:2720-2727）只打 warning ⇒ **自检被跳过时未登记引擎静默不调度**。
- 缺口二：多数关系判据引擎产出的是候选（verdict pending_review、verified false），而本地静态降级判据（src/vulnclaw/ai/orchestration/phases/phases_verify.py:145）与 LLM 裁决之间存在**证据强度断层**：缺少「不可换边」的单侧证明（同文件:1828-1831 明确「可用身份 <2 ⇒ 交由契约报 blocked」）。

> **基线数字的性质声明**：文中出现的 R21/R22 检出率 95.8%（TP 69 / FN 3 / FP 0）来自靶场 72 端点真值集，**只作为防回退门槛，不是泛化能力结论**。R21/R22 的命名意味着判据已迭代 21+ 轮，若每轮都能看到失败并据此修正，则 ground truth 与调优信号同源，FP=0 只能证明「没回退」。该数字**尚未在任何非靶场目标上复跑**（见 §6.2 opus-4、§7.2）。详见 §6 双模型交叉评审与回应。

---

## ② 现实分布研究（分层，带引用）

### 2.1 公开库规模与增速（实测，脚本 _runtime_cache/tmp/_nvd_stats.py）

| 年份 | 新增 CVE |
|---|---|
| 2019 | 18,938 |
| 2020 | 19,252 |
| 2021 | 21,993 |
| 2022 | 26,504 |
| 2023 | 30,963 |
| 2024 | 40,785 |
| 2025 | 50,033 |
| 2026（截至 10-22） | **87,707** |

全库总量 **412,984**。2026 年 10 个月已超 2025 全年 ⇒ 年增量仍在加速。

### 2.2 公开库不是静态快照（滞后证据）

- NVD **2026 年内被修改过的 CVE：402,008** 条（lastMod 三段求和 305 + 329,349 + 72,390）。
- **2024 年发布、却在 2026 年内又被修改的 CVE：40,465** 条 = 2024 年发布量 40,785 的 **99.2%**。
- 含义：库条目会被持续复审修订（评分、CWE、受影响版本范围都会动）。对扫描器的直接含义：**任何「版本→CVE」映射都存在陈旧窗口**。组件引擎的版本判定与安全版本判定必须容忍库变动；对比 src/vulnclaw/engines/logic_leak_engines_2.py:417-432 的 KNOWN_VULNERABLE_RANGES 是本地硬编码表 —— 这本身就是一条需要持续同步的债。

### 2.3 按 CWE 看公开库存量（实测，脚本 _runtime_cache/tmp/_nvd_cwe.py）

| CWE | 名称 | CVE 存量 |
|---|---|---|
| CWE-79 | XSS | 24,849 |
| CWE-89 | SQL 注入 | 11,774 |
| CWE-20 | 输入校验不当 | 8,954 |
| CWE-200 | 信息暴露 | 6,629 |
| CWE-22 | 路径穿越 | 6,270 |
| CWE-352 | CSRF | 4,708 |
| CWE-78 | OS 命令注入 | 3,822 |
| CWE-94 | 代码注入 | 3,414 |
| CWE-862 | 缺失授权 | 2,961 |
| CWE-863 | 授权错误 | 2,196 |
| CWE-434 | 不受限文件上传 | 2,150 |
| CWE-77 | 命令注入 | 1,671 |
| CWE-306 | 关键功能缺认证 | 1,637 |
| CWE-918 | SSRF | 1,341 |
| CWE-502 | 反序列化 | 1,272 |
| CWE-770 | 资源无限制 | 1,234 |
| CWE-284 | 访问控制不当 | 983 |
| CWE-611 | XXE | 972 |
| CWE-639 | 用户可控键越权 | 733 |

**读法**：XSS/SQLi/命令注入这类「有 payload 指纹」的类别存量占绝对多数 ⇒ 签名类检测覆盖大头；越权/资源/状态类（CWE-639 733、CWE-862 2,961）存量低一个数量级 ⇒ 这部分在公开库里「没人登记」，扫描器只能靠无签名判据。

### 2.4 CWE Top 25:2025（权威原文抽取）

来源 <https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html>（Score / KEV 命中数 / 较 2024 排名变化）：

1 CWE-79 XSS 60.38/7/0；2 CWE-89 SQLi 28.72/4/+1；3 CWE-352 CSRF 13.64/0/+1；4 CWE-862 Missing Authorization 13.28/0/**+5**；5 CWE-787 OOB Write 12.68/12/-3；6 CWE-22 路径穿越 8.99/10/-1；7 CWE-416 UAF 8.47/14/+1；8 CWE-125 OOB Read 7.88/3/-2；9 CWE-78 OS 命令注入 7.85/20/-2；10 CWE-94 代码注入 7.57/7/+1；11 CWE-120 栈溢出 6.96/0/N/A；12 CWE-434 文件上传 6.87/4/-2；13 CWE-476 空指针 6.41/0/**+8**；14 CWE-121 栈溢出 5.75/4/N/A；15 CWE-502 反序列化 5.23/11/+1；16 CWE-122 堆溢出 5.21/6/N/A；17 CWE-863 Incorrect Authorization 4.14/4/+1；18 CWE-20 输入校验 4.09/2/-6；19 CWE-284 访问控制不当 4.07/1/N/A；20 CWE-200 信息暴露 4.01/1/-3；21 CWE-306 关键功能缺认证 3.47/11/**+4**；22 CWE-918 SSRF 3.36/0/-3；23 CWE-77 命令注入 3.15/2/-10；24 CWE-639 用户可控键越权 2.62/0/**+6**；25 CWE-770 资源无限制 2.54/0/+1。

KEV 命中合计 116，25 项中 17 项 KEV 命中数非零。

**关键趋势**：访问控制/认证族（CWE-352/862/863/284/306/639）**6 项全部在榜且排名上升或新入榜**；注入/解析族 8 项。⇒ 现实风险重心正从「注入」移向「越权/认证」，而这一族恰好是公开库存量最低、签名最少的一族。

> 可查性备注：CWE Top25 2024/2023 归档页只返回壳页（正文 3861 字符、不含 CWE 编号），无法抽取 ⇒ 本文档只引用 2025 表与 2022 表（<https://cwe.mitre.org/top25/archive/2022/2022_cwe_top25.html>，HTTP 200 / 81903 bytes，25 行可抽），不做未经验证的历史年份对比。

### 2.5 已被真实利用的漏洞分布（KEV）

- 目录 <https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json>，catalogVersion **2026.10.21**，count **1,754**。
- NVD 侧 hasKev 交叉查询 totalResults **1,754**（两源一致）。
- 其中 **2024-01-01 之后发布的仅 553 条（31.5%）** ⇒ 约 68.5% 是老 CVE。**「库外新洞」不是现实被利用的主体，「已知未修」才是。**
- OWASP Top 10:2025（<https://owasp.org/Top10/2025/>，LEN 1436 可抽）把 **A03 Software Supply Chain Failures** 提入前三（2021 版为 A06 Vulnerable and Outdated Components，<https://owasp.org/Top10/2021/>）；A01 Broken Access Control 仍居首，A10 换成 Mishandling of Exceptional Conditions。

### 2.6 复核命令（读者可自验）

```bash
# 全库总量
curl -s "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1" | python -c "import json,sys;print(json.load(sys.stdin)['totalResults'])"
# 年度新增（示例 2024 全年）
curl -s "https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=2024-01-01T00%3A00%3A00.000&pubEndDate=2024-12-31T23%3A59%3A59.999&resultsPerPage=1"
# CWE 存量
curl -s "https://services.nvd.nist.gov/rest/json/cves/2.0?cweId=CWE-639&resultsPerPage=1"
# KEV
curl -s "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json" | python -c "import json,sys;d=json.load(sys.stdin);print(d['catalogVersion'],d['count'])"
```

踩坑备忘：NVD 的 lastMod/pub 区间**单段不得超过约 120 天**（超限 404）必须分段；hasKev 是无值 flag，写成 hasKev=true 会 404；带日期参数必须对时间戳做 URL 编码。
---

## ③ 现有能力盘点表

盘点口径：**AST 级实测**（脚本 _runtime_cache/tmp/_eng_map.py），不是按名字猜。
- 已注册引擎 name 总数 **97**；参数级 engine_priority 池 **60**；目标级 global_engines 池 **48**。
  （2026-12-01 更新：engine_priority 现由治目 `tool_directory.yaml` `engine_priority` 段驱动（`phases_taskgen.py:442-460` `_load_engine_priority_spec()`，非硬编码）。审计留痕：lead 审计曾定位本文件 :194 引「phases_taskgen.py:1641 硬编码」——经核对本文「1641」零命中、:194 实为差分消费文件清单（exploit_verify/parsing_shadow/deep_chimera/phases_verify），系审计定位漂移，此处如实留痕。）
- 池外仅 base（BaseEngine 基类，非引擎）。
- _known_unscheduled（src/vulnclaw/ai/orchestration/phases/phases_taskgen.py:2700-2710）= {graphql_introspection, symbolic_logic, re_static, mobile_static, iac_misconfig}。

| 手段 | 代码位置 | 能抓哪类「未知」 | 抓不到什么 | 当前是否真在跑 |
|---|---|---|---|---|
| 组件指纹 → CVE | src/vulnclaw/engines/logic_leak_engines_2.py:392（:403-414 库模式、:417-432 KNOWN_VULNERABLE_RANGES、:434-443 CVE_SEVERITY、:481-679 scan） | 前端库已知 CVE（按文件内容 + 版本号） | 库外新洞、版本映射被指纹漏判、min 化/混淆改名 | 在跑（目标级池 phases_taskgen.py:2585） |
| 后端组件 CVE | src/vulnclaw/engines/logic_leak_engines_2.py:834 backend_component_cve | 服务端框架/中间件已知 CVE | 同上 | 在跑（目标级池 phases_taskgen.py:2587） |
| 依赖清单审计 | src/vulnclaw/engines/dependency_manifest_engine.py:57（严重度序 :155） | lockfile/manifest 里的已知漏洞 | 未被登记的组件缺陷 | 在跑（目标级池 phases_taskgen.py:2654） |
| 签名/规格库 | src/vulnclaw/core/vulnspec/builtin.py:838 _inject_external_sigs、:870 _inject_promoted_component_sigs、:912 iter_specs、:919 get_spec（:604/:621 flow 型 detect spec） | 已固化检测规格的族 | 规格库没写的新变体 | 在跑（phases_taskgen.py:1327 _run_vulnspec_line） |
| 业务不变量 | src/vulnclaw/core/business_invariants.py:146-256（9 条 BL-INV-001..009）、:1139 judge、:1185 derive_facts、:1409 applicability、:1619 build_plans、:1648 to_finding、:1174 数量探针 999999999、:1175 分页探针上限 1000 | 金额/数量越界、越权改写、状态机越级、幂等重放、优惠叠加、订单归属篡改、分页越界、敏感操作无二次确认、并发写丢失更新 | 需要业务语义可推导的端点；纯接口无金额/资源语义时无效 | 部分在跑（business_probe：src/vulnclaw/engines/business_logic_engine.py:244 check_invariants(max_plans=12)、:316 scan；目标级池 phases_taskgen.py:2638） |
| 变形测试 | src/vulnclaw/engines/metamorphic_engines.py:99 check、:113 probe_price_tampering、:213 probe_replay_idempotency、:287 probe_idor_candidate、:360 probe_all、:475/:485 金额/id 字段识别 | 价格篡改、重放、字段关系破坏 | 没有可识别金额/id 字段的接口 | 在跑（目标级池 phases_taskgen.py:2601） |
| 差分验证（三变体） | src/vulnclaw/core/exploit_verify.py:410 three_variant_differential（A 基线 / B 载荷 / C 无效值）、:196 cache_key、:254 divergence、:559 specs_for、:634/:677/:712/:774/:804/:836/:873/:894/:953 各族 verify_*、:2150 verify_oob_blind、:2267 verify_cross_identity、:2425 verify_timing | 有回显差异的注入族、越权换边 | 无回显且无 OOB 通道的族；业务语义差异需额外不变量 | 在跑（验证层消费 src/vulnclaw/ai/orchestration/phases/phases_verify.py:2394-2469） |
| 认证语义分歧 / 路径规范化 | src/vulnclaw/engines/parsing_shadow.py:73 check、:94 scan、:126 _check_auth_semantic、:167 _is_divergence、:229 _check_path_normalization、:264 _path_variants、:302 _looks_like_error | 认证参数在不同身份下语义不一致、路径规范化绕过 | 需要多身份；单身份场景退化 | 在跑（参数级池） |
| 协议结构类 | src/vulnclaw/engines/protocol_fuzz_engine.py:957 check、:1040 scan、:1075「没有可用的 fuzz 协议」、:1121「所有协议都未通过授权/归一检查」、:1343「未知结果类型，需人工复核」 | HPP/CRLF/走私/长度前缀类结构缺陷 | 协议不可识别时零产出 | 在跑但**默认关**（phases_taskgen.py:2617-2623 注释明说 FUZZ_DEFAULT_ENABLED=False，scan() 只打 warning 返回空）—— 这是设计，不是漏调度 |
| 存储型漏洞追踪 | src/vulnclaw/engines/stored_tracker.py:89 check、:161 scan | 注入标记 → 消费端点 → 回读未转义/报错 → 二次标记验证 | 无回读端点、无持久化 | 在跑（目标级池 phases_taskgen.py:2601） |
| 状态机越级 | src/vulnclaw/engines/state_chain.py:82 check、:113 scan | 流程跳过中间态 | 单请求看不到状态机 | 在跑（参数级池） |
| 序列/竞态 | src/vulnclaw/engines/sequence_engines.py:87 check、:101 detect_race、:293 run_sequence（**不进通用池，编排按预算调用**，见 phases_taskgen.py:1191-1232 _run_sequence_chain_line，预算 sequence_max_probes=3） | 竞态、时序、序列越权 | 需要 ≥2 身份 + 可控时序 | 编排线在跑 |
| 符号执行 | src/vulnclaw/engines/symbolic_engine.py:116/:121、src/vulnclaw/engines/symbolic/detectors.py:34 ENGINE_NAME='symbolic_logic'、:92 invariant_holds、:103 differential_verdict、:131 findings_from_results | 越权/金额/数量/流程/幂等/溢出 | 依赖可达性推导，路径爆炸时放弃 | **在 _known_unscheduled（phases_taskgen.py:2700-2710）**，只有编排线 phases_taskgen.py:699 _run_symbolic_line 直接调用 |
| 多载荷族一致性（DeepChimera） | src/vulnclaw/engines/deep_chimera.py:90 check、:216 scan、:273 _find_semantic_echo、:368 _sieve_violations、判定标题常量 :305/:308/:311/:314 | 绕过型注入（多层编码、载荷族分歧） | 只有一个载荷族时判为弱差异 | 在跑（参数级池） |
| 双会话越权 oracle | src/vulnclaw/engines/biz_oracle_engines.py:31 name=idor_dual_session、:39 is_id_candidate、:125 check、:129 diagnose、:115 _cvss_vec | 水平越权（双会话差分） | 需 ≥2 身份（phases_verify.py:1828-1831：可用身份 <2 ⇒ blocked） | 在跑（目标级池 phases_taskgen.py:2601） |
| 单侧未授权证明 | src/vulnclaw/ai/orchestration/phases/phases_verify.py:761/:765 候选族映射（IDOR 候选参数 / IDOR-BOLA-未授权访问（匿名可读，单侧证明）→ cross_identity）、:1136 _ADAPTIVE_COST_BY_FAMILY（oob_blind 1.0 / cross_identity 1.5 / timing 2.0）、:1143 分支表、:1150 前置表、:1160 硬闸门 ('side_effects','cost') | 匿名可读 + 换身份写失败的「半边证明」 | 需可写端点与副作用可控 | 部分在跑 |
| 静态降级判据 | src/vulnclaw/ai/orchestration/phases/phases_verify.py:145 _local_rule_verify（:153 engine_structured_flag、:156 engine_hard_flag、:174/:186/:199/:202/:206/:210/:213/:218/:226/:229 各类 error/calc/echo/version marker）、:232 _technical_signal_present、:336 _probe_before_ai | LLM 不可用时仍能落证据 | 只认已知 marker，新判据要同步加 | 在跑 |
| OOB 通道 | src/vulnclaw/core/oob_channel.py:96 _selfhost_callback_base、:111 validate_interactsh_server、:143 get_oob_diagnostics | 无回显注入（盲注） | 需要外连许可 | 在跑（自托管回调 :179/:185/:190） |
| 暴露面指纹 | src/vulnclaw/engines/exposure_fingerprint_engine.py:45/:87/:190 | 中间件/平台未授权暴露（规则驱动） | 规则库外的暴露 | 在跑（目标级池 phases_taskgen.py:2600） |
| DOM Clobbering | src/vulnclaw/engines/dom_clobbering.py:54 check、:67 scan | 前端全局变量覆盖 | 需浏览器执行环境 | 在跑（目标级池） |
| 钓鱼域名仿冒 | src/vulnclaw/engines/phishing_domain_engine.py:59/:120/:173 | 仿冒域名 | — | 在跑（目标级池 phases_taskgen.py:2616） |
| 产物样本类 | re_static（src/vulnclaw/engines/re_static_engine.py:114）、mobile_static（src/vulnclaw/engines/mobile_static_engine.py:48）、graphql_introspection（src/vulnclaw/engines/logic_leak_engines_2.py:174） | 样本内嵌密钥/硬编码/GraphQL 暴露 | 需先拿到样本 | **在 _known_unscheduled**，由 artifact_scan 生产者入队（phases_taskgen.py:2700-2710 注释） |
| 编排线专属 | phases_taskgen.py:537-539（_run_playbook_line/_run_symbolic_line/_run_chain_planner_line）、:647、:699、:788、:799 _run_idor_single_side_line、:893（调 _run_idor_single_side_line + DualSessionOracleEngine）、:1191 _run_sequence_chain_line、:1327 _run_vulnspec_line、:1373 _run_metamorphic_line | 剧本/符号/链规划/单侧越权/序列/规格/变形 | 预算受限（config/settings.py:763 playbook_budget_s=120、:793 vulnspec_max_endpoints=10、:795 metamorphic_max_endpoints=10） | 在跑 |
| 旧业务规则引擎 | src/vulnclaw/engines/input_business_engines.py:107（name=business_logic）vs src/vulnclaw/engines/business_logic_engine.py:47（name=business_probe） | 两套独立规则表 | — | **两个不同引擎、两个不同 name，都被调度**（phases_taskgen.py:2636-2637 注释），语义有重叠 |
| 去重/合并 | src/vulnclaw/ai/orchestration/orchestrator.py:121-139 finding_dedup_key=(url,parameter,type,method)（**项目唯一权威键**，tests/test_defect_b_dedup_key_guard.py 以 AST 强制所有调用方走它）；src/vulnclaw/core/dedupe.py:109 findings_fingerprint（host|path|method|type|param）、:122 deterministic_dedupe、:195 LLM 裁决 key=loc\|type\|param | — | url 在键内 ⇒ 同一份资源的别名副本永不折叠（组件 CVE 重复的根因） | 在跑（本轮只读，不改） |
| 开关与预算 | src/vulnclaw/config/settings.py:754 invariant_diff_enabled=True、:755 invariant_diff_max_probes=30、:759/:761/:763 playbook 开关与预算、:766/:768/:769 symbolic、:788/:790/:792/:793/:794/:795 metamorphic/sequence/vulnspec 开关、:1702 vulnspec_request_budget=60 | — | — | 多数默认开，但**单个开关只覆盖一段链路**，端到端仍受 phase 预算挤压 |
---

## ④ 增强方案（分阶段）

设计原则：**每阶段都必须能产生「无 CVE 号」的 finding**，且判据不得写死靶场常量；每阶段给出改哪些文件、工时、风险、验证方式。

### 阶段 A：编排可达性可观测 + 分级 + 关系判据族预算配额（0.5–1 天）

- **改哪些文件**：src/vulnclaw/ai/orchestration/phases/phases_taskgen.py（引擎池与编排线）、src/vulnclaw/config/settings.py（新增一组预算开关；本项目守卫要求「声明了必须有人读」——见 tests/test_core_imports.py 的死配置检测）、src/vulnclaw/core/capability_dispatch.py。
- **做什么**（**2026-10-22 评审修订：不做「一律硬失败」**）：(1) 引擎可达性自检（phases_taskgen.py:2711-2719）改为**可观测 + 分级**：自检结果落成四类状态位 `unregistered` / `expected_disabled` / `execution_error` / `no_applicable_endpoint`，**只有 `unregistered`（注册完整性被破坏 = 我们的 bug）进阻断清单**，其余落 warning + 结构化日志——理由是「缺工具/缺依赖/目标不适用」是环境事实，不该让整轮扫描失败；(2) 给关系判据族（business_probe / metamorphic / state_chain / symbolic / deep_chimera / parsing_shadow / stored_tracker）单独设墙钟与请求配额，且按适用性**动态分配**（不静态切块），配额以历史请求轨迹回放校准；(3) 对 _known_unscheduled 的 5 个引擎逐个写明「谁在什么条件下会调度它」，并先做**必需/可选分类**：必需项（symbolic_logic、re_static —— 能力缺失会导致结论错误）加硬断言，可选项（graphql_introspection 由 graphql 引擎内部承接、mobile_static 由 artifact_scan 生产者入队）只做软降级记录；(4) 配额耗尽必须显式标记 `budget_exhausted` + `remaining_budget_s`，triage/报表层禁止把「未执行」显示为「未发现」。
- **风险**：低（调度层改动，不改判据）。主要风险是配额切分不当导致签名族召回下降。
- **验证**：新增守卫测试——遍历已注册引擎 name 集合，断言每个要么在两池内、要么在 _known_unscheduled 且有调度路径注释；断言自检**不会静默失败**（四类状态位至少有一类被记录）；断言「关系判据族预算 > 0 且被实际领取」。另做故障注入验证：人为让自检抛异常 / 让某个引擎缺依赖，确认覆盖缺口可见且核心扫描仍能跑完。
- **防过拟合**：本阶段不引入任何新判据 ⇒ 天然无过拟合风险。验收只看「是否真在跑」，不看 finding 数。

### 阶段 B：业务不变量统一事实层（2–3 天）

- **改哪些文件**：src/vulnclaw/core/business_invariants.py（derive_facts/applicability/build_plans）、src/vulnclaw/engines/business_logic_engine.py（check_invariants / scan / _resolve_identities）、src/vulnclaw/engines/metamorphic_engines.py（金额/资源 id 字段识别）、src/vulnclaw/engines/input_business_engines.py（与 business_probe 的规则表收敛）。
- **做什么**：把 9 条不变量从「有独立判据」升级为「**统一事实层**」——先从响应/页面里抽出（金额、数量、资源 id、状态字段、幂等键、归属字段）这 6 类事实，再用不变量做判定。**评审修订**：跳过原因必须三态区分 `not_applicable`（端点真的不适用）/ `insufficient_evidence`（适用但证据不足）/ `extractor_error`（提取失败），**不得把提取错误折叠成「不适用」**——否则系统性盲区会被静默成 0 结果。finding 追加**预期行为可信度分档**：`contract` > `stated_policy` > `observed_baseline` > `engine_heuristic`（当前多数落在最后一档）。补充两条工程性不变量：**分页游标/limit 越界**（已有 007）与**批量接口的部分失败**（新增：批量中部分 id 无权限时是否整体回滚），并显式定义批量探针的部分失败语义（原子性/部分成功/重试）。
- **风险**：中。误报来源是「金额字段识别错」（把订单号当金额）⇒ 必须要求字段语义可从上下文自证（同一字段在列表与详情中一致），否则降级为候选。
- **验证**：用合成夹具（自建多档位金额接口 + 越权写入接口）验证 TP/FP，并按接口类型统计**事实提取覆盖率** + 人工抽检；再在既有靶场（scripts/local_lab.py 真值 72 端点）跑 scripts/detect_regression.py 对账，保证 FP 不上升。当前基线 R21/R22 检出率 95.8%（TP 69 / FN 3 / FP 0）——**该数字是防回退门槛，不是泛化结论**（判据已迭代 21+ 轮，ground truth 与调优信号同源）。
- **评审追加**：竞态检测的 `sequence_max_probes` 现为 3（phases_taskgen.py:1213）。交付前必须实测该预算的**触发概率下界**（同一已知竞态端点在 budget=3/10/50 各跑 N 次）；若 budget=3 命中率低于可报告阈值，其竞态结论一律降为 `insufficient_evidence`，不得进入 finding。
- **防过拟合**：判定必须只依赖「关系」（A 字段影响 B 字段的结果）而非「取值」（某个具体金额 999999）；新增夹具必须用**与靶场不同的技术栈与命名**。

### 阶段 C：访问控制「单侧未授权」证明线（2–3 天）

- **改哪些文件**：src/vulnclaw/engines/auth_idor_engines.py（:105-140 一带）、src/vulnclaw/engines/biz_oracle_engines.py（name=idor_dual_session）、src/vulnclaw/core/exploit_verify.py（verify_cross_identity :2267、verify_idor :953）、src/vulnclaw/ai/orchestration/phases/phases_verify.py（候选族映射 :761/:765、自适应成本 :1136、身份解析 :1175、:1828-1831 的 blocked 分支）。
- **做什么**（**评审修订：三条腿不足，补第四条为必要条件**）：原方案的三条现象（匿名可读 + 低权写被拒 + 高权写成功）**正确分层的访问控制系统同样会表现**，据此报越权等于把「有权限分层」误当「权限被突破」。改造后的证据结构是**四条腿**：① 匿名可读到资源 id 集合 R_anon；② 低权身份写 R_anon 中的 id 被拒；③ 高权身份写同一 id 成功；④ **低权身份写「高权拥有的资源」也被拒**（与 ② 构成同族行为一致对照，证明判别的是归属而非身份等级）。**缺第 ④ 条时不报，只记候选**。同时：两身份须**各自先创建归属已知资源**再做交叉读写矩阵；证据字段必须含「资源归属 / 请求身份 / 结果变化」三元组；「被拒」从断言变成**可复现观测**（同一请求换 token 后的状态码/体差异）。「可用身份 <2」从 blocked 升级为「用匿名 + 单身份 + 同一请求正交参数」的降级路径。
- **风险**：中高——涉及**写操作副作用**。必须受 phases_verify.py:1160 的 _ADAPTIVE_HARD_GATES（'side_effects','cost'）约束，探测体必须可回滚或限定为无害字段。
- **验证**：夹具化——同一资源在 3 个身份下构造读/写矩阵，验证四条腿的判定矩阵与真值一致；**必须包含阴性对照**：「低权写自己资源成功、写他人资源被拒」的正确分层实现**不得**产出 finding；另补公开资源、共享资源、不存在资源三类负对照；再跑靶场对账。
- **防过拟合**：判据必须是「**同一资源在两个身份下的读写结果不对称**」，禁止针对具体 id、具体路径、具体状态码魔数（状态码集合要走基线差分，不写死）。

### 阶段 D：协议结构类（HPP / CRLF / 走私 / 参数污染）无签名判据（3–5 天）

> **状态标注（2026-12-01 更新，lead 审计）**：设计完备度=可实施级（改动面/判据/验证/防过拟合四要素齐备）。**当前代码事实**：protocol_fuzz_engine 已注册但 FUZZ_DEFAULT_ENABLED=False（SYNTHESIS:325 U6），danger='guarded' 语义已在 protocol_fuzz_engine.py:939 落地——即「能力在位、默认关闭」，转正前置条件=本节验证夹具（两个解析行为不同的最小 HTTP 服务）落地。排期建议：auth 周之后，作为 guarded 类第一个转正引擎。

- **改哪些文件**：src/vulnclaw/engines/input_header_engines.py（cors :25、crlf :508、hpp :1186）、src/vulnclaw/engines/auxiliary_engines.py（request_smuggling :322、http2_ws :366、api_version_diff :244）、src/vulnclaw/engines/protocol_fuzz_engine.py（:1040 scan、ber_len_bytes/nb_char/tlv 解析辅助）、src/vulnclaw/core/oob_channel.py。
- **做什么**：把「结构类」从「发怪请求看有没有报错」升级为「**前后端解析差异的结构化判据**」：(1) 同一请求用「等价但不同编码」两种形式发，比较后端行为差（缓存键、路由选择、参数生效面）；(2) 走私/HTTP2 降级类用**前后端解析点差异**（前端按 A 解析、后端按 B 解析 ⇒ 走私成立）而不是靠超时猜；(3) 协议模糊的「未知结果类型」（:1343）必须**保留原始字节并归类**再输出：携带 A/B/C 三次请求的原始十六进制、逐字节差异标注、解析分歧点（哪一段被前端/后端按不同规则消费）与可直接粘贴的 curl 复现命令，不能只报一句「需人工复核」。
- **风险**：高——这是唯一可能造成副作用或挂死的一类。必须沿用 protocol_fuzz_engine.py:939 的 danger='guarded' 语义：全部请求打隔离标记、限并发、限包长、可中断。
- **验证**：本地起两个「解析行为不同的」最小 HTTP 服务（一个按 Content-Length、一个按 chunked；一个大小写不敏感、一个敏感）作夹具，验证能检出差异；再跑靶场对账确认 FP=0。
- **防过拟合**：夹具必须**自己造解析差异**，而不是复用靶场现象；判据绑定「两个观测结果的语义差」，不绑定任何具体 header 值。

### 阶段 E：被动语义增强 / 响应聚类（1–2 天）

> **状态标注（2026-12-01 更新，lead 审计）**：设计完备度=可实施级。**当前代码事实**：exploit_verify.py 的 _differential_cache_key(:196)/_differential_normalize(:239)/_differential_divergence(:254)/_differential_fetch(:375)/三变体(:410) 骨架全部在位——即「地基已挖、聚类层未盖」。本阶段是五个阶段中**风险最低收益最快**的一项（零新请求纯加观察），排期建议：auth 周之前穿插实施。

- **改哪些文件**：src/vulnclaw/core/exploit_verify.py（:239 _differential_normalize、:254 _differential_divergence、:375 _differential_fetch）、src/vulnclaw/engines/parsing_shadow.py、src/vulnclaw/engines/deep_chimera.py、src/vulnclaw/ai/orchestration/phases/phases_verify.py（:2394-2469 差分消费块）。
- **做什么**：**不给扫描器加新请求，只加新观察**。对已抓到的响应做被动聚类（同一端点在多身份/多参数下的响应指纹聚类），从「同一端点的响应空间里存在语义簇」这一事实中反推：哪些参数改变了行为簇 ⇒ 这些参数就是「有效输入面」，再对有效输入面做定向差分。这能把随机模糊变成定向测试，成本远低于盲扫。
- **风险**：中。需要缓存与并发一致性（exploit_verify.py:196 _differential_cache_key 已是现成骨架），否则会重复打站点。**评审追加**：三变体差分（exploit_verify.py:410）当前固定 A→B→C 顺序，若 A 命中缓存会把 B/C 误判为「无差异」；限流/会话刷新/时间窗同样会污染差分。差分须支持**轮次随机化 + 轮间冷却**（按族在 _differential_specs_for :559 指定最小间隔），基线命中缓存时先失效再取 A，并把三次请求的时间戳与缓存头写进证据，**差分结论不得跨轮次合并**。
- **验证**：在靶场与合成夹具上比较「聚类引导后的探测数 vs 无引导的探测数」，要求**探测数下降而 TP 不降**。
- **防过拟合**：聚类只用被动观测（响应形状、状态码、长度、稳定字段），不得引入「对靶场答案的关键词」。

---

## ⑤ 优先级与 ROI（前 5）

| # | 项 | ROI 理由 | 工时 | 预期收益 | 主要风险 |
|---|---|---|---|---|---|
| 1 | **阶段 A 编排可达性可观测 + 分级 + 关系判据族预算**（0.5–1 天） | 投入最小；直接决定「已有能力是否真跑」。当前 5 个引擎在 _known_unscheduled（phases_taskgen.py:2700-2710），自检被跳过会**静默不调度**（:2720-2727） | 0.5–1 天 | 立刻把已建能力（含 symbolic_logic、re_static、mobile_static）纳入有效扫描，并把「未执行」与「未发现」在报表层分开 | 低（调度层；**不做一律硬失败**，只有 unregistered 进阻断） |
| 2 | **阶段 C 单侧未授权证明线（四条腿）**（2–3 天） | 直接对应 OWASP Top10 2025 A01（<https://owasp.org/Top10/2025/>）与 CWE-639/862/863；且**脚手架已现成**（phases_taskgen.py:799 _run_idor_single_side_line + exploit_verify.py:2267 verify_cross_identity + biz_oracle_engines.py:125 idor_dual_session），交付即可产出 FP 可控结果 | 2–3 天 | 把 3 个不可判族变成可判族 | 中高（写副作用；**四条腿缺一即只记候选**） |
| 3 | **阶段 B 业务不变量统一事实层**（2–3 天） | CWE Top25 中访问控制族 6 项排名全升（CWE-862 +5、CWE-306 +4、CWE-639 +6、CWE-863 +1、CWE-352 +1、CWE-284 新入），而公开库存量仅 733–2,961 条 ⇒ 这块**公开库帮不上忙**，只能自建判据；但其前提（derive_facts 事实提取精度）尚未实测，且当前 9 条不变量的字段识别靠硬编码参数名白名单（input_business_engines.py:32/:35/:39/:103） | 2–3 天 | 覆盖「库里没有」的最大空白区（越权/金额/幂等/状态机） | 中（金额字段误识别 → FP；三态必须分开） |
| 4 | **阶段 E 被动语义增强 / 响应聚类**（1–2 天） | 纯被动、不加新攻击面、复用现成 diff 骨架（exploit_verify.py:196/:239/:254/:375）；同预算下探测精度提升 | 1–2 天 | 降本增效，FP 收敛 | 中（缓存一致性） |
| 5 | **阶段 D 协议结构类**（3–5 天） | HPP/CRLF/走私在 CWE-20/77/113 系（Top25 里 CWE-20 -6、CWE-77 -10 已回落），**优先级低于访问控制**；但它是「无签名」里最独立的一块 | 3–5 天 | 补齐协议层盲区 | 高（挂死/副作用） |

**排序理由一句话**：**先把「已有能力跑起来」（A），再补「公开库帮不上、且脚手架已就绪」的越权证明线（C），然后才铺开依赖事实提取精度的不变量层（B），最后做降本（D/E 后置）**。

**评审分歧处理**：gpt-6-astra 给 A → C → B，理由是「C 应早于 B 大范围落地」；claude-opus-5-5 给 A → C → B，理由是「cross_identity 与 idor_dual_session 已为 C 提供现成脚手架，而 B 的前提 derive_facts 精度未验证，先交付 C 可产出 FP 可控结果」。**两模型独立收敛到同一顺序，故采纳 A → C → B**，同时接受 gpt 的补充约束：E（响应聚类）不列前三，且 A 的验收目标收窄为「覆盖可观测」而非「阻断扫描」。两模型一致认为 D 后置（协议结构类风险最高、公开库覆盖度相对最好）。
---

## ⑥ 双模型交叉评审与回应

> 评审于 2026-10-22 执行，双模型交叉：gpt-6-astra 与 claude-opus-5-5（原始输出落 _runtime_cache/tmp/review_gpt-6-astra.md、review_claude-opus-5-5.md，已留备份 review_*.pre-uk.bak）。两个模型对本文三条结论的判定高度一致，且各自独立指出了同两个严重问题（FP=0 过拟合、单侧证明逻辑不完整）。本节逐条回应并记录由此产生的方案修订。

### 6.0 两模型对本文三条结论的判定

| 本文结论 | gpt-6-astra 判定 | claude-opus-5-5 判定 | 处置 |
|---|---|---|---|
| 结论 1（现实威胁主要来自已知未修/未被扫出） | 部分成立：KEV 只是「被纳入目录的已知漏洞样本」，不能推「主要」 | 部分成立：KEV 1,754 仅占全库 412,984 的 **0.43%**，选入标准偏联邦相关/可武器化/CVSS 高分，**采样偏差未消除**，撑不起「主要」 | **接受**。补注 KEV 纳入口径与 0.43% 分母；措辞从「主要来自」降级为「在 KEV 这一被武器化样本中」；KEV 只能证明「老漏洞仍在被利用」，不能外推到全部真实风险 |
| 结论 2（公开库覆盖与风险分布不同轴，数量最多的恰最难用签名测） | 部分成立：CWE 存量与 Top25 **不是同一口径**，不能据此估「未记录比例」 | 部分成立：CWE-639 存量低更可能反映**报告/归类障碍**而非风险低；差分测试本质也是行为签名，只是泛化到关系层 | **部分接受**。删除任何「由 CWE 存量推出未记录比例」的表述；把「差分/不变量属于无签名」降级为「**无固定取值的签名（关系空间签名）**」 |
| 结论 3（已有无签名地基，缺可达性与证据闭环） | 不成立：「无签名判据」与「更大库」不互斥，代码审计/配置检查/差异版本分析也是途径 | 不成立：差分/不变量/等价变换都是在编码期望关系 ⇒ 也是签名，只是关系空间；库仍提供「哪类关系该成立」的先验 | **接受其定性修正，保留结论**。结论 3 谈的是本项目的**实现状态**，不是「是否存在更大库」；但全文「无签名」统一改称「**关系判据（无固定 payload 签名）**」 |

口径说明：关系判据与硬编码 payload 签名都不是「无先验」。{{T}}src/vulnclaw/core/business_invariants.py:146-256{{T}} 的 9 条不变量本身就是「哪类关系该成立」的先验，{{T}}src/vulnclaw/engines/input_business_engines.py:32/:35/:39/:103{{T}} 的参数名与路径白名单更是**硬编码签名式特征**。因此结论 2 的分工口径也要下调：关系判据扩大的是**覆盖面**，不是摆脱先验。

### 6.1 对反驳意见的回应（9 条）

**gpt-1 / 阶段 C 证据链证明不了 IDOR** —— **采纳**。原方案只证明「读/写权限分层」，没证明「资源归属被突破」；匿名可读完全可能是产品设计。阶段 C 判据改为**四条腿**：新增第 4 条「低权身份写**高权拥有**的资源也被拒」，与第 2 条构成「同族行为一致」对照；同时要求两身份**各自先创建归属已知资源**，做交叉读写矩阵，并补三类负对照（公开资源、共享资源、不存在资源）。缺第 4 条时不报，只记候选。

**gpt-2 / 阶段 A 改硬失败会放大可用性故障** —— **采纳**。原方案把「自检异常」与「未登记引擎」混为一谈：注册完整性出错是我们的 bug，可选能力缺失是环境事实。阶段 A 已从「启动即硬失败」改为「**可观测 + 分级**」：状态位至少四类（{{T}}unregistered{{T}} / {{T}}expected_disabled{{T}} / {{T}}execution_error{{T}} / {{T}}no_applicable_endpoint{{T}}），只有 {{T}}unregistered{{T}} 进阻断清单；无签名族配额从固定切块改为按适用性动态分配并回报未执行项。

**gpt-3 / 阶段 B 统一事实层会制造系统性盲区** —— **采纳**。「没提取到事实」与「端点不适用」必须分开。阶段 B 已引入三态 {{T}}not_applicable{{T}} / {{T}}insufficient_evidence{{T}} / {{T}}extractor_error{{T}}，要求按接口类型统计事实提取覆盖率 + 人工抽检；批量探针的部分失败语义（原子性/部分成功/重试）须显式定义。

**gpt-4 / 结论 2 推断链断裂** —— **采纳**（同 6.0）。NVD 记录数受披露意愿、归类习惯、重复映射、产品覆盖影响；Top25 是弱点风险排名，不是未披露漏洞估计器；KEV 老漏洞占比受收录与利用确认机制影响。已删除所有由 CWE 存量直接推「未记录比例」的句子。

**gpt-5 / 去重键可能合并不同安全上下文** —— **采纳（部分修正）**。现状键为 (url, parameter, type, method)（{{T}}src/vulnclaw/ai/orchestration/orchestrator.py:121-139{{T}}）。原担忧「同端点多漏洞被折叠」经现读源码**部分不成立**：9 条不变量的 type 天然含 invariant_id 与 name（{{T}}src/vulnclaw/core/business_invariants.py:1688{{T}} 的 type = "业务逻辑-不变量违反(%s %s)" % (inv.id, inv.name)），{{T}}:1703{{T}} method={{T}}"business_invariant_oracle"{{T}} ⇒ 同端点命中不同不变量不会被折叠。**但另一侧担忧成立**：同 URL/参数/类型在不同身份、归属、请求体、端点状态下可能是不同安全结论，当前键不含这些上下文。处置：不改去重键（波及全部 finding 且有回归风险），改为在 finding 中强制携带身份与资源上下文（阶段 B/C 的字段规范），triage 按上下文二次判定；回归脚本补「同 URL 多角色/多资源/多状态」夹具，审计去重前后数量与证据保留率。

**opus-1（严重）/ FP=0 很可能是过拟合的直接证据** —— **完全采纳，视为本次评审最重要的一条**。R21/R22 的命名意味着判据已迭代 21+ 轮；若每轮都能看到失败并据此修正，则回归脚本的 ground truth 与调优信号同源，FP=0 只能证明「没回退」，不能证明「泛化」。处置：(1) 全文凡引用 95.8% / FP=0 处标注为**防回退门槛**而非能力结论；(2) §7.2 新增硬判据「**盲跑合成夹具 FP 率 <=5%**」，夹具须在判据定稿后才构造且技术栈/语言/业务域均与靶场不同；(3) 增加参数语义泛化专项测试（同义参数名 / 无语义参数名）。

**opus-2（严重）/ 阶段 C 单侧证明不完整会系统性误报** —— **采纳**。原方案的三条现象（匿名可读 + 低权写被拒 + 高权写成功）正是**正确分层**的访问控制系统也会表现的行为，据此报越权等于把「有权限分层」误当「权限被突破」。处置：补第 4 条腿作为必要条件；构造阴性对照夹具「低权写自己资源成功、写他人资源被拒」，断言**不得**产出 finding。

**opus-3（中等）/ 去重键会折叠同端点多漏洞** —— **部分不成立，已给出反证**。见 gpt-5 的 file:line 证据。真实残留风险缩小为「{{T}}src/vulnclaw/engines/business_logic_engine.py:50{{T}} name={{T}}"business_probe"{{T}} 与 {{T}}src/vulnclaw/engines/input_business_engines.py:116{{T}} name={{T}}"business_logic"{{T}}（两个同名类、不同 name 的引擎）的 type 命名空间是否重叠」——经逐行比对**不重叠**：business_probe 为 业务逻辑-边界值未校验(:81) / 业务逻辑-一次性操作可重复(:149) / 业务逻辑-一次性操作可重复(跨会话)(:191)；business_logic 为 支付金额篡改(:296) / 权限提升(:330) / 状态篡改(:367) / 订单枚举(IDOR)(:413) / 优惠券滥用(:442) / 批量操作越权(:470) / 数量溢出(:494) / 参数污染(:519) / 流程绕过(:544) / 2FA绕过(:592) / 竞态条件(:621/:636) 等 ⇒ 一般不会互相折叠。仍保留一条建议：未来新增 business_probe 的 type 必须自带判据标识。

**opus-4（中等）/ sequence_chain budget=3 对竞态近乎无效却会把结果当证据** —— **采纳**。现状 {{T}}src/vulnclaw/ai/orchestration/phases/phases_taskgen.py:1213{{T}} 的预算为 3（{{T}}sequence_max_probes{{T}}）；竞态窗口小于 1ms 时 3 次并发命中概率极低。处置：阶段 B 交付时先做**触发概率测量**（同一已知竞态端点在 budget=3/10/50 下各跑 N 次求命中率），把 budget=3 的命中率下界写进文档；低于可报告阈值时该引擎的竞态结论一律降为 {{T}}insufficient_evidence{{T}}，不得进入 finding。

**opus-5（中等）/ 阶段 A 的硬失败会破坏 CI 与可选模块** —— **采纳**，与 gpt-2 合并处置。另接受其分类建议：{{T}}src/vulnclaw/ai/orchestration/phases/phases_taskgen.py:2700-2710{{T}} 的 5 个 {{T}}_known_unscheduled{{T}} 引擎须先分类「必需/可选」——必需项加硬断言（symbolic_logic、re_static 因能力缺失会导致结论错误，倾向必需；graphql_introspection 由 graphql 引擎内部承接、mobile_static 由 artifact_scan 生产者入队，倾向可选），只有必需项进阻断清单。

### 6.2 对提问的回应（10 条）

**gpt-1 覆盖率如何定义？** 分四层上报，互不替代：①**调度覆盖**（引擎 x 端点是否入队）；②**执行覆盖**（是否真发出请求，受配额与熔断影响）；③**可判定覆盖**（是否拿到足以判定的观测，如至少 2 个可用身份、基线未命中限流/缓存）；④**空间覆盖**（端点 x 身份 x 状态的组合数）。当前报表只有 ①②，缺 ③④，这也是「3 个不可判族」无法被发现的根因。阶段 C 直接产出 ④ 的分母。

**gpt-2 预算如何在端点/引擎/身份/时限间分配，耗尽如何标记？** 分配顺序：先按「不可判定族优先」预留（需要多身份的族最贵、最容易被时间预算挤掉），再按端点风险，最后按引擎。**预算耗尽必须显式标记**：结果对象带 {{T}}budget_exhausted: true{{T}} 与 {{T}}remaining_budget_s{{T}}，triage 与报表层禁止把「未执行」显示为「未发现」；配额以历史请求轨迹回放校准，不静态切块。

**gpt-3 不变量的「预期行为」从哪来？** 分四档可信度写入 finding：{{T}}contract{{T}}（OpenAPI/业务契约声明）> {{T}}stated_policy{{T}}（文档/公告/前端文案）> {{T}}observed_baseline{{T}}（运行时推断的常规行为）> {{T}}engine_heuristic{{T}}（扫描器通用不变量）。当前实现真实情况是**大部分落在 engine_heuristic**，且参数识别是硬编码白名单（{{T}}src/vulnclaw/engines/input_business_engines.py:32/:35/:39/:103{{T}}）⇒ 这正是 opus 担心的「从靶场归纳」风险点。阶段 B 的核心交付物之一就是把可信度分档写进证据包。

**gpt-4 什么证据足以升级为可报告漏洞？** 四项齐备才报，否则降候选：(1) **可复现**：reproduce_command 原文重跑仍成立；(2) **影响对象确认**：证据写明受害对象（谁的资源/哪笔金额/哪个订单）及其归属；(3) **权限边界证明**：阶段 C 的第 4 条腿齐备；(4) **副作用核查**：探针若产生不可逆写入，必须已清理或回滚并记录清理结果。

**gpt-5 如何避免与判据开发、调参、最终验收集泄漏？** 三段隔离：(1) 判据开发集 = 靶场（可看失败）；(2) **留出合成夹具** = 构造阶段即冻结，判据开发期间不得运行；(3) **盲跑集** = 阶段全部完成后才构造，只跑一次，只看 FP 率。同一批夹具不得同时充当调参信号与验收信号。

**opus-1 derive_facts 在 LLM 不可用时的降级路径？** **该问题不成立，驳回并给出证据**：{{T}}src/vulnclaw/core/business_invariants.py:1185-1201{{T}} 的 {{T}}derive_facts{{T}} 是纯函数，docstring 明写「不读 settings、不发请求、不看全局状态；所有启发式只影响**适用性**（要不要发探针），不影响**判定**（判定只读 A/B 观测）」；对该文件全文件逐行扫描，{{T}}llm{{T}} / {{T}}LLM{{T}} 字样零命中。阶段 B 不依赖 LLM，也不存在「LLM 降级导致精度损失」。真正需应对的是**启发式过窄**（该跑的不跑），已在 §7.2 以「参数语义泛化测试」覆盖。

**opus-2 三变体差分（A 基线/B 载荷/C 无效值）如何处理应用状态不确定性？** 现状：{{T}}src/vulnclaw/core/exploit_verify.py:410{{T}} three_variant_differential；归一与分歧判定 {{T}}:239{{T}}/{{T}}:254{{T}}，缓存键 {{T}}:196{{T}}。已知缺口：发送顺序固定 A->B->C，若 A 命中缓存则 B/C 会被误判为「无差异」；限流/会话刷新/时间窗也会污染差分。处置：支持**轮次随机化 + 每轮间冷却**，在 {{T}}_differential_specs_for{{T}}（{{T}}:559{{T}}）按族指定最小间隔；命中缓存的基线必须先失效再取 A；把三次请求的时间戳与缓存头写进证据，差分结论不得跨轮次合并。

**opus-3 business_logic 与 business_probe 的去重边界？会不会丢来源信息？** 两者是被同时调度的不同 name 引擎（见 6.1 opus-3 的 file:line），type 取值集合不重叠 ⇒ 现有去重键一般不会折叠它们。但**同源风险仍存在**：同一端点二者各命中一次会产出两条语义相近的结论（一个基于差分/不变量，一个基于规则表）。处置：finding 必须携带 {{T}}engine{{T}}/source 字段，triage 层做「同端点同族」**合并展示**而非物理去重，保留两条来源证据。

**opus-4「跨站复跑 FP=0」是准则还是已完成实测？** **是准则，不是实测**。已复核：文中 95.8%（TP 69 / FN 3 / FP 0）只来自靶场 R21/R22 对账，**尚未在任何非靶场目标上复跑过**。§7.2 第 6 条已改写为「验收准则（未通过）」，全文引用处标注状态；能力依据只能引用靶场数字，且须带样本量与置信说明。

**opus-5 协议结构类 finding 如何传达给不具备协议知识的修复人员？** 每条结构类 finding 必须携带**可复现的原始字节对比**：A/B/C 三次请求的原始十六进制、逐字节差异标注、解析分歧点（哪一段被前端/后端按不同规则消费）、以及可直接粘贴的 curl 复现命令。{{T}}src/vulnclaw/engines/protocol_fuzz_engine.py:1343{{T}} 的「未知结果类型，需人工复核」必须携带上述原始字节后再输出。

### 6.3 由评审产生的方案修订汇总

1. **阶段 A**：硬失败 -> **可观测 + 分级**（四类状态位 + 仅 {{T}}unregistered{{T}} 进阻断清单 + 5 个 {{T}}_known_unscheduled{{T}} 引擎先做必需/可选分类）。
2. **阶段 B**：引入三态；finding 增加**预期行为可信度分档**；批量探针部分失败语义须显式定义。
3. **阶段 C**：单侧证明升级为**四条腿**（新增「低权写高权拥有资源也被拒」为必要条件），以「正确分层实现」作阴性对照；证据须含资源归属、请求身份、结果变化三元组。
4. **阶段 D**：未知结果类型必须携带原始字节与差异标注后再输出。
5. **阶段 E**：保持被动、零新增攻击面，但差分必须支持轮次随机化与缓存失效。
6. **优先级**：见 ⑤，已调整为 **A -> C -> B**，并记录与两模型的优先级分歧。
7. **口径**：全文「无签名」统一为「**关系判据（无固定 payload 签名）**」；所有 95.8% / FP=0 引用加「防回退门槛，非泛化结论」标注。
8. **新增验收**：盲跑合成夹具 FP <=5%、参数语义泛化测试、三段隔离留出、差分轮次随机化后 TP 不下降。

### 6.4 两模型最关键的一个问题

- **gpt-6-astra**：扫描器能否把「行为差异」闭合为**可复现、低副作用、能证明安全边界被突破**的证据，而不是把异常差异当成漏洞？
- **claude-opus-5-5**：业务不变量的事实提取与判据触发都依赖对端点语义的正确理解，但没有任何机制能区分「应用违反了不变量」与「这个应用的业务规则本来就不满足通用不变量」——缺少应用级基线校准，系统性误报底线未知。

**我的回应**：这两问是同一问题的两面——差异闭合（gpt）要求证明「边界被突破」，基线校准（opus）要求证明「边界本应存在」。二者都必须落到**应用级基线**上：先从目标自身的文档/前端文案/运行时常规行为中建立「应然」（阶段 B 的可信度分档），再用差分证明「实然」偏离（阶段 C 的四条腿）。缺任一侧，另一侧结论都只是猜测。因此本文把「应用级基线校准」列为阶段 B/C 的**共同前置交付物**，而不是某个阶段的可选项。

---

## ⑦ 验收标准

### 7.1 功能验收

1. **可达性（分级，非硬失败）**：AST 级断言「已注册引擎 name 集合」 ⊆ (参数级池 ∪ 目标级池 ∪ 有调度路径的 _known_unscheduled)；且启动时可达性自检**不会静默失败**——四类状态位 `unregistered` / `expected_disabled` / `execution_error` / `no_applicable_endpoint` 至少有一类被记录（phases_taskgen.py:2711-2727 改造后）。`_known_unscheduled` 的 5 个引擎须先完成必需/可选分类，**仅必需项**加硬断言（当前判定：symbolic_logic、re_static 必需；graphql_introspection、mobile_static、iac_misconfig 可选）。
2. **关系判据族真跑**：一次完整扫描中，business_probe / metamorphic / state_chain / symbolic / deep_chimera / parsing_shadow / stored_tracker 中**至少 3 个**产出过 finding 或留下**带原因**的 skip 记录（不允许既无 finding 又无 skip 原因）；且配额耗尽的族必须打 `budget_exhausted` 标记，报表层**禁止**把「未执行」显示为「未发现」。
3. **单侧越权可判（四条腿）**：合成夹具中，**四条腿齐备**（「匿名可读 + 低权写被拒 + 高权写成功 + **低权写高权拥有资源也被拒**」）才产出 1 条 finding；**阴性对照**「低权写自己资源成功、写他人资源被拒」的正确分层实现**不得**产出；缺第 ④ 条时只允许记为候选（`candidate`，不得进 finding 列表）。
4. **事实层三态可分辨**：业务不变量的跳过原因必须能区分 `not_applicable` / `insufficient_evidence` / `extractor_error`，且**按接口类型统计事实提取覆盖率**并人工抽检 ≥50 例；`extractor_error` 不得计入「已检查且无问题」。
5. **回归不劣化**：靶场 scripts/local_lab.py（真值 72 端点）跑 scripts/detect_regression.py，检出率不低于当前 R21/R22 基线 **95.8%（TP 69 / FN 3 / FP 0）**，且 **FP 不得上升**。

### 7.2 防过拟合判据（硬性）

1. **夹具独立**：新增判据必须先在**自建、与靶场不同技术栈/不同命名/不同字段名**的合成夹具上验证通过，才能进主链路。
2. **值无关**：判据只能依赖**关系**（字段间、身份间、请求间、端点间），不得依赖任何具体取值、具体 id、具体路径、具体状态码魔数。
3. **负对照必备**：每个新判据必须有「应该不报」的负对照（无漏洞等价物），并纳入 tests/。
4. **双盲留出**：验收数据集按端点切分留出，判据调参不得使用留出集。
5. **不得出现靶场常量**：代码审查 grep 靶场端点/参数常量（/api/ 具体路径、靶场特有字段名）出现在判据实现中即判不合格。
6. **跨站盲跑 FP 率 ≤ 5%（硬门槛）**：至少在一个**从未参与任何判据开发或调参**的合成夹具（不同框架/语言/业务域）上盲跑，**只统计 FP 率**（不统计检出率），**FP 率 > 5% 即判本轮全部新判据不合格并重评**。注意：**靶场 FP=0 是防回退的最低门槛，不是泛化结论**——R21/R22 命名暗示判据已迭代 21+ 轮，回归脚本已进入「看失败→改判据」循环，ground truth 与调优信号同源；**「跨站 FP=0」目前是待验收准则，尚未实测通过，不得当作能力依据引用**。所有 FP 率必须附**样本量与置信区间**，不接受「跑了几个例子没报错」。
7. **参数语义泛化测试**：由于 9 条不变量的字段识别目前依赖硬编码参数名/路径白名单（input_business_engines.py:32 PAYMENT_QTY_PARAMS、:35 ROLE_PARAMS、:39 STATUS_PARAMS、:103 优惠路径表），必须构造**参数名与路径完全陌生**的等价夹具（金额字段叫 `unitPrice`/`settle_amt` 之类，优惠入口不叫 `/coupon`）验证仍能触发；否则判据即被判定为「对靶场过拟合」。
8. **三段隔离**：夹具与真值必须**物理隔离**为三份——开发调参集、验收盲测集（判据冻结后只跑一次）、回归防退集（靶场 72 端点）。同一夹具不得同时充当调参输入与验收判据。
9. **去重不丢语义**：业务不变量 finding 的 type 天然含 invariant_id（business_invariants.py:1688 `"业务逻辑-不变量违反(%s %s)"`），新增去重键**不得**把 invariant_id 抹掉；任何去重键变更须配套回归测试，验证「同一 POST 端点同时命中两条不变量」仍产出两条 finding。
10. **零 CVE 依赖**：新增阶段产出的 finding 必须**不带 CVE 编号**也能独立成立（否则说明它其实能被签名覆盖，不算无签名能力）。

### 7.3 证据留存

每个阶段实施后：改动 file:line 清单、定向 pytest 真实输出（pytest -o addopts=""）、靶场对账 JSON、夹具正负例测试结果，一并写入 docs/records/YYYY-MM-DD-<topic>.md。
