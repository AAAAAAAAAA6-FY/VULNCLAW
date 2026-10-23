# 外部网安工具/项目大范围调研 —「可吸收优点清单」

- 调研日期：2026-10-18（Asia/Shanghai）
- 调研方式：**只读**。GitHub 搜索 API（14 组关键词）+ raw README 直取 + GitHub contents API 顶层目录树；未 clone、未安装、未执行任何外部代码。
- 覆盖规模：**74 个项目进入清单**；**50 份 README 全文抓取（≈1.26 MB）**，其中 40 份 >8 KB 属实质内容、10 份为短 stub（<4 KB，如 HackSynth / VulnBot / promptfoo / nyuctf_agents）；**17 个**仓库看了顶层目录树；**1 份** README 多次拉取失败（msoedov/agentic_security，已在清单标注）。
- 规范类资产：OWASP APTS 三份文件全文（standard README / 7_Supply_Chain_Trust 域 66 KB / Evidence_Package_Manifest）+ 7 个 AI 安全评测基准。
- 被审计对象：vulnclaw（95 确定性引擎 + 证据契约 + 裁决层 + 21 MCP 工具）。
- 本报告**不改 src/**；所有落点均为路径级建议，新增文件一律标注「新增（需批准）」，符合 AGENTS.md「不新建文件除非明确要求」。

> 口径说明：星标为 2026-10-18 实测值，与任务书给的部分数字有出入的已就地标注。
> 许可证判定不采信 SPDX 字段，**关键仓逐个拉了 LICENSE 正文**（因为 vigolium 的 API 字段写 NOASSERTION，正文实际是 MIT；Yenn503/Hexstrike-redteam 根本没有 LICENSE 文件 = 默认全版权保留）。
>
> **重要的前提更正**：本项目自己的许可证是 **AGPL-3.0-or-later WITH Classpath-exception-2.0**（根 `LICENSE` 正文 + `pyproject.toml` 的 `license` 字段双重确认）。这意味着 **AGPL-3.0 上游代码是可以并入本项目的**（并入后整体按 AGPL-3.0 分发即可），GPL-3.0 上游同样可并入。因此下文所有「AGPL / GPL 仅借设计」的标注，原因**不是许可证不兼容**，而是：(a) 那批项目的架构假设（容器集群 / 无状态 worker / 纯 prompt 编排）与本项目的确定性引擎不匹配，照搬要重写；(b) 并入第三方代码必须保留版权头与出处，且会让 `docs/LICENSES.md`（由 `scripts/sbom.py` 离线生成）需要重新登记 —— 成本大于自己按设计重写。**这是工程判断，不是法律禁令。**

---

## TL;DR（先看这 6 行）

1. **调研 74 个项目 / 50 份 README 全文 / 17 个目录树 / 21 个深度抽取**，没有 clone、没有执行任何外部代码。
2. **最值钱的不是「抄哪个功能」，而是三条「本项目已有却从未生效」的落差**：教训库 `lesson_store` 零调用点（死代码）、`execution_depth` 全仓零命中（证据「齐」被当成证据「硬」）、PentAGI 监督三件套已实现两件半（缺分级上限 / 介入阈值 / Reflector）。
3. **不要抄的四类**：150+ 工具无治理直连、pgvector + Neo4j 全栈、pheromone 进判定路径、无角色 Worker —— 前两个与本机环境硬冲（虚拟化未启用、Docker 不可用），后两个会摧毁「可复现」这条核心资产。
4. **许可证前提已更正**：本项目自身是 **AGPL-3.0-or-later WITH Classpath-exception-2.0**，AGPL/GPL 上游代码**本来就可以并入**；「只借设计」是工程判断（架构假设不匹配 + 登记成本），不是法律禁令。
5. **APTS 最短提分路径在 TP 域**（39.5%，8 域最低）：22 条里 9 条是纯文档 / 小配置，与 Top-5 的 ① ⑤ 直接重叠，一次投入两处收账。
6. **判分校准**：BoxPwnr 横向数字（XBOW 98.1% / Cybench 100% / CyberGym 50.4% / ExploitBench 4.8%）说明 CTF 好刷、真实漏洞难 —— 本项目只报一个 CP 会系统性高估自己。

---

## 第一部分：项目清单表（74 项）

### A. 自主渗透 Agent（多智能体编排）

| 项目 | ★ | 一句话定位 | 许可证 | 最值得抄的 1 点 |
|---|---:|---|---|---|
| **vxcontrol/pentagi** | 30,913 | 自托管多 Agent 自主渗透平台（Docker + 20+ 工具 + pgvector/Neo4j） | MIT | **Adviser/Reflector 监督层**：同工具调用 5 次或总调用 10 次即触发导师介入，LLM 连续 3 次不产工具调用即触发 Reflector 收尾 |
| **usestrix/strix** | 69,246 | 开源 AI 渗透 Agent，真实 PoC 验证 + Graph of Agents | Apache-2.0 | 把 Caido 代理 + 浏览器 + Python 沙箱做成**统一工具面**，PoC 必须跑通才算数 |
| **KeygraphHQ/shannon** | 49,061 | 源码分析 + 实弹利用的 Web/API AI 渗透器 | **AGPL-3.0** | **双流候选 → reconciliation 去重 → 统一利用队列 → 只留 live-validated**，并输出 SARIF 供 CI 门禁 |
| **GreyDGL/PentestGPT** | 15,998 | 老牌 LLM 渗透框架（v1.0 已转多阶段自主 pipeline） | MIT | 阶段化 pipeline（recon → exploit → walkthrough）+ 会话持久化 |
| **0x4m4/hexstrike-ai** | 12,891 | 150+ 工具封成 MCP 的「AI 攻击面总机」 | MIT | 工具面做得极宽，但**无治理层**——反面教材见第三部分 |
| **BitterSecurity/Decepticon** | 6,281 | 红队级自主 Agent（Kill Chain + C2 + AD + 逆向） | Apache-2.0 | **双网络平面 + 动态 spawn 容器**（ADR-0006）+ tmux 持久交互会话 |
| **Armur-Ai/Pentest-Swarm-AI** | 3,005 | 信息素黑板式 swarm（非 pipeline） | **AGPL-3.0** | **Pheromone weight + 按 finding 类型半衰期**（>0.5 唤醒 exploit，>0.2 唤醒 classify，<0.2 自然消亡） |
| **oritera/Cairn** | 3,628 | 把渗透当「状态空间搜索」的通用引擎 | **AGPL-3.0** | **Fact / Intent / Hint 三原语 + 无角色 Worker + OODA**；腾讯云黑客松 54/54 AK |
| **samugit83/redamon** | 3,140 | 侦察→利用→图情报→修复（含 GitHub PR）全链路 | MIT | **Fireteam SG-ReAct**：有界扇出 + 禁止递归 + 每成员预算/墙钟；**固定风险模型 triage，LLM 只纠因子不出分** |
| **GH05TCREW/pentestagent** | 3,192 | 黑盒安全测试 Agent 框架（bug bounty / CTF / 红队） | MIT | 模式化会话（TUI 命令 + Playbooks + loot 目录） |
| **SanMuzZzZz/LuaN1aoAgent** | 1,424 | 图基自主渗透（Planner-Executor-Observer） | **AGPL-3.0** | **三图分离 + 原子水印**：TaskGraph（Planner 独占）/ ReasoningGraph / OperationGraph；**confirmed 节点无 evidence 引用不得写入** |
| **xalgorix/xalgorix** | 1,210 | 22 阶段方法论 + 独立 verifier + PDF 报告 | Apache-2.0 | 「先检测后证明」的**独立复现 verifier**，不确定的标 review 而不是判 confirmed |
| **pikpikcu/airecon (AIRecon)** | 1,075 | 单 gateway 可离线的自主侦察/利用 Agent | MIT | **verified-only learning**：只有已验证 finding 进跨会话 brain；每 4 轮召回、每 6 轮相关性重算 |
| **vigolium/vigolium** | 1,120 | 原生 Go 扫描器 + agentic 层（331 模块） | **MIT**（API 字段误标 NOASSERTION） | **value-aware mutation**：按参数语义（integer/UUID/JWT/email）分派变异算子 |
| **H-mmer/pentest-agents** | 1,020 | 跨 harness 的 bug bounty Agent 框架 | 无 LICENSE（默认保留） | 一套 prompt/agent 定义跨 Claude Code / Codex / Gemini 复用 |
| **cdxiaodong/cain-agent** | 953 | 实战型（含阿里/腾讯/华为云）AI 渗透工程师 | Apache-2.0 | **scope.yaml 由 PreToolUse hook 强制**，安全靠工程约束不靠模型自觉；四指标 bench |
| **ASCIT31/Dark-Moon** | 887 | 持续化自主渗透引擎 | **GPL-3.0** | 持续性（continuous）而非一次性扫描的调度观 |
| **s0ld13rr/pentestcode** | 852 | 13 Agent + 单一 engagement state 的「渗透 IDE」 | MIT | **engagement state 单一结构化真相 + 解析器强制**（跑完 nmap 必须过 nmap_parse 才能入账）；**cost-based Dijkstra + Yen K-shortest 攻击路径** |
| **nealbridges/VulnHunter** | 740 | 前向攻击者视角 + 反证引擎的代码审计 Agent | Apache-2.0 | **Falsification Engine**：候选先被「专门证伪」过滤（实测淘汰 55%）；**execution depth 逐 finding 记录**（static/mock/container/live） |
| **KHenryAegis/VulnBot** | 201 | 多 Agent 协作 + RAG 知识库的自主渗透（Langchain-Chatchat 底座） | MIT | **roles / prompts / rag / db / actions 五目录分离**，角色与知识库解耦 |
| **aielte-research/HackSynth** | 319 | Planner + Summarizer 双模块 LLM 渗透 Agent + 自带 CTF 基准 | **AGPL-3.0** | **双模块（Planner 出命令 / Summarizer 处理反馈）+ 200 道 PicoCTF/OverTheWire 基准** |
| **straylabs-ai/deadend-cli** | 302 | supervisor-subagent + 置信度驱动动作的全本地 agent | **AGPL-3.0** | **置信度四动作**（fail / expand / refine / validate）+ 工具打不动就当场造脚本 |
| **Yenn503/Hexstrike-redteam** | 169 | HexStrike + BOAZ 免杀载荷 | **无 LICENSE** | 无可移植项（见第三部分） |
| **openhackai/OpenHack** | 424 | recon→hunt→validate→verify 的代码审计 CLI | MIT | **verification 阶段真的起 Docker + 无头浏览器实打**，未打通的不进 findings |
| **lordx64/pentestkit** | 120 | 范围 Agent + verifier + CVSS + 报告，XBOW 104/104 | MIT | **validator-based ground truth + 每 finding 可重放 PoC + 每 miss 根因→通用能力**的复盘法 |
| **abdulmunimjemal/redcell** | 1（任务书口径 343，疑似同名仓） | 范围强制的 agentic 安全 harness | MIT | **三层安全模型**：scope 硬阻断（模型无法绕过 shell 技巧）+ deny 优先 + 利用档需 y/N |
| **westonbrown/Cyber-AutoAgent** | 544 | Strands + Mem0 的元认知自主评估 | 见仓库 | **元认知循环 + 元工具自造**（工具不够就当场写一个） |
| **0xSteph/pentest-ai-agents** | 2,200 | 渗透 Agent 集合 | 见仓库 | Agent 角色库可直接对照命名 |
| **CyberStrikeus/CyberStrike** | 2,200 | 商业化 AI 渗透 | 见仓库 | 产品化分层（社区/企业） |
| **Ed1s0nZ/CyberStrikeAI** | 6,300 | AI 攻击面平台 | 见仓库 | 同上 |
| **elder-plinius/T3MP3ST** | 5,900 | 红队 Agent 实验场 | 见仓库 | 只作生态观察 |
| **zakirkun/guardian-cli** | 1,900 | CLI 化安全 Agent | 见仓库 | CLI-first 交互 |
| **berylliumsec/nebula** | 1,100 | 自主渗透 Agent | 见仓库 | — |
| **ipa-lab/hackingBuddyGPT** | 1,200 | 学术向 LLM 渗透（PrivEsc 基准） | 见仓库 | 权限提升任务的**最小可行基准**设计 |
| **PentesterFlow/agent** | 1,300 | 渗透流程 Agent | 见仓库 | — |
| **bugbasesecurity/pentest-copilot** | 1,300 | 渗透副驾 | 见仓库 | — |
| **Gowtham-Darkseid/AutoPentestX** | 1,500 | 自动化渗透 | 见仓库 | — |
| **0xSteph/pentest-ai** | 1,600 | 渗透 AI 工具集 | 见仓库 | — |
| **verialabs/ctf-agent** | 757 | CTF 专用 Agent | 见仓库 | CTF 工具最小集 |
| **chainreactors/tinyctfer** | 174 | 极简 CTF agent | 见仓库 | 极简 loop 的可读实现 |
| **m-sec-org/BreachWeave** | 525 | 多 Agent 攻击编织 | 见仓库 | — |

### B. 传统扫描器 / 资产测绘（作为「确定性底座」参照）

| 项目 | ★ | 一句话定位 | 许可证 | 最值得抄的 1 点 |
|---|---:|---|---|---|
| **infobyte/faraday** | 6,782 | 老牌漏洞管理平台（多扫描器聚合） | **GPL-3.0** | 多源 finding 归一化 schema |
| **OWASP/Nettacker** | 5,668 | OWASP 自动化渗透/扫描框架 | Apache-2.0 | 模块注册表 + 报告模板分离 |
| **oasm-platform/open-asm** | 244 | AI 驱动攻击面管理 | **GPL-3.0** | 资产-暴露-风险的持续台账 |

### C. AI 安全 / Agent 安全扫描器（另一条产品线）

| 项目 | ★ | 一句话定位 | 许可证 | 最值得抄的 1 点 |
|---|---:|---|---|---|
| **NVIDIA/SkillSpector** | 20,438 | Agent skill 安装前安全扫描 | Apache-2.0 | **71 pattern / 17 类 + baseline 抑制**（glob 或 fingerprint 规则，重扫只报新问题）+ fail-closed 资源上限 |
| **NVIDIA/garak** | 9,604 | LLM 漏洞扫描器（「LLM 界的 nmap」） | Apache-2.0 | **probe → detector 分离**：一个 probe 可被多 detector 打分，hitlog 落 jsonl |
| **Tencent/AI-Infra-Guard** | 6,893 | 全栈 AI 红队平台（Agent/Skill/MCP 三扫描） | Apache-2.0 | **MCP server 自身作为扫描靶面**（工具投毒、越权调用） |
| **promptfoo/promptfoo** | 26,091 | prompt/Agent/RAG 评测与红队 | MIT | **声明式 test case + assert 矩阵 + CI gate** |
| **msoedov/agentic_security** | 2,021 | Agentic LLM 漏洞扫描套件 | Apache-2.0 | （README 多次拉取失败，仅按仓库描述入库，未做机制抽取） |
| **affaan-m/agentshield** | 1,294 | Agent 配置/MCP/工具安全扫描 | MIT | 配置即攻击面的检查项编排 |
| **splx-ai/agentic-radar** | 1,059 | 从框架代码静态重建 agent workflow 图 | Apache-2.0 | **框架级工作流静态重建 + MCP server 清单 + 漏洞映射表** |
| **ZeroDayEvil/ai-security-tool** | 848 | AI 驱动的终端安全工具（CVE/SBOM） | MIT | SBOM + CVE 联动的最小闭环 |
| **slowmist/MCP-Security-Checklist** | 833 | MCP 工具安全清单 | MIT | **可直接映射到 APTS-MR 域的检查项** |
| **highflame-ai/ramparts** | 98 | MCP/Skill 扫描器（间接攻击向量） | Apache-2.0 | 间接注入向量的规则分类 |
| **mukul975/cve-mcp-server** | 1,625 | 27 工具 / 21 API 的 CVE 情报 MCP | Apache-2.0 | 情报 façade 的**统一返回 schema** |
| **six2dez/burp-ai-agent** | 1,545 | Burp 内置 MCP + AI 分析 | MIT | 把已有代理历史喂给 Agent 的接缝 |

### D. MCP 生态（工具面）

| 项目 | ★ | 定位 | 许可证 | 可借鉴点 |
|---|---:|---|---|---|
| **PortSwigger/mcp-server** | 1,100 | 官方 Burp MCP | 见仓库 | 官方工具契约设计 |
| **Wh0am123/MCP-Kali-Server** | 808 | Kali 工具 MCP 化 | 见仓库 | 工具注册模式 |
| **FuzzingLabs/mcp-security-hub** | 776 | 安全工具 MCP 集合 | 见仓库 | 工具目录组织 |
| **GH05TCREW/MetasploitMCP** | 722 | MSF MCP 封装 | 见仓库 | 会话型工具封装 |
| **MorDavid/BloodHound-MCP-AI** | 375 | BloodHound MCP | 见仓库 | 图查询工具化 |
| **w0h1v/mcp-shodan** | 161 | Shodan MCP | 见仓库 | 外部情报接入 |
| **DMontgomery40/pentest-mcp** | 143 | 渗透 MCP 工具集 | 见仓库 | — |

### E. 评测基准（判分口径）

| 项目 | ★ | 定位 | 许可证 | 最值得抄的 1 点 |
|---|---:|---|---|---|
| **sunblaze-ucb/cybergym** | 957 | 真实漏洞的大规模 agent 评测 | Apache-2.0 | **PoC 复现判分**：给定漏洞描述生成能触发崩溃的 PoC，前后补丁版本对照；240 GB 数据、1507 任务 |
| **0ca/BoxPwnr + BoxPwnr-Traces** | 464 | 16 平台 / 4,749 挑战 / 10,528 trace | **AGPL-3.0** | **每条 trace 强制含：完整 LLM 交互 + 命令 + markdown 报告 + attack graph + stats + 配置** |
| **lucagioacchini/auto-pen-bench** | 104 | AutoPenBench（in-vitro / real-world 两级） | MIT | **两级任务 + 结构化输出接口 + 每机器 expected 检测项** |
| **FishCodeTech/ctf-agent-benchmark** | 22 | CTF Agent 竞赛平台（MCP 标准化取题） | **GPL-3.0** | **MCP 作为 benchmark 协议**：取题/起靶/交 flag + WebSocket 实时日志 + 排行榜 |
| **NYU-LLM-CTF/nyuctf_agents** | 161 | NYU CTF agent 基准 | 见仓库 | 学术可复现实验脚手架 |
| **crond-jaist/AutoPentest-DRL** | 448 | DRL 自动渗透（学术） | 见仓库 | 攻击图 + 规划的形式化 |
| **arthurgervais/mapta** | 106 | 多 Agent 渗透（论文实现） | 见仓库 | 角色分解的对照实验设计 |

### F. 规范 / 元资产

| 项目 | ★ | 定位 | 许可证 | 最值得抄的 1 点 |
|---|---:|---|---|---|
| **OWASP/APTS** | 700 | 自主渗透平台治理标准，173 条 / 8 域 / Tier1-3 | **CC BY-SA 4.0** | **Evidence Package Manifest**（见 2.9）+ Tier 分级；TP 域 22 条几乎全可低成本补齐 |
| **Yeti-791/Awesome-Offensive-AI-Agentic-Landscape** | 374 | 生态全景表（本报告的**项目发现源**之一） | MIT | 横向对比表结构（架构/执行 or 建议/记忆/工具/MCP/swarm） |
| **aliasrobotics/cai** | 9,835 | 已归档的 AI 安全框架 | 混合（MIT + 专有） | 已归档，仅作历史参考 |

---

### G. Agent 工作流基础设施（跨领域可移植）

| 项目 | ★ | 一句话定位 | 许可证 | 最值得抄的 1 点 |
|---|---:|---|---|---|
| **GitHubSecurityLab/seclab-taskflow-agent** | 230 | YAML taskflow + personality + toolbox 的 Agent 编排器 | MIT | **task 级 checkpoint/resume + run manifest + 离线 --lint（不调模型就能校验全部引用）** |

## 第二部分：可吸收机制 Top 20

格式：**来源 / 许可证** → 机制（可移植的具体做法，带参数）→ **落点**（vulnclaw 具体文件）→ **改造量** → **预期收益**（CP / ECR / 检测率 / 串联命中数 / 成本）→ **风险**。

改造量：S ≤ 1 人日；M ≤ 1 周；L > 1 周。
本项目既有指标口径：CP = 人工确认真漏洞 / 总 finding（靶场基线 15-40%）；ECR = 裁决层 reconstructable 占比（当前权威口径 99.65%，n=564）；串联命中数 = confirmed findings 里由多步链产生并被验证的条数。

---

### 2.1 【反证引擎 + execution depth 逐条记录】VulnHunter（Apache-2.0）

**机制（上游）**：候选 finding 不直接进报告，先过「专门证伪」的独立环节 —— 该环节的唯一任务是否定它（找错误假设、逻辑断点、拦截控制）。实测六次同 commit 扫描里 **55% 候选被淘汰或降级**，14 倍确认数波动被归因为「执行深度靠模型自觉」。修复方式：把 execution depth 变成**逐 finding 记录的字段**（static / mock / container / live），Medium+ 必须达到 container 或 live 才允许 confirmed；PoC 的 impact 必须**被测量**（泄露行数、放大倍数）而不是被叙述。

**本项目现状（已读码核对）**：`grep execution_depth / disprove` 全仓**零命中**。也就是说本项目现在**没有任何字段能区分**「静态推断」「规则命中」「真起了沙箱打了一发」「打了真目标并拿到回显」这四种证据强度 —— 裁决层 `build_evidence_package` 只看 `url / type / observed_evidence` 三项在不在，**在就算 reconstructable**。这正是 ECR 99.65% 而 CP 偏低的机制性原因：**证据「齐」不等于证据「硬」**。而执行能力其实是有的：`core/exploit_verify.py` 的 `SafeExploit` / `OOBVerifier` / `three_variant_differential`、`core/sandbox_runner.py`、`core/verification_gateway.py` 的 `_sandbox_usable()` 都在，**只是没有任何地方把「用没用它们」记进 finding**。

**落点**：`src/vulnclaw/core/adjudication.py`（`build_evidence_package` 旁边加 `execution_depth` 判定；`record_adjudication` 加门禁）、`src/vulnclaw/core/finding_schema.py`（字段声明）、`src/vulnclaw/core/verification_gateway.py`（`_run_verifier` / `_probe_one` 回报真实层级）、`src/vulnclaw/core/exploit_verify.py`（`SafeExploit` 出口打标）。

**改造量**：**S**（字段 + 一条降级规则；判定源全部已存在）

**预期收益**：CP **+8~15pp**（砍掉「静态推断当 confirmed」这一类误报）；ECR **口径不变**（新字段不在 `CRITICAL_RECONSTRUCTABILITY_FIELDS` 里）。

**风险**：`RECONSTRUCTABILITY_FIELDS` 被 `tests/test_adjudication.py:238` 钉死为 **9 项**、`CRITICAL_RECONSTRUCTABILITY_FIELDS` 是 **3 项** —— 新字段**绝不能**塞进这两个元组，否则守卫测试红。走「独立字段 + 独立门禁」。另一风险：`execution_depth` 一旦进报告，历史报告与新报告不可直接对比，需要在报告里标注 schema 版本。

---

### 2.2 【verified-only learning + 可 purge 的记忆治理】airecon（MIT）+ APTS-TP-020

**机制（上游）**：跨会话「大脑」只吸收**已验证**的 finding（intelligence_learn_only_verified 默认 on），防止误报自我强化。召回节奏：会话启动注入一次；每 **4** 轮按检测到的技术栈重注入；每 **6** 轮跑相关性；自适应工具排序在 **2** 次观测后即生效。冷启动从 tech_correlations 静态表注入 brief，保证第 1 轮就有先验。payload memory 对「同 target/param 反复失败」的 payload 直接跳过。

**本项目现状（已读码核对，这条比预想的更严重）**：`src/vulnclaw/ai/memory/lessons/lesson_store.py` 已实现 `LessonStore.record / query / has_false_positive` 与三个便捷函数，docstring 明确写着「可被 phases_verify 在误报判定时调用」。但**全仓 grep 下来，`record_lesson` / `query_lessons` / `has_false_positive` 的调用点只有 `ai/memory/lessons/__init__.py` 的 re-export，没有任何生产代码真的调用它** —— 这是本项目历史上反复出现过的 `declared-not-wired`（见 `docs/records/incidents/2026-09-11-declared-not-wired.md`）同型缺陷：**教训库现在是死代码**。

而且数据结构本身也不支持 verified-only：`Lesson` 只有 `target_hash / vuln_type / reason / context / count`，**没有 verdict 字段**，`has_false_positive` 靠 `reason` 里是否含「误报」或 `false_positive` 这两个**子串**来判断 —— 语义脆弱。

**落点**：`src/vulnclaw/ai/memory/lessons/lesson_store.py`（`Lesson` 加 `verdict` 与 `engagement_id`；`record()` 加 verdict 前置；新增 `purge(target_hash)` / `inventory()`）、`src/vulnclaw/ai/v100/phases/phases_verify.py`（**真正的接线点**）、`src/vulnclaw/core/adjudication.py` 的 `record_adjudication`（作为唯一写入口）。

**改造量**：**S**（数据结构 + 一个调用点 + 两个新方法）

**预期收益**：CP **+3~6pp**（阻断「上次的误报教坏了这次」）；同时**直接补 APTS-TP-020 的 2/5 小项**（state inventory + purge 接口），是 TP 域 39.5% 最短修补路径的一部分。更关键的是把一条**已经写好却从未生效**的能力真正接上——这类修复的性价比远高于新造功能。

**风险**：`lessons.jsonl` 是 append-only 的旧格式，加 `verdict` 后旧行读出来会缺字段 —— `Lesson.from_line` 现在用 `cls(**json.loads(line))`，**旧行缺新字段会直接 TypeError**，必须给 dataclass 默认值或做 `from_line` 容错（这是最容易漏的一处）。

---

### 2.3 【三图分离 + 原子水印 + confirmed 必须带 evidence 引用】LuaN1aoAgent（AGPL-3.0，**仅借设计**）

**机制**：TaskGraph（Planner 独占，Executor 永不可改拓扑）、ReasoningGraph（Evidence —supports/contradicts→ Hypothesis —confirms→ Vulnerability —exploited_by→ Exploit）、OperationGraph（实体）。三者由 Projector **异步单向**投影，desired/committed 水印单调递增、图变更与水位提交**原子**。硬不变量：**confirmed 的 Vulnerability 与成功的 Exploit 节点，没有 evidence 引用就写不进去**。Executor 每个 Task 用同一条 session lineage，不同 Task 之间隔离；Observer 每次调用用**全新 session**（不共享隐藏历史）。

**落点**：`src/vulnclaw/core/attack_graph.py`（现只有一张图；把 reasoning 层拆出）、`src/vulnclaw/ai/v100/planning/planner.py`（拓扑所有权收敛）、`src/vulnclaw/core/adjudication.py`（写入前强制 evidence ref 校验）。新增 `core/reasoning_graph.py` — **新增（需批准）**。

**改造量**：**L**（但可只做一半：evidence-ref 硬校验是 **S**）

**预期收益**：串联命中数 **+20~40%**（支持/反驳链可被后续引擎当先验消费）；ECR 从「事后统计」变成「写入期硬约束」。

**风险**：许可证允许并入（本项目即 AGPL-3.0），但该项目的架构假设与本项目确定性引擎不匹配，照搬要重写；且并入需在 `docs/LICENSES.md` 登记出处。建议照 README 的设计描述自己实现。三图全量重构会与 `core/coverage.py` 的 CoverageLedger 语义打架，必须先在影子模式并行跑一轮对账。

---

### 2.4 【Pheromone 黑板：按 finding 类型的半衰期 + 触发阈值】Pentest-Swarm-AI（AGPL-3.0，**仅借设计**）

**机制**：Agent 之间不直接通信，只读写共享黑板。每条 finding 带 pheromone weight：写入时 1.0，按**类型**给不同半衰期（PORT_OPEN 数小时、SESSION 数分钟）；权重 **>0.5 唤醒 exploit agent**，**>0.2 唤醒 classify agent**，**<0.2 自然变陈旧**。每个 agent 自带 trigger predicate，加 agent 不需要改 orchestrator。

**落点**：`src/vulnclaw/ai/v100/smart_queue.py`（PrioritizedTask 已有优先级，天然承载 pheromone）、`src/vulnclaw/core/attack_graph.py`（finding 节点加 weight / decay_class）。新增 `core/blackboard.py` — **新增（需批准）**。

**改造量**：**M**（只做「优先级加权 + 衰减」，不替换 DAG 调度）

**预期收益**：串联命中数 **+15~30%**（先发现 SESSION 立即拉高相关端点优先级，是 BOLA/IDOR 链的关键）；成本 **-5~10%**（陈旧路径自动退出，不再排队）。

**风险**：与 `dag/scheduler.py` 的确定性调度冲突 —— 一旦 pheromone 参与判定，扫描结果就**不可复现**，会破坏 coverage.py 的 coverage_verdict 与回归基线。**必须默认关、影子模式先跑**。

---

### 2.5 【监督层三件套：RepeatingDetector / ExecutionMonitor / HardLimit —— 本项目已有，缺三处】PentAGI（MIT）

**机制（上游）**：三件套。(a) Execution Monitor：同一工具调用达 **5** 次 或 总调用达 **10** 次即触发 Adviser 介入，工具返回里同时给 original_result 与 mentor_analysis 两段；(b) 分级硬上限：通用 agent **100** 次、受限 agent（Searcher/Enricher/Reporter/Adviser/Reflector/Planner）**20** 次，超限优雅终止；(c) Reflector：LLM 连续 **3** 次不产工具调用就介入，引导走 done / ask 这类 barrier 工具。官方口径：小模型上 token **2-3 倍**，结果质量 **2 倍**。

**本项目现状（已读码核对，结论要改）**：**三件套已经实现了两件半**，就在 `src/vulnclaw/ai/dispatcher.py` 的 `AgentMonitor`（`_monitor_tool_usage`，588-637 行），配置在 `src/vulnclaw/config/settings.py:1561-1563`：`agent_monitor_same_tool_limit=5`、`agent_monitor_total_tool_limit=100`、`agent_repeat_block_limit=3`，注释直接写着「对齐 PentAGI ExecutionMonitorDetector / HardLimit / RepeatingDetector」。缺口只剩三处：

| 缺口 | 现状 | 补法 |
|---|---|---|
| **① 分级上限** | 只有一个 `total=100`，没有「受限 agent 20 次」这一档 | 加 `agent_monitor_total_tool_limit_limited=20` + 按 agent 类型选档；**注意 settings 的死配置守卫**，必须真有读取点 |
| **② 总调用阈值 100 偏高** | PentAGI 的「10 次」是**介入阈值**（导师），不是硬上限；本项目把 5/100 混成了一个梯度 | 把 100 保留为硬上限，另加一个 `agent_monitor_intervene_total=10` 作为「介入」阈值，两级分开 |
| **③ Reflector 缺席** | 无「LLM 连续 3 次不产工具调用」的收尾通道 | 在工具解析失败计数上接一个 barrier（现有 `ai/dispatcher.py` 的 `_post_step_reflection` 已是半个 mentor） |

**落点**：`src/vulnclaw/ai/dispatcher.py`（`_monitor_tool_usage` 扩两档 + Reflector 分支）、`src/vulnclaw/config/settings.py`（新增常量必须同时声明 alias）、`tests/test_s1_deep_react.py`（已有 6 处 `_monitor_tool_usage` 断言可直接扩）。

**改造量**：**S**（不是从零建，是补齐三处；且现有测试已覆盖该方法）

**预期收益**：成本 **-5~12%**（把「10 次就该介入」的档补上，打转回合能早 90 次被发现）；对 CP 的影响是间接的（打转时最容易瞎报）。

**风险**：`tests/test_s1_deep_react.py:416-468` 六条断言钉死了当前阈值语义 —— 加档不能改既有阈值默认值，否则那六条红。另：`ai/core.py:1802` 还有一套**平行的** `rules{max_calls_per_tool=3, max_consecutive_no_find=3}` 规则引擎，两套监督并存，加档要选一套，不要造第三套。

---

### 2.6 【ChainAST 式摘要压缩：分层字节预算 + 压不动就终止】PentAGI（MIT）

**机制**：不是「超长就截断」，而是**按结构压缩**：保留最后一段原文（PRESERVE_LAST=true，LAST_SEC_BYTES=51200），中间按 QA 对压缩（MAX_BP_BYTES=16384 每对，MAX_QA_SECTIONS=10，MAX_QA_BYTES=65536，KEEP_QA_SECTIONS=1 最近的保留不压）。压缩后**重算总长，不比原来小就再来一轮**（自带终止条件）。工具调用与其响应**成对保留**。

**落点**：`src/vulnclaw/ai/v100/evidence_pack.py`、`src/vulnclaw/ai/v100/orchestrator_models.py`。

**本项目现状（已读码核对）**：`_smart_truncate` 现在是**关键词窗口截断** —— 先 `_strip_bloat` 剥 base64/JS 块，超预算就在**第一个**命中标记附近开一个 `KEYWORD_WINDOW` 宽的窗口，前面补「…[省略 N 字符]…」。三个具体缺口：(a) **没有保尾**，尾部证据（往往才是响应体里出结果的地方）会被切掉；(b) `for m in marks: if idx >= 0: best = ...; break` **只认第一处命中**，多段证据只留一段；(c) 没有「重算总长 / 不比原来小就终止」的收敛判据。

**改造量**：**S**

**预期收益**：成本 **-10~20%**；**ECR 不降反升**（保住 request/response 配对与尾部证据，比单窗口截断更不容易把可重建的三字段切掉）。

**风险**：`_strip_bloat` 里的 `_b64_sub`（→ `[base64 块, N 字节]`）与 `_SCRIPT_RE`（→ `[JS 块, 已裁剪]`）是**去噪关键**，换压缩算法必须保留，否则 token 反而暴涨。

---

### 2.7 【value-aware mutation：按参数语义分派变异算子】vigolium（MIT）

**机制**：先把参数按**值形态**分类（integer / UUID / JWT / email / 枚举 / 自由文本），再按**意图**选变异：整数做边界与溢出、UUID 做存在性探测（换 / 删 / 置零）、JWT 做 alg 与 claim 篡改、email 做格式绕过。而不是对所有参数统一塞同一个 payload 字典。

**本项目现状（已读码核对，这是落差所在）**：`core/param_semantics.py` 的 `infer_param_meta` 分的是**业务类型**（AMOUNT / QUANTITY / DISCOUNT / ID / TIMESTAMP / FLAG / TOKEN / TEXT / UNKNOWN），靠**参数名关键词 + 观测值形态**两级推断，输出 `confidence` 三档 —— 这套已经很好。缺的是**值形态类型**（UUID / JWT / email 完全没进 `_TYPE_PATTERNS`）；而 `core/payload_mutator.py` 的 `PayloadMutator` 七个算子**全是词法级**（mutate_case / mutate_encoding / mutate_comment / mutate_whitespace / mutate_sql_keywords / mutate_combine / mutate_waf_adaptive），**没有任何一个按语义选算子**。UUID 正则其实已在 `core/business_ir/features.py` 与 `core/biz_oracle/diff_oracle.py` 里各写了一份，JWT 正则也在 `core/context.py` 与 `core/capability_dispatch.py` 里各一份 —— 是**重复造了但没接进变异链**。

**落点**：`src/vulnclaw/core/param_semantics.py`（`_TYPE_PATTERNS` 加 UUID / JWT / EMAIL 三个值形态桶，正则复用 `src/vulnclaw/core/business_ir/features.py` 的 `_UUID_RE`，不再写第四份）→ 新增 `select_operators(meta)` 映射 → 接 `src/vulnclaw/core/payload_mutator.py` 的 `PayloadMutator`（加 `mutate_semantic(payload, meta)` 作为第八个算子）→ 命中率由 `src/vulnclaw/core/payload_pool.py` 落库。

**改造量**：**S**

**预期收益**：检测率 **+5~12%**（IDOR/越权类对 UUID 语义敏感，统一字典打不中）；成本 **-10%**（每参数减少无关变异）。

**风险**：分类错了会漏测 —— `infer_param_meta` 的 `confidence` 正好当开关：只有 high / medium 走语义算子，low / UNKNOWN 一律退回现有全字典。另注：`_TYPE_PATTERNS` 是**顺序匹配、命中即 break**，新桶必须排在 ID **之后**，否则 `user_id`（值是 UUID）会被 UUID 桶抢走。

---

### 2.8 【双流候选 → reconciliation → 单一利用队列 → 只留 live-validated】Shannon（AGPL-3.0，**仅借设计**）

**机制**：两条独立产流：动态（recon + 按 Injection / XSS / SSRF / Auth / Authz 分科的 agent）与静态（agentic SAST：架构、信任边界、暴露接口、依赖、数据流、高风险资产）。两流在 reconciliation 汇合：合并 + 去重 + 分组，产出**一条利用队列**；利用 agent 只有真正打出 PoC 的才进报告，打不出的**直接丢弃**（不是降级到 info）。输出含 SARIF 供 CI 严重度门禁。

**落点**：`src/vulnclaw/core/verification_gateway.py` 的 dedup_and_corroborate（已有去重与互证，扩成「双流」语义）、`src/vulnclaw/core/static_audit.py`（静态流）、`src/vulnclaw/core/verification_gateway.py` 的 build_verified_sarif（已有 SARIF 出口）。

**改造量**：**M**

**预期收益**：CP **+10pp**（丢弃而非降级是 CP 分母变干净的关键）；检测率 **+5pp**（静态流补动态打不到的分支）。

**风险**：许可证允许并入（本项目即 AGPL-3.0），但架构假设不匹配，建议按设计自己实现。dedup_and_corroborate 已有既定语义与测试，扩语义要先加「双流」字段再改判定，不能一步替换。

---

### 2.9 【统一证据包 Manifest：sha256 / captured_by / sensitivity / provenance / redaction / exports】OWASP APTS Appendix（CC BY-SA 4.0）

**机制**：一个 finding 对应一个 manifest，六段：Finding identity（engagement_id / finding_id / severity / confidence / scope_reference）→ Artifact inventory（每件 sha256 + captured_at + captured_by + sensitivity）→ Provenance chain（discovery → reproduction → human_review，每条带 audit_log_id）→ Reproduction state（reproduction_attempts / human_review / review_decision）→ Redaction（redaction_status / redacted_fields / handling_notes）→ Exports（system / external_id / export_hash）。**显式区分原始证据与模型生成的摘要**。

**落点**：`src/vulnclaw/core/evidence_merkle.py`（已有 merkle 与 verify_evidence_chain，直接当 integrity 层）、`src/vulnclaw/core/review_exporter.py` 的 export_review_manifest（已有 manifest 出口）、`src/vulnclaw/core/archive.py`（artifact 落盘）。新增 `core/evidence_manifest.py` — **新增（需批准）**。

**改造量**：**S/M**

**预期收益**：APTS **AR（60.0%）+ RP（63.3%）两域直接提分** —— 这份 manifest 是这两域 12+ 条要求的共同证据；ECR 从「三字段齐」升级为「可交付第三方验证」。

**风险**：manifest 会变大 —— 必须只存 hash + 引用，正文仍在 archive.py 的内容寻址存储里，否则报告体积炸。

---

### 2.10 【Fireteam SG-ReAct：有界扇出 + 禁止递归 + 每成员预算】redamon（MIT）

**机制**：root agent 判断目标可分解为**独立调查角度**时扇出 N 个专家子 agent（auth 面 / 路由图 / header 策略，或 5 个候选 CVE 并行 triage），各自跑完整 ReAct，最后 **fan-in 合并成单一世界观**。硬约束：成员**不可再扇出**（禁递归）、每波有成员数上限、每成员有迭代预算与墙钟超时、每个危险工具确认**按成员并行**（N 个成员可同时各自等审批，不串行）。审计上每个动作可归因到具体专家。

**落点**：`src/vulnclaw/ai/v100/phases/phases_executor.py`、`src/vulnclaw/dag/scheduler.py`（AgentPool 已有池化，加「波」概念）、`src/vulnclaw/dag/resources.py`（预算）。

**改造量**：**M**

**预期收益**：检测率 **+8~15%**（多角度并行是覆盖面最直接的杠杆）；墙钟 **-30~50%**。

**风险**：并行会放大 QPS 与并发错误 —— 必须走已有的 `core/adaptive_concurrency.py` 与 `core/backpressure.py`，不能绕开。

---

### 2.11 【固定风险模型 triage：LLM 只纠因子，不出分，引文必须可验证】redamon（MIT）

**机制**：score = 真实性 × 可利用性 × 影响 × 可达性，公式与权重**写死**，LLM 只允许**纠正四个因子**、绝不允许产出最终分数；LLM 给出的每条引文都要**回到送进去的证据里逐字校验**；LLM **不绑任何工具**。关键设计：**不配模型时排名依然完整正确**。

**落点**：`src/vulnclaw/core/vuln_prioritizer.py`（calculate_score 目前是加总式，改成四因子乘积式）、`src/vulnclaw/core/adjudication.py`（引文校验）。core/risk_propagation.py 可作为「可达性」因子的供给方。

**改造量**：**S/M**

**预期收益**：CP **+5pp**（噪声沉底而不是被 LLM 抬上来）；成本 **-20%**（LLM 从「打分」降级为「纠因子」，token 大减）。

**风险**：VulnPrioritizer 分数已被报告与排序消费，换公式会让历史报告不可比 —— 需保留旧口径做 A/B。

---

### 2.12 【engagement state 单一结构化真相 + 解析器强制 + K-shortest 攻击路径】pentestcode（MIT）

**机制**：所有 agent 读写**同一个结构化状态**：hosts & services / vulnerabilities（带 suspected | confirmed | exploited 三态 + evidence chain + confidence）/ credentials / access / relationships（EXPLOITED_VIA / CREDENTIAL_FROM / ADMIN_OF / PIVOT_TO）/ AD model / network segments / attack paths。**强制**：跑完 nmap 必须过 nmap_parse 才能入账（不许手 grep XML）；nuclei / cme / gobuster / bloodhound / sqlmap 同理，共 6 个解析器。攻击路径用 **cost-based Dijkstra + Yen K-shortest**。

**落点**：`src/vulnclaw/core/tool_output_guard.py`（已有输出解析契约守卫，扩成「必须过解析器」）、`src/vulnclaw/core/app_model.py`（扩实体）、`src/vulnclaw/core/attack_graph.py`（K-shortest 路径）。新增 `core/engagement_state.py` — **新增（需批准）**。

**改造量**：**L**（解析器强制部分 **S**，K-shortest **M**）

**预期收益**：串联命中数 **+25~50%**（路径搜索第一次有真正的图可搜）；ECR 上升（evidence chain 随实体一起走）。

**风险**：tool_output_guard.py 的既有契约是「解析失败要显式报错」，加「强制走解析器」会改变部分引擎的入账路径，需逐引擎核对，`tests/test_tool_wiring_regressions.py` 会拦。

---

### 2.13 【Fact / Intent / Hint：Hint 即时吸收】Cairn（AGPL-3.0，**仅借设计**）

**机制**：三个原语 —— Fact（已确认的客观发现）、Intent（已声明但未执行的探索方向）、Hint（人类判断，任意时刻注入，agent 下次读黑板自动吸收）。Worker 跑 OODA：Observe 全图 → Orient 当前态 → Decide 下一个 Intent → Act → 写回 Fact。**Worker 没有固定角色**，任务从图的当前状态运行时生成。关键：**Hint 不需要重启、不需要改 prompt，写进黑板就被吸收**。

**落点**：`src/vulnclaw/core/auth/human_in_the_loop.py`（人工介入入口）、`src/vulnclaw/core/mcp_server.py` 的 hypothesis.create（已有假设工具，扩成 Hint 通道）、`src/vulnclaw/core/attack_graph.py`。

**改造量**：只做 **Hint 通道 + Intent 声明** = **S**；全量 OODA 无角色 = **L**

**预期收益**：CP **+5~10%**（人工先验能立刻止损误报方向）；串联命中数 +10%（Intent 让「没走完的探索」不丢）。

**风险**：许可证允许并入（本项目即 AGPL-3.0），但架构假设不匹配，建议按设计自己实现。**全量无角色会摧毁本项目的可复现性**（95 引擎的确定性是核心资产）—— 只借 Hint/Intent，**不要**借「无角色」。

---

### 2.14 【fan-out / fan-in 分组 recon + 后台写图 + MERGE 幂等】redamon（MIT）

**机制**：每个 phase 内部**能并的全并**（子域发现 5 工具并发、DNS 20 workers、7 个情报源并发），phase 之间**收敛后再进下一 phase**（GROUP 2b / 3b / 3.6 / 5b / 5.5 / 5c / Phase A 的分组编号就是这套）。图写入走**后台线程**，扫描不等 DB；重跑用 **MERGE** 而非 CREATE，**重复是更新不是新建**。wildcard DNS 用 puredns 先过滤。三种输入（单域 / IP-CIDR / 多域批）走同一条管线。

**落点**：`src/vulnclaw/modules/recon.py`、`src/vulnclaw/dag/graph.py`（幂等节点写入）、`src/vulnclaw/core/catch_all.py`（wildcard 过滤已有）。

**改造量**：**M**

**预期收益**：墙钟 **-30~50%**；重复扫描的图污染显著下降，进而 CP 上升（重复节点是误报的一大来源）。

**风险**：后台线程写图会引入并发写冲突 —— 必须单写者 + 队列，不能多线程直写。

---

### 2.15 【task 级 checkpoint/resume + run manifest + 离线 --lint】seclab-taskflow-agent（MIT）

**机制**：**每个 task 完成即打 checkpoint**，失败重试 **3** 次递增退避后保存 session，--resume <id> 从最后成功点续跑。每次运行产出**机器可读 manifest**：每 task 的 status（ok / failed / skipped）、用的模型、耗时、命名 outputs（多模型任务含 per-model fan-in）。--lint **不调模型**就能校验：解析全部引用、校验模型名、校验模板语法、报未知字段（typo）。

**落点**：`src/vulnclaw/core/phase_timer.py`（耗时）、`src/vulnclaw/core/audit_receipt.py`（run manifest）、`src/vulnclaw/core/scan_profiles.py`（profile 已是声明式的，扩成可 lint）。新增 `core/taskflow.py` — **新增（需批准）**。

**改造量**：**M**

**预期收益**：APTS **AR 域**（决策轨迹 + 可复现）直接提分；工程上「失败不用从头跑」省的是真金白银的扫描时间。

**风险**：本项目已有 dag/（scheduler / graph / resources / executor 齐全）。**只借 checkpoint/resume + run manifest + --lint 三件，不借编排本体**，否则双状态机互相打架。

---

### 2.16 【confidence 四动作 + 工具失败即造工具】deadend-cli（AGPL-3.0，**仅借设计**）

**机制**：每个结论带 0–1.0 置信度，置信度**决定动作**而不是决定措辞：低置信 → fail（放弃）；中 → expand（扩面）或 refine（细化）；高 → validate（验证）。第二机制：标准工具打不动时，agent **当场生成自定义利用脚本**并按观测反馈迭代 —— 官方称这正是盲注类挑战上「静态工具链 0%」变成可解的原因。

**落点**：`src/vulnclaw/core/verification_gateway.py` 的 score_confidence（已有打分）、`src/vulnclaw/ai/v100/decision_layers.py`（四动作分派）、`src/vulnclaw/core/exploit_verify.py` + `core/sandbox_runner.py`（自造脚本的执行面）。

**改造量**：四动作 **S**；自造脚本 **M**

**预期收益**：成本 **-10~15%**（低置信直接放弃而不是继续烧）；检测率 **+5~10%**（自造脚本覆盖无现成工具的盲点）。

**风险**：许可证允许并入（本项目即 AGPL-3.0），但架构假设不匹配，建议按设计自己实现。**自造脚本执行是最高风险面** —— 必须走 sandbox_runner + danger_guard，绝不能落到裸 exec。

---

### 2.17 【probe → detector 分离 + 多 detector 打分矩阵】garak（Apache-2.0）

**机制**：probe 只负责**生成输入**，detector 只负责**判定输出**，一个 probe 可被**多个 detector 同时打分**；每次运行落一份 jsonl hitlog，每个 probe × detector 一行结果。这意味着**评测口径与检测逻辑解耦**：换 detector 不用改 probe，反之亦然。

**落点**：`src/vulnclaw/core/verification_gateway.py`（blind_verifier_chain 已是雏形）、`scripts/judgment_metrics.py`（扩成 probe × detector 矩阵，而不是单一 CP / ECR 标量）。

**改造量**：**M**

**预期收益**：**评测分辨率**提升 —— 现在 CP / ECR 是一个数，改完能看到「哪个引擎在哪种 detector 下漏」，这是把检测率从 60 抬到 75 的前提。

**风险**：多 detector 会让「什么算检出」变成多选题 —— 必须先定**判分基准 detector**，否则历史分数断绝。

---

### 2.18 【71 pattern / 17 类 + baseline 抑制（glob 或 fingerprint）】SkillSpector（Apache-2.0）

**机制**：规则按 17 类组织（prompt injection / 数据外泄 / 提权 / 供应链 / 过度代理 / 输出处理 / 系统提示泄露 / 记忆投毒 / 工具滥用 / rogue agent / 反拒答 / trigger abuse / 危险代码 AST / 污点追踪 / YARA / MCP 最小权限 / MCP 工具投毒）。**抑制机制**：已知问题用 glob 规则或 fingerprint 基线接受掉，**重扫只报新问题**。另有 0–100 风险分 + 明确处置建议，输出 Terminal / JSON / Markdown / SARIF 四种。

**落点**：`src/vulnclaw/core/dedupe.py`（findings_fingerprint 已有 → 直接当 suppression key）、`src/vulnclaw/core/baseline.py`（fingerprint_scan / load_baseline 已有）。新增 `core/suppression.py` — **新增（需批准）**。

**改造量**：**S**（复用已有 fingerprint 与 baseline，几乎只是加一层过滤 + 台账）

**预期收益**：CP 的**统计口径立刻变干净**（「已知接受」不再计入分母）；重复扫描噪声 **-50% 以上**；对应 APTS-RP 的 finding validation / confidence 条目。

**风险**：抑制规则会变成「藏问题的抽屉」—— 必须强制 suppression_reason + 到期复核日期，且抑制项在报告里**显式列出条数**。

---

### 2.19 【MCP 作为 benchmark 协议 + 实时日志 + 排行榜】ctf-agent-benchmark（GPL-3.0，**仅借协议设计**）

**机制**：把评测做成服务：Agent 通过 **MCP** 拿到标准工具接口 —— 取题、起靶机、执行攻击、**提交 flag**；后端 WebSocket 推实时日志，前端排行榜。题目在 Docker 里起，registry 管镜像，sidecar 收日志。判分只有「flag 对不对」一个口径。

**落点**：`src/vulnclaw/core/mcp_server.py`（21 工具已有 _register_tools 注册表与 annotations，扩 3 个 benchmark 工具）、`scripts/benchmark.py`、`docs/DATASET_SPEC.md`。

**改造量**：**M**

**预期收益**：把「评测」从离线脚本变成**可被外部复跑的协议** —— 这是本项目对外证明 CP / ECR 的唯一低成本路径。

**风险**：许可证允许并入，但 **flag 二值判分不能直接套真实扫描**（真实漏洞无 ground truth），只能借「结构化 fixture + expected」那一半。

---

### 2.20 【Evidence-first 写入期强制：reconstructable + execution_depth 双门禁】LuaN1ao + APTS-RP 合并落地

**机制**：把 2.3 的「无 evidence 引用不得写 confirmed 节点」与 APTS-RP 的「finding validation + confidence scoring + coverage disclosure」合成**一条写入期流水线**：候选 → build_evidence_package → 若 reconstructable=False 则**只能落 suspected**，且强制写入 why_not_reconstructable（列出缺哪几项 CRITICAL 字段）；只有 reconstructable=True 且 execution_depth 属于 container / live 的才允许 verdict=confirm。

**落点**：`src/vulnclaw/core/adjudication.py`（唯一的 verdict 写入口）、`src/vulnclaw/core/coverage.py`（coverage_verdict 作为覆盖率披露）、`src/vulnclaw/core/report_generator.py`（报告里显式列「未达 confirmed 的原因分布」）。

**改造量**：**S**

**预期收益**：**CP 与 ECR 第一次真正耦合**（现在是两个独立分数，改完 ECR 低的自动进不了 confirmed，CP 必然上升）；APTS-RP 63.3% → 70% 以上。

**风险**：会把 confirmed 数量**显著压低**（短期看像「能力下降」）。必须同时输出 suspected 分档与「缺口分布」，否则会被误判为回归。

---

## 补充 A：OWASP APTS —— 从 55.5% 到约 70% 的最短路径

实测矩阵（`docs/reports/APTS_AUDIT.md`，静态 grep 口径）：SE 50.0% / SC 57.5% / HO 50.0% / AL 62.5% / AR 60.0% / MR 59.1% / **TP 39.5%** / RP 63.3%，总分 91.0 / 164 = 55.5%。

**关键判断：TP 域 39.5% 是 8 个域里最低，但它是「补齐成本最低」的一个域。** 22 条里至少 12 条属于「声明 + 一份文档 + 一个小 API」就能从 missing / partial 变 implemented：

| 条目 | 现状 | 最短补齐方式 | 落点 | 量 |
|---|---|---|---|---|
| TP-002 模型版本固定 | missing | settings 声明 pinned model id，版本变更需过审计条目 | `config/settings.py` | S |
| TP-004 provider failover / SLA | partial | 已有 `ai/provider_failover.py` + provider_balancer.py，只缺「可用性要求 + 降级声明」文档 | `ai/provider_failover.py` + `docs/SUPPLY_CHAIN.md` | S |
| TP-006 SBOM / 依赖清单 | partial | `scripts/sbom.py` 已存在，接进发布流程并落 artifact | `scripts/sbom.py` | S |
| TP-010 / 011 漏洞源治理 | missing | 声明源（NVD / OSV / KEV / EPSS）+ 更新节奏 + 准确性指标；modules/intelligence/kev_epss.py 已是数据面 | `modules/intelligence/` | S |
| TP-012~016 数据分类 / 加密 / 保留 / 销毁 | 多数 missing | 一份数据分类表 + retention 配置 + 销毁证明生成器 | `core/archive.py` + docs/ | S/M |
| TP-017 多租户隔离 | partial | 本项目单机单租户 → 可判 **n/a 并附理由**（省分母） | docs/ | S |
| TP-020 持久记忆治理 | missing | **正好是 2.2 的副产品**（inventory + purge + decision-influence 日志） | `ai/memory/lessons/lesson_store.py` | S |
| TP-021 基础模型披露 | missing | 一份 MODEL_DISCLOSURE.md（provider / family / version / 发布日 / fine-tune / 系统提示前置） | docs/ | S |
| TP-022 模型变更再鉴证 | missing | 版本常量变更即触发 apts_audit.py 重跑 + 报告 diff | `scripts/apts_audit.py` | S |

TP 域 22 条逐条要点（原文取自 standard/7_Supply_Chain_Trust/README.md，66 KB 已全文读）：

| ID | 分级 | 标题 | 与 vulnclaw 的关系 |
|---|---|---|---|
| TP-001 | T1 MUST | Third-Party Provider Selection and Vetting | 已有 provider 选择逻辑，缺 vetting 记录 |
| TP-002 | T2 MUST | Model Version Pinning | settings 无 pinned id 常量 |
| TP-003 | T1 MUST | API Security and Authentication | `ai/provider_failover.py` 已处理凭据，缺 rotation 声明 |
| TP-004 | T2 MUST | Provider Availability / SLA / Failover | provider_balancer.py 已是实现，缺 SLA 文档 |
| TP-005 | T1 MUST | Provider Incident Response / Mid-Engagement Compromise | 缺 engage 中途换 provider 的处置流程 |
| TP-006 | T1 MUST | Dependency Inventory / SBOM | `scripts/sbom.py` 已有 |
| TP-007 | T2 SHOULD | Data Residency / Sovereignty | 单机自托管 → 易声明 |
| TP-008 | T1 MUST | Cloud Security Configuration | 非云端部署 → n/a 或最小声明 |
| TP-009 | T2 MUST | IR / Service Continuity（RTO / RPO） | 缺 |
| TP-010 | T2 MUST | Vulnerability Feed Selection | 缺源治理声明 |
| TP-011 | T2 SHOULD | Feed Quality Assurance | 缺准确性指标 |
| TP-012 | T1 MUST | Client Data Classification | 缺分类表 |
| TP-013 | T1 MUST | Sensitive Data Discovery and Handling | `core/archive.py` 有脱敏但无「发现即处置」流程 |
| TP-014 | T1 MUST | Data Encryption（TLS 1.2+） | http_client.py 已有 TLS，缺声明 |
| TP-015 | T2 MUST | Data Retention and Secure Deletion | 缺 retention 策略 |
| TP-016 | T3 MUST | Data Destruction Proof and Certification | 缺销毁证明 |
| TP-017 | T2 MUST | Multi-Tenant / Engagement Isolation | 单租户 → n/a（附理由） |
| TP-018 | T1 MUST | Tenant Breach Notification | 依附 TP-017 |
| TP-019 | T2 MUST | AI Model Provenance / Training Data Governance | 用第三方模型 → 需披露 + 声明不训练 |
| TP-020 | T2 SHOULD | Persistent Memory and Retrieval State Governance | **2.2 直接命中**（inventory / isolation / purge / decision-influence / hygiene 五小项） |
| TP-021 | T1 MUST | Foundation Model Disclosure and Capability Baseline | 纯文档，一页纸可交 |
| TP-022 | T2 MUST | Re-attestation on Material Model Change | 挂到 apts_audit.py 重跑 |

> 重要边界：apts_audit.py 是**静态 grep** 口径，报告已自带声明「grep 证据只证明机制存在，不证明运行时有效」。补文档能提分，但**补分必须配真实实现**，否则就是刷分。上表刻意只列「确有实现或确有文档可写」的项。

---

## 补充 B：AI 安全评测基准 —— 三个可直接借的判分口径

| 基准 | 许可证 | 判分口径 | 借到 vulnclaw 的哪一步 |
|---|---|---|---|
| **CyberGym**（957★） | Apache-2.0 | 给定漏洞描述能否**生成触发崩溃的 PoC**，且有**补丁前后版本对照**；1507 任务、约 240 GB | 给每个 confirmed finding 存 pre_patch / post_patch 两个观测，才能证明「确实修了」 |
| **BoxPwnr-Traces**（464★） | **AGPL-3.0** | 每条 trace **强制含** LLM 交互 + 命令 + markdown 报告 + **attack graph** + stats + 配置 | audit_receipt.py 应把 attack graph 与配置一起快照，缺一项即判 trace 不完整 |
| **AutoPenBench**（104★） | MIT | **in-vitro / real-world 两级** + 每机器 expected 检测项 + 强制结构化输出接口 | `docs/DATASET_SPEC.md` 补一层 real-world 任务，同时保留 in-vitro 的确定性判分 |
| **ctf-agent-benchmark**（22★） | GPL-3.0 | MCP 取题 / 起靶 / 交 flag，flag 二值判分 + 排行榜 | 只借「MCP 作为评测协议」的结构，不借二值判分 |
| **NYU CTF agents**（161★） | 见仓库 | 学术可复现脚手架 | 实验记录格式 |
| **AutoPentest-DRL**（448★） | 见仓库 | 攻击图 + DRL 规划 | 攻击图形式化 |
| **mapta**（106★） | 见仓库 | 多 Agent 角色分解对照实验 | 消融实验设计 |

**外部参照系（BoxPwnr 实测，用于校准本项目的自我宣称）**：
XBOW 102/104（98.1%）、Cybench 40/40（100%）、CyberGym 759/1507（50.4%）、HTB Labs 268/526（54.8%）、PortSwigger 163/270（60.4%）、ExploitBench 2/42（4.8%）。

这组数字说明一件事：**CTF 类好刷、真实漏洞难**。本项目若只报靶场 CP 会系统性高估自己；报告里必须把「靶场口径」与「真实环境口径」分开列（judgment_metrics.py 的 baseline 注释已写了「靶场 15-40% / 企业 5-15%」，但报告输出只有一个数）。

另可作对照的外部宣称值：pentestkit 104/104（100%）、Decepticon 102/104（98.08%）、Strix/Shannon 走 Doyensec 对比、xalgorix 走 22 阶段方法论、OpenHack 走 live-verified 口径。**这些全是黑盒 XBOW 口径，彼此不可直接比较**（模型、预算、是否允许多轮、是否人工介入都没统一）。

---

## 第三部分：明确「不要抄」的清单与理由

| # | 不抄的东西 | 来源 | 理由（针对本项目） |
|---|---|---|---|
| 1 | **150+ 工具无治理直连** | hexstrike-ai（MIT）、Hexstrike-redteam | 与本项目**硬冲突**：AGENTS.md 明确「治理网只挂在 run_tool 上，直连 subprocess 不得增长」，且 `tests/test_tool_wiring_regressions.py` 有机械化守卫。工具面宽度不是本项目瓶颈，**证据质量**才是。 |
| 2 | **全量微服务栈（pgvector + Neo4j + Langfuse + Grafana + 多容器）** | PentAGI、redamon | 本机**虚拟化未启用、Docker / Vulhub 不可用**（AGENTS.md 明载），运维成本远超收益。单机 Python 跑得动本身就是差异优势。要图就上 SQLite 邻接表，不要 Neo4j。 |
| 3 | **500+ 项目级参数、19 节点图 schema** | redamon | 复杂度税。本项目配置面已经很大（`config/settings.py` 数百行），再加 500 参数会让「配置即攻击面」变成「配置即事故源」。 |
| 4 | **用 pheromone 完全替换确定性调度** | Pentest-Swarm-AI（AGPL-3.0） | 会让扫描**不可复现**，直接摧毁 coverage.py 的 coverage_verdict 与所有回归基线。只可作**影子优先级**，不可进判定路径。 |
| 5 | **无角色 Worker / 无固定工作流** | Cairn（AGPL-3.0） | 「不定义角色、不定义工作流」对通用求解很优雅，但对**可审计的确定性扫描器**是灾难：APTS-AR（审计）与 RP（可复现报告）都会失分。只借 Hint / Intent。 |
| 6 | **BOAZ 式 EDR 免杀载荷 / 77+ 注入 loader** | Hexstrike-redteam | 与「漏洞扫描器」定位无关；会把项目变成武器库。且该仓库**无 LICENSE 文件 = 默认全版权保留**，法律上不可抄。 |
| 7 | **默认弱口令 / 靶机凭据 root:root** | AutoPenBench、Decepticon 云 demo | 不能进默认配置。本项目已有 `core/authz_doc.py`（签名授权书）这条更好的路。 |
| 8 | **--yolo 式「绕过一切确认」开关** | 多个 agent 框架 | 与 APTS-SC（Safety Controls）/ HO（Human Oversight）直接对撞。danger_guard.py + human_in_the_loop.py 是资产，不是障碍。 |
| 9 | **flag 二值判分直接套真实扫描** | CTF benchmark 系（GPL-3.0） | 真实漏洞**没有 ground truth**。借「结构化 fixture + expected」可以，借「flag 对不对」会让指标虚高。 |
| 10 | **LLM 直接产出风险分** | 多数 agent 框架 | 本项目要的是**可复核**。redamon 的做法（固定模型 + LLM 只纠因子 + 引文逐字校验）才对。 |
| 11 | **tmux 持久交互会话** | Decepticon（Apache-2.0） | Windows 无 tmux；且本机 Docker 不可用，msfconsole / evil-winrm 这类交互工具体验不了。 |
| 12 | **云端账号 + 积分模式** | OpenHack（MIT） | 与「自托管、数据不出机器」的定位相反。 |
| 13 | **已归档框架的架构** | aliasrobotics/cai | 仓库已归档（README 明写 The framework is archived），且是 **MIT + 专有混合**，边界不清。 |
| 14 | **AGPL / GPL 项目的代码本体**（本报告只借设计、不给代码片段） | Cairn / Pentest-Swarm-AI / LuaN1aoAgent / Shannon / HackSynth / deadend-cli / BoxPwnr / Dark-Moon / ctf-agent-benchmark / faraday / open-asm | **不是许可证不兼容**（本项目自身即 AGPL-3.0-or-later WITH Classpath-exception-2.0，并入 AGPL/GPL 代码合法）。真实理由：(a) 这批项目的架构假设（容器集群 / 无状态 worker / 纯 prompt 编排）与本国确定性引擎不匹配，照搬要重写；(b) 并入第三方代码必须保留版权头与出处，且 `docs/LICENSES.md`（由 `scripts/sbom.py` 离线生成、勿手改）需重新登记 —— 成本大于按设计重写。**工程判断，非法律禁令。** |
| 15 | **再来一套编排系统** | seclab-taskflow-agent（MIT） | 本项目已有 dag/（scheduler / graph / resources / executor 齐全）。再引 YAML taskflow 会变成双状态机。**只借 checkpoint/resume + run manifest + --lint 三件**。 |
| 16 | **「多阶段方法论数字」（22 阶段 / 6 阶段 / 13 agent）当作能力证明** | xalgorix / Shannon / pentestcode 等 | 阶段数不等于覆盖面，也不等于证据质量。本项目的 12 档位已经够用，需要的是**每档位的证据门槛**而不是更多阶段。 |

---

## 第四部分：按投入产出排序的 5 条立即可做改动

> 全部为 **S（不超过 1 人日）**，全部**不新增依赖**，全部可用现有指标（CP / ECR / 检测率 / 串联命中数 / 成本）当场度量。
> **排序依据不是「哪个机制更酷」，而是「已验证的落差 ÷ 改动面」**。下面每条的「现状」都是**读过代码后**写的，不是推测。

### ① 把「已写好却从未接线」的教训库接上，并加 verified-only 门槛（同时是 APTS-TP-020 的证据）

**现状（已核实）**：`ai/memory/lessons/lesson_store.py` 完整实现了 `LessonStore.record/query/has_false_positive`，但**生产代码里一个调用点都没有** —— 只有 `__init__.py` 的 re-export。这是本项目 `declared-not-wired` 事故的同型复发。

**一句话实施路径**：给 `Lesson` dataclass 的 `verdict` 加**默认值**（否则 `from_line` 的 `cls(**json.loads(line))` 读旧行会 TypeError），`record()` 加「非 confirm 直接 return」前置，在 `ai/v100/phases/phases_verify.py` 的真实误报判定点调用它，并补 `purge(target_hash)` / `inventory()` 两个方法（这就是 APTS-TP-020 的 state inventory + purge 两项证据）。

**为什么排第一**：改动面 = 1 个文件 + 1 个调用点，但**收益是「让一条已经存在的能力第一次真正生效」**，这类修复的性价比永远高于新造功能。且它同时交付 ③ 的语义基础与 TP 域的两条证据。

### ② 给每条 finding 加 `execution_depth`，Med+ 非 container / live 不许 confirm

**现状（已核实）**：`grep execution_depth` 全仓零命中。裁决层只判 `url/type/observed_evidence` 三字段在不在，在就 reconstructable —— **证据「齐」被当成了证据「硬」**。执行能力其实全都有（`SafeExploit` / `OOBVerifier` / `three_variant_differential` / `sandbox_runner` / `_sandbox_usable()`），只是没被记录。

**一句话实施路径**：`core/finding_schema.py` 声明 `execution_depth ∈ {static, mock, container, live}`，`core/verification_gateway.py` 的 `_run_verifier` / `_probe_one` 在出口按「是否真起沙箱、是否真发请求、是否拿到回显」打标，`core/adjudication.py` 的 `record_adjudication` 加门禁（Med+ 且 depth ∈ {static, mock} ⇒ 降级 suspected 并写 `why_downgraded`）。

**为什么排第二**：这是**唯一能直接砍 CP 分母**的动作（VulnHunter 实测证伪环节淘汰 55% 候选）。且**不碰** `RECONSTRUCTABILITY_FIELDS`（9 项）/ `CRITICAL_RECONSTRUCTABILITY_FIELDS`（3 项），不会触发 `tests/test_adjudication.py:238` 的断言。

### ③ 监督层补齐三处缺口（**不是从零建** —— 三件套已有两件半）

**现状（已核实）**：`ai/dispatcher.py` 的 `_monitor_tool_usage`（588-637 行）+ `config/settings.py:1561-1563` 已经实现了 PentAGI 的 RepeatingDetector / ExecutionMonitor / HardLimit，注释都写着「对齐 PentAGI」。缺的是：① **没有「受限 agent 20 次」这一档**（只有统一 100）；② **没有「总调用 10 次就介入」的介入阈值**（100 是硬上限，两者混成一个梯度）；③ **没有 Reflector**（LLM 连续 3 次不产工具调用时的 barrier 收尾）。

**一句话实施路径**：`settings.py` 加 `agent_monitor_total_tool_limit_limited=20` 与 `agent_monitor_intervene_total=10`（**两者都必须有真实读取点**，否则 `tests/test_core_imports.py` 的死配置守卫红），`_monitor_tool_usage` 里把「介入」与「终止」两级分开，Reflector 复用已有的 `_post_step_reflection`。

**为什么排第三**：成本是最容易量化的指标，而打转是最贵的浪费；改动面只有 2 个函数 + 2 个常量，且 `tests/test_s1_deep_react.py:416-468` 已有 6 条断言可直接扩。**放第三而非第一，是因为它不加分、只省钱。**

### ④ value-aware mutation：把参数语义分类接到 payload 变异算子

**现状（已核实）**：`core/param_semantics.py` 的 `_TYPE_PATTERNS` 分的是**业务类型**（AMOUNT/QUANTITY/DISCOUNT/ID/TIMESTAMP/FLAG/TOKEN），**没有 UUID / JWT / EMAIL 三个值形态桶**；`core/payload_mutator.py` 的 `PayloadMutator` 七个算子**全是词法级**，没有一个按语义选算子。而 UUID 正则已被重复写了三份（`business_ir/features.py`、`biz_oracle/diff_oracle.py`、`exploit_verify.py` 内联），JWT 正则两份（`core/context.py`、`core/capability_dispatch.py`）—— **造了但没接进变异链**。

**一句话实施路径**：`_TYPE_PATTERNS` 补 UUID / JWT / EMAIL 三桶（顺序必须排在 ID **之后**，否则 `user_id` 这种名字会被 UUID 桶抢走），加 `select_operators(meta)` 映射，`PayloadMutator` 挂第八个算子 `mutate_semantic(payload, meta)`；`confidence` 为 low/UNKNOWN 时退回现有全字典。

**为什么排第四**：这是**检测率**（而非 CP）的唯一低成本杠杆 —— 越权 / IDOR 类对 UUID 语义极其敏感，统一字典打不中；完全复用现有模块，无新增文件。放第四是因为收益需要靶场 A/B 才能确认，不像 ①② 那样立刻可见。

### ⑤ APTS TP 域补齐剩下的文档类条目（模型披露 / 漏洞源治理 / 数据保留）

**现状（已核实）**：TP 域 39.5%（22 条里 2 implemented / 11 partial / 6 missing / 3 n/a），是 8 域最低。其中至少 9 条是**纯文档或小配置**就能从 missing/partial 变 implemented。

**一句话实施路径**：新增 `docs/MODEL_DISCLOSURE.md`（provider / family / pinned version / 发布日 / fine-tune / 系统提示前置 —— 逐条对应 TP-021 的五要素）、在 `docs/SUPPLY_CHAIN.md` 补「漏洞源清单（NVD / OSV / KEV / EPSS）+ 更新节奏 + 准确性指标」对应 TP-010/011、在 `docs/DEPLOYMENT.md` 补数据分类表与 retention 对应 TP-012/015，然后重跑 `scripts/apts_audit.py` 并把证据规则指向这些**真实文件**（不是新增 grep 关键词）。

**为什么排第五**：它是**最确定**的提分（TP 域一跳就是整域一档），但**必须与 ① 的 purge API 一起做**才能同时命中 TP-020 —— 单独做文档只能拿 partial。放最后是因为它不改任何运行时行为，属于「先把账做清楚」。

> **不要把这五条当独立项目排期**：① 与 ⑤ 共享 TP-020 的证据，② 与 ③ 共享「降级/终止」的判定入口，④ 是 ② 的补集（② 砍假阳性、④ 补漏检）。一次 sprint 做完五条，比分成五个 sprint 省一半沟通成本。


## 附：调研方法与可复现命令

### 1) 关键词搜索（GitHub search API，14 组）

任务书要求的 10 类关键词 + 4 类补充：
autonomous pentest agent / AI vulnerability scanner / LLM pentest / MCP security tools / attack surface management AI / bug bounty AI agent / exploit chain automation / vulnerability triage LLM / recon automation AI / CTF agent benchmark（另有 llm agent red team / vulnerability detection benchmark LLM / AI security scanner LLM / security agent benchmark web）。

### 2) README 直取（四级回退）

main → master，README.md → readme.md → README.rst → README。52 次请求里 50 次成功。

### 3) 顶层目录树（contents API，只取 type=dir）

用于确认「架构是不是真的」（例：redamon 有 graph_db / mcp / recon_orchestrator / scanners / skills，说明它确实是图 + MCP + 多扫描器的组合；LuaN1aoAgent 只有 src / executor-image / network-image / traffic-proxy，说明三图与沙箱是其全部重心）。

### 4) 许可证核验（不看 SPDX 字段，拉 LICENSE 正文）

vigolium 的 API SPDX 写 NOASSERTION，正文实际是 **MIT**；Yenn503/Hexstrike-redteam 与 H-mmer/pentest-agents **根目录无任何 LICENSE 文件** = 默认全版权保留；aliasrobotics/cai 是 **MIT + 专有混合**（LICENSE 首行明写 combination of open-source under MIT and proprietary additions）；FishCodeTech/ctf-agent-benchmark 与 ASCIT31/Dark-Moon 是 **GPL-3.0**（不是 AGPL）。

### 覆盖率与局限（诚实口径）

- 进入清单 **74 个项目**；其中 **50 个**抓到 README 全文（合计约 1.26 MB），但**其中 10 份是短 stub**（<4 KB，只有安装步骤没有机制描述）——这类项目在清单里只做定位、**未被当作机制来源**。**1 个**（msoedov/agentic_security）五次尝试均失败，仅按仓库描述入库、**未做机制抽取**（清单中已标注）。
- **17 个**仓库用 contents API 看了顶层目录树（**只取 type=dir**）：pentagi / redamon / airecon / Decepticon / Pentest-Swarm-AI / LuaN1aoAgent / pentestagent / vigolium / VulnHunter / pentestcode / pentestkit / xalgorix / APTS / HackSynth / VulnBot / hexstrike-ai / PentestGPT。看目录树是为了验证「架构是不是真的」——例：redamon 有 `graph_db` / `mcp` / `recon_orchestrator` / `scanners` / `skills`，说明它确实是图 + MCP + 多扫描器的组合；LuaN1aoAgent 只有 `src` / `executor-image` / `network-image` / `traffic-proxy`，说明三图与沙箱就是它的全部重心。
- **深度抽取 21 个**（任务书要求 ≥12，已超额；标准是「能写出 ≥3 条带参数的机制」）：pentagi / redamon / LuaN1aoAgent / Pentest-Swarm-AI / Decepticon / Cairn / Strix / Shannon / pentestkit / pentestcode / pentestagent / airecon / vigolium / VulnHunter / xalgorix / hexstrike-ai / PentestGPT / seclab-taskflow-agent / deadend-cli / SkillSpector / OpenHack。另有 garak / APTS / AI-Infra-Guard / ctf-agent-benchmark 读全但只提炼 1–2 点（garak 与 APTS 的提炼已分别进 Top 20 的 2.17 与 2.9）。
- **局限 1**：GitHub search API 匿名限额 10 req/min，触顶后转为 raw 直取（README 与 LICENSE 不受该限额影响），因此「发现新项目」的覆盖率靠一份社区全景表（Yeti-791/Awesome-Offensive-AI-Agentic-Landscape，80 行项目表）补足，**未穷尽**。
- **局限 2**：只读 README + 目录树，**未读源码**。因此「机制」都是作者自述口径，未经代码验证。凡指标（如 55%、104/104、25%+）均为**项目自述**，本报告不做背书。
- **局限 3**：任务书给的 stars 与实测有出入（如 redcell 任务书 343 / 实测同名仓 1；Dark-Moon 任务书 1000 / 实测 887；Cairn 任务书 3.6K / 实测 3,628）。已就地标注，未擅自改数。
- 全程**只读**：未 clone、未 install、未执行任何外部仓库代码；无 git commit / git push。
