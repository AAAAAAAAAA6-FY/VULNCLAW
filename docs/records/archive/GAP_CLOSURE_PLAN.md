# GAP_CLOSURE_PLAN — 网安能力覆盖补齐方案

> 状态：v1.0（2026-10-10 定稿）
> 依据：`src/vulnclaw/core/data/tool_directory.yaml`（工具治理唯一权威）、
> `src/vulnclaw/engines/__init__.py`（ENGINE_REGISTRY 唯一注册口径）、
> `src/vulnclaw/core/scan_profiles.py`（P0/P1 优先级）、
> 全仓 `rg` 关键词实测（不是推测）。
> 排序原则：低风险 + 即时收益优先、非依赖项先行、可并行。

---

## 一、现状盘点（实测校正）

### 1.1 已确认具备的能力（比表面印象更强）

| 领域 | 证据 | 覆盖判断 |
|---|---|---|
| Web 应用 | P0 十引擎（sqli/xss/cmdi/lfi/ssrf/ssti/deserialization/idor/jwt/file_upload）+ P1 十九引擎 | **深度** |
| API 与认证 | `APISecurityEngine`、`MassAssignmentEngine`、OAuth/Session/PasswordReset、`idor_dual_session` | **深度** |
| 资产测绘 | nmap/rustscan/naabu/subfinder/amass/httpx/ffuf/katana/gau…（tool_directory 受管 28+ 工具） | **深度** |
| 代码审计 | semgrep/codeql/gitleaks + SAST 引擎（本机 semgrep Py3.14 无 wheel，属环境限制非代码缺口） | **良好** |
| 内网与 AD | `ADEnumEngine`（ad_enum）已注册 | **起步**（仅枚举，无后续链） |
| 云与容器 | `ContainerSecurityEngine` 已注册 | **起步**（无云配置面） |
| 移动安全 | `MobileStaticEngine` + `MobileAPIEngine` 已注册 | **部分** |
| LLM 安全 | `LLMInjectionEngine`、`LLMAgentInjectionEngine`（llm_agent_injection）已注册 | **部分** |
| 二进制逆向 | `REStaticEngine`（re_static）已注册 | **起步** |
| 应急响应 | `playbook_ir.py`（IR 分类）+ `PlaybookEngine`（playbook_gen）已注册 | **起步** |
| 深度利用 | `deepsec/`：msf_rpc、exploit_chain、poc_generator | **部分** |
| 威胁情报 | `modules/intelligence/shodan_client.py`（Shodan+Censys）、attack_graph 含 phishing 路径 | **起步**（只有查询，无运营） |

### 1.2 实测零覆盖（`rg` 全仓无命中，需从零补齐）

| 缺口 | 关键词实测 |
|---|---|
| 工控/OT 协议 | modbus / scada / iec104 / s7comm → 0 |
| 无线（WiFi/BLE） | wireless / wifi / bluetooth → 0 |
| 区块链/智能合约 | blockchain / slither / solidity → 0 |
| 取证（内存/磁盘） | volatility → 0（playbook_ir 只是应急编排，无取证采集） |
| 协议 fuzzing | boofuzz / afl → 0 |
| 在野利用情报比对 | kev / epss → 0 |
| FOFA 接入 | fofa → 0 |
| 钓鱼域名检测 | phish 仅出现在 attack_graph 的攻击路径命名中，无检测引擎 |

---

## 二、P0 — 低成本高收益（1–2 周，四项完全并行）

> 共同特征：不新增 subprocess 直连、不引入难装依赖、全部可用现有守卫拦截回归。

### P0-1 KEV / EPSS 在野利用比对（情报运营化）

- **做什么**：新增 `modules/intelligence/kev_epss.py`
  - 每日拉取 CISA KEV 清单与 FIRST EPSS CSV，缓存至 `_runtime_cache/intel/`；
  - 扫描产出 finding 后，按 CVE 号回填 `kev_known_exploited: bool`、`epss_score: float`；
  - 报告中 KEV 命中的 finding 强制置顶。
- **四步**：① 无需新工具（HTTP 拉取，走现有 `run_tool`/httpx 通道）→ ② 不新增引擎，属 enrichment，挂到报告链 → ③ 无需动 P0/P1 → ④ 补守卫：字段必须出现在 FINDING_SCHEMA 声明里（防幽灵配置）。
- **风险**：极低。纯数据比对；网络不可达时降级为"SKIPPED"（沿用现有降级报告机制）。

### P0-2 主机侧取证采集器（取证领域从 0 → 1）

- **做什么**：新增 `modules/forensics/host_collector.py`，**只读采集**，不做分析：
  - Windows：`wevtutil qe Security` 导出 4624/4625/4672/4720 关键事件 → 登录/提权时间线；
  - Linux：解析 `/var/log/auth.log`、`secure`、`wtmp`（lastlog/last）；
  - 输出统一时间线 JSON，与 scan_session ID 关联，供 playbook_ir 消费。
- **四步**：① `tool_directory.yaml` 声明 `wevtutil`（系统自带，path=系统路径）→ ② 不建新引擎（采集器归 `modules/`）→ ③ 不动 profile → ④ 补守卫：`run_tool` 治理网内调用，禁止直连 subprocess（现有"直连 subprocess 不得增长"守卫正好拦截）。
- **风险**：极低。纯只读；失败即报 SKIPPED。

### P0-3 CVSS v3.1 计算与评分字段

- **做什么**：`core/cvss.py` 实现 CVSS v3.1 向量计算（纯 Python 无依赖），finding 生成时回填 `cvss_base`、`cvss_vector`。
- **四步**：① 无工具 → ② 无引擎 → ③ 无 profile 变更 → ④ 守卫：用官方测试向量组做断言（NIST 样例全绿才准入）。
- **风险**：零。纯计算。

### P0-4 FOFA 接入（补全情报源第三极）

- **做什么**：`modules/intelligence/shodan_client.py` 旁新增 `fofa_client.py`（email+key 鉴权，与 Censys 同构），凭据缺失时自动跳过。
- **四步**：① 无工具（API 调用）→ ② 无引擎 → ③ 归 recon 阶段既有情报任务 → ④ 守卫：`settings` 必须声明 `fofa_email/fofa_key`（防幽灵引用 + 死配置双向守卫都要过）。
- **风险**：低。可选凭据，默认关闭。

**P0 验收**：`pytest tests/ -q --tb=short -rfE` 全绿；KEV 字段在报告样例可见；取证时间线在 demo 会话可产出（Linux 侧用本机日志样例 fixture 测）。

---

## 三、P1 — 中等成本（2–4 周，按依赖分两批）

### 第一批（无依赖，可三路并行）

#### P1-1 移动安全：静态 → 检测面补全

- 现状：`MobileStaticEngine` 已有 Manifest/权限分析。
- 补：组件导出滥用规则（exported+permission 缺失）、`network_security_config` 明文传输、硬编码密钥 → 复用 gitleaks 解析契约。
- 四步：全部在引擎内完成，`tool_directory.yaml` 无需新工具；补解析契约守卫（样本取真实 APK 输出）。

#### P1-2 LLM 安全：引擎 → OWASP LLM Top 10 用例集

- 现状：injection / agent_injection 两引擎已注册。
- 补：按 OWASP LLM Top 10 建 `tests/fixtures/llm_top10/` 用例集（敏感信息泄露、SSRF 工具调用、越权 RAG、DoS 提示词等 8 类），每类至少 3 例，跑 fixture_health_check。
- 四步：只加 fixture 与用例映射；守卫：用例集缺失项由 fixture_health 报表暴露（现有脚本即权威口径）。

#### P1-3 钓鱼域名同形字检测（社会工程 → 检测型零风险实现）

- **做什么**：新增 `PhishingDomainEngine`：
  - 输入：目标品牌名/主域 → 生成同形字（homograph：I/l/1、rn/m）、 typosquat（缺字/换位/增位）、 TLD 变体候选；
  - 结合已有 `cdncheck`/subdomain 数据验证**解析存活**，只报"可被用于仿冒且当前可注册/已解析"的域名。
- **法务边界**：只做检测与告警，**不做任何主动投递/注册/发送**——法务风险为零。
- 四步：① 无新工具 → ② 注册引擎 → ③ 挂 P1 → ④ 补守卫：候选生成必须幂等（同输入同输出，防"测试全绿但功能从未生效"）。

### 第二批（依赖授权门控设计）

#### P1-4 AD 从"枚举"到"链路"（授权门控强制）

- 现状：`ADEnumEngine` 仅枚举。
- 补：
  - 新工具：`kerbrute`（用户名/口令喷洒探测，只报票据请求成功与否，不落明文）、`nxc/netexec`（已有 fscan 互补）；
  - 新引擎：`ADAttackPathEngine` — AS-REP-roastable、无约束委派、Kerberoastable 用户**识别 + 攻击图节点**（与 `core/attack_graph.py` 对接），产出"可利用路径"但**执行利用需显式 `--allow-ad-exploit` 开关**，默认 profile 不放行。
- **授权门控**：仿照现有降级机制——未授权时引擎状态 = BLOCKED（不是 SKIPPED，报告需明示"因授权缺失未测"）。
- 四步：① `tool_directory.yaml` 声明 kerbrute/nxc → ② 注册 `ad_attack_path` 引擎 → ③ **不进 P0/P1，归入专用 profile `ad-assessment`** → ④ 守卫：能力候选链引用工具必须已声明（现有守卫直接覆盖）+ 门控开关必须有正反两向测试。

#### P1-5 云配置审计（绕开本机 Docker 限制）

- 现状：`ContainerSecurityEngine` 仅镜像/配置静态面；本机虚拟化未启用 → 运行时逃逸**永久不可行**，不投入。
- 补：
  - `scoutsuite` 或 `prowler`（只读 API）做 AWS/Azure/GCP 配置审计——**依赖云凭据，默认不跑**；
  - `trivy config`（已在 tool_directory 中的 trivy 升级用法）扫 IaC（Terraform/K8s manifest），无凭据也能跑，**这部分零门槛优先做**。
- 四步：① 无需新工具（trivy 已声明，补 config 子命令路径）→ ② 新引擎 `iac_misconfig` → ③ 挂 P1 → ④ 守卫：工具调用参数变更需同步解析契约样本。

---

## 四、P2 — 高成本（明确降级策略，避免无效投入）

| # | 领域 | 策略 | 理由 |
|---|---|---|---|
| P2-1 | 工控/OT | **降级为只读协议探测**：scapy 实现 Modbus/S7/IEC104 功能码扫描（01/02/03/04 只读码 + 设备指纹），**禁止写功能码（05/06/15/16）**；新引擎 `ot_probe`，独立 profile `ot-readonly` | 零硬件依赖；写操作在任何授权下都可能造成生产事故，直接不实现 |
| P2-2 | 区块链 | `slither` 静态分析优先（纯 Python 可 pip 装，注意 Py3.14 兼容实测）；mythril 视依赖情况后置 | slither 单项即覆盖 80% 合约漏洞类别 |
| P2-3 | 协议 fuzzing | `boofuzz`（纯 Python，比 AFL++ 好装且适合网络协议）独立 profile `fuzz-optin`，强制目标白名单 + 请求预算上限 | AFL++ 需编译目标，本机不可行 |
| P2-4 | 二进制深度 | `REStaticEngine` 之上接入 `checksec`/`ROPgadget`（轻）→ `ghidra` headless（重，最后做） | checksec/ROPgadget 即可先把"保护位缺失/可利用 ROP 链"做出来 |
| P2-5 | 无线 | **不实现**（无硬件投入产出比为零）；仅在报告中保留"领域不支持"声明 | 诚实声明优于半成品 |
| P2-6 | 取证深化 | volatility3（内存）+ 磁盘镜像解析，视 P0-2 使用率决定 | P0-2 先验证团队是否真消费时间线数据 |

**P2 触发条件**：P0/P1 全部验收通过、且对应领域有真实使用需求时再启动；不做无消费方的功能。

---

## 五、执行顺序与并行视图

```
Week 1-2（P0 四路并行）
├─ P0-1 KEV/EPSS 比对
├─ P0-2 主机取证采集器
├─ P0-3 CVSS v3.1
└─ P0-4 FOFA 接入
        ↓ 每项独立合入，pytest 守卫全绿后进下一批
Week 3-4（P1 第一批三路并行）
├─ P1-1 移动检测面补全
├─ P1-2 LLM Top10 用例集
└─ P1-3 钓鱼域名检测引擎
Week 4-6（P1 第二批，需门控/凭据设计）
├─ P1-4 AD 攻击路径（授权门控）
└─ P1-5 IaC 配置审计（trivy config 优先，scoutsuite 后置）
Week 7+（P2 按需触发）
   ot-readonly → slither → boofuzz → checksec/ROPgadget → (ghidra)
```

**每项固定的"四步准入"**（缺一不得合入）：
1. `tool_directory.yaml` 声明（否则 `tool_available` 解析不到、调用静默空转）；
2. `engines/__init__.py` import 注册（否则 ENGINE_REGISTRY 缺项，2026-09-16 曾因此 86 vs 83）；
3. `scan_profiles.py` 定级（P0/P1 或专用 profile，不登记 = 调度预算裁剪时最先被丢）；
4. 对应守卫测试（幽灵配置 / 死配置 / 直连 subprocess 增长 / 声明↔调用对齐，四类必过）。

---

## 六、环境约束（不是代码问题，方案已绕开）

- Docker/Vulhub 不可用（虚拟化未启用）→ 所有云/容器方案走静态与 API 面；
- semgrep 无 Py3.14 wheel、codeql 无 release 资产 → 代码审计深度受限，方案不依赖其可用性；
- web.archive.org 不可达 → wayback 系列维持 SKIPPED，FOFA/KEV 拉取需配置镜像或代理；
- GitHub 直连重置 → 新工具下载走镜像（kerbrute/slither/boofuzz 安装脚本需内置镜像源）。

---

## 七、量化验收口径

| 指标 | 现状 | P0 完成 | P1 完成 | P2 完成 |
|---|---|---|---|---|
| 14 领域 × 5 阶段矩阵：零覆盖格子 | 18 | 13 | 6 | 3（无线 5 格永为 N/A） |
| 已注册引擎数 | ~90 | 90（P0 不加引擎） | +5 | +4 |
| 受管工具数 | 28 | 29（wevtutil） | 31（kerbrute/nxc） | 34（slither/boofuzz/ROPgadget） |
| 报告含 KEV/EPSS/CVSS 字段 | 否 | 是 | 是 | 是 |
| 守卫测试 | 现有 | +3 | +6 | +2 |

> 复评方式：方案落地后重跑本方案第一节的 `rg` 关键词实测与引擎注册表 diff，
> 结果写入 `docs/reports/`（脚本生成，勿手改）。
