# PURGE_INTEGRATION — vulnclaw ↔ dsh-purge 红队模式接线

> 状态：**已落地并在本机实测**（2026-10-18）。
> 唯一新增代码：`scripts/purge_bridge.py`（CLI 桥）。**node_modules/dsh-purge 下未改动一个字节。**

---

## 0. 结论先行：purge 侧的接线机制是 **shell 命令**，不是 MCP 客户端

这是本次接线的决定性事实，先给证据再给结论。

### 0.1 证据（全部为实地读取的行号）

| # | 证据 | 位置 | 说明 |
|---|---|---|---|
| E1 | `- id: tool-bash` / `name: '@deepseek-ai/dsh-tool-bash'`，且 `disabled: !!js process.platform === 'win32'` | `dsh-purge/presets/redteam/agent.cordis.yml:144-146` | 红队预设**显式挂载 shell 工具行**（POSIX 侧） |
| E2 | `- id: tool-pwsh` / `name: '@deepseek-ai/dsh-tool-pwsh'`，Windows 下启用 | `dsh-purge/presets/redteam/agent.cordis.yml:148-150` | Windows 走 pwsh，同样是 shell |
| E3 | 全包 grep `mcp` 只命中 **1 处**，且是 YAML 解析器里的**注释** | `dsh-purge/lib/redteam/preset-composition.js:143` | 不是 MCP 客户端代码 |
| E4 | 全包 grep `mcp__` / `serverName` / `mcp-client` = **0 处真实接线** | `dsh-purge/**` | 红队预设**没有** `dsh-mcp-client` 行 |
| E5 | `agent.cordis.yml` 的工具行只有：`redteam-tools`(127) / `tool-bash`(144) / `tool-pwsh`(148) / `tool-fs`(156) / `tool-fs-search`(159) / `tool-jobs`(173) / `tool-skill`(202)… | 同上 | **没有任何 MCP 工具行** |
| E6 | 20+ 个技能 md 里共 **75 个 bash 代码块**（19 个文件） | `dsh-purge/skills/redteam/*.md` | 技能教的是「跑什么命令」，不是「调哪个 MCP 工具」 |
| E7 | `nuclei-scan.md` 正文是 `nuclei -u … -jsonl -o runs/…`；`recon-pipeline.md` 正文是 `subfinder \| dnsx \| naabu \| httpx` 管道 | `skills/redteam/nuclei-scan.md:31-48`、`recon-pipeline.md:30-64` | 技能的唯一执行契约是 **stdout / 文件产物** |
| E8 | 角色稿来自 `engagements/<靶标>/agents/<code>.md`，靠首行 `redteamRole: <code>` 识别 | `dsh-purge/lib/redteam/role-section.js:14`、`:105-115` | 角色能力 = 提示词 + 该会话可见的工具（shell/fs/skill） |
| E9 | 本机 profile 确实**装了** MCP 客户端（`rea`），但那是 **profile 级**行，红队预设没有引用它 | `~/.dsh/profiles/desktop/cordis.yml:1542-1551` | "能装 MCP" ≠ "红队角色会用它"——预设没接线就是没接线 |

### 0.2 结论

```
purge 红队角色能用的执行面 = { shell 命令, 文件读写, 技能 md 提示词, redteam_* 结构化工具 }
purge 红队角色拿不到的执行面 = MCP 客户端（预设未挂载 dsh-mcp-client，全包零接线）
```

因此桥的形态只能是 **CLI + 稳定 JSON**：

- 若是 MCP：要改 purge 预设加 `dsh-mcp-client` 行 → **违反「不改第三方包」**，且 purge 的红队工具目录里也没有 MCP 工具能消费返回值。
- 是 CLI：purge 角色天然会执行命令（E6/E7 的技能正文本身就是命令），把 vulnclaw 变成「一条命令吐 JSON」即可被技能正文引用。

**选型：CLI 桥。** 附加收益：同一份 CLI 也能被人类、CI、其它 agent 直接用；MCP 那条路（21 工具）保持原样，作为「支持 MCP 的客户端」的入口。

---

## 1. CLI 契约（`scripts/purge_bridge.py`）

### 1.1 通用调用形态

```powershell
# Windows（本项目标准入口，venv 已就位）
./venv/Scripts/python.exe scripts/purge_bridge.py <capability> [args] --json

# POSIX
./venv/bin/python scripts/purge_bridge.py <capability> [args] --json
```

### 1.2 输出信封（键**恒存在**，坏输入也一样）

```json
{
  "schema": "vulnclaw.purge_bridge/1",
  "ok": true,
  "capability": "recon",
  "exit_code": 0,
  "target": "http://127.0.0.1:18101/",
  "generated_at": "2026-10-18T10:18:16+0800",
  "elapsed_ms": 640,
  "result_count": 1,
  "data": { },
  "errors": [],
  "warnings": []
}
```

| 键 | 契约 |
|---|---|
| `schema` | 固定 `vulnclaw.purge_bridge/1`；破坏性变更才升版本 |
| `ok` | `true` **仅当** `exit_code` ∈ {0,1} 且 `errors` 为空 |
| `exit_code` | **与进程退出码逐字相同**（子进程 rc 与 JSON 内值永远一致，已由 15 例断言覆盖） |
| `result_count` | 结果条数（0 不等于失败，见退出码表） |
| `data` | 各能力专属，见 1.4 |
| `errors[]` | `{stage, message, ...}`；空数组 = 没有错误，非空一定伴随非 0 退出码 |
| `warnings[]` | 不影响退出码的如实提示（探测失败、报告无 confirmed 等） |

**stdout 只有 JSON**：执行期 `sys.stdout` 被重定向到 stderr，最终以 **UTF-8 字节**写 `stdout.buffer`。
（实测踩过：走 `stream.write()` 时 Windows 控制台按 cp936 写出 GBK 字节，`json.load` 在 position 969 处 UnicodeDecodeError。已修并复验。）

### 1.3 退出码语义（钉死）

| rc | 含义 | purge 侧应当 |
|---|---|---|
| `0` | 成功**且有**结果 | 消费 `data` |
| `1` | 成功**但无**结果（没扫到 / 没有 confirmed finding） | **不是错误**，不要重试，不要报故障 |
| `2` | 用法错（缺参、文件不存在、引擎名拼错、role 非法） | 修命令，别重试 |
| `3` | **scope 拒绝**（目标不在 ALLOWED_SCOPE / 授权书白名单） | 停止对该目标发包；要打先补范围 |
| `4` | 执行错误（内部异常、引擎全失败、依赖起不来） | 可重试一次；仍 4 则上报为环境问题 |

`4` 是刻意扩展的：把「工具跑崩了」混进 `2`，purge 侧会误判成「我参数写错了」而反复改命令。

### 1.4 五个能力（与 purge 角色一一对应）

#### ① `scope` — 授权/范围闸门（所有角色的**第一步**）

```powershell
./venv/Scripts/python.exe scripts/purge_bridge.py scope --target <URL> --json
./venv/Scripts/python.exe scripts/purge_bridge.py scope --targets <URL1> <URL2> --json
./venv/Scripts/python.exe scripts/purge_bridge.py scope --target <URL> --authz-file authz.json --json
```

`data`：`{items:[{target,in_scope,reason,scope_entries,scope_source,authz_ok,authz_reason}], denied, allowed}`

口径复用 `core.http_client.url_in_scope`（ALLOWED_SCOPE）与 `core.authz_doc.target_in_authorization`（授权书，**空白名单 = 不构成授权**），本桥不另立标准。

#### ② `recon` — 单目标活体侦察（→ `recon` 角色）

```powershell
./venv/Scripts/python.exe scripts/purge_bridge.py recon --target <URL> --json
```

`data`：`{scope:{…}, asset:{url,status,ok_http,content_type,content_length,title,server,powered_by,tech_stack[],waf,headers{},asset_score,priority,elapsed_ms,notes[]}}`

- `tech_stack` 复用 `phases_recon._detect_tech`；`waf` 复用 `core.utils.detect_waf`；`asset_score` 复用 `core.scanner.score_asset_enhanced`（0-100）。
- `priority` = P0（≥70）/ P1（≥50）/ P2（≥30）/ P3。
- `headers` **只回白名单键**，不含 Cookie 值。
- 探测失败 → `status=0` + `notes[]` 非空 + `rc=1`，不会被当成「扫过且干净」。

#### ③ `assess` — 批量资产指纹 + 先打谁（→ `assess` 角色）

```powershell
./venv/Scripts/python.exe scripts/purge_bridge.py assess --urls alive-urls.txt --top 20 --json
./venv/Scripts/python.exe scripts/purge_bridge.py assess --url http://a/ --url http://b/ --json
type alive-urls.txt | ./venv/Scripts/python.exe scripts/purge_bridge.py assess --urls - --json
```

`data`：`{assets:[…按 asset_score 降序、同分按 URL 字典序…], alive, requested}`

- **整批 scope 校验**：只要一条越界就整批 `rc=3`，`data.denied` 列出越界项。**绝不偷偷跳过**那条——偷偷跳过会让 purge 以为它扫过了。
- 排序稳定可复现，purge 直接按数组顺序派活即可。

#### ④ `vulnscan` — 引擎候选队列 + 证据包（→ `vuln-scan` 角色）

```powershell
./venv/Scripts/python.exe scripts/purge_bridge.py vulnscan --target <URL> --json
./venv/Scripts/python.exe scripts/purge_bridge.py vulnscan --target <URL> --engines security_headers,exposure_fingerprint --timeout 90 --json
./venv/Scripts/python.exe scripts/purge_bridge.py vulnscan --target "<URL>?id=1" --engines sqli --param id --json
```

`data`：

```
{scope:{…},
 engines_requested[], engines_run[], engines_failed[{engine,error}],
 candidates:[{candidate_id, engine, url, url_origin, type, severity, parameter,
              verdict, confidence, claim, reconstructable, missing[], evidence_package{…}}],
 reconstructable_count}
```

- 每条候选都带 **`core.adjudication.build_evidence_package` 的完整证据包**（唯一证据口径，不另立标准）。
- `url_origin`：`finding`（引擎自带）或 `request_target`（引擎没带 url，补的是**我们实际请求的 target** —— 已记录事实，不是推断）。
- 引擎名拼错 = **`rc=2`**（用法错），不是 4。
- 一个引擎都没跑成 = `rc=4`（执行错误），不是 1（没扫到）。
- `--engines` 缺省 = `security_headers, exposure_fingerprint, info_leak, cors, crlf, open_redirect, csrf, idor_dual_session`。

#### ⑤ `findings` — 已确认 finding + PoC（→ `exploit` 角色）

```powershell
./venv/Scripts/python.exe scripts/purge_bridge.py findings --report _runtime_cache/reports/report_x.json --json
./venv/Scripts/python.exe scripts/purge_bridge.py findings --queue vulnscan.json --json
```

`data`：`{source_file, total_in_report, skipped_non_object, findings:[{case_id,url,type,severity,parameter,engine,verdict,verified,reproduced,cross_confirmed,oob_success,poc_file,poc_sha256,reproduce_command,observed_evidence,reconstructable,missing[],evidence_package{}}]}`

- **只回真确认**：`verified` / `reproduced` / `cross_confirmed` / `oob_success` 任一为真，或 `verdict` ∈ {confirmed, verified, reproduced}。
- 排序：有 PoC / 复现命令的排前面。
- 报告里有记录但**一条都没确认** → `rc=1` + `warnings` 明确写「别把候选当成果」。
- `--queue` 可直接吃 `vulnscan` 的信封输出（自动解包）。

#### ⑥ `ingest` — 回流裁决层（复用 C1 入站桥）

```powershell
type purge-findings.json | ./venv/Scripts/python.exe scripts/purge_bridge.py ingest --input - --role vuln-scan --target <URL> --json
./venv/Scripts/python.exe scripts/purge_bridge.py ingest --input f.json --role exploit --to-hypotheses --json
```

细节见第 3 节。

---

## 2. 五个角色各自该调什么（可直接粘进 purge 派活任务书）

> 下表是**能力边界**，不是建议。派活时把对应命令行贴进 `subagent` 的 prompt 就能用。

| purge 角色 | vulnclaw 能力 | 命令 | 拿什么 |
|---|---|---|---|
| `recon` 信息收集 | `scope` + `recon` | `scope --target <URL>` → `recon --target <URL>` | 存活 / 标题 / Server / 技术栈 / WAF / 资产分 P0-P3；**不做漏洞检测** |
| `assess` 资产梳理 | `scope` + `assess` | `assess --urls alive.txt --top 50` | 批量指纹 + **先打谁**的排序（score 降序） |
| `vuln-scan` 漏洞发现 | `scope` + `vulnscan` + `ingest` | `vulnscan --target <URL> --engines …`，可选 `ingest --role vuln-scan` | **候选队列 + 完整证据包**；候选 ≠ 漏洞，需验证层或人裁决 |
| `exploit` 漏洞利用 | `scope` + `findings` + `ingest` | `findings --report <report.json>` | **只给已确认 finding + PoC + 复现命令**；不给未验证候选 |
| `internal` 内网渗透 | **无** | — | **vulnclaw 不做后渗透**：没有隧道、没有横向、没有 webshell、没有凭据攻击。内网请走 purge 自己的 `gogo-intranet` / `fscan-intranet` / `suo5-tunnel` |

补充边界（写进任务书可省一轮返工）：

- `recon` 角色**不要**用 `vulnscan`：那是 vuln-scan 的活，且 recon 阶段还没有资产清单。
- `assess` 的排序是**易打性**（技术栈权重 + 路径关键词 + 状态码），不是「已确认有洞」。
- `exploit` 若 `findings` 返回 `rc=1`，含义是「**没有确认过的东西**」，不是「扫描器坏了」；此时应回去让 `vuln-scan` 补验证，而不是硬打。
- vulnclaw 的 `ALLOWED_SCOPE` 与 purge 的靶标绑定是**两套独立范围**。purge 侧 `redteam_engagement_open` 绑的靶标**不会**自动进入 vulnclaw 的 scope；跨目标时 `rc=3` 会拦下来——这是设计，不是 bug。

### 2.1 给 purge agent 的自然语言指令片段（复制即用）

````markdown
## vulnclaw 扫描器（本机就绪，按需调用）

本机有一套确定性扫描器 vulnclaw，通过 CLI 暴露。**它不判定漏洞真伪，只产出候选 + 证据包**，
真伪由验证层或人裁决。调用它之前先过范围闸门。

命令前缀（Windows）：

```powershell
./venv/Scripts/python.exe scripts/purge_bridge.py
```

所有命令都输出 JSON，退出码：0=有结果 / 1=无结果（**不是错误**）/ 2=用法错 / 3=范围拒绝 / 4=执行错误。

**必须先跑（任何发包前）**：

```powershell
./venv/Scripts/python.exe scripts/purge_bridge.py scope --target <目标URL> --json
```

`exit_code=3` ⇒ 目标不在 vulnclaw 的授权范围，**停止**，向用户确认范围；不要绕过。

**信息收集阶段**（拿存活 / 指纹 / 资产分）：

```powershell
./venv/Scripts/python.exe scripts/purge_bridge.py recon --target <目标URL> --json
```

读 `data.asset`：`status` / `title` / `server` / `tech_stack` / `waf` / `asset_score` / `priority`。
`status=0` 表示**探测失败**（见 `notes`），不要写成「目标不可达」就收工。

**资产梳理阶段**（批量 + 先打谁）：

```powershell
./venv/Scripts/python.exe scripts/purge_bridge.py assess --urls runs/alive-urls.txt --top 30 --json
```

`data.assets` 已按易打性降序排好，`priority` 是 P0-P3。**整批越界会整批 rc=3**，`data.denied` 列出越界的那几条。

**漏洞发现阶段**（候选 + 证据包）：

```powershell
./venv/Scripts/python.exe scripts/purge_bridge.py vulnscan --target <目标URL> --engines security_headers,exposure_fingerprint --timeout 90 --json
```

每条 `candidates[]` 带 `evidence_package`（`reconstructable` / `missing[]`）。
`reconstructable=false` 的候选**不得**写进报告当结论，只能作为待补证据的线索。

**漏洞利用阶段**（只拿确认过的）：

```powershell
./venv/Scripts/python.exe scripts/purge_bridge.py findings --report _runtime_cache/reports/report_<最新>.json --json
```

`rc=1` = 没有确认过的 finding。**不要**拿 `vulnscan` 的候选代替。

**把你在 purge 侧得到的东西回流给 vulnclaw 裁决层**（可选但推荐）：

```powershell
# 先写一个 JSON 数组文件，字段用 url / vuln_type / parameter / payload / evidence / severity / curl
./venv/Scripts/python.exe scripts/purge_bridge.py ingest --input my-findings.json --role <你的角色> --target <目标URL> --json
```

回流会打上 `source_origin=external_agent` 与 `agent=purge-redteam/<角色>`，**不会**污染 vulnclaw 自己的引擎指标。

**内网渗透阶段：vulnclaw 不参与。** 它是外部 Web 扫描器，没有隧道 / 横向 / 后渗透能力。
内网照常用 `gogo-intranet`、`fscan-intranet`、`suo5-tunnel`。
````

---

## 3. 产出回流规则（purge → vulnclaw 裁决层）

### 3.1 C1 线**已实现**，直接复用，不另造接口

| 事实 | 位置 |
|---|---|
| 入站桥公开入口 `import_external_finding(payload, *, agent_default, strict)` | `src/vulnclaw/core/adjudication.py:1190` |
| 外部字段映射表 `EXTERNAL_FIELD_MAP`（外部键名 → 我方 canonical） | `src/vulnclaw/core/adjudication.py:293-315` |
| 产出方标记 `SOURCE_ORIGIN_EXTERNAL = "external_agent"` | `src/vulnclaw/core/adjudication.py:268` |
| `resolve_source_origin` / `split_by_source_origin`（CP/ECR 分组，**只认显式 provenance**） | `src/vulnclaw/core/adjudication.py:505` / `:530` |
| `build_evidence_package(finding, *, staged_keys=None)`（唯一证据口径） | `src/vulnclaw/core/adjudication.py:590` |
| 外部键与内部别名**隔离**（外部 `title` 不会被当成本方 `type`） | `src/vulnclaw/core/adjudication.py:445-446` 与 `:963`（设计注释） |

⇒ **本桥不定义新接口**：`ingest` 子命令就是 `import_external_finding` 的薄封装 + 落台账 + 来源标记。

### 3.2 回流链路

```
purge 执行角色（recon / assess / vuln-scan / exploit）
  │  写一个 JSON（数组，或 {findings|vulnerabilities|results|issues: []} 信封）
  ▼
scripts/purge_bridge.py ingest --input X.json --role <角色> --target <URL> [--to-hypotheses]
  │
  ├─► core.adjudication.import_external_finding(payload, agent_default="purge-redteam/<角色>")
  │     ├─ 字段归一（EXTERNAL_FIELD_MAP；title/description 只进 aux_text，**不提升**为 type）
  │     ├─ build_evidence_package(staged_keys=…) ⇒ reconstructable / missing[]
  │     ├─ case_id = "case_ext_<sha256(agent|url|type|param)[:16]>"  ← 与内部 case 不撞号
  │     └─ source_origin = "external_agent" + external_agent_provenance
  │
  ├─► _runtime_cache/audit/purge_ingest.jsonl    （本桥自己的回流台账，append-only）
  └─► _runtime_cache/audit/agent_hypotheses.jsonl（--to-hypotheses 时；与 MCP hypothesis.create
                                                     同一份，消费方 ai/v100/phases/phases_report.py:885 已在读）
```

### 3.3 来源标记规则（三层，防洗白）

| 层 | 写什么 | 谁写的 |
|---|---|---|
| `source`（finding 上） | `external_agent`（写死） | 入站桥 `import_external_finding` |
| `external_agent_provenance.agent` | **`purge-redteam/<角色>`**（写死） | `scripts/purge_bridge.py` |
| `external_agent_provenance.declared_agent` | 外部 JSON 里自称的 agent（**只留档，不当依据**） | `scripts/purge_bridge.py` |

外部 JSON 里写 `"agent": "internal"` **不能**把自己洗成内部产出——本桥会把它挪到 `declared_agent`，
并把权威 `agent` 覆盖成 `purge-redteam/<role>`。

理由与 `resolve_source_origin` 的注释一致：CP/ECR 是统计口径，靠 `source` 字符串做子串匹配会让
`source="react_agent"` 这种**我方**引擎被误判成外部产出，所以只认显式 provenance；同理外部自述也不能当依据。

### 3.4 字段对接表（purge 侧该写什么）

| purge 侧写 | → vulnclaw canonical | 备注 |
|---|---|---|
| `url` / `target` / `endpoint` / `host` | `url` | 必需（缺 ⇒ `reconstructable=false`） |
| `vuln_type` / `type` / `vulnerability_type` / `check` | `type` | 必需；**不要只写 `title`**（title 只进 `aux_text`） |
| `parameter` / `param` / `injection_point` | `parameter` | 参数型必需 |
| `payload` / `poc` / `http_request` / `exploit` | `payload_or_poc` | 强烈建议（复现要素） |
| `evidence` / `response` / `observation` / `output` | `observed_evidence` | 必需（缺 ⇒ `reconstructable=false`） |
| `baseline` / `control` / `diff` | `baseline_comparison` | 差异型建议给 |
| `curl` / `reproduce` / `reproduction` | `reproduce_command` | 强烈建议 |
| `severity` / `risk` | `severity` | 归一为 Critical / High / Medium / Low / Info |
| `confidence` / `score` | `confidence` | **标志位**，不参与可重建性判定 |
| `agent` / `source_agent` / `tool` | `agent_name` | 会被本桥覆盖为 `purge-redteam/<role>` |
| `title` / `name` / `description` / `rationale` | `aux_text` | **只留档，绝不提升为 `type`** |

完整映射见 `src/vulnclaw/core/adjudication.py:293-315`。

### 3.5 回流后的消费路径

1. `purge_ingest.jsonl`：本桥台账，用于统计「这批外部产出可重建吗、缺什么」。`summary.missing_top` 直接告诉你采集侧该补哪个字段。
2. `agent_hypotheses.jsonl`（`--to-hypotheses`）：与 MCP `hypothesis.create` 同一份台账，已被 `phases_report.py:885`（台账并入）与 `:915`（状态机 + 真实验证漏斗）消费——**下一次扫描**会把它们推进验证。
3. 裁决层：外部产出的 `case_id` 前缀是 `case_ext_`，与内部 `case_` 分属不同命名空间；`record_adjudication(reviewer=…)` 可对它单独裁决，`split_by_source_origin` 保证 CP/ECR 分母不被外部产出污染。

### 3.6 一句红线

> 回流**只搬事实**；不打标记就不算数。`reconstructable=false` 的记录照样进台账（如实报缺口），
> 但**绝不**因为「外部 agent 说了是真的」就变成已确认漏洞。

---

## 4. 实测记录（本机真跑，非纸面）

### 4.1 契约断言：15/15 通过

```
PASS scope              rc=0  cap=scope      n=1
PASS scope-deny         rc=3  cap=scope      n=1
PASS recon              rc=0  cap=recon      n=1
PASS recon-deny         rc=3  cap=recon      n=0
PASS assess             rc=0  cap=assess     n=1
PASS vulnscan           rc=0  cap=vulnscan   n=11
PASS vulnscan-badengine rc=2  cap=vulnscan   n=0
PASS findings-empty     rc=1  cap=findings   n=0
PASS findings-conf      rc=0  cap=findings   n=1
PASS ingest             rc=0  cap=ingest     n=2
PASS ingest-badrole     rc=2  cap=ingest     n=0
PASS usage              rc=2  cap=usage      n=0
PASS findings-queue     rc=1  cap=findings   n=0
PASS scope-ascii        rc=0  cap=scope      n=1
PASS assess-deny        rc=3  cap=assess     n=0
TOTAL_FAILURES=0/15
```

每例断言三件事：① 进程 rc == 期望值；② stdout 能被**严格 UTF-8** `json.load` 解析；③ 信封 11 个键一个不缺，且 JSON 内 `exit_code` == 进程 rc。

### 4.2 样例 1 — `scope` 拒绝（rc=3）

```powershell
./venv/Scripts/python.exe scripts/purge_bridge.py scope --target https://example.com/ --json
# rc = 3
```

```json
{
  "schema": "vulnclaw.purge_bridge/1",
  "ok": false,
  "capability": "scope",
  "exit_code": 3,
  "target": "https://example.com/",
  "result_count": 1,
  "data": {
    "items": [{
      "target": "https://example.com/",
      "in_scope": false,
      "reason": "not_in_allowed_scope",
      "scope_entries": ["signup.ticketmaster.com"],
      "scope_source": "allowed_scope",
      "authz_file": "", "authz_ok": null, "authz_reason": ""
    }],
    "denied": 1
  },
  "errors": [{ "stage": "scope", "message": "目标不在范围内: https://example.com/",
               "reason": "not_in_allowed_scope" }],
  "warnings": []
}
```

### 4.3 样例 2 — `recon` 活体侦察（rc=0）

```powershell
./venv/Scripts/python.exe scripts/purge_bridge.py recon --target http://127.0.0.1:18101/ --json
# rc = 0
```

```json
{
  "schema": "vulnclaw.purge_bridge/1",
  "ok": true,
  "capability": "recon",
  "exit_code": 0,
  "target": "http://127.0.0.1:18101/",
  "elapsed_ms": 640,
  "result_count": 1,
  "data": {
    "scope": { "target": "http://127.0.0.1:18101/", "in_scope": true,
               "scope_source": "allowed_scope" },
    "asset": {
      "url": "http://127.0.0.1:18101/",
      "status": 200,
      "ok_http": true,
      "title": "",
      "server": "BaseHTTP/0.6 Python/3.14.6",
      "powered_by": "",
      "tech_stack": ["BaseHTTP/0.6 Python/3.14.6"],
      "waf": "",
      "asset_score": 35,
      "priority": "P2",
      "content_type": "text/html; charset=utf-8",
      "content_length": 80,
      "headers": {
        "content-length": "80",
        "content-type": "text/html; charset=utf-8",
        "server": "BaseHTTP/0.6 Python/3.14.6"
      },
      "notes": []
    }
  },
  "errors": [], "warnings": []
}
```

### 4.4 样例 3 — `vulnscan` 候选 + 证据包（rc=0，11 条候选）

```powershell
./venv/Scripts/python.exe scripts/purge_bridge.py vulnscan --target http://127.0.0.1:18101/ `
    --engines security_headers --timeout 90 --json
# rc = 0
```

```json
{
  "schema": "vulnclaw.purge_bridge/1",
  "ok": true,
  "capability": "vulnscan",
  "exit_code": 0,
  "target": "http://127.0.0.1:18101/",
  "result_count": 11,
  "data": {
    "engines_run": ["security_headers"],
    "engines_failed": [],
    "reconstructable_count": 11,
    "candidates": [{
      "candidate_id": "case_02cda57bfd33b657",
      "engine": "security_headers",
      "url": "http://127.0.0.1:18101/",
      "url_origin": "finding",
      "type": "Security Headers 综合评分",
      "severity": "High",
      "parameter": "",
      "reconstructable": true,
      "missing": ["payload_or_poc", "baseline_comparison", "reproduce_command"],
      "evidence_package": {
        "case_id": "case_02cda57bfd33b657",
        "claim": "Security Headers 综合评分 in http://127.0.0.1:18101/ [severity=High]",
        "evidence": { "url": "http://127.0.0.1:18101/",
                      "observed_evidence": "评分: 10/100, 发现 2 个低危风险点",
                      "type": "Security Headers 综合评分", "parameter": "" },
        "reconstructable": true, "why_not_reconstructable": []
      }
    }]
  },
  "errors": [], "warnings": []
}
```

### 4.5 样例 4 — `findings` 无确认项（rc=1，**不是错误**）

```powershell
./venv/Scripts/python.exe scripts/purge_bridge.py findings --report _runtime_cache/_pb/real_report_18101.json --json
# rc = 1
```

```json
{
  "schema": "vulnclaw.purge_bridge/1",
  "ok": true,
  "capability": "findings",
  "exit_code": 1,
  "target": "http://127.0.0.1:18101/",
  "result_count": 0,
  "data": {
    "source_file": "_runtime_cache/_pb/real_report_18101.json",
    "total_in_report": 21,
    "skipped_non_object": 0,
    "findings": []
  },
  "errors": [],
  "warnings": ["报告有 21 条记录，但没有一条带 confirmed 标志（verified/reproduced/cross_confirmed/oob_success）—— 别把候选当成果"]
}
```

### 4.6 样例 5 — `ingest` 回流裁决层（rc=0，2 条接受）

```powershell
./venv/Scripts/python.exe scripts/purge_bridge.py ingest `
    --input _runtime_cache/_pb/purge_findings.json --role exploit `
    --target http://127.0.0.1:18101/ --json
# rc = 0
```

```json
{
  "schema": "vulnclaw.purge_bridge/1",
  "ok": true,
  "capability": "ingest",
  "exit_code": 0,
  "target": "http://127.0.0.1:18101/",
  "result_count": 2,
  "data": {
    "role": "exploit",
    "bridge_source": "purge-redteam/exploit",
    "source_origin": "external_agent",
    "payload_shape": "list",
    "count": 2, "accepted": 2, "rejected_count": 0,
    "summary": {
      "reconstructable": 2, "not_reconstructable": 0,
      "missing_top": [ {"field": "baseline_comparison", "count": 2},
                       {"field": "payload_or_poc", "count": 1},
                       {"field": "reproduce_command", "count": 1} ],
      "malformed_records": 0, "unmapped_key_count": 0
    },
    "ledger": "_runtime_cache/audit/purge_ingest.jsonl",
    "ledger_rows": 2,
    "hypotheses_rows": 0,
    "items": [{
      "case_id": "case_ext_9f39f970655120dc",
      "claim": "SQLi in http://127.0.0.1:18101/item.php param=id [severity=High] payload=1 OR 1=1",
      "reconstructable": true,
      "source_origin": "external_agent",
      "missing": ["baseline_comparison"],
      "accepted_fields": ["url","type","parameter","payload_or_poc","observed_evidence","reproduce_command"]
    }]
  },
  "errors": [], "warnings": []
}
```

> 注意：`--role exploit` 只影响**来源标记**，不会让 vulnclaw 去「执行利用」。它把结果写进台账，真伪仍归裁决层。

---

## 5. 落地清单与边界

### 5.1 本次改动

| 文件 | 性质 |
|---|---|
| `scripts/purge_bridge.py` | **新增**（唯一代码改动） |
| `docs/reports/PURGE_INTEGRATION.md` | **新增**（本文档） |
| `.codebuddy/memory/2026-10-18.md` | 追加一条工作日志 |
| `node_modules/dsh-purge/**` | **零改动**（未写入任何字节） |

### 5.2 明确不做的事

- **不给 purge 加 MCP 行**：那要改第三方包的 `agent.cordis.yml`，且 purge 侧没有 MCP 工具消费回路。
- **不把 vulnclaw 的 21 个 MCP 工具塞进红队预设**：preset 的 `toolFilter` / realm 语义不由我们掌控，动了就是给用户埋雷。
- **不重造能力**：`scope` / `recon` / `assess` / `vulnscan` / `findings` / `ingest` 全部调用既有实现（`url_in_scope` / `authz_doc` / `async_get` / `_detect_tech` / `detect_waf` / `score_asset_enhanced` / `run_engine` / `build_evidence_package` / `import_external_finding`），本桥只做「串起来 + 压 schema + 钉退出码」。
- **不做后渗透**：`internal` 角色在 `ROLE_CAPABILITIES` 里是空数组——这是**事实声明**，不是暂时缺失。

### 5.3 已知限制（如实记录）

1. `vulnscan --param` 对 `check` 型引擎是必需的；不给则该引擎被记为「无可用入口」（`engines_failed` 可见），不会静默成功。
2. 引擎 finding 多数不带 `url`（`scan_runner` 出报告时才补），本桥补的是 `request_target` 并在 `url_origin` 标注来源——可分辨，但**它不是引擎原始记录**。
3. `recon` 单发探测在回环靶场上会被限速 / 连接复用撞掉（实测 `status=0` 但服务活着），已加 2 次重试（0.4s / 0.8s 退避）；仍失败则 `status=0` + `notes[]` + `rc=1`。
4. `ingest --to-hypotheses` 只写 `url` + `type` 都齐的记录（消费侧状态机需要这两个键）；缺的记录仍在 `purge_ingest.jsonl` 里，不会丢。
5. 契约断言脚本放在 `_runtime_cache/_pb/`（探针目录，按约定用完即删）；本文档记录它的**结论**，脚本不提交。

---

## 6. 一页速查

```powershell
# 0) 任何发包前：过闸
./venv/Scripts/python.exe scripts/purge_bridge.py scope --target <URL> --json

# 1) recon 角色
./venv/Scripts/python.exe scripts/purge_bridge.py recon --target <URL> --json

# 2) assess 角色（先打谁）
./venv/Scripts/python.exe scripts/purge_bridge.py assess --urls alive.txt --top 30 --json

# 3) vuln-scan 角色（候选 + 证据包）
./venv/Scripts/python.exe scripts/purge_bridge.py vulnscan --target <URL> --engines security_headers,exposure_fingerprint --json

# 4) exploit 角色（只拿确认过的）
./venv/Scripts/python.exe scripts/purge_bridge.py findings --report <report.json> --json

# 5) 回流（所有角色可选）
./venv/Scripts/python.exe scripts/purge_bridge.py ingest --input my.json --role <角色> --target <URL> --json

# 6) internal 角色：无 vulnclaw 命令（它不做后渗透）
```

**退出码只有五种含义：** `0` 有结果 · `1` 无结果（正常） · `2` 命令写错 · `3` 范围拒绝 · `4` 执行出错。
