# 工具融合现状与更新处理策略

> 状态：**现状盘点 + 策略建议**（本文不改任何 `src/` 代码，所有数字均为 2026-10-22 在本机实测）。
> 唯一权威清单：`src/vulnclaw/core/data/tool_directory.yaml`（下称「治目」）。
> 盘点口径：治理审计脚本 `scripts/tool_governance_audit.py` + AST 扫 `src/vulnclaw` + `tool_available()` 活体探测。

---

## ① 结论先行

| # | 结论 | 关键证据 |
|---|---|---|
| 1 | **声明 ≠ 接线** 这个病已被系统性治理，但**只有 `port_scan` 一条能力真正进入链式调度**；其余 15 条能力链目前只是 YAML 数据。 | `src/vulnclaw/core/capability_dispatch.py:33` 是全项目**唯一**的 `register_handler` 调用点；`dispatch(` 的真实调用点只有 `src/vulnclaw/modules/recon.py:1691`；模块 docstring 自己写明这一点：`capability_dispatch.py:5-9`「全项目唯一让它参与真实调度的地方是 `modules/recon.py::PortScanner._port_scan_order()`」（2026-12-01 更新：口径已过时——能力链 handler 现注册 **5 条**：`modules/recon.py:685` liveness→httpx、`:795` sqli_deep→sqlmap、`:796` xss_deep→dalfox、`:797` secret_scan→gitleaks、`:2040` port_scan（工厂注册）；`capability_dispatch.py:33` 现为 docstring 用法示例，非调用点。历史原文保留。） |
| 2 | **死声明 1 个、无任何执行接线 4 个**：`amass` 在 `src/` 内零调用点（9 处出现全在治目 YAML 里）；`dalfox`/`naabu`/`curl` 仅存在于 `ai/tools.py` 的 AI spec 表与兜底文案里。 | `tool_directory.yaml:171/:174-189/:286/:288`（amass 全部出现）；`ai/tools.py:318`(dalfox) `:327`(naabu) `:335`(curl)；`core/tool_registry.py:48/:51`（兜底文案）。注：这三个**不是**完全死代码 —— `ai/tools.py:288` 的 `CLITool.execute()` 会 `run_tool(self.name,...)`，因此二者在二进制存在时可被 AI 层执行，真正的缺口是该表用 `get_tool_path(name)` 判定（`ai/tools.py:341`）而非 `tool_available`，与项目铁律（`modules/recon.py:588-595` 记录的历史缺陷）不一致 |
| 3 | **直连 `subprocess` 38 处、余量只有 2**（不是"4 格空闲"）；其中 **11 处（29%）在 5 个适配器里，完全绕过 `tool_governance`**。 | 守卫基线 `tests/test_tool_wiring_regressions.py:792` `_SRC_SUBPROCESS_BASELINE=40`，`:805` `_ALLOWED_SRC_MARGIN=frozenset({2})`，守卫测试 `:940`；实测 38。适配器：`code/engines/codeql_adapter.py:118,:152`、`semgrep_adapter.py:198`、`slither_adapter.py:111`、`trivy_adapter.py:214`、`deepsec/sqlmap_wrapper.py:260,:645,:868,:962,:1039,:1172` |
| 4 | **purge 本机并非原版**：本地 cwd 补丁（`lib/cwd-variable.js` 新增 + `lib/index.js` 改写）确实活着，但 `update.js` 的 `COPY_NAMES` 含 `"lib"` ⇒ 一次手动更新就会整目录覆盖、回滚补丁；且**状态元数据自相矛盾**（文件已改却记 `customized:false`）。 | `~/.dsh/profiles/desktop/node_modules/dsh-purge/lib/update.js:20-32`（COPY_NAMES 含 lib）、`:893-911`（overlay 先 `rm -rf lib` 再 `cp`）、`:958`(`applyUpdate`)、`:1112-1119`（`autoUpdateIfNeeded` 恒返回 `skipped:"manual-only"` ⇒ 启动永不自动升级）；实测 `lib/index.js` sha256 前 16 位 `06427cce9b33d9c9` == 本地补丁包 `patched/index.js`，≠ `pristine/index.js`(`a72b38c936a167cd`)；`~/.dsh/dsh-purge/override-state.json` `customized:false` |
| 5 | **桥接是单向的**：`scripts/purge_bridge.py` 定义了稳定 envelope，但 purge 侧对 `vulnclaw`/`purge_bridge` 的引用数为 0，且 `tests/` 里对该文件的引用数也是 0 ⇒ envelope 契约与退出码 **零自动化保护**。 | `scripts/purge_bridge.py:78`(`SCHEMA='vulnclaw.purge_bridge/1'`)、`:81-85`(`EXIT_OK/EMPTY/USAGE/SCOPE/ERROR=0/1/2/3/4`)、`:88`(`ENVELOPE_KEYS`)、`:121`(`_envelope`)、`:1023`(`main`)；对 `~/.dsh/.../dsh-purge` 全包 grep `vulnclaw|purge_bridge` = 0 命中；`tests/` grep `purge_bridge` = 0 命中 |
| 6 | **生成报告已漂移**：活体审计输出 `pin_rate 0.433 / score 81 / UNPINNED_VERSION=17`，而 `docs/reports/TOOL_GOVERNANCE.md` 仍写 `0.467 / 82 / 16` 且能力计数不同。 | `scripts/tool_governance_audit.py:126-127`(unpinned 计数)、`:144-148`(pin_rate/score/GOVERNANCE)；实测输出见 §② 表脚注 |

---

## ② 工具清点全表

活体口径（2026-10-22 实测）：

- `TOOL_DIRECTORY tools=30 verify_on_use=True`
- danger：safe 21 / guarded 9
- 版本钉死 13 个 → `UNPINNED_VERSION=17`，`pin_rate=0.433`，`GOVERNANCE score=81`
- `HEALTH_MAX_FAIL=3`、`HEALTH_TTL=600s`（`scripts/tool_governance_audit.py:141-142`）
- `tool_available()` 活体探测：**26/30 可用**；不可用恰 4 个：`semgrep`、`codeql`（本机无二进制）、`__ctf_fixture__`、`__ctf_scanner__`（后两个是**故意的测试夹具**，在 `core/tool_registry.py:1313` 被 `run_tool` 特判）
- 能力链覆盖：16 条能力，25/30 工具至少进 1 条链；**未进任何链** 的 5 个：`anew`、`cdncheck`、`unfurl` + 两个夹具；`cross_check` 的 `candidates` 为空数组（设计如此，commix 不可安装）

| 工具 | capability | danger | ver | 本机可用 | 能力链 | 接线方式 | 证据 file:line |
|---|---|---|---|---|---|---|---|
| `nuclei` | template_scan | guarded | 3.3.8 | 有 | template_scan | run_tool | modules/vuln_scanner/cross_verify.py:164; cve_nuclei.py:478,:756 |
| `subfinder` | subdomain_enum | safe | 2.6.6 | 有 | subdomain_enum | get_tool_path + run_tool | modules/recon.py:773/:882/:1203 |
| `httpx` | liveness | safe | 1.6.9 | 有 | liveness | tool_available 门 + `_run_tool_sync`（非字面量） | modules/recon.py:596/:604-608 |
| `interactsh-client` | oob | safe | 1.1.10 | 有 | oob | resolve_tool_path + run_tool | core/oob_channel.py:146,:1075,:1452/:1094 |
| `ffuf` | dir_brute | guarded | 2.1.0 | 有 | dir_brute | run_tool | modules/vuln_scanner/directory_ffuf.py:431 |
| `trivy` | sast | safe | 0.74.0 | 有 | secret_scan,sast | get_tool_path + **直连 subprocess（无治理）** | code/engines/trivy_adapter.py:129; dag/executor.py:753; engines/iac_misconfig_engine.py:276; runners/code_audit_runner.py:415 |

## 采纳优先铁律（2026-11-24，叶令）

1. **能抄则抄**：任何新能力/组件实现前，必须先实测通道检索成熟开源等价物（pip index / github releases / codeload / gitee），有则优先接入专业组件，自研只做胶水与平台适配。
2. **抄完必记**：每次采纳（新工具/新库/新语料/新模板）必须在当日账本 `.codebuddy/memory/YYYY-MM-DD.md` 登记：来源、版本、获取通道实测证据、验收命令与输出、接线方式（旁路/替换）。
3. **先声明后落地**：二进制工具进 `thirdparty/` 前先登记 `tool_directory.yaml`；Python 库进 venv 后留存 `pip show` 证据。
4. **自研须对照**：无法直接抄而必须自研的组件，交付时必须附「与最接近专业替代的对照实验」证据，并在采纳审计总表登记为「无替代/需改造」。
5. **年度巡检**：采纳审计总表（本文档§采纳审计总表）每季度重跑通道探针，更新版本与可达性。

## 采纳审计总表

> 三份分册由采纳审计代理产出（检测面/基础设施/知识与语料面），合并后登记于此；当前状态与通道事实以实测为准。

| `gitleaks` | secret_scan | safe | — | 有 | secret_scan | run_tool + tool_available | modules/collectors.py:155/:164 |
| `gau` | endpoint_discovery | safe | — | 有 | endpoint_discovery | 动态名 run_tool（`_fetch_one_historical`） | modules/recon.py:2226/:2232/:2243 |
| `katana` | endpoint_discovery | safe | — | 有 | endpoint_discovery | run_tool | modules/recon.py:2398 |
| `sqlmap` | sqli_deep | guarded | — | 有 | sqli_deep | get_tool_path + **直连 subprocess（无治理）** | ai/orchestration/phases/phases_executor.py:3001; deepsec/sqlmap_wrapper.py:373 |
| `nmap` | port_scan | guarded | — | 有 | port_scan | run_tool + tool_available | modules/recon.py:1339/:1349-1350；解析器注册 core/capability_dispatch.py:33；调度入口 modules/recon.py:1691 |
| `arjun` | param_discovery | safe | — | 有 | param_discovery | run_tool + tool_available | modules/vuln_scanner/cve_nuclei.py:86/:93 |
| `naabu` | port_scan | guarded | — | 有 | port_scan | **仅 AI spec + 兜底文案**（无 src 执行路径） | ai/tools.py:327; core/tool_registry.py:48; modules/recon.py:1631（注释：解析器缺失不调度） |
| `nikto` | web_probe | safe | — | 有 | web_probe | run_tool + tool_available | modules/vuln_scanner/cve_nuclei.py:381,:842/:858 |
| `curl` | web_probe | safe | — | 有 | web_probe | **仅 AI spec（文本用）** | ai/tools.py:335；cli.py:818、scan_main.py:873 为提示文案 |
| `EHole` | fingerprint | safe | — | 有 | fingerprint | run_tool + tool_available | modules/recon.py:488/:499 |
| `dalfox` | xss_deep | safe | — | 有 | xss_deep | **仅 AI spec + 兜底文案** | ai/tools.py:318; core/tool_registry.py:51 |
| `semgrep` | sast | safe | — | **无** | sast | get_tool_path + **直连 subprocess（无治理）** | code/engines/semgrep_adapter.py:144/:198 |
| `codeql` | sast | guarded | — | **无** | sast | get_tool_path + **直连 subprocess（无治理）** | code/engines/codeql_adapter.py:41/:118,:152; runners/code_audit_runner.py:332 |
| `slither` | sast | safe | — | 有 | sast | get_tool_path + **直连 subprocess（无治理）** | code/engines/slither_adapter.py:183/:111; dag/executor.py:763; runners/code_audit_runner.py:527 |
| `rustscan` | port_scan | guarded | 2.4.1 | 有 | port_scan | run_tool + tool_available | modules/recon.py:1303/:1306 |
| `fscan` | port_scan | guarded | 2.2.0 | 有 | port_scan | run_tool + tool_available | modules/recon.py:1479/:1494 |
| `rad` | endpoint_discovery | safe | 1.0 | 有 | endpoint_discovery | run_tool | modules/recon.py:2632 |
| `amass` | subdomain_enum | guarded | 4.2.0 | 有 | subdomain_enum | **src 内零调用（死声明）** | 仅 tool_directory.yaml:171/:174-189/:286/:288 |
| `anew` | endpoint_discovery | safe | 0.1.1 | 有 | — | run_tool | modules/recon.py:2714 |
| `cdncheck` | fingerprint | safe | 1.3.1 | 有 | — | run_tool | modules/recon.py:2569 |
| `unfurl` | endpoint_discovery | safe | 0.4.3 | 有 | — | run_tool | modules/recon.py:2689 |
| `wevtutil` | host_forensics | safe | — | 有 | host_forensics | run_tool + tool_available | modules/forensics/host_collector.py:391/:401（唯一真实调用点；ai/orchestration/phases/phases_report.py:598,:1099 只是**注释**里声明「只读走 run_tool」，不是调用点） |
| `__ctf_fixture__` | local_fixture | safe | — | 无（故意） | — | run_tool 特判 | core/tool_registry.py:1313 |
| `__ctf_scanner__` | ctf_scan_wrapper | safe | — | 无（故意） | — | run_tool 特判 | core/tool_registry.py:1313 |

### 表脚注（两个必须写明的坑）

1. **`gau` 不是死声明**。它以**动态名**被调用：`modules/recon.py:2226` `urls |= await self._fetch_one_historical("gau", domain)` → `:2243` `result = await run_tool(tool, args=args, timeout=HIST_TIMEOUT)`。任何"工具名字面量正则"扫法都会把它误判成死声明。治目兜底文案 `core/tool_registry.py:47` 里的「Wayback CDX API 直连」只是**兜底描述**，不是它的执行路径。
2. **`.467 / 82` 这两个数不能当覆盖率读**。`pin_rate` 是**版本钉死率**（`scripts/tool_governance_audit.py:144`），`score` 是治理配置分（`:145`），分母是**声明数**而非**实执行数**。活体口径是 `0.433 / 81 / UNPINNED_VERSION=17`，与 `docs/reports/TOOL_GOVERNANCE.md` 的 `0.467 / 82 / 16` 不一致 —— 该报告每次 CI 重生成（`tests/test_generated_reports_guard.py:140-147`），且已移出 git 跟踪。

---

## ③ 融合方式分类与失败模式

### 3.1 四种融合形态（按治理强度从高到低）

| 形态 | 执行入口 | 治理钩子 | 死代码风险 | 实例 |
|---|---|---|---|---|
| A. **治理执行** | `core/tool_registry.py:1028` `run_tool()` | ✅ `:1059` `gov.pre_run(name)` / `:1078` `gov.post_run(...)` | 低 | nuclei, katana, rad, ffuf, subfinder, EHole, nmap, rustscan, fscan, nikto, arjun, gitleaks, cdncheck, anew, unfurl, gau, httpx, interactsh-client, wevtutil，以及 AI 层全部 `CLITool`（`ai/tools.py:288`） |
| B. **治理解析 + 自建子进程** | `get_tool_path()` → 适配器 `subprocess.*` | ❌ 无 pre/post_run | 中（无健康隔离/无完整性采样/无能力降级） | trivy, sqlmap, semgrep, codeql, slither |
| C. **AI 层声明** | `ai/tools.py:239` `CLITool.execute()` → `run_tool` | ✅（经 A） | 中（可用性门用了 `get_tool_path` 而非 `tool_available`，见 `ai/tools.py:341`） | dalfox, naabu, curl |
| D. **死声明** | 无 | — | 高（能力矩阵失真） | **amass** |

### 3.2 直连子进程清单（守卫同款 AST 口径，共 38 处 / 31 文件）

> 口径与 `tests/test_tool_wiring_regressions.py:956-975` `_count_calls` 完全一致：属性属于 `create_subprocess_exec|create_subprocess_shell`，或属性属于 `run|Popen|check_output|check_call|call` 且 `func.value.id == "subprocess"`。

| 文件 | 行号 | 首个参数 |
|---|---|---|
| ai/core.py | 2140 | `run [sys.executable,'-c','import chromadb']` |
| ai/js_retriever/signer_pool.py | 229 | `run [node,...]` |
| ai/remote_agents.py | 370, 824 | `create_subprocess_exec *tokens` |
| code/dependency_scanner.py | 254 | `*cmd` |
| code/engines/codeql_adapter.py | 118, 152 | `*cmd` |
| code/engines/semgrep_adapter.py | 198 | `*cmd` |
| code/engines/slither_adapter.py | 111 | `*cmd` |
| code/engines/trivy_adapter.py | 214 | `*cmd` |
| code/repo_manager.py | 393 | `*cmd` |
| ~~core/executor.py~~ | ~~96, 104 / 173 / 179~~ | **2026-11-07 已退役并删除**：全仓零生产消费者（唯一引用是 `tests/test_subprocess_cleanup.py`，已同步移除），且本表 :113/:114 的 taskkill/kill 正是它的赤字。若需恢复"异步命令执行"，走 `core/tool_registry.run_tool`（唯一执行面），不要复活本模块。 |
| core/oob_channel.py | 1459 | `*args` |
| core/sandbox.py | 225 | `*argv` |
| core/sandbox_runner.py | 53, 173 | `docker_bin` / `*argv` |
| core/static_audit.py | 188 / 197 / 225 / 425 | `run ['node','--version']` / `run [cfg.deepsec_bin,'--version']` / `run ['git']+args` / `cmd`（deepsec scan） |
| core/tool_registry.py | 573, 627, 783, 1119, 1136 | 探针 / `cmd` / `*cmd` / `*argv` ×2（**属治理实现本体，计总数但不算绕过**） |
| core/utils.py | 3168, 4007 | `*cmd` / `run [str(nuclei_bin),'-update-templates']` |
| deepsec/sqlmap_wrapper.py | 260, 645, 868, 962, 1039, 1172 | `*inv` / `*cmd` ×5 |
| modules/recon.py | 451, 1793 | `cmd` ×2 |

**未被治目声明、却被直连执行的外部二进制：**

| 二进制 | 调用点 | 说明 |
|---|---|---|
| ~~`taskkill`~~ | ~~core/executor.py:173~~ | **已随模块退役**（2026-11-07，见上表同条） |
| ~~`kill`~~ | ~~core/executor.py:179~~ | **已随模块退役**（2026-11-07，见上表同条） |
| `node` | core/static_audit.py:188（`--version` 探活）、ai/js_retriever/signer_pool.py:229 | JS 检索签名池 |
| `git` | core/static_audit.py:225 | 仓库元信息 |
| `deepsec` | core/static_audit.py:197（探活）、:419/:425（scan） | 经 `cfg.deepsec_bin`，默认值 `"deepsec"` 定义在 core/static_audit.py:85 |

### 3.3 失败模式清单（每条都已有实证）

| # | 失败模式 | 实证 | 现有守卫 | 缺口 |
|---|---|---|---|---|
| F1 | **rc=0 + 空输出 = 假成功** | `waybackurls`/`gau` rc=0 且 stdout 为空，与「目标确实没有历史 URL」不可区分（`docs/records/incidents/2026-09-18-archive-tools-silent-empty.md`） | `_judge_tool_success` 只有"声明了才生效"：`core/tool_registry.py:1006-1012` 先查 `fail_output_markers`，`:1014` 取 `ok_returncodes`，`:1016` 无声明就 `return (returncode == 0), ""` | **治目/thirdparty 里除 EHole 外没有任何工具声明 `ok_returncodes`/`fail_output_markers`** ⇒ 除 EHole 外全部走 rc==0 默认值；且 stdin 型工具（anew/unfurl）天然空输出 |
| F2 | **可用性门口径不一致** | `shutil.which` 误判 thirdparty 内工具（`docs/records/incidents/2026-09-11-declared-not-wired.md`），同一类招在 EHole/waybackurls/nuclei 重演（同文件 `:22`） | 治目纪律注释 `tool_directory.yaml:251-255`（①判定走 `tool_available` 禁 `shutil.which`） | `ai/tools.py:341` 仍用 `get_tool_path` |
| F3 | **执行成功但解析为空（更糟：静默漏报）** | `naabu` 输出 JSONL 但无解析器 ⇒ 被刻意不调度（`modules/recon.py:1631-1632`；`capability_dispatch.py:21-25` 第 3 条红线） | `ordered_candidates` 的 `require_handler` 跳过（`:188-201`），跳过理由逐条落日志（`:213-219`） | 设计上正确，但导致 **15/16 条能力链永远排空** |
| F4 | **能力链形同虚设** | `register_handler` 全项目唯一调用点是 `capability_dispatch.py:33`（port_scan/nmap）；`dispatch(` 唯一真实调用是 `modules/recon.py:1691` | 无 | 无守卫断言"每条能力链至少有一个 handler" |
| F5 | **治理旁路** | 11/38 直连调用在 5 个适配器里，绕过 pre/post_run | `:770-782` 注释 + `test_direct_subprocess_calls_do_not_grow`（只卡**总数**） | 守卫看不见"受治理 vs 旁路"的**比例**；余量只有 2 |
| F6 | **守卫判据本身会骗人** | `docs/records/incidents/2026-10-07-guards-text-matching-two-failure-modes.md`：docstring 里的方法名被当配置项；注释关键字被当真实调用；`except SyntaxError: continue` 让语法错文件整份免检 | 该守卫自身已改 AST | 同类旁路仍可能存在（`.pyc`/生成代码） |
| F7 | **版本钉死但资产不存在** | `trivy ver=0.59.1` 只发源码无二进制 ⇒ 三镜像 404（`2026-09-18-trivy-version-no-binary.md`，后改为 0.74.0） | `--probe` 分支（`scripts/tool_governance_audit.py:152-168`）会报 MISSING | 报告漂移（§② 脚注 2） |
| F8 | **状态元数据与真实文件不符** | purge：文件已本地改，`override-state.json` 记 `customized:false` | 无 | 无一致性校验 |

---

## ④ 融合出错历史与根因

`docs/records/incidents/` 共 114 份，其中工具相关 24 份。**四类根因**：

### 根因 A：把"声明"当"接线"（2026-09-11 起）

`2026-09-11-declared-not-wired.md` 记录 arjun 的 **5 个串联缺陷**：`shutil.which` 误判 → 非法旗标 `--timeout` → `default_args` 误加 `--silent` → `run_tool` 裸可执行名解析不到子目录 → 结果 JSON 键名认错。结论一句话：**把工具写进治理清单只是声明，不等于它会被调用**；危害是**能力矩阵失真**。该文件 `:22` 明确记录同一类招后来在 EHole / waybackurls / nuclei 重演。

> 今天的 `amass` 正是这条规则的**未完成清理**：它有 entry（`tool_directory.yaml:171`）、在 `subdomain_enum` 链里（`:286`）、有版本号（4.2.0）、本机二进制存在（`tool_available` 为真），但 `src/` 内**零执行路径**。治目注释 `:174-189` 已写明「本机跑不出可解析结果 / 默认写 %APPDATA% 不可写 / 90s 超时」—— 说明当年试过、放弃了，却没删声明。

### 根因 B：治理能力只做解析、不参与调度（2026-09-18）

`2026-09-18-capability-chain-dead-code.md`：`resolve_capability` **零调用点** ⇒ 降级链靠硬编码。修法 `:21-23` 是"接进 `status_snapshot` + `recon.py` 改为治理能力链驱动"，并定下 `:27`「治理目录是唯一权威」。

> 2026-10-14 的平台化改造（`capability_dispatch.py`）把机制抽出来了，但**只接了 port_scan 一条**：`register_handler` 唯一调用点 `capability_dispatch.py:33`，`dispatch(` 唯一真实调用 `modules/recon.py:1691`。所以根因 B 从"零调用"变成"一条链"——**改善了，但没闭合**。

### 根因 C：结果契约缺失（2026-09-18）

`2026-09-18-archive-tools-silent-empty.md`：`waybackurls`/`gau` rc=0 + 空 stdout 与"没有历史 URL"不可区分；并发现 `gau` **不带 `--providers` 就是全源查询**，会被不可达源（`web.archive.org`）拖死。今天 `gau` 已修：`modules/recon.py:2236-2240` 注入 `--providers`，`:2233/:2245/:2258` 有 missing/error/**empty** 三态日志，`:2254` 要求每行以 `http` 开头。**这是本项目唯一一处把"空"显式化的工具**——其余（anew/unfurl/gitleaks）仍靠人眼或调用方。

### 根因 D：守卫用子串判据（2026-10-07）

`2026-10-07-guards-text-matching-two-failure-modes.md` 记录"铁律（必须 AST 判定）"未贯彻的三个实例。其中一个已经被修（`tests/test_tool_wiring_regressions.py:956-975` 现为 AST），**另两个（docstring 误判配置项、SyntaxError 静默跳过文件）是否也修完，本文未逐条复核，列为存疑**。

---

## ⑤ purge 更新处理机制

### 5.1 purge 到底是什么（本机实测，非推断）

| 事实 | 值 | 取证 |
|---|---|---|
| 插件路径 | `~/.dsh/profiles/desktop/node_modules/dsh-purge` | 目录列举 |
| 包名/版本 | `dsh-purge` / **1.1.71** | `package.json` |
| 安装状态 | `~/.dsh/dsh-purge/applied.json` = `{version:1.1.71, sha:"apply:1.1.71", at:"2026-10-19T14:48:45.833Z"}`；`installed-rev` = `apply:1.1.71` | 文件内容 |
| **是否原版** | **否**。`lib/index.js`（108795 B，sha256 前缀 `06427cce9b33d9c9`）== 本地补丁包 `patched/index.js` ≠ `pristine/index.js`（108331 B，sha `a72b38c936a167cd`）；额外多出 `lib/cwd-variable.js`（5042 B，sha `2882a08f6c705889`） | sha256 逐文件比对 |
| 补丁形态 | 本地补丁包 `~/.dsh/dsh-purge-cwdvar-fix/`（`apply.ps1`/`check.ps1`/`rollback.ps1`），把 **cwd 选择能力**注入 purge 产物 | 目录列举 |
| 状态自相矛盾 | `override-state.json` = `{customized:false, explicitSave:false, hash == seedHash 69908d6e…, updatedAt:"2026-10-19T15:25:30.818Z"}` ⇒ **文件已改、元数据说没改** | 文件内容 |

> `docs/reports/PURGE_INTEGRATION.md` 头部称「node_modules/dsh-purge 下未改动一个字节」——就**桥接那次工作**而言为真（桥接唯一新增代码是 `scripts/purge_bridge.py`），但就**本机当前状态**而言为假（cwd 补丁在 10-20 生效）。两种口径必须分开说。

### 5.2 更新机制（`lib/update.js`，1121 行，行号实测）

| 环节 | 位置 | 行为 |
|---|---|---|
| 上游 | `:12` | `REPO = 'YuJunZhiXue/dsh-purge'` |
| 通道 | `:13-14`, `:16-19` | `master`（stable）/ `beta` |
| **覆盖范围** | `:20-32` | `COPY_NAMES = ["lib","bin","docs","client.js","cordis.patch.yml","screenshots.json","package.json","README*.md","LICENSE"]` ⇒ **`lib` 整目录被覆盖** |
| overlay 落地 | `:893-911` | 先 `rm -rf` 掉 `lib`/`docs`/`bin`（`:898-908`），再 `fsp.cp`（`:909`） |
| 脏检测 | `:807-818` | `git status --porcelain --untracked-files=no -- ...COPY_NAMES`（`:811`），异常时按"脏"处理 |
| 应用 | `:958` | `applyUpdate`：inflight 守卫 `:961-962` → overlay `:1008` → 写通道 `:1014` → 取 sha `:1012` → `runReapplyChild` `:1017` |
| **stamp 只在 reapply 成功后写** | `:1021-1030` | `markAutoUpdateGuard` + `writeStamp(sha)` + `pushHistory` **仅当 `reapplied.ok === true`** |
| **自动更新** | `:1112-1119` | `autoUpdateIfNeeded()` 恒返回 `{auto:true, skipped:"manual-only", hasUpdate:false}` ⇒ **启动永不自动升级** |
| 触发入口 | `:1093-1110` | `handleUpdateOp`，`op==="auto"` 时也走上面那个 manual-only 分支 |

### 5.3 由此得出的机制结论

1. **更新是手动的、低频的** → 补丁被回滚的风险等级 **中等偏低**，不是最高优先级。（这是本文对"purge 更新策略排第 1"的自我修正。）
2. **但一旦更新发生，后果是确定的**：`rm -rf lib` + `cp` ⇒ 本地 `cwd-variable.js` **必然消失**；且如果重放补丁失败（`runReapplyChild` 非 ok），stamp 不写、guard 不写 ⇒ 下次还会重复失败。
3. **真正更严重的状态问题不是回滚，而是"元数据说谎"**：`customized:false` 会让任何"按 `customized` 决定是否重放补丁/是否信任安装"的逻辑判断错误。

### 5.4 桥接契约现状

`scripts/purge_bridge.py`（本次盘点未改动）：

| 契约要素 | 位置 | 值 |
|---|---|---|
| schema | `:78` | `vulnclaw.purge_bridge/1`（破坏性变更需升版本号） |
| 退出码 | `:81-85` | `EXIT_OK=0`、`EXIT_EMPTY=1`、`EXIT_USAGE=2`、`EXIT_SCOPE=3`、`EXIT_ERROR=4` |
| envelope 键集 | `:88` | `ENVELOPE_KEYS` 固定集合 |
| 构造/输出 | `:121`, `:156` | `_envelope` / `_emit`（stdout 写失败时 stderr 降级提示 `:177`） |
| 作用域门 | `:198`, `:267` | `check_scope` / `_gate` |
| 入口 | `:960`, `:1023` | `build_parser` / `main`（含 `_ensure_utf8_stderr` `:1071`） |

**保护现状：零。** `tests/` grep `purge_bridge` = 0 命中；purge 插件侧 grep `vulnclaw|purge_bridge` = 0 命中 ⇒ 契约只有定义方，没有校验方，也没有消费方。`docs/reports/PURGE_INTEGRATION.md` 的 §1.2 契约表（15 条断言）目前只是**文档**，不是**测试**。

---

## ⑥ 双模型交叉评审与回应

评审方式：把上述全部实测数据（A 背景 / B 30 工具清点 / C 接线与直连测量 / D purge 测量 / E 五条初步结论）写成交叉评审提示，用 `_runtime_cache/tmp/llm_review.py` 并行问两个模型（密钥只从 `_runtime_cache/tmp/llm_keys.env` 读），`--max-tokens 4096`：

```
venv\Scripts\python.exe -P _runtime_cache\tmp\llm_review.py --prompt-file <提示文件> --gpt-model gpt-6-astra --opus-model claude-opus-5-5 --max-tokens 4096
```

> **产物说明（重要）**：两轮评审的原文已被同机其他任务覆写（`review_*.md` 现内容是另一主题），本文引用的是当轮**输出正文**的留存记录；提示原文可复核，模型输出请以本节摘要为准，勿直接引用磁盘上现有的同名文件。

### 6.1 被否掉的初步结论

| 初步结论 | 评审判定 | 依据 |
|---|---|---|
| ①「声明≠接线已系统化，但只有 port_scan 一条能力真被链式调度」 | **部分成立，证据需补** | GPT：结论方向对，但"系统性"缺量化；补 `register_handler` 唯一调用点 + `dispatch(` 唯一真实调用两条证据后成立 |
| ②「有效工具数显著小于 30，pin_rate 0.467 / score 82 高估覆盖率」 | **推理跳步，不成立（表述层）** | Opus：`pin_rate`/`score` 度量的是**版本钉死率**与**治理配置合规度**，不是执行覆盖率；除非证明 score 的分母是声明数，否则"高估覆盖率"不成立。**本文已把该结论改写为"这两个数不能当覆盖率读"（§② 脚注 2）**，并同时给出真实执行分类表（§3.1）替代它 |
| ③「直连 subprocess 是已知缺口，风险集中在新代码新增直连」 | **不成立** | Opus 最强反驳：**"其余都走适配器" ≠ "受治理"** —— codeql/semgrep/slither/trivy/sqlmap 五个适配器各自 `subprocess`，**整条绕过 `tool_governance`**，既无健康隔离也无完整性采样；而且 subprocess 守卫只数总数（38≤40），**看不见受治理与旁路的比例** |
| ④「purge 更新整目录覆盖 ⇒ 本地补丁必被回滚，应排第 1 落地项」 | **成立但排序错** | Opus：`autoUpdateIfNeeded` 是 manual-only ⇒ 回滚是**低频人工风险**，排第 1 过重。GPT 建议把④拆开：**"lib 覆盖导致回滚"是条件性的**；**更严重的事实是状态元数据把一个已本地修改的安装记成 `customized:false`** |
| ⑤「落地顺序：purge 更新策略 → 清死声明 → 能力链真调度 → 修报告漂移」 | **不成立（GPT 判为错）** | GPT：`备份后重放补丁` 可能套用**不兼容**的补丁；且顺序把最痛的 F5（治理旁路）排在最后 |

### 6.2 两位模型各自指出的三个最关键缺口

**GPT-6-astra**

1. **执行发生但无治理**（适配器旁路）。
2. **任务返回"成功"但并未完成承诺的扫描** —— 空输出 / 缺解析器 / 部分超时 / 未传认证 / 降级丢限速，这五类"假成功"没有任何契约区分。
3. **purge 安装身份与真实代码不一致 + 桥接无已验证消费方**。
   另建议：报告要**分列** 声明数 / 已安装数 / 已验证执行数 / 能力链覆盖率；**删声明不得算作覆盖率提升**。
   （GPT 有两处事实性错误，已在本文纠正：它说 `subfinder` 未分类 —— 实测 `modules/recon.py:882/:1203` 确为 `run_tool`；它把余量 2 读成"4 格空闲" —— 实为 `_ALLOWED_SRC_MARGIN=frozenset({2})`，2026-10-18 由 {4} 收紧到 {2}。）

**claude-opus-5-5**

1. **适配器层全面逃逸治理（引擎侧 + 治理侧都是空）** —— 修法二选一：给 5 个适配器加治理钩子，或加一条守卫断言"适配器调用必须可追溯到一次 `tool_governance.pre_run`"。
2. **桥接契约零自动化保护** —— 退出码 0/1/2/3/4、固定 envelope 键集、schema 版本全部无测试；vulnclaw 侧改 JSON 格式会静默炸。附带提醒：**`tests/` 里 grep 不到脚本名不等于零覆盖**（可能有间接覆盖）—— 本文已按此下调该结论的强度。
3. **rc=0 + 空输出的静默漏报尚未系统性关闭** —— `_judge_tool_success` 的 `ok_returncodes`/`fail_output_markers` 只对**声明了它们的工具**生效；gau 的 Wayback CDX 兜底、anew、unfurl（stdin）同样有这个坑；目前**没有任何守卫覆盖"rc=0 但输出为空"**。

### 6.3 本文对评审的回应

- **接受** Opus 对③的反驳，并据此把 §3.1 的分类表改成"按治理强度"而非"按数量"，并新增 §3.3 的 F5 行。
- **接受** Opus 对②的反驳，把结论②从"覆盖率被高估"改写成"**这两个数不是覆盖率指标**"，并补上真实执行分类作为替代口径。
- **接受** Opus 对④排序的反驳，把 purge 更新从"第 1 项"降为"第 3 项"，并把"元数据说谎"提为独立事实。
- **接受** GPT 对⑤顺序的反驳，重排 §⑦。
- **纠正** GPT 的两处事实错误（subfinder、余量格数），已在正文标注。

---

## ⑦ 落地顺序与验收标准

顺序原则：**先让"执行"可信，再让"声明"诚实，最后才谈"能力链扩张"。**

### 第 1 步：给适配器补治理旁路的可见性（最高优先）

- **做什么**：给 5 个适配器（codeql / semgrep / slither / trivy / sqlmap）接入 `tool_governance.pre_run/post_run`；同时给 `tests/test_tool_wiring_regressions.py` 增加**比例型**断言：在既有"总数不增长"之上，断言"直连调用中位于已登记适配器文件内的比例 ≤ 基线"（当前 11/38 = 29%）。
- **验收**：
  1. `pytest -o addopts="" tests/test_tool_wiring_regressions.py -q` 全绿；
  2. 新断言在"故意新增一处无治理直连"时**变红**（做一次注入式反证，不能只看绿灯）；
  3. `_SRC_SUBPROCESS_BASELINE=40` 与 `_ALLOWED_SRC_MARGIN={2}` **不动**（这一步只改治理可见性，不动预算）。

### 第 2 步：把"执行结果"变成可区分的契约

- **做什么**：给 `_judge_tool_success` 增加默认规则 `rc==0 且输出为空 ⇒ 失败（可执行但无结果）`，为 stdin 型工具（anew / unfurl / gitleaks）提供显式 opt-out；补齐治目 / `thirdparty/tools.yaml` 里 `ok_returncodes`/`fail_output_markers` 的声明。
- **验收**：
  1. 单元测试覆盖 {gau 兜底, anew, unfurl} × {rc0+空, rc0+有输出, rc≠0} 共 9 个用例，全绿；
  2. `modules/recon.py:2233/:2245/:2258` 的三态日志口径与新契约一致（不能一个说"空=正常"、一个说"空=失败"而无人裁决）；
  3. 新增守卫：**"rc=0 且 stdout 为空"必须留下可检索的告警**，不允许静默。

### 第 3 步：purge 更新可信 + 桥接契约测试

- **做什么**：
  1. 让状态元数据反映真实文件（`customized:false` 与已改文件共存的状态必须能被发现）；
  2. 更新前**校验补丁适用性**（不是无脑重放）：比对 pristine sha 与补丁包声明的前置版本，不匹配则拒绝重放并明确报错；
  3. 为 `scripts/purge_bridge.py` 写契约测试：schema 版本、`ENVELOPE_KEYS` 固定集、5 个退出码各自触发路径、`result_count==0` ≠ 失败。
- **验收**：
  1. 新测试文件进 CI 且全绿；
  2. 人为把 `lib/index.js` 改成"已改但 `customized:false`"，一致性校验**必须报错**；
  3. 人为制造 `runReapplyChild` 失败，**stamp 不得写入**，且下次更新会重试而非静默跳过。

### 第 4 步：清死声明 + 统一可用性门

- **做什么**：`amass` 下线（从治目删除 entry 与 `subdomain_enum` 链中的候选，理由写进治目注释）；`dalfox`/`naabu`/`curl` 明确标记为 `declared_not_wired` 或改为 `text_only` 并移出可执行清单；`ai/tools.py:341` 的判定从 `get_tool_path` 改为 `tool_available`。
- **验收**：
  1. `python scripts/tool_governance_audit.py` 的数字与实机一致（`tools=`、`pin_rate`、`score`、各能力候选数逐项核对）；
  2. `test_directory_is_single_source_of_truth`（`tests/test_tool_wiring_regressions.py:736`）**仍然全绿** —— 删声明不得破坏"其它清单必须是治目子集"这条铁律；
  3. `tests/test_danger_guard.py` 里那几条"零调用点/只读"断言仍成立。

### 第 5 步：让能力链真正被调度

- **做什么**：为 `sast`（trivy/semgrep/slither/codeql）、`endpoint_discovery`（katana/rad/gau）、`dir_brute`（ffuf）、`secret_scan`（gitleaks）各注册 `register_handler` 解析器；把调用方从 `modules/recon.py:1691` 的单点扩散到各能力自己的扫描入口。
- **验收**：
  1. 新守卫：`每条 non-empty 的 `capabilities.*.candidates` 至少有一个 handler`，否则红；
  2. `cross_check` 这类**故意为空**的链必须在守卫白名单里显式列出（当前设计如此，见 `tool_directory.yaml:274`）；
  3. `ordered_candidates` 的跳过理由（`capability_dispatch.py:213-219`）在日志里可读，不出现"整条链空排且无人察觉"。

### 第 6 步：报告口径与漂移治理

- **做什么**：`tool_governance_audit.py` 增加四个**分列**指标 —— 声明数 / 已安装数（本机 `tool_available` 为真）/ 已验证执行数（有 `run_tool` 调用点）/ 能力链覆盖率；同时把 §② 脚注 2 那类"pin_rate 被误读为覆盖率"的注释写进报告头部。
- **验收**：
  1. `docs/reports/TOOL_GOVERNANCE.md` 连续两次生成内容稳定（除时间戳）；
  2. `tests/test_generated_reports_guard.py` 的快照表（`:133` `_MACHINE_SNAPSHOTS`）与生成结果一致；
  3. **删声明导致的"覆盖率上升"必须被报告显式标注**，而不是静默变好看。

---

## 附：本文的存疑与未核项

1. **"F6 三件套是否全修"未逐条复核** —— 只确认了 subprocess 守卫已是 AST（`tests/test_tool_wiring_regressions.py:956-975`）；docstring 误判与 `except SyntaxError: continue` 两项未验证。
2. **`anew`/`unfurl`/`gitleaks` 的"空输出是否正常"未定性** —— 缺真实样本基线，所以第 2 步的 opt-out 名单可能不准。
3. **`dalfox`/`naabu`/`curl` 的 AI 层是否真的被用过** —— 无调用日志可查，因此第 4 步把它们归为"声明口径不清"而非"死声明"，这一定性可能偏保守。
4. **purge 补丁的"适用前置版本"未知** —— `~/.dsh/dsh-purge-cwdvar-fix` 里没有机器可读的版本约束字段，第 3 步的"补丁适用性校验"需要先补这个字段。
5. **`docs/reports/PURGE_INTEGRATION.md` 声明的 75 个 bash 块，实测 78 个** —— 文档已漂移，本文未去改它（该文件不在 git 跟踪内）。

## 采纳优先铁律（2026-11-24，叶令）

1. **能抄则抄**：任何新能力/组件实现前，必须先实测通道检索成熟开源等价物（pip index / github releases / codeload / gitee），有则优先接入专业组件，自研只做胶水与平台适配。
2. **抄完必记**：每次采纳（新工具/新库/新语料/新模板）必须在当日账本 .codebuddy/memory/YYYY-MM-DD.md 登记：来源、版本、获取通道实测证据、验收命令与输出、接线方式（旁路/替换）。
3. **先声明后落地**：二进制工具进 thirdparty/ 前先登记 tool_directory.yaml；Python 库进 venv 后留存 pip show 证据。
4. **自研须对照**：无法直接抄而必须自研的组件，交付时必须附「与最接近专业替代的对照实验」证据，并在采纳审计总表登记为「无替代/需改造」。
5. **季度巡检**：采纳审计总表（本章）每季度重跑通道探针，更新版本与可达性。

## 采纳审计总表

> 分册由采纳审计代理产出（inv-engines 检测面 / inv-infra 基础设施 / inv-knowledge 知识语料面），lead 合并登记于此；分册另存 docs/reports/。通道事实以实测为准。

## 存量登记（已采用清单 · 2026-11-24 首次全量入册）

> 维护口径：二进制层以 tool_directory.yaml 的 ver 字段为权威（版本钉定+SHA256 校验）；
> Python 库层以 venv pip freeze 为权威；新鲜度矩阵由 inv-knowledge 审计代理持续更新。

### ① 二进制工具舰队（tool_directory.yaml 已声明 · 31 项）

| 工具 | capability | 升级通道 |
|---|---|---|
| nuclei | template_scan | github releases（实测可达） |
| ysoserial / zap / mitmdump | 反序列化 / 代理 | github / 官方站点 |
| subfinder / httpx / interactsh-client / ffuf / katana / gau / anew / cdncheck / unfurl / naabu | 侦查与 OOB | projectdiscovery releases（实测可达） |
| trivy | iac_misconfig | github releases（0.74.0 在位；compose 盲区已由 CM 通道补齐） |
| gitleaks / trufflehog | secret_scan | github releases |
| feroxbuster / nikto / arjun / rad | dir_brute / web_probe / param_discovery | github |
| sqlmap | sqli_deep | github |
| nmap / rustscan / fscan | port_scan | 官方 |
| curl / EHole / dalfox / wevtutil | 辅助 | 各自上游 |
| semgrep / codeql / slither | sast（适配器直连） | pypi / github |
| amass | subdomain（死声明——治理文档①②已录） | — |

### ② Python 库层（venv 232 包 · 关键项实测）

| 库 | 版本 | 用途 | 升级通道 |
|---|---|---|---|
| patchright / playwright | 1.64.4 / 1.61.0 | SPA 渲染双后端 | pypi.org 直连（实测可用） |
| scrapling | 0.5.1 | 隐身 fetch | 同上 |
| httpx / aiohttp | 0.28.1 / （freeze 全量） | HTTP 客户端治理面 | 同上 |
| PyJWT | 2.15.1 | jwt 引擎判据 | 同上 |
| dnspython | 2.8.0 | dns 解析判据 | 同上 |
| lxml / PyYAML | 6.1.3 / 6.0.3（本地 wheel 装入） | 解析 | 本地 wheel 通道（_runtime_cache/verify/acc/wheels） |
| requests / beautifulsoup4 / rich / uvicorn | 2.34.2 / 4.15.0 / 15.0.0 / 0.54.0 | 基础设施 | 同上 |
| pytest 9.1.1 + asyncio/timeout/xdist | — | 测试面 | 同上 |

### ③ 知识与语料（今日入册）

| 语料 | 规模 | 通道 | 状态 |
|---|---|---|---|
| Vulhub gitee 镜像 | 117MB / 1403 文件 / 88 产品族 | gitee.com/vulhub/vulhub（实测 200） | ✅ 已用于真值审计 |
| 官方 nuclei-templates | 整包（codeload 实测 200） | codeload.github.com | 🔄 pro-templates-official 获取中 |
| interactsh 外部云通道 | oast.pro/oast.fun | 实测注册+DNS 往返 | ✅ 闭环 |
| Checkov / KICS / Schemathesis | 3.4.9 / v2.2.1 / 4.34.2 | pypi 直连 / github release / pypi 直连 | 🔄 三方对照审计中（pro-iac-crosscheck 等） |

### 分册三：知识与语料面（inv-knowledge · 2026-11-24）

> 全表见 docs/reports/ADOPTION_INV_KNOWLEDGE.md。核心发现：官方 nuclei-templates 本地未持久化（nuclei-tmp-* ×7 更新中断残留）而 codeload 整包通道 200 可达；引擎模板消费面仅触达官方 14,224 模板中 2 个子目录；ffuf/subfinder/interactsh 存在治目↔磁盘版本漂移（3 处）；9 工具落后、osv-scanner v2.7.1 与 retire.js 数据面可立即抄；SecLists 字典经 gitee 镜像字节级验真。
> 分册 Top5：①官方模板整包落盘（P0）②SecLists 字典（P0）③retire.js 数据面（P1）④osv-scanner 接管版本判定（P1）⑤治目漂移修复+批量升级（P1）。

### 分册二：基础设施面（inv-infra · 2026-11-24）

> 全表见 docs/reports/ADOPTION_INV_INFRA.md。17 组件×4 分类形态。核心发现：z3-solver 5.4.1.0 装 venv 即启用 symbolic 预留交叉验证后端（零代码）；stix2 3.0.2 为 siem_export 补 --format stix 纯增量；Ray 2.60.1 有 cp314 win wheel；promptfoo npm 0.126.0（PyPI 同名 0.2.0 是假包）；jinja2 未入依赖段（同型缺口）；ECS schema 唯一通道=codeload zip。Top5：stix2 导出/z3 装即用/promptfoo npm 旁路/gatus YAML 导出器/jinja2 依赖声明补齐。

### 分册四：契约模糊对照（pro-contract-schemathesis · 2026-11-24）

> 全表见 docs/reports/PRO_CONTRACT_SCHEMATHESIS.md。核心结论：Schemathesis 4.34.2（3.14 直装成功，MIT）在 7 种子缺陷上 12 unique 全命中且 4.x stateful 已自动推断资源链（我方免 links 优势被对齐）；我方真实差异化=预算纪律（≤24 请求 vs 数千）+ 低噪声（clean 0 finding）+ stdlib 零依赖 + 10 键 finding 直连——**旁路互补非替换**。我方 6 盲区（B1 响应 schema 校验/B2 负向接受/B5 use-after-free/B6 状态码声明面等）已附补法建议。裁决：旁路工具形态接入（st run 子进程 + JSON→10 键映射），须先声明 tool_directory + subprocess 走 run_tool 治理网——接线排队。
