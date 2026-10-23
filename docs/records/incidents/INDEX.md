# 事故档案索引（incidents）

> **为什么有这个目录**：代码注释里长期积累"现象 → 证据 → 根因 → 反例 → 修法 → 为什么这样修"的事故级叙述，
> 信息密度高但已拖累维护（改一行前要先读几百行注释）。故**外置到这里**，代码里只保留一行链接
> ——并**保留半句"为什么"**，避免接手人必须点开文件。
>
> **纪律**：
> - 本目录只做**信息外置**，不改变任何逻辑；代码里的链接行**不是**可执行契约。
> - 每条事故的"原文摘录"是**迁移前的逐字副本**（含当时的行号上下文说明），**不可回改**。
> - 新增事故记录请沿用 `YYYY-MM-DD-<slug>.md` 命名，并在下表登记。

## 一、已归档事故

| 日期 | 标题 | 原始位置 | 一句话结论 | 文件 |
|---|---|---|---|---|
| 2026-10-11 | 回归非确定性：**间歇**复现，且 `PYTHONHASHSEED` **不是**主因 | `tests/conftest.py:97`、`src/vulnclaw/core/utils.py:1366-1367` | 同 commit `d8daac2` + 同命令 3 轮出 3 种结果（`[0F, 9F, 1F]` / `[0E, 4E, 4E]`）⇒ 非确定性**已证实**；但设 `PYTHONHASHSEED=0` 后全绿、反证组（不固定）也全绿 ⇒ **哈希随机化被排除**；12 条失败项文件级隔离 **3/3 全绿** ⇒ 非单文件稳定缺陷。具体泄漏源**未证实**（7 个无 reset 的进程级全局待查） | [2026-10-11-nondeterminism-bisect.md](2026-10-11-nondeterminism-bisect.md) |
| 2026-10-20 | StreamVerify 重验**无界** —— R12 空转 36 分钟 | `ai/v100/orchestrator.py:1282`、`ai/v100/phases/phases_verify.py:394` | Fix-3a 让「AI 未表态」的批次不写 `_stream_touched_keys`，而 LLM 不可用时 `_ai_degraded` 恒真 ⇒ touched 永不回写；**全仓无重验次数计数器** ⇒ 95 批 / 817 次重验只有 5 个唯一 finding。修法：保留 Fix-3a，只加 `STREAM_VERIFY_MAX_RECHECK` 硬上界 + 熔断 WARNING（不静默） | [2026-10-20-stream-verify-recheck-loop.md](2026-10-20-stream-verify-recheck-loop.md) |
| 2026-09-18 | 治理能力链 `resolve_capability` 全项目零调用 | `core/tool_governance.py:402`、`modules/recon.py:1023` | 治理目录里精心维护的 capabilities / candidates 候选链**没有任何调用方** ⇒ 能力降级靠硬编码 | [2026-09-18-capability-chain-dead-code.md](2026-09-18-capability-chain-dead-code.md) |
| 2026-09-18 | 外部规则集的 POSIX 字符类在 Python `re` 下静默失配 | `core/vulnspec/model.py:83` | gitleaks 等规则声明里的 POSIX 字符类（如 `[[:space:]]`）Python `re` 不支持 ⇒ **不报错、不匹配**，规则等于没生效 | [2026-09-18-vulnspec-posix-class.md](2026-09-18-vulnspec-posix-class.md) |
| 2026-09-19 | LLM 供应商内容审核把整批 AI 调用拦下 | `core/utils.py:3522` | 智谱返回 `400 code 1301 contentFilter`（成人站目标），**连续 3 组全部被拦** ⇒ AI 层对整批目标失效而非个别失败 | [2026-09-19-llm-provider-content-filter.md](2026-09-19-llm-provider-content-filter.md) |
| 2026-09-19 | N2：5xx 被当成瞬时故障重试 | `core/scanner.py:567`、`engines/web_injection_engines.py:622` | 目标真返回 5xx（漏洞触发）时被重试掩盖 ⇒ **SQLi 生产链路漏报** | [2026-09-19-n2-5xx-retry-sqli-miss.md](2026-09-19-n2-5xx-retry-sqli-miss.md) |
| 2026-09-19 | E5 白名单条目不归一化 | `core/http_client.py:49` | 白名单写法不统一 ⇒ fail-closed 把**全部**请求拦掉（"扫描什么都失败"） | [2026-09-19-scope-allowlist-normalization.md](2026-09-19-scope-allowlist-normalization.md) |
| 2026-09-20 | 裸会话不带代理 | `core/utils.py:990`、`modules/recon.py:1580`、`modules/collectors.py:262` | 流量绕过 Burp（且心跳把"工具在跑"报成"没有请求"） | [2026-09-20-bare-session-bypass-burp.md](2026-09-20-bare-session-bypass-burp.md) |
| 2026-09-20 | 外部爬虫的目标未过 scope | `modules/recon.py:1287` | 外部工具的目标未过 scope 闸门 ⇒ **越界扫描（合规红线）** | [2026-09-20-external-tool-scope-convergence.md](2026-09-20-external-tool-scope-convergence.md) |
| 2026-09-21 | 递归 glob 走进 `tools/` | `core/utils.py:1770` | 每次启动凭空 +100 秒（**自己引入的回归**） | [2026-09-21-tools-glob-startup-regression.md](2026-09-21-tools-glob-startup-regression.md) |
| 2026-09-22 | 归档文件跨轮无限膨胀 | `core/utils.py:1531` | 用户实测**清过 70GB**、"扫一次涨几十 GB" ⇒ 归档轮转没有容量上限 | [2026-09-22-archive-roll-capacity.md](2026-09-22-archive-roll-capacity.md) |
| 2026-09-22 | 参数池文件全局共享（不分目标） | `modules/recon.py:2598` | 上一目标的候选**回灌进本轮**（跨目标污染） | [2026-09-22-param-pool-cross-target-contamination.md](2026-09-22-param-pool-cross-target-contamination.md) |
| 2026-09-25 | 指纹型 WAF：薄请求头被判脚本 | `core/utils.py:73`、`core/auth/session_manager.py:239` | 恒 429 —— **降速治不了，换身份能逃逸** | [2026-09-25-browser-fingerprint-thin-headers.md](2026-09-25-browser-fingerprint-thin-headers.md) |
| 2026-09-30 | 目标失败熔断器：键只到 host（不含端口）+ 4xx 被计失败 | `core/utils.py:1130` | 后续同主机用例被 `[REQUEST-BREAKER]` 短路（实测 lab 收到 **0 请求**）⇒ "单跑过、批量挂" | [2026-09-30-target-fail-breaker-host-key.md](2026-09-30-target-fail-breaker-host-key.md) |
| 2026-10-07 | 批次 3（T3-1 ~ T3-4）核实结论 | `scan_runner.py:1237`、`http_client.py:119` | 四项均已实测核实，**未改任何代码** —— 等用户拍板 | [2026-10-07-batch3-verified-awaiting-decision.md](2026-10-07-batch3-verified-awaiting-decision.md) |
| 2026-10-07 | 多厂商 LLM 冗余是「假冗余」（**未修**） | `provider_balancer.py:211`、`core.py:764` | 备援厂商实际成功率极低（zhipu.success = 43）⇒ 名义多厂商、实际单点 | [2026-10-07-multi-vendor-redundancy-is-fake.md](2026-10-07-multi-vendor-redundancy-is-fake.md) |
| 2026-10-07 | `RECON_BUDGET_FLOOR_S` 与 `DEEP_RECON_TIMEOUT_S` 耦合 | （见正文） | 两个变量被 `max()` 绑在一起 ⇒ **轻档位也降不下来** | [2026-10-07-recon-floor-inner-timeout-coupling.md](2026-10-07-recon-floor-inner-timeout-coupling.md) |
| 2026-10-07 | 回归验收凭证（junitxml）被过程文件归档收走 | `scripts/agent_legs.py:54` | 要核实一份回归结果时搜 `_runtime_cache/*regression*.xml` ⇒ **一个都没有** ⇒ "零失败"声明事后不可复核 | [2026-10-07-regression-evidence-recycled.md](2026-10-07-regression-evidence-recycled.md) |
| 2026-10-07 | T4-2：`mark_http_archive_candidate` 生产零调用 | `core/utils.py:835`、`config/settings.py:112` | 决策项：接线，还是标"未接线" | [2026-10-07-t4-2-archive-candidate-unwired.md](2026-10-07-t4-2-archive-candidate-unwired.md) |
| 2026-10-07 | WorkBuddy 交回报告（执行 10-07 任务书） | （见正文） | 交回报告，含未完成项与阻塞说明 | [2026-10-07-workbuddy-handoff.md](2026-10-07-workbuddy-handoff.md) |
| 2026-10-08 | 测试套件非确定性（已直接证实） | （见正文） | 同一份代码、同一条命令、同一个测试集合 ⇒ **反复跑出不同结果**（88→1、72F→0F） | [2026-10-08-nondeterminism-confirmed.md](2026-10-08-nondeterminism-confirmed.md) |
| 2026-10-11 | **AD 无约束委派识别此前是假的** | `engines/ad_enum_engine.py:48-52`、`:290-292`、`:443-446` | `computers` 查询**不取** `userAccountControl` ⇒ 计算机账户的委派位永远取不回来（真实域里无约束委派主要配在**计算机**上）；委派判定只在 `users` 分支，`computers` 分支只报操作系统名；且不判账户是否禁用、不判 `NOT_DELEGATED` 加固覆盖、缺「协议转换需与委派同现」的区分 ⇒ 误报。未授权时 `logger.debug` + `return []` ⇒ 既不 warning 也不记账本，计划书要求的「未授权 = BLOCKED」未接线 | [AD_ATTACK_PATH_DELIVERY_20261011.md](../AD_ATTACK_PATH_DELIVERY_20261011.md) |
| 2026-09-11 | 声明 ≠ 接线 | `core/data/tool_directory.yaml:192`、`modules/recon.py:111` | 工具写进治理清单 ≠ 真会跑：`param_discovery: [arjun]` 长期空转，由 5 处串联缺陷造成。**可用性必须走 `tool_available`（禁止 `shutil.which`）、旗标须与 `-h` 实测一致、解析须对得上真实输出。** | [2026-09-11-declared-not-wired.md](./2026-09-11-declared-not-wired.md) |
| 2026-09-17 | 危险工具参数闸门盲区（sqlmap） | `core/danger_guard.py:41` | `--file-read` 读任意文件（含凭据/K8s SA token）危害与 `--file-write` 同级、`--sql-query` 是"改数据"而非只读、`--os-cmd` 与 `--os-shell` 同类，**此前全不在黑名单**。 | [2026-09-17-danger-param-gate-gap.md](./2026-09-17-danger-param-gate-gap.md) |
| 2026-09-19 | bundle 信号量被缓存成"全扫描闸门" | `ai/v100/phases/phases_executor.py:1324`、`config/settings.py:58` | `Semaphore(2)` 缓存到实例 ⇒ 语义从"每 bundle 限 2"变成"全扫描限 2"，526 个子协程卡在同一行、队列推进仅 ~3 任务/分钟。 | [2026-09-19-bundle-semaphore-global-limit.md](./2026-09-19-bundle-semaphore-global-limit.md) |
| 2026-09-19 | 全局扫描"整批结果被吞" | `ai/v100/orchestrator.py:1362` | `_add_finding(r, engine_name)` 两参调用撞上单参签名 ⇒ `TypeError` 被外层 `except` 吞成"全局扫描失败"，该引擎**本批全部结果**不入库。 | [2026-09-19-global-scan-batch-swallowed.md](./2026-09-19-global-scan-batch-swallowed.md) |
| 2026-09-19 | nuclei「恒超时 + 输出 0B」 | `modules/vuln_scanner/cve_nuclei.py:655` | 从不传 `-t` ⇒ nuclei 用 `~/nuclei-templates`，而 `HOME/USERPROFILE` 已被重定向到 `_runtime_cache/tools` ⇒ 目录不存在 → 退化为联网找模板并静默等到被杀。 | [2026-09-19-nuclei-missing-template-dir.md](./2026-09-19-nuclei-missing-template-dir.md) |
| 2026-09-20 | nuclei `-t <模板库根目录>` 不递归 | `modules/vuln_scanner/cve_nuclei.py:714` | 根目录下只有协议子目录（`top_level_yaml=0`）⇒ `no templates found` 整轮全灭；而平台自检**递归**统计报 OK(13786)，两套口径不一致长期掩盖 P1。 | [2026-09-20-nuclei-template-not-recursive.md](./2026-09-20-nuclei-template-not-recursive.md) |
| 2026-09-20 | Burp 提交越界（**合规红线**） | `modules/recon.py:1840`、`ai/v100/phases/phases_executor.py:371` | 只判端点是否合法、**不判 scope** ⇒ 页面/JS 里的外域绝对 URL（google.com、第三方 CDN）被提交给 Burp Scanner，Burp 去审计了 scope 外资产。 | [2026-09-20-burp-scope-redline.md](./2026-09-20-burp-scope-redline.md) |
| 2026-09-20 | `finding["url"]` 被载荷污染 | `core/utils.py:3407` | 引擎把**拼好载荷的 URL** 写进 `finding["url"]`，下游再拼一次 ⇒ `...?k=*?k=*` 畸形 URL；畸形请求的客户端解析失败文本又被误当"服务端错误回显"。 | [2026-09-20-finding-url-payload-contamination.md](./2026-09-20-finding-url-payload-contamination.md) |
| 2026-09-20 / 29 | Burp issue 收割漏收 | `ai/burp.py:686`、`ai/burp.py:1282` | `_read_new_lines` 的 offset 是**单消费者**语义 + `since` 时间窗留下"轮次间死区" ⇒ 584 条里 415 条永远没人收；另一路是把用户手动浏览外站产生的 issue 混进报告。 | [2026-09-20-burp-issue-ingestion-gap.md](./2026-09-20-burp-issue-ingestion-gap.md) |
| 2026-09-21 | Burp 端点池被整体覆盖 | `phases_recon.py:274,293`、`phases_taskgen.py:1405`、`playbook_engine.py:209` | 同源爬虫/裸会话补爬都做**整体赋值**回填 `crawled_endpoints` ⇒ 把 Burp 已入池端点全部丢掉；失败分支更是直接清空为 `[]`。 | [2026-09-21-burp-endpoint-pool-overwrite.md](./2026-09-21-burp-endpoint-pool-overwrite.md) |
| 2026-09-21 | attack 预算硬截断，150 个任务被原地丢弃 | `ai/v100/phases/phases_executor.py:652,666` | 预算只按**进入 attack 那一瞬**的 pending 估算（211 任务 → 500s），而任务在 attack 期间持续入队（159 → 211+）⇒ 到点硬截断 = 「一轮跑不完整」主因。 | [2026-09-21-attack-budget-truncation.md](./2026-09-21-attack-budget-truncation.md) |
| 2026-09-21 | OAuth 引擎一轮 12 条系统性误报 | `engines/auth_token_engines.py:791,958` | SPA 兜底页对**任意猜测路径**都返回 200 ⇒ "OAuth 授权端点"全线误判；下游"只检查 URL 里有没有 state"再产出 12 条 `Medium/high` 的假 finding。 | [2026-09-21-oauth-false-positives.md](./2026-09-21-oauth-false-positives.md) |
| 2026-09-21 | info_leak 一轮 9 条**全是误报**（SPA catch-all） | `engines/input_content_engines.py:788` | SPA 对任意未知路径返回**逐字节相同**的兜底页（与随机瞎编路径 sha256 一致）⇒ 目录列表/敏感数据/.git/.env/备份/日志/robots/API 文档判据全中。 | [2026-09-21-info-leak-spa-catch-all.md](./2026-09-21-info-leak-spa-catch-all.md) |
| 2026-09-22 | StreamVerify 增量批次**从未真正验证** | `ai/v100/orchestrator.py:1042` | flush 收集批次时就加入 `_stream_touched_keys`，而 `_verify_all_findings` 会**跳过 touched 条目** ⇒ 批次被跳过、finding 全部丢失。 | [2026-09-22-streamverify-touched-keys.md](./2026-09-22-streamverify-touched-keys.md) |
| 2026-09-29 | nuclei 卡死在 interactsh OOB 注册 | `modules/vuln_scanner/cve_nuclei.py:736` | nuclei 启动即向境外 interactsh 注册客户端，本环境不可达 ⇒ 卡在 `178.128.212.209:443` 握手：进程活着、CPU 几乎不动、**一个目标请求都不发**，平台侧就是"扫描卡死"。 | [2026-09-29-nuclei-interactsh-hang.md](./2026-09-29-nuclei-interactsh-hang.md) |

### 第 2 波（`inc-2`：`modules/**`、`core/**`、`deepsec/**`）

| 日期 | 标题 | 原始位置 | 一句话结论 | 文件 |
|---|---|---|---|---|
| 2026-09-08 | 反蜜罐基线用独立直连会话采样 ⇒ 全站误判蜜罐 | `core/target_anti_scan_baseline.py:88` | 采样不带 auth cookie/Burp 出口 ⇒ 给"另一个页面"定阈值（Audible uuid=2 vs 运行时 426 UUID）⇒ 阈值量体不符、全线误判。 | [2026-09-08-spa-baseline-session-mismatch.md](./2026-09-08-spa-baseline-session-mismatch.md) |
| 2026-09-12 | `proxy=None` 与"没传 proxy"被写成同一件事 | `core/utils.py:1883` | `proxy or settings.proxy or 池` 吞掉显式 `None` ⇒ "直连重试"实际还在用同一个坏代理重试，等于没兜底（真实目标静默零结果）。 | [2026-09-12-proxy-none-sentinel.md](./2026-09-12-proxy-none-sentinel.md) |
| 2026-09-12 | vulnspec 两处"我方载荷被当成对方证据" | `core/vulnspec/runner.py:565`、`core/vulnspec/builtin.py:309` | 判据只看"字样在不在响应里"，而回显型服务会**原样回显我方 payload** ⇒ 已转义载荷被判未转义、内省 payload 回显被判内省开放。判据须从"字样"升级为"结构"。 | [2026-09-12-vulnspec-external-fp.md](./2026-09-12-vulnspec-external-fp.md) |
| 2026-09-15 | `StreamReader.read(n)` 不保证读满 | `core/utils.py:2072` | 流式 `read(n)` 是"最多 n 字节" ⇒ 1MB 响应被静默截成首个 chunk（130915B）⇒ 基线全文本 vs 攻击响应截断的长度差被误判成"响应长度异常变化"。 | [2026-09-15-stream-reader-short-read.md](./2026-09-15-stream-reader-short-read.md) |
| 2026-09-17 | 工具旗标 / 解析与真实 CLI 语义不符 | `modules/recon.py:984,2048,2118,2144` | nmap `-oG` 不看 state、fff 当目录模糊工具、unfurl 用不存在的 `hosts` 模式、anew 用 `-q`（零输出）⇒ 四条线**看似在跑、实则恒空或恒错**，且因不报错长期不可见。 | [2026-09-17-tool-flag-semantics-mismatch.md](./2026-09-17-tool-flag-semantics-mismatch.md) |
| 2026-09-17 | tomnomnom 系 URL 分支被误删 | `core/utils.py:2698` | 以"只服务 assetfinder"为由删除是**错的**：`waybackurls` 同属 tomnomnom；分支按 `{repo}` 拼 URL，**与具体工具无关**（被 `test_waybackurls_tomnomnom_rule` 当场抓住）。 | [2026-09-17-tomnomnom-branch-deleted.md](./2026-09-17-tomnomnom-branch-deleted.md) |
| 2026-09-17 | `review_exporter` 全项目零调用 | `core/review_exporter.py:32` | 同步调用 async `get_review_clues_sorted()` ⇒ 拿到 **coroutine**（truthy）⇒ `if not clues` 永不成立、紧接着 `TypeError` —— 不是没人接，是接了就崩。 | [2026-09-17-review-exporter-never-ran.md](./2026-09-17-review-exporter-never-ran.md) |
| 2026-09-17 | `core.biz_oracle` 循环导入 | `core/biz_oracle/__init__.py:12` | eager import `diff_oracle` 形成环 ⇒ **任何** `import ...biz_oracle.identity_matrix` 都崩。改 PEP 562 懒导出，导出面一字不变。 | [2026-09-17-biz-oracle-circular-import.md](./2026-09-17-biz-oracle-circular-import.md) |
| 2026-09-17 | sqlmap：74 个 tamper 与 `check_waf` 全是从未调用的死代码 | `deepsec/sqlmap_wrapper.py:293,372,873` | "知道有 WAF"从未转化为检测能力 ⇒ 有 WAF 的站 SQLi 基本哑火；recon 指纹也从不传给 sqlmap ⇒ 对所有方言盲试。tamper 只选纯语法混淆类（不越利用红线）。 | [2026-09-17-sqlmap-context-never-passed.md](./2026-09-17-sqlmap-context-never-passed.md) |
| 2026-09-18 | PROJECT_ROOT 只上溯 3 级 | `core/logger.py:25` | 实为 `<项目>/src` ⇒ `LOG_DIR` 落到 `src/_runtime_cache/logs/`（**不在 .gitignore 内**），且与 `paths.PROJECT_CACHE_DIR` 不一致 ⇒ 日志/审计写进两个地方。 | [2026-09-18-project-root-wrong-level.md](./2026-09-18-project-root-wrong-level.md) |
| 2026-09-18 | trivy 写死 ver=0.59.1（该 tag 无二进制资产） | `core/utils.py:2384`、`core/data/tool_directory.yaml:44` | 该 tag **只发源码包** ⇒ 下载 URL 怎么拼都是 404（3 轮 × 3 镜像全失败）、`--probe` 报 MISSING。命名模板本身是对的，只需换真实发版号 0.74.0。 | [2026-09-18-trivy-version-no-binary.md](./2026-09-18-trivy-version-no-binary.md) |
| 2026-09-18 | 字典键名重复（F601）与 `__all__` 误列（F822） | `core/context.py:384`、`core/verification_gateway.py:681`、`modules/vuln_scanner/oob_interactsh.py:97` | 三处共同特征：**不报错、不崩溃，值悄悄没了** —— 重复键后者覆盖前者；`__all__` 误列它模块符号 ⇒ `import *` 抛 `AttributeError`。统一"改名保留"而非删除。 | [2026-09-18-duplicate-key-and-all-lint-fixes.md](./2026-09-18-duplicate-key-and-all-lint-fixes.md) |
| 2026-09-18 | `ruff --fix` 按 F401 删掉测试 monkeypatch 目标 | `modules/vuln_scanner/cross_verify.py:27` | `import shutil` 的用途是**作为测试的 monkeypatch 目标**（按字符串路径注入）⇒ 静态检查看不到这种间接使用；删掉后两个测试报 `AttributeError`。 | [2026-09-18-ruff-fix-removed-patch-target.md](./2026-09-18-ruff-fix-removed-patch-target.md) |
| 2026-09-18 / 20 | 危险动作在"零隔离"后端上裸跑 | `core/tool_registry.py:711,715` | 危险模式下 local = 零隔离裸跑；Docker 不可用时若还降级 local，等于"隔离失败 → 取消隔离"。故危险动作不再降级，登记 unavailable 并拒绝执行；只读保持 fail-open。 | [2026-09-18-danger-mode-docker-isolation.md](./2026-09-18-danger-mode-docker-isolation.md) |
| 2026-09-18 | 公网归档工具"没拿到"被误当"目标没有" | `modules/recon.py:1527,1547` | 不可达时是 **rc=0 + 空 stdout 静默返回空**，与"目标没有历史 URL"在返回形态上无法区分；gau 不带 `--providers` 还会卡在不可达的 wayback 源上。 | [2026-09-18-archive-tools-silent-empty.md](./2026-09-18-archive-tools-silent-empty.md) |
| 2026-09-19 | 自建 aiohttp 会话无统一关闭出口 | `core/utils.py:553` | 三条泄漏路径（共享会话在 DAG 路径从不关 / 换角色覆盖成孤儿 / `_anon_session` 无关闭点）⇒ `Unclosed client session` 每目标收尾必出。改"统一登记 + 统一关闭"。 | [2026-09-19-unclosed-client-session.md](./2026-09-19-unclosed-client-session.md) |
| 2026-09-19 | 工具孤儿进程（超时只取消等待 / 强杀绕过 finally） | `core/tool_registry.py:256,558` | `asyncio.wait_for` 取消等待**从不终止子进程**；扫描被强杀时 finally 根本不执行 ⇒ 需启动期兜底。匹配判据须按"已声明工具名"而非"路径在 thirdparty"。 | [2026-09-19-orphan-tool-processes.md](./2026-09-19-orphan-tool-processes.md) |
| 2026-09-19 | nuclei 超时路径把已写入命中一起丢掉 | `modules/vuln_scanner/cve_nuclei.py:569,788` | `-o` 是**增量写**，进程被杀前已命中的结果就在文件里；原 `except TimeoutError: return []` ⇒ 纯漏报且与模板选择无关。 | [2026-09-19-nuclei-timeout-drop-partial.md](./2026-09-19-nuclei-timeout-drop-partial.md) |
| 2026-09-19 | FFUF 是唯一不受 RPS / 并发约束的外部工具 | `modules/vuln_scanner/directory_ffuf.py:46` | 调用方硬编码 `-c 20` ⇒ 平台速率旋钮对它完全无效；对生产授权目标即"大流量/爆破"嫌疑动作。收敛点放在**执行入口**而不是调用点。 | [2026-09-19-ffuf-unthrottled.md](./2026-09-19-ffuf-unthrottled.md) |
| 2026-09-19 / 20 | 外部爬虫"不同出路"：直连、无 Cookie、超时还丢产出 | `modules/recon.py:1657,1698,1700,1749` | 平台走 Burp+Cookie 而外部子进程默认直连裸跑 ⇒ CF 站被拦；再叠加"超时即丢弃已爬端点"⇒ 爬虫成无用功（Burp 历史里同期几百条请求）。 | [2026-09-19-external-crawler-same-egress.md](./2026-09-19-external-crawler-same-egress.md) |
| 2026-09-20 | arjun 总超时太短 ⇒ 触发 ToolGov 熔断 | `modules/vuln_scanner/cve_nuclei.py:96` | 把"HTTP 单请求超时"当成"工具总超时" ⇒ `超时(60s)` ×10 → 熔断 600s、全程零产出。总超时须随单请求上限**乘法**放大。 | [2026-09-20-arjun-timeout-breaker.md](./2026-09-20-arjun-timeout-breaker.md) |
| 2026-09-20 | 连接池被污染 ⇒ `Bad status line` ⇒ 整批请求全灭 | `core/utils.py:1984` | 协议解析错被混进"业务异常"桶 ⇒ 复用同一条坏连接继续发 ⇒ 归档里连续 `status 0`、引擎全静默。须换**全新连接**重放一次（且仅一次，避免放大请求）。 | [2026-09-20-protocol-parse-error-retry.md](./2026-09-20-protocol-parse-error-retry.md) |
| 2026-09-20 | "长静默期"被当成卡死 | `core/logger.py:233`、`core/utils.py:1005` | `MemoryHandler(capacity=50)` + 收尾阶段本就不发请求 ⇒ 日志看着像 0 字节、心跳数字只增 ⇒ 合理地被判定为卡死。心跳/阶段边界 flush + 量化"距上次真实请求"。 | [2026-09-20-heartbeat-and-buffered-log-hang.md](./2026-09-20-heartbeat-and-buffered-log-hang.md) |
| 2026-09-20 / 21 | "待确认"与"疑似"被措辞顶成 verified | `core/models.py:153,162` | `verdict`/`ai_verdict` 是**结论载体**不是证据来源，让它参与推导等于自证：OOB 待确认（目标零回调）与 CRLF 疑似（diff 0.986）都被抬进"已验证"（人工复核全为误报）。**2026-10-04 已闭环**（曾二次回归：schema v1 口径漏了同两道约束，已补 + 补跨口径一致性守卫）。 | [2026-09-20-oob-pending-not-verified.md](./2026-09-20-oob-pending-not-verified.md) |
| 2026-09-20 | MSF 环境缺失被伪装成"模块执行未成功" | `deepsec/msf_rpc.py:177` | "不可用"与"执行失败"共用同一个返回形态 ⇒ 上层按失败处置（重试/换模块）。须显式 `unavailable: True` + `[UNAVAILABLE]` 原因。 | [2026-09-20-msf-unavailable-disguised.md](./2026-09-20-msf-unavailable-disguised.md) |
| 2026-09-21 | 纯 Cookie 凭证不注册角色 ⇒ 认证态检测线全瘫 | `core/auth/session_manager.py:982`、`core/biz_oracle/identity_matrix.py:166` | 只有 `tokens` 非空才注册角色 ⇒ 纯 Cookie 凭证写进了 cookie_manager 但 `get_roles()` 恒 `[]` ⇒ 依赖"两个角色"的差分线一条都没跑（实测 3 个凭证白装）。 | [2026-09-21-cookie-only-no-role-registered.md](./2026-09-21-cookie-only-no-role-registered.md) |
| 2026-09-21 | 跨站身份配对 | `core/biz_oracle/identity_matrix.py:170` | 多域名凭证产生别的站点角色，`roles[0]` 当 A、任取另一个当 B ⇒ 拿外站账号当本目标第二账号做差分（结论完全无效）。 | [2026-09-21-cross-site-identity-pairing.md](./2026-09-21-cross-site-identity-pairing.md) |
| 2026-09-21 | 固定探针值自带扫描器指纹（429 风暴根因） | `modules/recon.py:2419` | 探针写死成 `vulnclaw_p0`（产品名）⇒ WAF 一条规则即可整轮打成 429；实测 QPS 已在地板 0.5 仍 38s 内 25 请求全 429 ⇒ **与速率无关，降速治不了**。 | [2026-09-21-probe-token-scanner-fingerprint.md](./2026-09-21-probe-token-scanner-fingerprint.md) |
| 2026-09-21 | OOB 通道顺序：dnslog 不可达、webhook 可达 | `core/oob_channel.py:735` | 按"通用性"而非**实测可达性**排序 ⇒ 每次先撞一堵墙；各通道失败彼此独立（各有短路/缓存）⇒ 换顺序零成本。 | [2026-09-21-oob-provider-order.md](./2026-09-21-oob-provider-order.md) |
| 2026-09-22 | 认证素材被归档 / 素材薄弱却静默继续 | `core/utils.py:1697`、`core/auth/session_manager.py:1003` | `cookies/*.json` 被 zip ⇒ 归档包不是读取路径 ⇒ 下一轮退化为壳上扫描（1 键 boxsessid ⇒ 3496B 兜底壳，零检出 + 误报）；薄弱时须显式告警。 | [2026-09-22-auth-material-archived.md](./2026-09-22-auth-material-archived.md) |
| 2026-09-22 | nuclei 对同一份内容重复检测 11 遍 | `modules/vuln_scanner/cve_nuclei.py:264` | 去重键选在 **URL 层**而 nuclei 匹配的是**响应内容** ⇒ 11 目标 × 13786 模板 = 对同一份内容重复跑 11 遍。折叠依据用实测内容指纹，取不到指纹一律保留（fail-open）。 | [2026-09-22-nuclei-content-fold.md](./2026-09-22-nuclei-content-fold.md) |
| 2026-09-24 | Cookie reload 源收口 | `core/auth/session_manager.py:464` | 桥里已更新的凭证若不同步到目标专属 Cookie 文件（权威落点）⇒ "本轮已更新、下一轮又退回去"；merge（非覆盖）+ 原子写。 | [2026-09-24-cookie-reload-source.md](./2026-09-24-cookie-reload-source.md) |
| 2026-09-24 / 25 | 老手线两处"恒不产出" | `core/veteran_digest.py:24,287` | ① 参数探测对忽略未知参数的端点打满 120 词全同页（实测 99 次 200）；② 匿名侧复用共享会话带 Cookie ⇒ "内容一致=非洞"**永远成立** ⇒ 恒 0 候选。 | [2026-09-24-veteran-digest-waste.md](./2026-09-24-veteran-digest-waste.md) |
| 2026-09-27 | AI 验证截断硬编码 1500 字符 vs SPA 24 万字符 | `modules/vuln_scanner/verify_ai.py:254` | AI 只看到约千分之一片段 ⇒ "看不出来"多源于此而非模型能力；截断上限改为可配置（默认 4000）。 | [2026-09-27-ai-verify-truncation.md](./2026-09-27-ai-verify-truncation.md) |


### 第 2 波（B）（`inc-3`：`ai/**`、`engines/**`、`config/**`，共 37 条）

| 日期 | 标题 | 原始位置 | 一句话结论 | 文件 |
|---|---|---|---|---|
| 2026-09-17 | chain / report 两阶段「有阶段、无角色」 | `ai/dispatcher.py:119,155` | 两阶段此前只有「阶段/能力函数」、没有对应角色 ⇒ `STAGE_TO_ROLE` 映射落空、`AgentCoordinator` 派不出这两个专业节点。 | [2026-09-17-agent-roles-missing.md](./2026-09-17-agent-roles-missing.md) |
| 2026-09-27 | 多厂商模型配置形同虚设 | `ai/core.py:934` | 只取 `AI_MODEL_CONFIGS` 的**第一个** provider ⇒ aliyun / openrouter 的模型全被送到智谱接口，必然失败。 | [2026-09-27-model-provider-routing.md](./2026-09-27-model-provider-routing.md) |
| 2026-09-17 | Burp Intruder「桥未加载」误诊 | `ai/burp.py:356` | 真实原因常是**桥版本过低**（1.0.8 无 `/vulnclaw/intruder`），与"桥未加载"修复动作互斥，混为一报把用户引向错误方向。 | [2026-09-17-burp-intruder-version-misdiagnosis.md](./2026-09-17-burp-intruder-version-misdiagnosis.md) |
| 2026-09-20 | Burp 代理历史「单消费者 offset」 | `ai/burp.py:504` | 被动采集先读走 offset ⇒ 端点池恒 0 入池（与 `burp-issue-ingestion-gap` 同根因、不同通道）。 | [2026-09-20-burp-history-single-consumer-offset.md](./2026-09-20-burp-history-single-consumer-offset.md) |
| 2026-09-20 | 复现 URL 不含 payload（证据链断裂） | `ai/v100/orchestrator_findings.py:39` | `method` 常是引擎检测手法标记（`oob_ssrf`/`crlf`…），旧实现见非 GET 就原样返回 ⇒ 复现命令照抄跑不出东西。 | [2026-09-20-repro-url-missing-payload.md](./2026-09-20-repro-url-missing-payload.md) |
| 2026-09-18 | AI 验证「调用失败」被当成「判定为否」 | `ai/v100/phases/phases_verify.py:944,971` | `append(False)` 把失败记成反对票 ⇒ `required_votes=2` 时挂 1 路即把真洞压成 `confirmed=False`。 | [2026-09-18-verify-call-failure-counted-as-no.md](./2026-09-18-verify-call-failure-counted-as-no.md) |
| 2026-09-16 / 19 | HTTP 头名大小写敏感 | `ai/v100/orchestrator.py:352`、`engines/mobile_engines.py:186` | HTTP/2 头名一律小写 ⇒ `headers.get('Server')` 恒 None：CDN/WAF 打分分支静默失效、HSTS 误报「缺少」。 | [2026-09-16-header-name-case-sensitive.md](./2026-09-16-header-name-case-sensitive.md) |
| 2026-09-21 | 阶段预算「内层 > 外层」矛盾 | `ai/v100/orchestrator.py:1858` | 外层 900s < 内层 1200s ⇒ 深度侦察预算永远用不满，砍点恰在 Burp 历史入池（3048 条流量只入池 23 个端点）。 | [2026-09-21-inner-outer-timeout-contradiction.md](./2026-09-21-inner-outer-timeout-contradiction.md) |
| 2026-09-17 | AI `skip_engines` 从未真正生效 | `ai/v100/phases/phases_taskgen.py:556,1888` | 只降分、不删除 ⇒ `top-3 + 轮换`仍可能选中，AI 实际无权删引擎。 | [2026-09-17-ai-skip-engines-not-applied.md](./2026-09-17-ai-skip-engines-not-applied.md) |
| 2026-09-21 / 25 | 深度侦察 nuclei 吞吐不足 ⇒ 恒 0B | `ai/v100/phases/phases_recon.py:455`、`config/settings.py:706,711` | `RATE_LIMIT=2` × 27k 模板 ⇒ 600s 覆盖率约 4%；240s 连 13,742 模板的元数据加载都不够 ⇒ 纯白烧。 | [2026-09-21-nuclei-deep-recon-throughput.md](./2026-09-21-nuclei-deep-recon-throughput.md) |
| 2026-09-20 | 覆盖度记账缺口（27 个引擎误判 never_ran） | `ai/v100/phases/phases_executor.py:1963` | 目标级引擎走 `engine.scan` 本路径完全不记账 ⇒ coverage 32 row vs 实际 41 个，已产出的引擎也被判 never_ran。 | [2026-09-20-coverage-ledger-global-scan-gap.md](./2026-09-20-coverage-ledger-global-scan-gap.md) |
| 2026-09-16 | 参数级 finding 丢失 `engine` 归属 | `ai/v100/phases/phases_executor.py:2302` | 本路径不经过 `_add_finding` ⇒ 实测 8090 报告 45/105 无归属（含 XSS / SQLi）。 | [2026-09-16-param-finding-missing-engine.md](./2026-09-16-param-finding-missing-engine.md) |
| 2026-09-19 | 引擎自身 bug 被记到 LLM 供应商头上 | `ai/v100/phases/phases_executor.py:28` | 兜底 except 无条件记供应商失败 ⇒ 实测 12 次引擎崩溃全部冒充供应商 500，QPS 被连打折且默认日志级别下不可见。 | [2026-09-19-exception-attribution-provider.md](./2026-09-19-exception-attribution-provider.md) |
| 2026-09-08 | SPA 外壳关键词误判（假 404 / XSS 层 3） | `engines/auxiliary_engines.py:127,137`、`engines/web_xss_engines.py:470` | SPA 软 404 外壳 / 外壳 JS 必含 `login`/`home`/`alert`/`script` ⇒ 关键词判据全站误判（消极区/退避）。 | [2026-09-08-spa-shell-keyword-false-positives.md](./2026-09-08-spa-shell-keyword-false-positives.md) |
| 2026-09-21 | 正则捕获组 ⇒ `findall` 返回元组 | `engines/input_content_engines.py:1045,1061` | 元组喂给 `re.match` 的 TypeError 被路径级 `except: continue` 吞掉 ⇒ **整条路径**检测被跳过（漏报）。 | [2026-09-21-capture-group-findall-tuple.md](./2026-09-21-capture-group-findall-tuple.md) |
| 2026-09-17 | postMessage 零覆盖 + origin 正则漏判 | `engines/web_xss_engines.py:612,687` | 补齐前全项目 `postMessage` 搜索 0 命中；初版正则漏 `e.origin.indexOf(...)` 属性访问形态 ⇒ 把**安全实现**报成漏洞。 | [2026-09-17-postmessage-zero-coverage.md](./2026-09-17-postmessage-zero-coverage.md) |
| 2026-09-29 | OOB 假阴性：webhook 通道按 DNS 型模板拼 | `engines/net_ssrf_engines.py:495` | `webhook.site/<uuid>` 是 URL 形态却被拼成子域 ⇒ 投递不到该 token 收件箱，可达 SSRF 一律被判「待人工复核」。 | [2026-09-29-oob-webhook-url-false-negative.md](./2026-09-29-oob-webhook-url-false-negative.md) |
| 2026-09-16 | SSI 星期正则漏 `Wednesday` | `engines/web_advanced_engines.py:158` | `[a-z]{2,5}` 漏 6 字母的 `nesday`、也不接受 `Wed,` 缩写 ⇒ 真实 `DATE_LOCAL` 回显被判成无回显（漏报）。 | [2026-09-16-ssi-weekday-regex-gap.md](./2026-09-16-ssi-weekday-regex-gap.md) |
| 2026-09-20 / 21 | CRLF payload 双重编码 | `engines/input_header_engines.py:514,528` | 表里已编码 + `build_attack_url` 再编码 ⇒ 实际发出字面量 `%0d%0a`，**真实 CRLF 从未被测试过**、finding 全不可复现。 | [2026-09-20-crlf-double-encoding.md](./2026-09-20-crlf-double-encoding.md) |
| 2026-09-16 | HPP finding 漏 `severity` | `engines/input_header_engines.py:909` | 报告里为空且被验证分档判进最低档 ⇒ 静默跳过 HTTP 验证 / exploit。 | [2026-09-16-hpp-missing-severity.md](./2026-09-16-hpp-missing-severity.md) |
| 2026-09-20 | LDAP 短泛词误报源 | `engines/input_injection_engines.py:415` | `AD`/`busy` 等短词 + `in text_lower` 子串匹配 ⇒ 「**Bad** status line」里的 `ad` 被当 LDAP 特征，客户端解析失败被报成注入。 | [2026-09-20-ldap-short-indicator-false-positive.md](./2026-09-20-ldap-short-indicator-false-positive.md) |
| 2026-09-16 | TLS 引擎两个方法被错放到 DNS 引擎类 | `engines/net_tls_dns_engines.py:64,80` | `_version_rank` / `_finding` 只存在于 `DnsSecurityEngine` ⇒ TLS 侧 `AttributeError`，`tls_legacy_only` 从未工作、TLS finding 全部无法产出。 | [2026-09-16-tls-engine-methods-misplaced.md](./2026-09-16-tls-engine-methods-misplaced.md) |
| 2026-09-18 | oracle 抛异常被静默吞掉 | `engines/sequence_engines.py:161` | 该响应被跳过 ⇒ 成功数 <2 ⇒ **真竞态被报成「无竞态」**（真 bug 伪装成 FN）。 | [2026-09-18-oracle-exception-swallowed.md](./2026-09-18-oracle-exception-swallowed.md) |
| 2026-09-27 | `NUCLEI_RUN_TIMEOUT` 曾为 20000（≈5.5h） | `config/settings.py:151` | 与注释/测试声明的 240s 严重不符 ⇒ nuclei 单次即吃满深度侦察预算，实测「API 端点 0 / 目录 0 / 只剩首页素材」。 | [2026-09-27-nuclei-run-timeout-20000.md](./2026-09-27-nuclei-run-timeout-20000.md) |
| 2026-09-30 | Cookie 落盘：非 Windows 恒为明文 | `config/settings.py:78` | 非 Windows 无 DPAPI ⇒ 此前恒为明文；改用 Fernet 并与 DPAPI **复用同一信封** ⇒ 解码侧无需区分平台。 | [2026-09-30-cookie-store-encryption.md](./2026-09-30-cookie-store-encryption.md) |
| 2026-09-30 | settings 注释与 `Field` 默认值相反 / 引用过期 | `config/settings.py:299,367,674,760` | 3 处注释写「默认关=零行为变更」而默认值实为 `True`（**反向文档**）；1 处引用 `.env` 已过期的值。 | [2026-09-30-settings-comment-vs-default.md](./2026-09-30-settings-comment-vs-default.md) |
| 2026-09-16 / 17 | settings 幽灵字段（被读取但从未声明） | `config/settings.py:206,375,765` | `getattr(settings, name, 兜底)` 把「字段不存在」静默降级成兜底值 ⇒ 恒为兜底、用户无法通过环境变量调整。 | [2026-09-16-settings-ghost-fields.md](./2026-09-16-settings-ghost-fields.md) |
| 2026-09-27 | 硬编码上限：爬虫完整度 / AI 验证截断 | `config/settings.py:547,556` | `max_depth=2`/`max_urls=80` 卡死爬虫；AI 只看 1500 字符而 SPA 可达 24 万 ⇒ 大量端点从未被发现、"AI 看不出来"。 | [2026-09-27-hardcoded-caps-env-ized.md](./2026-09-27-hardcoded-caps-env-ized.md) |
| 2026-09-21 | 坏基线被永久复用 | `config/settings.py:715` | 早期限流/WAF 页缓存整个扫描周期 ⇒ 所有 diff 类引擎都在跟错基线比（真基线 3496B 且稳定，引擎却报 diff 0.9857）。 | [2026-09-21-baseline-ttl-stale.md](./2026-09-21-baseline-ttl-stale.md) |
| 2026-09-21 | 引擎单任务墙钟硬编码 240s | `config/settings.py:719,722` | 限流时 13 个任务各卡满 240s ⇒ 队列积压 109 个跑不完；改 90s 基础值 + 240s 上限并自适应。 | [2026-09-21-engine-task-timeout-hardcoded.md](./2026-09-21-engine-task-timeout-hardcoded.md) |
| 2026-09-20 | 深度侦察内部预算截断（原硬编码 600s） | `config/settings.py:702` | 超时**丢弃未完成步骤** ⇒ 实测一轮 API 端点 0、目录 0、只剩首页素材，整轮无有效结果。 | [2026-09-20-deep-recon-budget-truncation.md](./2026-09-20-deep-recon-budget-truncation.md) |
| 2026-09-30 | 超时是「返回 status=0」而非抛异常 ⇒ 时间盲注静默漏检 | `engines/web_injection_engines.py:442,572,637,1010,1195,1324`、`net_graphql_engines.py:304,466,637`、`base.py:1289`、`api_security_engines.py:197,231`、`input_content_engines.py:980` | `except asyncio.TimeoutError` 恒不可达 +「status 0 就跳过」⇒ 时间盲注的**最强信号（被 SLEEP 挂住）**被当"响应不稳定"丢弃 ⇒ 目标挂死时 SQLi/CMDI/GraphQL 时间盲注静默漏检。 | [2026-09-30-async-get-timeout-status-zero.md](./2026-09-30-async-get-timeout-status-zero.md) |
| 2026-09-30 | JWT 早退分支产出「有 finding 无证据」 | `engines/auth_token_engines.py:172,412` | 三条早退/异常 path 跳过了写在 try 末尾的证据汇总 ⇒ `evidence` 空串、`--strict-evidence` 恒判 FN。 | [2026-09-30-jwt-missing-evidence.md](./2026-09-30-jwt-missing-evidence.md) |
| 2026-09-30 | Session ID 时间戳判据永远不可达 | `engines/auth_token_engines.py:1300` | `^\d{10}$` 必然满足 `len < 16` ⇒ 排在长度早退之后恒不可达；而 10 位纯数字是可枚举时间戳，值一个 High。 | [2026-09-30-session-id-timestamp-dead-branch.md](./2026-09-30-session-id-timestamp-dead-branch.md) |
| 2026-09-30 | 备份文件泄露判据恒不可达（High 分支零产出） | `engines/input_content_engines.py:878` | 要求"备份后缀 AND 路径含 .php/.ini/.conf"，而备份归档（`/backup.zip` 等）都不含 ⇒ 候选恒空；现分两类判定，归档另需内容特征（防 SPA catch-all 误报）。 | [2026-09-30-backup-file-unreachable-condition.md](./2026-09-30-backup-file-unreachable-condition.md) |
| 2026-09-30 | Host 头注入两个分支恒不可达（真子集） | `engines/http_engines.py:636` | 「链接篡改」「内容篡改」都是 `_is_host_reflected`（`host in text`）的真子集 ⇒ 走到此处必然已 return；语义已被「反射」覆盖故删除。 | [2026-09-30-host-header-dead-branches.md](./2026-09-30-host-header-dead-branches.md) |
| 2026-09-30 | JS 沙箱 mkstemp 在 try 之外 ⇒ B 路静默降级 C 路 | `ai/js_retriever/triage.py:265` | 临时文件异常穿透「返回 dict + reason」契约冒到 triage() 兜底 ⇒ 与"沙箱压根没跑起来"无法区分（实证 `reason='exec_exception'`，裸压 20/20 全 exec_ok）。 | [2026-09-30-js-sandbox-mkstemp-outside-try.md](./2026-09-30-js-sandbox-mkstemp-outside-try.md) |

### 2026-10-05 审计工具自身的口径缺陷 + AI 成本口径（定向审计新发现，4 条）

> 本波**不属于** incidents 迁移波次：是 2026-10-05 一次定向审计（基线 `5ecef1d`）
> 新发现并**已修复**的缺陷。守卫：`tests/test_output_persist_guards.py`（9 条）、
> `tests/test_usage_ledger.py` + `tests/test_cost_router.py`（档位路由），
> 变异验证合计 **16/16 KILLED**。
> 其中第 4 条由**外部交叉验证**（Claude Code + `glm-5.3`）发现，其余为本地审计发现。

| 日期 | 标题 | 原始位置 | 一句话结论 | 文件 |
|---|---|---|---|---|
| 2026-10-05 | 报告归档后消费方"只读活目录" ⇒ 命中统计恒零 | `core/utils.py:1780,1526`、`scripts/engine_audit.py:109` | 归档轮转把冷 `report_*` **全量**收进 `reports/reports_archive.zip`，而 5 个消费方**无一**实现 zip 回退 ⇒ `engine_audit` 的"近扫描命中"列全 0、"保留"分类恒 0（实测 `live=0 / archived=13`）。**数据在，只是没人读。** | [2026-10-05-report-archive-consumers-blind.md](./2026-10-05-report-archive-consumers-blind.md) |
| 2026-10-05 | 引擎集合三套口径（96 / 87 / 86）污染去留决策 | `scripts/engine_audit.py:138`、`engines/__init__.py`、`scripts/engine_registry_check.py:64` | AST 无过滤 **96** ≠ `len(ENGINE_REGISTRY)` **87**（铁律 13 的权威口径）≠ AST+`is_engine_class` **86**；96 里含 `BaseEngine`/`CaseInsensitiveDict`/`Playbook` 等**非引擎**，且 6 个注册引擎被记成类名 ⇒ **即使修好归档也永远 join 不上命中数** | [2026-10-05-engine-set-three-calibers.md](./2026-10-05-engine-set-three-calibers.md) |
| 2026-10-05 | 失败根因审计读不到输入时静默报 0 且 exit 0 | `scripts/failure_rootcause_audit.py:33,38` | `except Exception: return []` 让"路径不存在 / JSON 损坏"与"报告里 0 条 finding"**不可区分** ⇒ 什么都没读到也输出 `FINDINGS=0` + exit 0；同场景 `detect_regression.py:106` 是响亮 `FileNotFoundError`（**一响一哑**） | [2026-10-05-rootcause-audit-silent-zero.md](./2026-10-05-rootcause-audit-silent-zero.md) |
| 2026-10-05 | **分档路由从未生效**（「验证/计划用大模型」是空声明） | `ai/v100/provider_balancer.py:40-85,199,210`、`config/settings.py:306-307` | provider 池**硬编码**"一 provider 一模型"，而档位码经别名解析出 `glm-4.7` ⇒ 贵档匹配**恒为空** ⇒ 回退全量池，而池里**没有** `glm-4.7` ⇒ 判断"真漏洞 vs 误报"一直用便宜模型跑（账本 `glm-4.7` 仅 **6/534** 次）。修法：池按 `AI_MODELS` 增量扩展成 `<provider>::<model>` 条目 + 空匹配改 `warning` | [2026-10-05-tier-routing-never-worked.md](./2026-10-05-tier-routing-never-worked.md) |
| 2026-10-07 | `ALLOWED_SCOPE` 被当成「授权」⇒ 对第三方生产站发注入 payload（**合规红线**） | `ai/v100/phases/phases_executor.py:253`、`core/http_client.py:95` | 靶标 `127.0.0.1` 时白名单里的 `signup.ticketmaster.com` 被当成"已授权" ⇒ 实测 **35 条带 SQL payload 的请求越界**。修法：**授权 = 上界 ∧ 显式目标**（白名单降级为上界、必要非充分）；越界任务剔除并计 `dropped` | [2026-10-07-allowed-scope-treated-as-authorization.md](./2026-10-07-allowed-scope-treated-as-authorization.md) |
| 2026-10-07 | 回归暴露的三个**守卫自身**缺陷 —— 铁律「必须 AST 判定」未贯彻 | `tests/test_core_imports.py:243`、`tests/test_tool_wiring_regressions.py:541` | 两条守卫用**文本正则**：一个把 **docstring 里的方法名**当配置项（假阳性），一个把 **注释里的关键字**当直连调用（假阳性，src 假 41 / 真 34）；修前者时暴露第三条 —— **语法错误的文件被 `except SyntaxError: continue` 静默跳过** ⇒ 该文件所有引用不检查（**守卫失明**）。守卫的两种失败方向相反、都要防：**假阳性**逼人改代码迁就守卫，**假阴性**让守卫永远绿却什么都没查 | [2026-10-07-guards-text-matching-two-failure-modes.md](./2026-10-07-guards-text-matching-two-failure-modes.md) |

## 二、口径与统计

- 盘点口径见 `_runtime_cache/incidents_inventory.md`（ripgrep 输出，非 PowerShell 中文正则）。
- **严格口径**（日期 + 修复类动词）：`src/vulnclaw/**` 下 **67 处**，跨 **36 个文件**。
- **第 1 波已迁移**：15 个事故，落 **13 个文件 / 21 个注释块**。
- **第 2 波（inc-2）已迁移**：`modules/**`、`core/**`、`deepsec/**` 三个目录**清零**（严格口径 ripgrep 命中 = 0），新建 **34 个** md、改 **26 个** py/yaml；另有 4 处复用第 1 波既有 md（`declared-not-wired` / `burp-endpoint-pool-overwrite` / `oauth-false-positives` / `attack-budget-truncation`）只加链接。明细见 `_runtime_cache/inc2_inventory.md`。
- **第 2 波不宜外置**：8 处（`core/scanner.py:574`、`core/coverage.py:101`、`core/risk_propagation.py:92`、`core/stats.py:8`、`core/js_hooks.py:5`、`core/scanner.py:326`、`core/utils.py:2571`、`core/dedupe.py:113` + `finding_lifecycle.py:20,52` + `cost_model.py:16`）—— 均为单行内联设计依据 / 模块 docstring 的能力动机 / 无日期锚点，理由同见 `_runtime_cache/inc2_inventory.md`。

## 三、待迁移（后续波次候选）

按"信息密度 × 影响面"排序的前 12 个：

| 日期 | 位置 | 摘要 |
|---|---|---|
| 2026-09-17 | `deepsec/sqlmap_wrapper.py:293,372,873` | 激活此前**从未被调用**的 `check_waf`；recon 指纹 → `--dbms`、WAF → tamper 选型（原先从不传） |
| 2026-09-16 | `engines/net_tls_dns_engines.py:64,80` | `_version_rank` 等方法被错放到 `DnsSecurityEngine`，TLS 引擎调用不到（同型缺陷两处） |
| 2026-09-21 | `core/auth/session_manager.py:982` | 一处让**整条认证态检测线瘫痪**的静默缺陷 |
| 2026-09-18 | `core/logger.py:25` | 只上溯 3 级 ⇒ `PROJECT_ROOT` 实际为 `<项目>/src` |
| 2026-09-27 | `config/settings.py:154` | `NUCLEI_RUN_TIMEOUT` 曾为 20000（≈5.5h），与注释/测试声明的 240s 严重不符 |
| 2026-09-19 | `modules/vuln_scanner/directory_ffuf.py:46` | FFUF 曾**唯一**不受平台 RPS/并发约束的外部工具 |
| 2026-09-17 | `core/utils.py:2698` | assetfinder 分支当天早些时候曾被误删（含误删理由与回滚依据） |
| 2026-09-22 | `core/utils.py:1697`、`core/auth/session_manager.py:1003` | `cookies/*.json` 是**认证素材**；素材薄弱时必须显式告警（此前静默继续） |
| 2026-09-30 | `config/settings.py:81` | Cookie 落盘加密：非 Windows 无 DPAPI ⇒ 此前恒明文，改 Fernet |
| 2026-09-20 | `ai/v100/phases/phases_executor.py:1974` | 覆盖度记账缺口：27 个全局引擎被误判 `never_ran` |
| 2026-09-19 | `runners/scan_runner.py:2709`、`runners/code_audit_runner.py:706` | 文件名只到秒级 ⇒ 同秒并发互相覆盖 |
| 2026-09-18 | `growth/rule_bazaar.py:53` | 指纹对**整个 rule dict**（含 `added_ts`）做 SHA256 ⇒ 指纹永不稳定 |
