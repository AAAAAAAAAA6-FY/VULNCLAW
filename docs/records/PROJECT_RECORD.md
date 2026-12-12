# VULNCLAW 项目统一记录

> 唯一项目状态记录入口。最后整理：2026-11-01。
> 其他 AI 先读本文，再读代码、测试和正式用户文档。

## 1. 当前事实

> 本表口径随代码变动刷新（2026-11-01 重取权威数）。2026-09-13 那版的数字
> （引擎 80/82、fixture 28 例、测试函数 1755、未提及引擎 39）已全部过期，
> 下表为重取后的真值。

| 项目 | 当前值 | 事实来源 |
|---|---:|---|
| 静态引擎定义 | 96 | `scripts/engine_registry_check.py` |
| 运行时发现 | 97 | `scanner.get_engine_inventory()` |
| 运行时启用 | 96 | `src/vulnclaw/core/scanner.py` |
| 抽象类 | 1 | 运行时健康检查（`_ProbeEngine`） |
| 普通加载失败 | 0 | 运行时健康检查 |
| 离线 fixture | 579 | `tests/fixtures/benchmark_baseline.json` |
| fixture TP/FN/FP/TN | 365/25/0/189 | `tests/fixtures/benchmark_baseline.json` |
| fixture 检出率/误报率 | 0.936/0.0 | `scripts/benchmark.py` |
| fixture evidence rate | 0.630 | `scripts/benchmark.py` |
| fixture reproduction rate | 0 | fixture 无 OOB/exploit 信号；统计已接五档规范字段（G4） |
| 测试函数 | 6211 | `scripts/test_coverage_audit.py` |
| 未被测试文件提及的引擎 | 0 | 最近一次覆盖审计快照（`docs/reports/TEST_GAP.md`） |

补充口径：
- 运行时「发现 97 / 启用 96」差 1 个是抽象基类 `_ProbeEngine`（`scanner.get_engine_inventory()` 的 `abstract` 列表），不是加载失败。
- fixture 检出率 0.936 = 365/(365+25)；误报率 0（FP=0）。按引擎看 FN 集中在 9 个引擎（`dns_rebinding`/`dns_security`/`http2_ws`/`idor_dual_session`/`metamorphic`/`sequence_chain`/`stored_tracker`/`symbolic_logic`/`tls_security` detect_rate=0.0），另有 `request_smuggling`/`xpath_injection` detect_rate=50.0。
- fixture 正反例 YAML 共 88 个，位于 `tests/fixtures/engines/`。
- CI 门禁口径：`.github/workflows/ci.yml` L82-90 D7.4（`benchmark.py --mode eval --min-recall 0.8 --min-precision 0.7`）、L92-97 G.1（`benchmark.py --min-detection-rate 0.8 --max-false-rate 0.2 --strict-evidence`）、L108- fixture health gate；nightly 工作流 L241/L269 同样跑 G.1。

fixture 覆盖：反序列化、SSRF、暴露面、GraphQL/API Security、JWT、XXE、IDOR 候选、XSS、LFI、文件上传、SSTI、NoSQL。

## 2. 已完成

### 检测与请求链路

- 本地目标绕过不兼容的 HTTP/2/impersonation 路径。
- 反序列化保持 fail-closed，区分被动 `scan()` 与主动错误签名 `check()`。
- 增加运行时引擎 inventory，并接入报告和健康检查。
- 修复 fixture runner 的 GET/POST mock 清理和测试顺序污染。

### Benchmark 与 CI

- `scripts/benchmark.py` 支持 fixture/eval 两种模式。
- 支持 recall、precision、detection rate、false rate 门禁。
- 支持 evidence、reproduction、request count、elapsed time 指标。
- `.github/workflows/ci.yml` 已接入 eval 与 fixture 两类门禁。
- 最近完整 pytest 已通过；benchmark 定向回归 22 passed。

### 2026-11-01：nuclei「退出码 0 ≠ 扫完无漏洞」五处独立 bug 收口

同一症状（单端点 nuclei 恒超时，报告里「超时」与「无漏洞」长得一样）下查出**五个互不相同**的
根因，逐个修完后单端点 398.7s → **18.6s**（在 120s cap 内），且「0 命中」不再可能与
「根本没跑完」混为一谈：

1. `.env` 里 `NUCLEI_RATE_LIMIT=5` 覆盖 settings 默认值（改 settings 不改 `.env` 等于没改）。
2. 限流是最强瓶颈：`-rl 5` ⇒ RPS 恒 6~7；`-rl 150 -c 100` ⇒ RPS 206。
3. 协议子目录 8 个全挂 ⇒ RPS 26；改为按目标 scheme 选 ⇒ 只挂 http。
4. `http/cves` 4320 条模板独占 91% 时间 ⇒ 默认移出同步路径，CVE 走 `-id` 定向复扫。
5. nuclei 默认 `-mhe 30`：攒够 30 个 host error 就跳过整台主机并 exit 0 ⇒ 静默丢 95% 覆盖；
   改传 `-nmhe`。

平台侧新增可观测性：`tool_usage.jsonl` 落 `coverage_percent/requests/request_total/request_errors/
matched/templates_loaded/coverage_verdict`（`complete`/`partial`/`unreachable`/`unknown`），
判「不可达」看 `errors >= requests`（死目标 percent 也是 100），判「没跑完」看 `percent < 90`，
两者都落降级事件而不是假 success。

事故档案（5 篇 + 1 篇归档）：
`docs/records/incidents/2026-10-31-nuclei-rate-limit-starves-scan.md`、
`2026-10-31-nuclei-protocol-dirs-collapse-rps.md`、
`2026-11-01-nuclei-max-host-error-aborts-scan.md`、
`2026-11-01-nuclei-cves-subdir-dominates-runtime.md`、
`2026-11-01-nuclei-coverage-collapse-looks-like-success.md`、
`2026-11-01-archive-null-report-member.md`。

### 2026-11-01：真实站点误报首测 —— HostHeaderEngine 把 CDN 错误页回显当成 Host 头反射

此前所有 FP 结论都来自离线 fixture，而 fixture 的 mock **忽略请求头、按 URL 子串返回固定 body**，
「真实站点零误报」从未实测。首次对真实不可控目标（`http://example.com`，IANA 保留示例域、静态页）
跑引擎线评测，得到 `命中 1 条` —— 即 1 条真实 FP。

归因（逐引擎复刻 `check()`/`scan()` 两条路径 + 给 `HostHeaderEngine.async_get` 打补丁记录 45 次探针）：
目标位于 Cloudflare 之后，非法 Host 一律返回 **409/403/530 边缘错误页**，而错误页正文**回显了注入的
Host 名**；`_is_host_reflected()` 只做纯子串匹配 ⇒ 判 High「Host 头反射」。同一批响应头
`private, max-age=0, no-store, no-cache, must-revalidate` 含 `max-age` ⇒ 旧判据
`'max-age' in cc` 又判一条 Medium「缓存投毒（潜在）」。

四处修法（`src/vulnclaw/engines/http_engines.py`）：

1. 新增 `_looks_like_upstream_error_page(status, text)`：状态码 ≥500、正文含
   `origin dns error`/`cf-ray`/`bad request syntax`/`invalid host header` 等边缘错误页特征、
   或 `≥400 且含 cloudflare` ⇒ 不作为应用层证据（文本层面「应用反射」与「CDN 回显」不可区分，
   只能叠加状态码档位）。
2. 新增 `_is_shared_cacheable(cache_control)`：`no-store`/`private`/`must-revalidate`/`no-cache`
   一票否决，`max-age`/`s-maxage` 必须 **>0**（`max-age=0` 语义是立即过期）。
3. 换 Host 头的全部探针（反射/缓存投毒/密码重置/vhost/单恶意 Host）补 `no_dedup=True` ——
   请求级去重键不含变异的头，探针会被回放成基线响应，制造"稳定复现"的假漏洞
   （实测 30 条 vhost finding 的 `content_length` 全是默认页的 577）。
4. `_probe_virtual_hosts` 先取不带注入 Host 的基线，正文与基线同文即跳过（兜底页 ≠ 发现的虚拟主机）。

同时修掉两处口径矛盾：`scripts/eval_prf.py::_strong_hit()` 的 type 保底档让 `severity: Info` 的
「虚拟主机发现」也算强命中（与同函数「Info 不算命中」自相矛盾）⇒ 改为显式 severity 优先；
`scripts/benchmark.py` 完全不认 `requires_danger_level`，把 `fixture_health_check` 记作
`GATED`「不判好坏」的 `llm_agent_injection::kb_unauth_write_accepted` 算成 FN（`write_level_not_allowed`
是**正确行为**）⇒ benchmark 复用同一入口 `core.tool_registry.is_danger_allowed`，新增 `SKIP` 口径。

复测：同命令 **`命中 0 条`**（1 → 0）；耗时 225.4s → 862.6s（去重关闭后真发请求）。
`benchmark.py --save`：`368 TP / 25 FN / 0 FP / 189 TN / 1 SKIP`、`FIXTURE_DETECTION_RATE=0.9364`；
`fixture_health_check.py`：`FIXTURE_CASES=583 BAD=0 GATED=1`（两脚本口径已一致）。
新增两条 FP 回归守卫（`tests/test_engine_adversarial.py`：上游错误页回显 Host / `no-store` 响应头）。

未验证项如实标注：本机连不上境外 interactsh ⇒ **OOB 类检出能力无法在真实目标上验证**；
仅测 1 个真实目标，「零误报」不构成对所有真实站点的泛化结论。
事故档案：`docs/records/incidents/2026-11-01-host-header-engine-cdn-error-page-false-positive.md`。

### 2026-11-01：三条口径收口 —— 缓存判据 4→1、qps 断言改口径、事故档案登记守卫

**1. 可缓存判据从 4 处合并成 1 个入口。** 同一份 `Cache-Control` 此前被四处各自判：
`HostHeaderEngine._test_cache_poisoning`、`CachePoisoningEngine._analyze_cache_headers`、
`CachePoisoningEngine._test_cache_key_pollution`（`src/vulnclaw/engines/http_engines.py`）、
`WebCacheDeceptionEngine._cache_evidence`（`src/vulnclaw/engines/http_advanced_engines.py:237`）。
其中 WebCacheDeception 的旧判据**漏了 `private`/`must-revalidate`** ⇒ 同一个响应头在两个引擎上
给出相反结论（一个报"可缓存"、一个报"不可缓存"）。现统一为模块级
`is_shared_cacheable(cache_control)`：`no-store`/`private`/`must-revalidate`/`no-cache` 一票否决，
`max-age`/`s-maxage` 必须 >0；四处全部改调用，真值表 14 例固化在
`tests/test_engine_adversarial.py::test_is_shared_cacheable_truth_table`。
另加 `test_shared_cacheable_single_entry_point` —— **用 AST** 扫 `src/vulnclaw/**/*.py` 抓
`"max-age" in x` 这类复辟判据。用正则版本连败两次（`re.PatternError: global flags not at the start`；
即便 `compile()+IGNORECASE` 仍把 `http_engines.py:36` 的 **docstring 旧写法**和 `:1714` 的合法合取
判成违规）⇒ 教训：**"禁止复辟"类守卫必须 AST 判定，正则会把文档里的旧写法当实现**。

**2. qps 逐区间断言是抖动型 flake。** 全量跑到
`tests/test_target_capacity_probe.py::TestSetQps::test_set_qps_only_affects_target_model_bucket` 红：
`AssertionError: qps=8 未按严格间隔节流: [0.0, 0.1234, 0.0938]`。根因不是限流失效，而是断言口径错：
`AdaptiveRateLimiter.acquire()` 是**锁内预约槽位 + 锁外睡眠**（`ai/v100/rate_limiter.py:56-130`），
返回值是"本次 sleep 量"，某次超调后下一槽位链会**追赶**而变短；累计 0.2172s / 2 区间 = 0.1086
已达标，只有单区间短 6ms。改为量**真实发送时刻**（`stamps.append(time.monotonic())` 后
`sent = stamp + slept`）再算间隔（阈值 `need * 0.9`）。
⚠️ 首版改成"在 acquire 被调用时刻打点"是错的（gap 只有 2–17ms，8/8 全红）——
sleep 在锁外，发送时刻 = 调用时刻 + 返回值。**deadline 追赶式限流器只能量发送时刻。**
负向对照（`_max_wait_time = 0.0` 即不节流）断言稳定变红 ⇒ 不是空过。

**3. 事故档案登记守卫补位。** `docs/records/incidents/INDEX.md` 正文要求"新增事故记录…并在下表登记"，
但 2026-10-31/2026-11-01 的 **7 篇档案全部未登记**（`Select-String` 零命中）⇒ 补齐表行后新增
`tests/test_memory_hygiene.py::test_incident_records_are_registered_in_index`（每个 `incidents/*.md`
必须出现在 INDEX；带 `len(files) >= 50` 反向对照防 glob 失效空过）与
`test_incident_index_has_no_dead_links`（改名后残留空指针）。负向对照：造一篇假档案 → 判红；删除 → 复绿。
现状 120 篇 / 0 未登记 / 0 死链。
⇒ 顺带记住一条规矩：**动 `tests/` 之后必须重生成 `docs/reports/`**
（本轮新增测试使 `TEST_GAP.md` 的 `TEST_FUNCS` 6216→6218，不重生成则生成报告守卫必红）。

### 引擎与覆盖统计

- 静态引擎解析支持多级继承、类型标注和模块常量。
- 运行时数量：此处原写 discovered=82、enabled=80、abstract=2、failed=0（2026-09-13 口径，已过期）；
  现以 §1 事实表为准 —— discovered=97、enabled=96、abstract=1（`_ProbeEngine`）、failed=0（2026-11-01 重取）。
- 已有离线正反例不代表真实互联网泛化能力。

## 3. 架构摘要

项目采用 `src/` 布局，核心链路为：

```text
scan.py
  -> vulnclaw CLI
  -> scanner / engine registry
  -> reconnaissance
  -> deterministic engines
  -> verification gateway / exploit verification
  -> orchestration / reporting / audit
```

主要边界：

- `src/vulnclaw/core/`：扫描器、工具注册、配置、治理、报告基础设施。
- `src/vulnclaw/engines/`：漏洞检测引擎。
- `src/vulnclaw/ai/`：编排、任务生成、验证和报告阶段。
- `src/vulnclaw/dag/`：任务图、重试和死信队列。
- `tests/`：单元、集成、靶场和 fixture 基准。
- `scripts/`：基准、靶场、审计和辅助命令。

## 4. 路线图状态

### 已完成或已有实现

- FFUF 增量缓存。
- BatchProcessor 验收测试。
- DAG retry/dead-letter 实现与验收测试。
- 引擎事实源、fixture benchmark、CI 门禁。
- payload pool 与 common_dirs 的部分扩充。

### 仍待完成

- httpbin 集成测试。
- Docker 构建与部署验收。
- 完整 CLI/生产部署文档。
- 真实多账号 IDOR/BOLA。
- SSRF/Fastjson/Log4Shell 的 HTTP/LDAP 外带验证（当前网络公共 oast 被墙，需自部署 `OOB_INTERACTSH_SERVER`；DNS 型外带已验证闭环，见 2026-09-13 记录）。
- Vulhub 真实靶场 E2E（2026-09-13 记录：本机无 WSL 发行版、Docker daemon 起不来，5 场景 revision 已锁定待 Docker 就绪重放）。
- evidence/reproduction 在真实扫描报告中的完整接线。
- 39 个未充分覆盖引擎的真实正反例。

## 4b. 2026-09-13 真实环境验证记录

### 并行组 A：真实 OOB/interactsh（本机实测）

- `tests/test_oob_channel.py` 30 passed。
- 公共 interactsh（oast.pro/live/site/online/fun/me）本机 TLS 握手被断（GFW RST，rc=1），注册失败；当前可用通道为 dnslog.cn（DNS）。
- SSRF（`http://<tok>.dnslog.cn/t`）、Fastjson（Inet4Address 反向解析）、Log4Shell（`jndi:dns://<tok>.dnslog.cn/a`）三类 DNS 型外带真实触发回调并闭环；HTTP/LDAP 未验证。
- 超时（6s→0 条）、interactsh 两败熔断 300s→降级 dnslog、目标级 6 连 miss 熔断，均实测。
- 证据链：`finding["oob_evidence"]`{ts,channel,token,detail,curl} 且 JSON/HTML/SARIF 接入；真实回调落盘 `_runtime_cache/metrics/oob_interactions.jsonl`。
- 配置建议：`OOB_INTERACTSH_SERVER=https://oob.example.com`（仅 origin、可信 TLS），写入 `.env` 后自动追加 `-server`。

### 并行组 B：Vulhub 真实靶场（本机阻塞记录）

- 本机无 WSL Linux 发行版（`wsl -l` 为空），Docker Desktop 能起 UI 但 backend/daemon npipe 始终不可用；`lab_preflight.py` exit 2 如实阻塞。未执行任何 E2E，无 fixture 冒充。
- Vulhub master 已锁定 `aeaf65793f147f29bd50841ef77f4e9cad07ecc7`（2026-09-13，源码在 `%TEMP%\vulhub`）。
- 场景清单（revision 固定后待重放）：weblogic/ssrf（image `vulhub/weblogic:10.3.6.0-2017` 端口 7001）、fastjson/1.2.47-rce（`vulhub/fastjson:1.2.45` 端口 8090 与在线 lab 冲突需改端口）、log4j CVE-2021-44228（`vulhub/solr:8.11.0` 端口 8983/5005）、struts2 s2-045（`vulhub/struts2:2.3.30` 端口 8080）、shiro CVE-2016-4437（`vulhub/shiro:1.2.4` 端口 8080）。启动/清理均为 `docker compose up -d` / `docker compose down`。
- CI 边界：全部 workflow 无 job 启动 Docker/Vulhub，fixture 门禁维持。
- 附带真实 E2E：127.0.0.1:8090 扫描（`_runtime_cache/reports/report_http___127_0_0_1_8090_20260913_111702.json`）96 findings（verified 96、cross_confirmed 6、0 FP）、total_engine_calls 686、elapsed 735s；88 项含 evidence+reproduction_steps+curl，但 `reproduced`(bool)=0；OOB `collaborator_domain=wf03km.dnslog.cn` 已配但本次 0 回调（miss_streak=6）。

### 并行组 C：真实报告体量评估（331 findings / 1.85MB，2026-09-13）

- 实测：HTML full 419KB / summary 381KB / compact 381KB；Markdown 三档均 12KB；生成耗时 <12ms。
- 硬编码问题（已修复，见下）：HTML 正文 `vulns[:50]` 将 max_findings 钳到 50；Markdown 主循环硬编码 30 条且忽略 detail/max_findings/max_evidence；summary 与 compact 处理无差别、产物完全一致。
- 字段保全：HTML 三档保留 severity/URL/parameter/evidence；MD 三档丢 parameter；summary/compact 白名单剔除 `payload`（curl 退化丢注入载荷）及 `ai_verdict/verdict/cwe/owasp/oob_evidence`（存在即丢）；MD 各档不渲染 reproduction。
- 默认参数：max-findings=50 对 331 条约留 15% 作展示上限合理但需与参数贯通；max-evidence-chars=5000 对真实数据（max 344、P99≈95）从不触发，建议降至 ~500 抑制极端长证据。
- 裁剪建议：max_findings 贯通 + 按严重性优先裁剪（排序已存在）+ max-evidence ~500 + JSON 分页可选；HTML 已用 `<details>` 折叠。

### 报告裁剪硬编码修复（2026-09-13，`core/report_generator.py`）

- HTML 正文 `vulns[:50]`→遍历 compact_report 已裁剪的展示集，full 全量渲染（`max_findings=200` 实测渲染 331 条）；底部"仅显示前 50"改为读 `reporting.hidden_count` 动态提示。
- HTML/Markdown evidence 截断改用参数 `max_evidence` 而非常量 5000。
- Markdown 主循环 `vulns[:30]`→按 `detail` 语义：full 全量、summary/compact 按 `max_findings`。
- compact_report：compact 白名单在 summary 基础上收窄（去掉 remediation/title 等扩展字段，仅留最小识别集），summary/compact 产物不再相同。
- 白名单字段保全（后续补齐）：summary/compact 白名单追加 `payload`/`oob_evidence`/`ai_verdict`/`verdict`/`cwe`/`owasp`——payload 供 curl/复现输出、oob_evidence 为带外回调实锤、判定字段为分类依据，避免裁剪后丢关键证据；compact 仅保留最小识别集 + payload/oob_evidence。三档均实测保留两项，summary/compact 仍有差异。
- 回归验证（331-finding 真实报告）：HTML full 331 条/summary 50/compact 50；MD full 331/summary 50/compact 50；summary vs compact 字段集已分歧；报告相关测试 71 项全绿。

## 工作流 1（真实 OOB/Vulhub）核查（2026-09-13）

- 已闭环（代码就位）：双 provider（interactsh 7 协议主 + dnslog DNS 备），3 层熔断（通道级 300s / interactsh 连败 2 次降级 / 目标级连续 6 次零回调跳过）；OOB 调用链：SSRF `net_engines.py:235/438`、Fastjson `framework_zero_day_engines.py:309`、Log4Shell `:222`，均走 `_run_oob_scan`→`OOBChannel`。
- 已闭环（锁定）:Vulhub revision `aeaf6579…ecc7` 与 `%TEMP%\vulhub` 快照目录名 + REVISION.txt 三处一致；weblogic-ssrf、fastjson/1.2.47、log4j solr:8.11.0、s2-045、shiro 5 个 compose 齐。
- 待资源缺口（未新建文件）：`oob_interactions.jsonl`(552 行) 全为确定性/测试数据，无真实回调证据；缺本地回环 OOB 监听器；`OOB_INTERACTSH_SERVER` 未配置（读 `os.environ`，默认空→公共 oast 被墙）；HTTP/LDAP 通道未实验证；vulhub.yaml 场景未行级 pin。
- 建议行动（依权限）：① 本地回环 listener 验证 HTTP/LDAP 通道（监听 53/1389 需管理员）→ ② 公网 VPS 自部署 interactsh 并填 `.env` → ③ WSL2+Docker 后重放 5 场景。

### 工作流 1 补缺完成（2026-09-15，仅改现有文件）

- 本地回环 OOB 闭环落地（HTTP+LDAP/TCP 双通道）：
  - `core/oob_channel.py`：新增 `LocalLDAPListener`（JNDI 盲打 TCP 回连监听，累积读取捕获第二包 search DN 中的 token）、`local_oob_ldap_base()`、`local_oob_token_seen()`、`wait_local_oob()`、`local_oob_channel()`；`enable_local_oob()` 幂等启动 HTTP+LDAP 双监听共享 hits 文件；`maybe_enable_local_oob_for_target()` 仅私网/本机目标启用。
  - 引擎接入：`engines/net_engines.py` `_test_ssrf_oob` 本地回环分支（`SSRF-OOB本地回环确认`）；`engines/framework_zero_day_engines.py` `_run_oob_scan` 本地回环分支（Log4Shell/Fastjson/Struts2 共用，JNDI ldap/rmi 载荷改写为本地监听地址，DNS 型载荷本地跳过，产出 `…(本地回环实锤)`）；`ai/v100/phases/phases_verify.py` `_poll_collaborator_callback` 增加本地 pending 闭环检查。
  - 实测通过（LOOPBACK_E2E PASS）：HTTP 回连命中、LDAP 回连（token 在第二包）命中、SSRF 引擎本地分支返回确认、框架引擎本地分支返回 `oob_evidence{ts,channel,token,detail}`（channel=ldap）；OOB/SSRF/framework 相关单测 66+89 项全绿。
  - 数据飞轮核查：`_runtime_cache/growth/feedback.jsonl` 989 条 finding 指纹已完整覆盖 `_runtime_cache/reports` 全部 131 份报告（唯一指纹 989 全覆盖，幂等跳过 14716 条）——此前已点火，无需新增导入。
- 仍缺（需外部资源）：公网 VPS 自部署 interactsh 并填 `.env`（`OOB_INTERACTSH_SERVER`）；WSL2+Docker 重放 vulhub 5 场景。

### 数据飞轮：读取端闭环接入扫描主链路（2026-09-15，方案3，仅改现有文件）

- 目标：方向2 读取端（误报抑制 + 历史 payload 供给）真正闭环进主链路，开关默认 `False` 零影响。
- 开关：`config/settings.py` `enable_growth_feedback`（`ENABLE_GROWTH_FEEDBACK`，默认 False）。
- 桥接层：`growth/bridges.py` 新增 `maybe_suppressed_signatures()`（查询通道）、`suppress_findings()`（过滤通道，dict/list 双形态）、`_active_signatures()`（mtime 缓存防高频重扫）；抑制 key 与 `feedback_ledger.suppressed_signatures()` 同口径（`<vuln_type>|<归一化参数>`）。
- 引擎双端接入：
  - `core/scanner.py` `run_engine`：返回 findings 前过滤强误报指纹。
  - `ai/v100/phases/phases_executor.py` `_execute_engine_check`：引擎命中排队进 verify 前过滤（含 task 侧 param 补位，命中即 pass；不计 hit）。
- 写盘兜底：`runners/scan_runner.py` 报告 `json_path` 落盘前再滤一遍（覆盖规则/直连/脚本等非引擎源），抑制数记入 `report["growth_stats_suppressed"]`。
- 供给端闭环：`phases_taskgen.py` 任务生成时注入历史 payload（前置已就位）；`phases_verify.py` 技术验证前 finding 无 payload 时用账本推荐 payload 补位验证（`growth_payload_source=ledger_recommend`）。
- 回归：`test_feedback_ledger.py` 13 项 + OOB/engine 相关单测 155 项全绿；bridges 冒烟验证通过（单条命中/混合列表/开关关闭原样放行）。

### 覆盖补齐：跳过引擎回滚 + 深度断言 + IDOR 多账号（2026-09-15，仅新建 fixture/e2e 脚本）

- 回滚 D 任务"跳过 4 个环境驱动型引擎"的决定并补齐 yaml（fixture 是数据集原料，`rebuild_dataset.py` 不驱动引擎，离线数据集口径下可完整表达正反例）：
  - `tests/fixtures/engines/symbolic_logic.yaml`（`SymbolicLogicEngine`，正例 `quantity_overflow_solvable` evidence `约束求解证明目标可满足`，2 反例 fail-closed）。
  - `tests/fixtures/engines/idor_dual_session.yaml`（`DualSessionOracleEngine`，正例 `cross_account_private_leak` evidence `双会话差分证实`，1 反例 403 fail-closed）。
  - `tests/fixtures/engines/tls_security.yaml`（`TlsSecurityEngine`，正例 `legacy_protocol_and_rc4` evidence `服务端仍可与以下已废弃协议完成握手`，TLSv1.3+AEAD / 纯 HTTP 2 反例）。
  - `tests/fixtures/engines/dns_security.yaml`（`DnsSecurityEngine`，正例 SPF missing / DMARC p=none / DNSSEC 未启用，1 反例完整安全配置）。
- E 深度断言：ssti/7 正例补 `evidence_contains`+`reproduction`，cmdi/ldap 修正 reproduction 缩进。
- IDOR/BOLA 多账号：新建 `scripts/idor_multirole_e2e.py` + `tests/test_idor_multirole_e2e.py`（6 用例）；修复 `orchestrator.py` `build_multi_role_sessions` 用 `extra_headers` 注入 Authorization（修 aiohttp 构造后写 headers 失效 bug）。
- 验证：`rebuild_dataset.py` 337 rows（TP=181 TN=156，较 326 上升）、`dataset_metrics.py` recall=1.0 precision=1.0 reproduction_rate=1.0、`test_coverage_audit.py` ENGINES=80 GAP=0 DEPTH=75、`test_engine_fixtures.py` 21 + `test_dataset_metrics.py` 17 全绿。

### 新引擎三连：CSS Exfiltration / OAuth redirect_uri 绕过 / DNS Rebinding（2026-09-15，并行交付）

- P1 `CssExfiltrationEngine`（`name="css_exfiltration"`，web_advanced_engines.py 追加）：参数级 check() 注入唯一 12 位 token 进 style 属性/`url(`/`<style>` 块，必须 token 反射且落在 CSS 值上下文才报，普通文本回显不报（fail-closed）；scan() 目标级被动返回空。fixture `css_exfiltration.yaml` 正反例 + `tests/test_css_exfiltration.py`（aiohttp TestServer 靶场 2 用例）。
- P2 OAuthEngine 扩展（auth_engines.py）：`REDIRECT_URI_PAYLOADS` 追加 13 条绕过变体（@混淆/编码双重编码/白名单后缀附加/换行截断/路径穿越/非 http scheme）；新增 `_classify_redirect_uri()` 打类型标签；重写 `test_redirect_uri_hijack` 为结构化判定（以 authorize 端点 netloc 为基准 host，授权码被发往非授权域才报，Location 反射仅兜底 Low），全量 payload 遍历替代 [:5]。oauth.yaml 追加正反例 + `tests/test_oauth_redirect_bypass.py` 3 用例。
- P3 `DnsRebindingEngine`（`name="dns_rebinding"`，net_engines.py 追加）：TOCTOU 两轮解析（间隔 min(ttl,2)s，`asyncio.to_thread` 包解析）IP 集合不一致→High；单查询混合网段→Medium；仅低 TTL 无其它信号不报（fail-closed）；私网目标/解析失败/无 dnspython 均跳过返回 []。fixture `dns_rebinding.yaml` + `tests/test_dns_rebinding.py` 8 用例（TOCTOU 翻转/混合网段/稳定不报/异常不报）。
- 验证：三组新测试 13 全绿；回归 `test_engines_core`+`test_engine_fixtures`+`test_dataset_metrics` 136 passed；`rebuild_dataset.py` 353 rows（TP=191 TN=162）；`dataset_metrics.py` recall=1.0 precision=1.0 reproduction_rate=1.0；`test_coverage_audit.py` ENGINES=83（+3 新引擎）GAP=0 DEPTH=78。

### fixture 补实与 gadget 指纹库（2026-09-15，四任务并行）

- 任务2 `weak_credential` fixture 3→6：补 `weak_credential_iis_admin_staff`（Basic admin/P@ssw0rd 正例）、`weak_credential_default_device`（设备默认口令表单 302 正例）、`weak_credential_lockout_protected`（429 防爆破反例）。
- 任务3 `csrf` fixture 2→5：补 `form_without_token_get_state_change`（GET 状态变更无 token 正例）、`form_with_hidden_anti_csrf`（authenticity_token 反例）、`page_no_forms`（静态页反例）。注意：引擎 `TOKEN_NAME_RE.match()` 锚定起始，`_token`/`X-CSRF-Token` 不被识别，fixture 用引擎真实识别的 `authenticity_token`。
- 任务4 `business_logic` fixture 3→6：补 `business_price_bypass_coupon`（价格绕过/优惠券 abuse 正例，evidence 贴合 `_check_coupon_abuse`：折扣被接受含折扣信息）、`business_skip_payment_step`（状态参数改 paid 正例，贴合 `_check_status_manipulation`）、`business_valid_discount`（正常折扣反例）。
- 任务5 deserialization gadget 指纹（deserialization.py + payload_pool.yaml）：新增 `JAVA_GADGET_FINGERPRINTS` 16 条（URLDNS、CC1-7、CommonsBeanutils1、Jdk7u21、JRMPClient/JRMPListener、JdbcRowSet、Groovy1、Spring），接入 `_passive_check`（desc=`ysoserial {gadget} 链特征`）与 `_detect_stack` java 判定；payload_pool `deserialization.java` 追加 URLDNS 真实 base64、CC1/JRMPClient/JdbcRowSet `__gadget:` 标记 4 条。亲测 InvokerTransformer 串命中。
- 验证：`rebuild_dataset.py` 381 rows（TP=213 TN=168）、`dataset_metrics.py` recall=1.0 precision=1.0 reproduction_rate=1.0 门禁 PASS、回归 136 passed 无破坏。

### 注册补位与深度覆盖归零（2026-09-15，三线并行）

- 任务1 任务池注册：`phases_taskgen.py` global_engines 显式加入 `css_exfiltration`、`dns_rebinding`（此前仅有 __init__.py 导出 + P0-3 兜底，显式化消除 warning）；`__init__.py` 两新引擎此前已含。
- 任务3 prototype_pollution fixture 2→5：补 `prototype_lodash_gadget_upgrade`（正例，`X-Powered-By: Lodash` 指纹 → 已验证(gadget链路)）、`prototype_json_body_marker`（正例，JSON 体 json_payloads 分支落地验证）、`prototype_gadget_not_upgraded`（反例，无 marker 不报）。确认：`_detect_gadget_fingerprint` 只扫 resp[2] headers（Server/X-Powered-By），不扫 body。
- 任务5 深度覆盖 6 缺口补 fixture（DEPTH 78→84）：confluence_exposure/nacos_exposure/solr_exposure（scan 型，evidence `产品 JSON 特征命中`）、log4shell（check 型，`${sys:java.version}` 字面量消失＋解析值，evidence `JNDI`）、metamorphic（tamper 差分，evidence `响应 HTTP `）、sequence_chain（乱序直达末步，evidence `业务成功信号`）。各 yaml 1 正例 + 2 反例。
- 验证：`rebuild_dataset.py` 402 rows（TP=221 TN=181）、`test_coverage_audit.py` ENGINES=83 GAP=0 DEPTH=84、门禁 recall=1.0 precision=1.0 reproduction_rate=1.0 PASS、回归 136 passed。

## 工作流 6（部署/压测）补缺（2026-09-13）

- 已就绪：docker-compose 3 服务（redis:7-alpine 带 healthcheck / master / worker replicas:2，数据走 `_runtime_cache` 文件）；`/health` 与 `/metrics`（Prometheus text 4 组 gauge）实测可用；本机负载 100 并发：QPS≈291.5、p50 3.0ms / p95 4.5ms / p99 6.3ms。
- 本轮修复（仅改现有文件）：
  - `dashboard/server.py` 新增 `/ready`（readiness）：Redis 未就绪返回 503 + reason；`/health` 保留为 liveness（进程活即 200）。实测：无 Redis 时 `/health`=200、`/ready`=503。
  - `docker-compose.yaml` 给 master/worker 补 healthcheck（redis-py ping 探活，interval 15s / start_period 30s）；redis 原 healthcheck 不变。
- 仍缺（需新建，未授权）：`scripts/*_load_test.py` 压测脚本 + 入口 bat；`deploy/` 目录（容器编排/Prometheus 采集告警）。
- 验证：compose YAML 语法通过、`test_deployment_static.py` + `test_sprint4.py` 31 项全绿。

## 工作流 8（安全/供应链）核查与补缺（2026-09-13）

- 磁盘实测修正：先前"缺凭据脱敏/压缩炸弹/出站白名单/SSRF/插件签名"录音全部误报——均已实现：
  - 平台级 SSRF/DNS-rebinding：`core/http_client.py` `check_ssrf()`（SSRF_GUARD=1 启用、首次解析 IP 重解析一致性、`ssrf_allow_private` 白名单网段）。
  - 压缩炸弹防护：`http_client.py` 解压后最终字节数上限校验（gzip/deflate/br）。
  - 出站白名单：`settings.egress_allowlist` 解析 + 校验。
  - 插件签名：`core/plugin_market.py` 提供 SHA256 校验（`plugin_signatures.json`）；**仅 1/5 路径 fail-closed**（清单存在 + 含该插件 + 签名非空时的哈希不匹配），其余 4 条路径（清单缺失 / JSON 解析失败 / 插件不在清单 / 签名为空）为 warning 放行——见 `core/plugin_market.py:_check_local_plugin_signature` 与 `docs/SUPPLY_CHAIN.md` 的"插件哈希可缺省"登记。**2026-10-15 更正**：本条原写"SHA256 fail-closed"属过度声明；另下载路径在上游 release 无 digest 时亦为**显式 opt-out**（放行但记 warning，并经 `install_plugin` 返回值的 `verified=False` 向上暴露）。
  - 日志凭据脱敏：`core/logger.py` redact_secrets（fail-open）+ `core/utils.py`。
  - 结构化日志：`logger.py` JSON formatter（STRUCTURED_LOG=1，{ts,level,name,trace_id,message}）+ thread-local trace 上下文。
  - P50/P95/P99 扫描器指标：`core_modules/metrics.py` Summary quantiles=(0.5,0.9,0.95,0.99,0.999) 带降级 + Histogram(engine 耗时) + 成功率/OOB/队列/worker/死信计数。
- 真缺口（本轮修）：扫描器指标（9090 端口，`--metrics-port`/`enable_metrics`）与 dashboard `/metrics`（仅 4 组集群 gauge）两套孤立 → `/metrics` 末端融合转储扫描器 registry（`generate_latest`，异常静默降级，空 registry 跳过）。实测：`/metrics` 同时输出集群 gauge + `scanner_*`（含 latency summary/engine histogram），无 Redis 时 200 正常。
- 仍缺（需新建/外部）：`deploy/` + Prometheus 采集告警配置；扫描器与 dashboard 异地部署时的指标汇聚（需 pushgateway 或共享 registry）。
- 验证：dashboard /metrics 实测含 `scanner_response_latency_seconds` summary；`test_platform_security.py`+`test_deployment_static.py`+`test_sprint4.py` 98 项全绿。

### 工作流7 生态/API 接线（2026-09-13，并行交付）

- `cli.py` 新增 `interop` 子命令（formats / import / export）：`interop import <fmt> <file|-> [--export <fmt>]` 与 `interop export <fmt> <file|->`，stdout 只输出数据供管道、人读摘要走 stderr，文件缺失/未知格式退出码 2；已加入 214 行子命令白名单（否则被兼容模式转发）。
- `dashboard/server.py` 新增 `POST /api/webhook/ingest` 入站 webhook：`_auth_ok` 鉴权、payload 超 5MiB → 413、未知格式 → 400；经 `interop.import_any` 解析 + `to_native_findings` 追加落盘 `_runtime_cache/webhook/feed.jsonl`（写失败静默降级）；返回 `{accepted, skipped, finding_count, ref}`（ref=秒级时间戳+内容哈希）。
- 新建 `src/vulnclaw/client.py` SDK：`DashboardClient`（httpx.AsyncClient 薄封装，token 自动带 `X-Dashboard-Token`；`build_request` 可离线断言）+ `build_payload` 包装 `export_any`。
- OpenAPI：FastAPI `openapi_tags`/`description` 已补齐（webhook body 结构入 description），`/openapi.json` 自动可用。
- 测试：`test_interop.py` + 新建 `test_interop_api.py` → 62 passed（离线、零网络）。

### 工作流8 复核补充（2026-09-13，承接"工作流 8（安全/供应链）核查与补缺"节，本会话并行复核）

- 代码与上节实现一致、无重复定义（http_client 单一 `check_ssrf`/`check_egress`/`_read_response_body`；metrics.py 的第二个 Summary 为旧版无 quantiles 的 try/except 降级分支，非重复注册）。
- 复核测试：`test_platform_security.py` + `test_tool_output_guard.py` 95 passed, 2 skipped（既有网络插件测试）；layout/plugin/scope/supply 回归 EXIT=0。
- 清理残留：`config/settings.py.bak`、根目录 `_tmp_engine_list.py`/`_tmp_out.txt`/`_tmp_pin_check.py`、`scripts/__pycache__`；`test_layout_guard.py` 白名单登记 `SBOM.json`（sbom.py 默认产物）。
- 默认关闭项：`EGRESS_ALLOWLIST`/`SSRF_GUARD`/`SSRF_ALLOW_PRIVATE`（即出站白名单与平台级 SSRF/DNS-rebinding 均为 opt-in，不改变现有扫描行为）。

### 工作流11 跨版本回归实验室（2026-09-13，`tests/test_version_regression_matrix.py`）

- 目标：对"版本判定类"引擎建立 易受/修复/边界 三档断言矩阵（TP/FN 门禁 + FP 门禁 + 区间端点 off-by-one 防护），版本区间逻辑回归时即时拦截。
- 载体：复刻 `test_engines_core.py` 的 lab 模式——内存 aiohttp app（单服务按路径返回不同版本指纹）+ TestServer + 真实引擎调用，零 Docker/网络依赖，任意环境确定性回归。
- 实测矩阵：Apache CVE-2021-41773（易受 2.4.49 / 边界 2.4.50 / 修复 2.4.52）、Nginx CVE-2021-23017（1.18.0 / 1.21.0）、PHP CVE-2019-11043（7.1.28 / 7.4.30）、Jetty CVE-2021-28164（9.4.36 / 9.4.45）、jQuery CVE-2020-11022/23（易受 3.5.0 / 边界 3.4.1 / 修复 3.6.0）、无版本指纹（Server: cloudflare）不得误报。
- 扩展框架（A6 阶段补足）：ASP.NET CVE（4.8 ∈ 区间检出 / 4.8.1 不检出）、OpenSSL CVE（1.0.1 检出 / 3.0.0 不检出）、Django 框架指纹（Info 级识别）、Express 指纹。
- 命中的真实引擎：`engines/logic_leak_engines_2.py` `JsLibraryCveEngine`（jQuery 区间 `(1,0,0)-(3,5,0)`）与 `BackendComponentFingerprintEngine`（`BACKEND_RULES` 含 Apache 2.4.49/50）。
- 验证：`test_version_regression_matrix.py` 18 项全绿（A0~D 六组：后端组件易受/修复/边界 + 前端 jQuery 三档 + 安全端点 FP 门禁）；叠加 `test_engines_core.py` 共 44 项全绿无回归（仅 aiohttp 弃用告警）。

### 评审整改波次0：T01/T02/T04/T07（2026-09-15，分支 opt/deepseek-review-v2）

- T01 git 纪律：全部非 thirdparty 变更按主题分 9 个语义化提交（docs/src/tests/scripts/ai/T15 第1批/编排器清理/T15 测试/T06 vulhub_lab/T14 master 修复），提交信息 UTF-8（历史有 GBK 乱码，用临时文件 `-F` 规避，用完即删）；thirdparty 遗留（gitlink 无 submodule 映射 + 数据字典）用户指定单独处理不动。最终非 thirdparty 状态清零。
- T02 lint 门禁：`pyproject.toml` 新增 `[tool.ruff.lint] select = ["E4","E7","E9","F"]` + tests/scan.py per-file-ignores；存量 957 处 BLE001（盲 except）登记为技术债务（T15 迁移），不在本地全量开启；CI（`.github/workflows/ci.yml`）新增 "New blind-except gate" 步骤——对 PR 变更的 .py 文件 `ruff check --no-config --select BLE001` 强制零新增裸 except，绕开配置白名单。
- T04 依赖可复现：dev 依赖补版本下限（ruff>=0.16.0 / mypy>=1.10.0 / pre-commit>=3.7.0 / pytest>=8.2.0 / pytest-cov>=5.0.0 / pytest-asyncio>=0.23.0）；lock 文件生成到 `_runtime_cache/requirements-lock.txt`（68 行，运行时产物不入库，遵守不新建仓库文件规则）。
- T07 引擎能力边界：10 个高危引擎 docstring 追加三段式声明（can_detect / cannot_detect / 前置条件，2026-09-15 评审补录）：SSRFEngine、Log4ShellEngine、FastjsonDeserializationEngine、CMDIEngine、SSTIEngine、IDOREngine、OAuthEngine、WeakCredentialEngine、DeserializationEngine、BusinessLogicEngine。
- 连带收尾：补提交 T15 审计函数测试（audit_suppressed 落盘/读取 5 用例）、T06 `scripts/vulhub_lab.py`（WSL2+Vulhub 靶场驱动，--check/--list/--up/--down/--endpoints/--status，T08 矩阵用）、T14 master 状态回源 Redis 合并修复（重启后残缺状态不覆写）+ 专项测试 test_sp20_master.py + 主链路冒烟门禁（orchestrator 可导入/无 Markdown 表格残留，补 E2E 门禁不覆盖 orchestrator 的盲区）。
- 验证：`test_engines_core`+`test_engine_inventory`+`test_core_imports`+`test_sp20_master`+`test_p3_batch2` 193 passed；ruff 配置可解析；git log 9 提交落盘。

## 5. 评分与技术判断

当前综合评分约 78/100：

- 架构与编排：8.4/10
- 检测可信度：约 7.4/10
- 引擎覆盖：约 7.6/10
- 工程交付：约 7.8/10
- 生产成熟度：约 6.6/10

优势：验证网关、危险操作控制、OOB 设计、业务状态链、插件化、审计与 CI 质量门禁。

短板：真实样本规模、真实复现数据、生态、外部靶场验证、部分引擎覆盖和生产部署成熟度。

## 6. AI 交接规则

1. 先读本文，再读 `README.md` 和相关代码/测试。
2. 数字以可重复命令和运行时代码为准，不以旧文档宣传数字为准。
3. fixture 的 100% 不得解释为生产覆盖率。
4. 不为提高指标而保留已知不稳定或误报的 fixture。
5. 修改代码后同步修改测试；事实变化时更新本文。
6. `.trae/` 与 `.codebuddy/` 是工具私有目录，不要物理合并；它们都指向本文。

## 7. 正式文档

- [README](../README.md)：项目介绍和使用说明。
- [quickstart](quickstart.md)：快速开始。
- [CHANGELOG](../CHANGELOG.md)：版本变更。
- [CONTRIBUTING](../CONTRIBUTING.md)：贡献规范。
- [SECURITY](../SECURITY.md)：安全政策。

旧的重复状态/快照记录已合并到本文；详细实现以当前代码和测试为准，历史差异以 Git 历史为准。

> **2026-09-30 引擎家族拆分（拆分后追加说明；上文历史叙述与旧行号按当时快照保留、不回改）**
> `engines/web_engines.py`／`input_engines.py`／`net_engines.py`／`auth_engines.py` 这四个模块自
> 2026-09-30 起**只是 re-export 兼容壳**（`__all__` 与拆分前完全一致，既有 import 路径继续可用），
> 实现已按漏洞家族纯搬运式拆到 16 个家族模块（`web_injection_engines`／`web_xss_engines`／
> `web_file_engines`／`web_engines_shared`／`input_content_engines`／`input_business_engines`／
> `input_header_engines`／`input_injection_engines`／`net_tls_dns_engines`／`net_ssrf_engines`／
> `net_graphql_engines`／`auth_token_engines`／`auth_idor_engines`／`auth_credential_engines`／
> `auth_engines_shared` 等）。因此上文出现的 `engines/net_engines.py:235/438`、
> `engines/web_engines.py` 一类**行号已越界、模块归属已过时**；当前引擎↔模块的权威落点见
> `docs/reports/engine_registry_matrix.md`（由 `scripts/engine_registry_check.py` 生成）。

---

## 2026-12-03 ASTRA 主线五阶段冲刺终态（AI 追加；快照式，实现以当前代码为准）

**范围**：15h 时间盒内完成 `docs/design/ASTRA_NEXT_PHASE_ROADMAP.md` 五阶段（评测基线/统一Spec闭环/有状态参数权限探索/类型化能力组合/LLM 三臂调度）。

**关键交付**：
- P1：holdout 归因分级 reason_codes；引擎验证状态 UNVERIFIED 90→28；确定性基线（三臂 A 臂）。
- P2：`path_is_evidence_backed` 执行前拒绝 + capability verifier fail-closed（`tests/test_capability_composition.py`）。
- P3：credential_bridge→SessionManager 生产接线（`tests/test_credential_bridge.py` 14 守卫）；参数发现按行为差分验证有效计分（`scripts/three_arm_eval.py` `_probe_param_discovery` query 线+路径段变体线）。
- P4：`_run_chain_router` 闭环（解析→拒无证据路径→按 goal 派发→verifier 裁决→proven_facts）；holdout chain_combination×7 独立评测任务。
- P5：`scripts/three_arm_eval.py` 三臂对照，mega 线 A=7/14 B=5/14 C=7/14（两次复现一致，LLM 臂慢 ~578 倍无增益→不扩权结论）；报告 `docs/reports/THREE_ARM_EVAL.md`、仪表 `docs/reports/ASTRA_DASHBOARD.html`。

**评测终态**：holdout 40/40 全对（confirmed=23 FP=0 missed=0 correct_no_finding=17，负例 17 全对），`docs/reports/HOLDOUT_EVAL.md`；CTF natas 基线 loose 29/48、strict 18/48，natas-32/33 因外部密码缺失如实挂账（SKIPPED_NO_AUTH），natas31→32 存在 perl CGI.pm 4.x 结构性死锁（技术不可达，非密码问题）。

**守卫**：8 个测试文件 80 测试点全绿（`_runtime_cache/final_guards.out`）。

**已知设计限制**：三臂 A/B/C 顺序同靶执行（非随机隔离等价实例）；FP 判据扩展均以客观 HTTP 事实为锚、无任何语义放水。

---

## 2026-12-06 AI 动态引擎调度四步落地 + WAF 哨兵闭环（AI 追加；快照式，实现以当前代码为准）

**背景**：用户裁决「扫描器应该自己根据目标指纹和响应特征判断用哪些引擎、什么时候收手，而不是靠手工挑引擎」→ 分层决策架构：确定性层（指纹映射+响应硬规则+cost_model 预算守卫）+ AI 层（开局规划/中途换阵/熔断裁决），AI 出计划、规则守底线（P0 核心族永不砍）。

**四步交付**：
- Step1 指纹情报结构化：recon brief tech_stack/waf_detected/forms 进确定性路由。
- Step2 开局规划：`src/vulnclaw/core/engine_plan.py`（fingerprint_routes → build_engine_plan → apply_engine_plan 唯一执行口，engine_reachability 登记 expected_disabled source=engine_plan）。
- Step3 规则兜底：PRIORITY_P0（scan_profiles.py:50）永不 disable。
- Step4 中途换阵+熔断：`src/vulnclaw/core/waf_sentinel.py`（滑动窗口 20 条/180s，strong=响应头指纹/weak=正文拦截措辞+403/406/418/429/501，降级双通道 strong 连击≥3 或 block 占比≥0.5 且样本≥4，120s 无新证据自动恢复）。

**哨兵闭环五层链路**（观测→决策→执行→开局→报告）：
1. `core/utils.py` _read_response 出口 note_response（全引擎共享咽喉）；
2. `phases_executor.py` 派发守门：P0 照发/非 P0 ratio≥0.5 defer 入账 waf_deferred（与 session_expired 守门同构）；
3. `phases_taskgen.py` degraded 再半折 payload（第二道闭环）；
4. `engines/base.py` try_waf_bypass _sentinel_trim：降级态 classic 10→3、bypass 15→5（引擎侧第三道）；
5. `core/engine_plan.py` 哨兵上行通道：brief.domain degraded → _WAF_DOWNGRADE 全量裁剪开局引擎集（reason=waf_sentinel_degraded），AI prompt 带实时哨兵状态（Round6）；
6. `core/report_generator.py` 报告层 WAF 延后未测单列；`engines/playbook_engine.py` 直连 aiohttp 旁路接哨兵。

**默认行为变更**：`config/settings.py` ai_three_layer 默认 True（显式 AI_THREE_LAYER=false 回退）；实测 source=llm+heuristic（zhipu 真实响应）。新增配置 waf_sentinel_enabled/window/ttl_s。

**守卫**：tests/test_engine_plan.py 11 例、tests/test_waf_sentinel.py 8 例（含 executor defer/taskgen 消费/settings 非幽灵静态断言）、test_engine_adversarial 预算更新（empty 20→35、waf 12→25，3 连跑确定性成本）、test_p3_batch2 test_three_layer_on_by_default。

**验收**：capability_audit AUDIT_OK registry=101/fast=80/standard=92 无回退；adversarial+waf 全家电池 RC=0；全链冒烟 ENGINE_PLAN_SENTINEL_SMOKE_OK（降级→裁剪 backup_file_leak/dirsearch，P0 sqli/xss 保留）。



---

## 2026-12-07 bandit 学习回路全链贯通（Round11–Round19）

背景：扫描器自学习——哪些引擎对哪类技术栈真出活 / 持续空转，开局规划自动消费跨扫描经验（bandit v2 键），不靠人工挑引擎。

**链路五层**：
1. `ai/orchestration/smart_queue.py` tech_provider 注入：add_task 咽喉单点补 task_data['tech']（orchestrator 传 recon brief.tech_stack），v2 键 tech 维度运行时真实供给；
2. `ai/orchestration/bandit.py` 死键淘汰：_MAX_DEAD_KEYS=4000 + _pruned_stats()（save_state 前裁 0-hit 纯死键，fails 降序保留，hits>0 永不裁），state 文件防无限膨胀；
3. `core/engine_plan.py` dormant 裁剪：_bandit_v2_engine_agg 公共聚合器（v2 键 + 技术栈匹配：brief 有栈认匹配栈+空栈全局，无栈只认空栈）→ 样本≥ENGINE_PLAN_BANDIT_MIN_SAMPLES 且零命中的非 P0 引擎开局裁剪（reason=bandit_dormant），enable-wins 三层闸门（指纹路由 enable 胜出统计）；
4. `core/engine_plan.py` 产出提词：_bandit_productive_engines（hits>0 降序 top8）→ AI 层 prompt 插「bandit历史产出(引擎(hits))」行，LLM enable 提名贴真实产出（提词不设 P0 过滤——最高产出的恰是 P0）；
5. midwave 中途换阵：build_midwave_plan（确定性兜底 + LLM 复评 usage_site=engine-plan:midwave）→ smart_queue.cull_by_engine。

**守卫**：tests/test_engine_plan.py 23 例（dormant×4 / prompt 提词×2 / midwave×4 / enable-wins×2 / 哨兵×2）、tests/test_sp16_bandit.py 19 例（含 save_state 淘汰守卫）、getattr 守卫拦真问题（engine_plan 三处 getattr(settings) 兜底改显式访问）。

**存量审计**：scripts/bandit_state_audit.py 持久工具（--json 写 docs/reports/bandit_state_audit.json）——真实 state 1088 键全 v0-legacy（含 target 不可迁移），0 hit/1695 fails；dormant 解析 parts[0]!='v2' 天然拦住存量无误裁。

**验收**：真实 LLM 端到端——php 栈 state（sqli 12 hit/dirsearch 15 fail）→ source=llm+heuristic，dormant 裁 dirsearch + prompt 提词串逐字验证；大电池 133 过 1 skip（engine_plan 23 + waf_sentinel 8 + sp16_bandit 19 + tool_wiring 83）。

**默认行为变更**：settings.engine_plan_bandit_min_samples=12（ENGINE_PLAN_BANDIT_MIN_SAMPLES）。挂账：fast 档快照守卫差异（tests/test_core_imports.py:2897 _SNAPSHOT 34 vs 代码 80，EXTRA=46/MISSING=0，扩表单向合法，建议锚快照到当前值）待裁决。

## 2026-12-07 预算链四刀 + bandit 污染防线（Round60–Round71）

背景：第 11–18 轮真实扫描喂养实战中暴露并修复的三层系统性缺口——bandit 学习回路被 WAF 拦截污染、WAF 哨兵轮边界失忆、attack 预算与 drain 语义冲突。

**A. bandit 学习回路污染防线（Round63/Round65/Round67）**：
1. 失败回注 WAF 降级豁免：smart_queue.py `waf_degraded_exempt(task_data)` 单一事实源——url/target 双读 → waf_sentinel.host_status=='degraded' → 失败样本不入学习回路（拦截≠引擎无用）；complete_task 与 phases_executor bundle 回注两消费点；
2. 哨兵轮边界 soft_reset：phases_executor.py DualAgent 轮边界从硬 reset 改 waf_sentinel.soft_reset()（保留窗口 hits 与 degraded_at 只清 streak）——修复『降级→轮边界清零→毫秒密集判败回注→同秒重建降级』的失忆窗口（第 15 轮 17 条污染根因）；
3. bundle 回注路径补豁免（Round59 落地漏网）：phases_executor bundle 子引擎回注 record 前过同一豁免函数。

**B. 预算链三修复（Round64/Round68/Round69）**：
1. midwave 前置换阵：orchestrator.py `_midwave_cull` helper + deadline enforcer sleep 前置换阵（被砍任务记 dropped 有账而非判败 failed）——第 16 轮实战首次触发（source=llm+heuristic 出队 11 引擎全非 P0 且无一在产出清单）；
2. completeness 放宽死代码修复：phases_executor.py:537 reserve=min(attack_budget_reserve_s, max(60, _max_scan*0.35))——默认 3600==3600 时 ceiling 恒 0，放宽机制在默认配置下从未生效；
3. drain+hard_cap attack 预算下限：drain 模式 + SCAN_DRAIN_HARD_CAP_S>0 时 attack_budget=max(adaptive, _outer*0.75)——修复 20s adaptive 配 176 任务的批量超时倒挂判败（第 18 轮实战：75s 窗口 + 倒挂告警 20+→0 条）。

**C. 顶层 wall 优先级定案（Round71，无代码改动）**：profile_scan_timeout_override > profile.scan_timeout_s > max_scan_time（scan_main.py:650 + orchestrator.py:2910 同款）；wall_tail_s=min(600, max(120, total*0.25))；进程级上限=档位+tail+90s grace。

**守卫清单**：test_sp16_bandit.py TestWafDegradedExemptFailFeedback 3 + TestWafExemptSingleSource 3 + TestExplorationFloor 5；test_engine_plan.py TestMidwavePreDeadline 3 + TestAttackBudgetReserveCeiling 3 + TestDrainCapAttackFloor 2 + TestAiLayerFailureObservable；test_waf_sentinel.py soft_reset 2。全链回归 RC=0。

**实战喂养总战果（第 11–18 轮）**：state 1368→1414（+46），v2 键 266→326；dormant 开局裁剪实战首爆发（ad_enum/xxe/log4shell 三引擎过 12 阈被裁）；Round64 前置换阵实战触发。挂账不变：fast 快照守卫 A/B 待用户裁决、natas32/33、未 commit。
