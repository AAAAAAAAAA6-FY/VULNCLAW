# DATA_SOURCES_ADOPTION — CVE 数据源接线三件（2026-11-25，审计分册三采纳）

> 执行：data-sources-wiring（子代理）/ 批准：lead。守卫文件未动（只读）。
> 验收命令与输出证据见各节"实跑证据"；全部测试以 `venv/Scripts/python.exe -m pytest` 执行，EXIT_0。

## 件 1：retire.js 数据面（js_library_cve 数据驱动化）

**数据落盘**：`thirdparty/retirejs/jsrepository.json`（RetireJS 官方 JSONC，
经 gh-proxy.com 下载，落盘 **628,849B 与通道实测字节完全一致**；JSONC 含
`/* */` 与 `//` 注释，需宽松解析）。

**改动**（src/vulnclaw/engines/logic_leak_engines_2.py，定点）：
- 新增 `_strip_jsonc(text)`：逐字符扫描、跟踪引号/转义态去注释，字符串字面量内的 `/*` 不误删；
- 新增 `_retirejs_signatures_from_text(text)`：JSONC → 引擎签名列表。
  映射：retire.js 的 `below`（开上界，pv < below 命中）→ `vulnerable_below`；
  `above`（闭下界）→ `vulnerable_above`；`identifiers.CVE` → `component_cve`；
  `severity` → High/Medium/Low（info 归 Low，未知归 Medium）；`'dont check'`
  等非库节点跳过；无 CVE 编号条目不进 CVE 型 finding 面；
- 新增 `_load_retirejs_signatures()`：读文件（PROJECT_ROOT 锚定 + 相对路径回退）、
  类级缓存；**文件缺失/解析失败 → []，硬编码 KNOWN_VULNERABLE_RANGES 回退**——检测面只增不减；
- `_match` 闭包：vulnspec（既有）→ 合并 retire.js 数据面（键 (lib, version, cve) 去重）
  → 两个数据源都拿不到才走硬编码回退；
- `_prioritize_js_candidates`：retire.js pattern 计入"可识别性"排序（`_RX_CACHE` 复用编译）。

**实跑证据（检出对比）**：
```
SIG_COUNT 662 LIB_COUNT 63
HAY /static/jquery-1.8.3.min.js
  HARDCODED ['jQuery 1.8.3 CVE-2020-11022 / CVE-2020-11023']
  RETIREJS  [('jquery','1.8.3','CVE-2012-6708'),('jquery','1.8.3','CVE-2020-7656'),
             ('jquery','1.8.3','CVE-2015-9251'),('jquery','1.8.3','CVE-2016-10707'),
             ('jquery','1.8.3','CVE-2019-11358'),('jquery','1.8.3','CVE-2020-11023'),
             ('jquery','1.8.3','CVE-2020-11022')]  total 7
HAY /js/lodash-4.17.20.js
  HARDCODED ['lodash 4.17.20 CVE-2021-23337']
  RETIREJS  5 条（CVE-2021-23337/CVE-2020-28500/CVE-2025-13465/CVE-2026-4800/CVE-2026-2950）
HAY /static/dompurify-2.0.0.js
  HARDCODED []（硬编码表无此库）
  RETIREJS  31 条（含 CVE-2024-45801/CVE-2025-26791 等 2024-2026 新 CVE）
HAY /app.js          → HARDCODED [] / RETIREJS []（干净零误报）
```

**测试**：`tests/test_engines_core.py::TestRetirejsDataDriven`（7 条：JSONC 解析、
字符串内注释保护、签名映射、区间边界/变体匹配、真数据加载、缺失回退、只增不减断言）
+ 既有 `test_js_library_cve_detected / test_js_library_cve_no_false_positive_on_clean`
（lab 检出 + 干净端点零误报）→ EXIT_0。

## 件 2：OSV 在线兜底（component_osv_ingest）

**改动**（src/vulnclaw/growth/component_osv_ingest.py，定点）：
- `draft()`：离线 KB miss 后调用 `_osv_online_hits()` 兜底，映射为 KB hits 同构
  `{id, i, f, la}`（`_version_in_range` 语义：i=introduced 含、f=fixed 开上界、
  la=last_affected 闭上界；introduced "0" → "" 对齐"空=0"），走同一条草稿管线；
- `_osv_online_hits()`：POST `/v1/query`（`{"package":{"ecosystem":..,"name":..}}`）；
  **开关 `OSV_ONLINE_QUERY`（默认关，避免扫描期出网）**；超时
  `OSV_ONLINE_TIMEOUT_S`（默认 10s）；URL 可 `OSV_API_URL` 覆盖（本地线程服务测试）；
  失败/非 200/解析异常一律 []（兜底失败绝不产出草稿）；urllib 走 HTTP(S)_PROXY
  环境变量（与共享会话 trust_env 约定一致）；
- `_map_osv_vulns_to_hits()`：aliases 优先取 CVE- 别名否则 OSV id；affected[].ranges[]
  仅取 type ∈ {ECOSYSTEM, SEMVER}；包名不匹配条目跳过；生态名归一 `_OSV_ECO_MAP`。

**实跑证据（真实网络响应）**：
```
[INFO] growth: OSV KB miss → 在线兜底查询 npm/lodash（OSV_ONLINE_QUERY 已开启）
[INFO] growth: OSV 在线兜底 npm/lodash → 10 条区间
OSV_ONLINE_LODASH_HITS 10
  {"id": "CVE-2020-28500", "i": "4.0.0", "f": "4.17.21", "la": ""}
  {"id": "CVE-2021-23337", "i": "", "f": "4.17.21", "la": ""}
  {"id": "CVE-2018-16487", "i": "", "f": "4.17.11", "la": ""}
  {"id": "CVE-2026-2950",  "i": "4.17.23", "f": "4.18.1", "la": ""}
  {"id": "CVE-2018-3721",  "i": "", "f": "4.17.5", "la": ""}
```

**测试**：`tests/test_component_osv_ingest.py::TestOsvOnlineFallback`（5 条：默认关
不联网、本地线程 http.server mock 下 KB miss 出 validated 草稿并断言请求体、
KB 优先不打在线、连接失败返回 None、映射器语义）+ 既有 TestIngest/TestPromote
全绿 → EXIT_0。既有测试文件的模块级 KB-skipif 在 KB 缺失环境会连带 skip 在线
兜底用例——可接受（KB 是本仓既定数据面）。

## 件 3：NVD 匿名回退（cve_index_builder._fetch_nvd）

**改动**（src/vulnclaw/core/data/cve_index_builder.py，定点）：
- 无 `NVD_API_KEY` 时不再静默 `return []`（F1 假成功同型风险），改匿名请求 + 可见告警
  （官方匿名限速口径 5 req/30s，超限/拒绝即放弃本轮不重试）；key 优先逻辑保留；
- 429/403 打"匿名限速触发"专项告警；
- **顺带修复存量 bug**：`pubStartDate` 必须 `pubEndDate` 成对（2026-11-25 匿名实测
  `no_dates=200 / start_only=404 / paired=200`）——存量实现只带 start，
  **key/匿名两种模式都会 404 假失败**，补 `pubEndDate=now`。

**实跑证据（真实网络，无 key 匿名）**：
```
[WARNING] [情报源] NVD 未配置 NVD_API_KEY → 匿名模式拉取（官方匿名限速 5 req/30s，…）
[INFO]    [情报源] NVD 拉取 500 条近 7 天 CVE
NVD_ANON_ENTRIES 500
   CVE-2026-101113 high 7.2 Multiple ELECOM wireless LAN routers … OS command injection
   CVE-2026-130644 high 8.1 path traversal … ansible-core
   CVE-2026-118900 high 7.8 Android application … OS command injection
```
（注：独立脚本里 asyncio.run 结束后的 "Unclosed client session" 为共享会话在
一次性进程中的现象，与本次改动无关，扫描进程内由 get_shared_session 复用。）

**测试**：`tests/test_disclosure_retention.py::TestNvdAnonFallback`（3 条：无 key 匿名
头不带 apiKey 且可解析 CVEEntry、有 key 优先带 apiKey、429 报告不静默）
+ TestFeedQaGuards 既有全绿 → EXIT_0。

## 测试总览（全部 venv/Scripts/python.exe，EXIT_0）

| 批次 | 范围 | 结果 |
| --- | --- | --- |
| 新增 | TestRetirejsDataDriven + TestOsvOnlineFallback + TestIngest + TestNvdAnonFallback | 21 passed（EXIT_0） |
| A | test_engines_core.py -k js_library（既有检出/误报） | 2 passed（EXIT_0） |
| B | test_tool_wiring_regressions / test_disclosure_retention / test_coverage_fallback / test_denylist_eval / test_global_engine_priority | EXIT_0 |
| C | test_core_imports.py 全量（含 fast 档快照守卫） | EXIT_0 |
| py_compile | 3 源文件 + 3 测试文件 | ALL_COMPILE_OK |

## 风险与回退

- retire.js 数据面：误报控制依赖"库名后紧跟版本号"正则（与既有 LIBRARY_PATTERNS
  同风险面）；干净文本/lab 安全端点零误报已验证。回退 = 删
  `thirdparty/retirejs/jsrepository.json`（引擎自动回退硬编码表）。
- OSV 在线：默认关；泄露面为一次性 POST 查询（无凭据），显式 `OSV_ONLINE_QUERY=1`
  才出网；失败不产草稿。回退 = 不设 env。
- NVD 匿名：限速 5 req/30s，sync_intel_sources 单轮单请求，天然限内。
- 守卫文件（test_tool_wiring_regressions / test_engine_emitter_guard / test_core_imports）
  全程只读，B/C 批 EXIT_0 证明未破坏。
