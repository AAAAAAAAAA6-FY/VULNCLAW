# 引擎 × 现成工具：判定权与出处规范

> 面向人写的规范（不是脚本产物）。表格数字见 [ENGINE_TOOL_COVERAGE](reports/ENGINE_TOOL_COVERAGE.md)，
> 实现见 `core/tool_triage.py` / `core/tool_hit_index.py` / `core/tool_judges.py`。

## 1. 三条口径（不可回退）

1. **工具命中一律落库**。AI 只能标注（`ai_triage`）与降档，**不能决定进不进报告**；
   `ai_verdict` 是 AI 独占字段，流水线代写等于伪造验证背书。
2. **一次工具运行、多引擎切片**。共享索引按 `origin` 归一，禁止每个引擎各调一次 nuclei。
3. **跑过 ≠ 覆盖**。`lookup` 三态必须区分：

| 返回 | 含义 | 引擎动作 |
| --- | --- | --- |
| `None` | 没跑 / 没请求过本切片 / 运行质量不可信（`degraded`） | 走自研兜底 |
| `[]` | 跑过 + 覆盖本切片 + 质量可信，零命中 | **闭嘴** |
| `[..]` | 命中切片（带 `judged_by=tool:<name>` + `template_id`） | 直接作为结论 |

## 2. 接工具三问（三问答不上，不许接）

1. 模板 `path` 与引擎探的 URL 是不是**同一路径**？
2. 模板 `matcher` 判的与引擎判的是不是**同一事实**？
3. 工具没测到时（路径不同 / errors 高），引擎会怎样？必须落到 `None`（兜底），不许落到 `[]`（干净）。

> 已撞车三次，全部是「有工具名 ≠ 有同类模板」：
> · `prometheus_metrics`：`prometheus-exposed-panel` 判 `/graph` 面板 UI，不判 `/metrics` 抓取（全库无此模板）；
> · `admin_console_exposure`：带 tomcat/weblogic 的模板判**弱口令**，不判控制台暴露；
> · `backup_file_leak`：带 backup 的模板判**备份产品登录页**，`http/exposures/{configs,backups}` 且为空。

## 2.5 怎么验收「工具真的接管了」（两个方向都要演）

**必须用 `-id` 定向单模板**，不要用整目录：本地小站点上整目录报错率实测到 91%，
两次跑分别 `matched=10` 与 `matched=0` —— 不可复现的东西不能当验收证据。

```text
# 方向一：工具命中 ⇒ 引擎返回工具结论（finding 带 judged_by=tool:<name> + template_id）
hits=1  templates=['openapi']  quality={requests:1, errors:0, degraded:False}
engine_findings=1  →  Nuclei: OpenAPI was detected. | Medium | tool:nuclei | openapi

# 方向二：工具没覆盖/质量不可信且无命中 ⇒ lookup=None ⇒ 引擎回退自研（finding 无 tool: 前缀）
lookup=None  (None 才等于「工具没跑」)
_tool_first=None
engine_findings=1  →  OpenAPI/Swagger 接口文档暴露 | Medium | judged_by=None
# 管线里 finding 的 judged_by 会由 _add_finding 补成 builtin:swagger_api_doc（不是 tool:）
```

只演方向一是半张证据：那只说明"命中了会落库"，没说明"没命中时不会冒充干净"。

## 3. 运行时质量闸（`degraded`）

| 条件 | 判定 |
| --- | --- |
| 拿不到 `-sj` 统计 | degraded（覆盖未知）|
| 报错率 ≥ 50% | degraded（实测 1018/1278）|
| 覆盖 < 90% | degraded |

degraded ⇒ `lookup` 返 `None` ⇒ 引擎回退。**宁可多跑一遍自研探针，也不把「八成请求失败的运行」当成「扫过且干净」。**

## 4. 出处四层可见

| 层 | 字段 |
| --- | --- |
| finding | `judged_by = tool:<name>` / `builtin:<engine>`（缺失由 `_add_finding` 补 builtin）|
| 报告 JSON | `judge_provenance = {total, tool, builtin, unknown, tool_share, by_tool, scope}` |
| SARIF | `invocations[0].properties.judge_provenance`（缺失不写）|
| HTML | 「结论出处（工具 vs 自研判据）」卡片（老报告渲染空串）|

`scope = pre_filter_findings`：统计范围是**过滤前**结论集，故与页面漏洞条数不同是口径差异，不是 bug。

## 4.4 通道状态（就绪 / 已接线，诚实记账）

| 引擎 | 通道 | 状态 |
| --- | --- | --- |
| `sqli` | `core/sqli_tool_first.py`（基础层 + 生产者 + 消费者） | **已接线（2026-11-22）**：生产者 `prefetch_sqli_verdicts()` 在起 workers 前调一次（`phases_executor.py:688-714`，受 `settings.sqli_tool_first` / `sqli_tool_budget_s` / `sqli_tool_max_urls` 约束），消费者在 `_execute_engine_check` 里读 `sqlmap_verdict`（`phases_executor.py:3802-3856`）⇒ 命中走工具结论、干净记 `sqlmap_tool_clean` 跳过、未覆盖回落引擎自研。同日修掉两个让「producer 永远落不了 hit」的根本缺陷：①判据层原先只收字符串型 `value`，而 sqlmap 命中只以 `TECHNIQUES` 结构化行落地（`value=list[dict]`）⇒ 整行被丢弃；②clean 的肯定式文案只在 sqlmap 的 **logs 表**，而客户端在 `finally` 里 `delete(taskid)` ⇒ 日志必须早于删 task 取。命中只认 data 表结构化行——logs 里的 "appears to be ... injectable" 可能被 sqlmap 自己的 WAF/IPS 误报守卫推翻，拿它当命中就是自造假阳性 |

> 只写「就绪」不写「已接」——把 ready 写成 done 是本项目最贵的一类谎。

| `tls_security` | nuclei `ssl/` 证书六件套（**模式C 背书**） | **已接线（2026-11-20）**：新增第三条 TLS 索引线（https 门控、`slices=("ssl","severity:low")`、index-only 不落 finding）。为什么必须新线：`ssl/` 38 个模板只有 low(6)/info(32)，CVE 线 `-severity critical,high`+`-exclude-severity info` **全灭**，面板线显式目录不含 ssl ⇒ 这条事实以前从未被工具真正判过。为什么只能背书：模板 expired-ssl=low 而引擎 tls_cert_expired=High/7.4，且引擎多一档"≤30 天即将过期" ⇒ 替代即降档。`tls-version`/`deprecated-tls` 只有 extractor 无 matcher（永不命中），协议/套件结论仍全归引擎 |
| `shiro_rememberme` | nuclei `http/technologies/shiro-detect.yaml`（**模式 C：只追加不替代**） | **已接线（2026-11-22 核对）**：模板 matcher 与引擎同通道同一事实（`rememberMe=deleteMe` 指纹），severity=info 由 TLS 索引线放行 ⇒ 工具结论只追加、不替代引擎的指纹结论。`CVE-2016-4437` **刻意不接**：interactsh + 默认密钥 ⇒ 本机 `-no-interactsh` 下恒不命中 = 假覆盖 |
| `spring4shell` 等 | `core/tool_judges.tool_upgrades()`（**模式 C：只追加不替代**） | **机制就绪、接线未做**。语义由 3 条用例钉住（`test_mode_c_*`）：工具未命中**不**闭嘴。前置条件：需要一个能让对应 CVE 模板真命中的 fixture（spring4shell 要真打 JSP），否则"已核对"只能写成"模板存在"而不是"实测命中"——按本规范 2.5，那不算核对。另：`CVE-2022-22965` 的判据是 interactsh OAST 回连，与引擎的 `class.module` 报错指纹**不同事实**，本机 `-no-interactsh` ⇒ 恒不命中 |

**2026-11-20 进展**：`core/sqli_tool_first.py` 落地了**基础层**——纯判据
（`classify_sqlmap_payload` 三态、`extract_param`）、索引存取（`record_url_verdicts` /
`sqlmap_verdict`）、出处生成（`sqlmap_finding`，参数名不被覆写成 URL），由 9 条离线用例钉住
（`tests/test_sqli_tool_first.py`）。**编排接线当时尚未做**（2026-11-22 已落地，见上表与下文「2026-11-22 进展」）。基础层已解决两个会致命的细节：`executed=False ⇒ None`、
干净必须肯定式（`clean_unproven` 不算干净）；并且覆盖切片带 **`url:` 前缀**——
只用 `param:` 会让同源不同 URL 互相冒充（实测给 `/item?id=1` 记 clean 后，
`/other?q=1` 的 `id` 读到 `[]` 而不是 `None`）。

**2026-11-22 进展**：编排接线已落地（生产者 `phases_executor.py:688-714`、消费者
`phases_executor.py:3802-3856`），同时修掉两个让「producer 永远落不了 hit」的根本缺陷：
判据层原先只收字符串型 `value`，而 sqlmap 的命中只以 `TECHNIQUES` 结构化行落地
（`value=list[dict]`）⇒ 整行被丢弃；clean 的肯定式文案只在 sqlmap 的 **logs 表**，
而客户端在 `finally` 里 `delete(taskid)` ⇒ 日志必须在删 task 之前取。命中只认
data 表结构化行——logs 里的 "parameter 'x' appears to be '...' injectable" 可能被 sqlmap
自己的 WAF/IPS 误报守卫推翻，拿它当命中就是自造假阳性。

**sqli 接线的真实难点（2026-11-19 读代码后记下，避免下一轮想当然）**：
`SQLiEngine` 的入口是 `check(url, param, normal_resp, …)` —— **按参数**调用，而 sqlmap 的
最小工作单位是**一个带参 URL**。直接在里面调 `run_with_status` 就是每个参数起一次 sqlmap，
一次扫描从 1 次变成 O(参数数) 次，且 sqlmap 单次是分钟级 ⇒ 墙钟直接爆掉。
正确形态需要两件东西，缺一不可：

1. **按 URL 的去重结果缓存**（同 origin+path+参数集合只跑一次，其余参数读缓存结论）；
2. **每目标 sqlmap 预算**（次数/总时长），超预算 ⇒ `executed=False` 语义（`None`，走自研），
   而不是"跑过且干净"——预算耗尽绝不等于工具说没有。

**2026-11-22 状态**：两项前提都已落地——URL 级去重与结果缓存见
`prefetch_sqli_verdicts()`（按 URL 聚合参数、单飞、只记命中参数的切片），
每目标预算见 `SqliToolBudget`（次数 / 总时长 / 单次超时 / 连续失败熔断），
超预算按 `executed=False` 记 `None` 走自研。因此本条通道**已接线**（见上表）。

## 4.5 已回退清单（这些引擎**不该**再按 id 子串硬接）

| 引擎 | 曾经接的 | 回退理由（实测）|
| --- | --- | --- |
| `prometheus_metrics` | nuclei `*prometheus*` | 唯一模板 `prometheus-exposed-panel` 探 `/graph` 面板 UI，不探 `/metrics`；全库无 `/metrics` 模板 |
| `admin_console_exposure` | nuclei `*tomcat/weblogic/jenkins*` | 命中的是 default-login / weak-login（判弱口令）与 `/api/xml`，不是控制台暴露 |
| `backup_file_leak` | nuclei `*backup*` | 命中的是备份产品登录页（`/login.zul`、`/mlb/`）；`http/exposures/{configs,backups}` 为空 |
| `graphql_introspection` | nuclei `*graphql*` | 全库无 `*introspection*` 模板；graphql 模板判 batching / field-suggestion |
| `container_security` | nuclei `*docker*`（docker-daemon-exposed）| 模板第二跳用 `{{version}}` 内部 extractor，nuclei 在同一 http 块不解析 ⇒ 请求未发、`status_code_2` 恒非 200 ⇒ **永不命中**（实测 `unresolved variables found: version`）|
| `solr_exposure` | nuclei `*solr*` | `/solr/admin/cores` 只出现在 CVE 族（要参数/payload）；`solr-panel-exposure` 探的是面板 UI ⇒ 不是"未授权读核心信息" |
| `confluence_exposure` | nuclei `*confluence*` | `/rest/applinks` 全库 0 命中；`/rest/api/content` 只出现在 `confluence-xslt-macro-ssrf`（另一件事）|
| `log4shell` | nuclei `*log4j*` | 引擎判据是 `${sys:java.version}` **内联回显**；库内 log4j 模板全走 OAST/interactsh **外带**通道 ⇒ 无外带服务器时恒静默 |
| `open_redirect` | nuclei `*redirect*` | **2026-11-22 复核（理由已改写）**：`dast/vulnerabilities/redirect/` 那两条确实要 `-dast`（生产链从不传 ⇒ 恒不执行），但库内另有通用模板 `open-redirect-generic`（`http/vulnerabilities/generic/`，medium，matcher 只看**本目标**响应的 `Location` 头是否含 `oast.me` 字面量，不依赖外部回连）。仍不接的真实原因变成：**medium 档不在任何已跑线**（CVE 线 critical,high / 暴露面板线不含 `generic/` / 低档文件线 low,info）⇒ 模板不会被加载，接了仍"永不触发"。要用须先加一条定向 medium 线 |
| `spring_actuator` | nuclei `*actuator*`（曾接）| **假覆盖**：`http/exposed-panels`（1458 模板）里没有 actuator；真模板在 `http/technologies/springboot-actuator.yaml`（info），面板线不加载该目录、CVE 线按 critical,high 滤掉 ⇒ 切片满足但模板永不加载 ⇒ `lookup` 返回 `[]` ⇒ 引擎闭嘴 = 静默漏报。2026-11-20 回退 |
| `subdomain_takeover` | nuclei `http/takeovers/*`（73）| 通道不同：模板靠"请求该主机返回托管商的未认领页面"，引擎靠 DNS CNAME 记录。目标不在悬挂托管商名下时模板恒 `[]` ⇒ 会把 DNS 侧确有悬挂判成干净 |

> 另有两条**不是回退、是"不需要工具判据"**：`security_headers`（读同一次响应头，不是猜；
> 模板 severity 固定 info 会把逐头 Medium/Low 压成 info）、`mobile_static`（APK/IPA 静态特征，
> 库内无对应模板族）。


要重接：先按第 2 节三问核对，再写进 `scripts/engine_tool_coverage.py` 的 `VERIFIED_TEMPLATE`，
否则 `test_every_wired_engine_has_verified_template` 会红。

## 4.6 待考察清单的实测结论（11 项，按"同一事实"核对）

full 档未核对 15 个，其中 4 个已在 4.5 回退 ⇒ 待考察 11 个。逐个用**模板探测路径 vs
引擎探测路径**做机器核对（在本地模板库 grep 端点字符串），不凭 id 像不像判断：

| 引擎 | 引擎探的事实 | 库内对应模板（实测） | 结论 |
| --- | --- | --- | --- |
| `nacos_exposure` | `/nacos/v1/auth/users` 未授权用户列表 | `http/misconfiguration/nacos-authentication-bypass`（同端点，多一个 `accessToken` 默认 JWT） | **可接**（用户列表通道） |
| `nacos_exposure` | `/v1/cs/configs?export=true` 配置导出 | `http/vulnerabilities/other/nacos-info-leak`（同端点） | 可接，但该目录不在 recon 任何一行 ⇒ 需显式模板文件切片 |
| `container_platform_exposure` | `/v2/_catalog` 匿名镜像目录 | `http/misconfiguration/docker-registry`（同端点 + `"repositories":` + json） | **可接**（registry 通道） |
| `container_platform_exposure` | `/version` 判 k8s API | 只有 `CVE-2026-27771` / `etcd-version` 等产品版本检测 | 通道不同 ⇒ 该通道保持自研 |
| `container_security` | `/version` + `/containers/json`（docker daemon） | `http/misconfiguration/docker-daemon-exposed`（同两跳）、`network/exposures/exposed-dockerd` | **回退**：`docker-daemon-exposed` 实测**不可触发**——它的第二跳用 `{{version}}`（取自 `ApiVersion` 的内部 extractor），nuclei 在同一 `http:` 块的多请求里不解析该变量（`unresolved variables found: version`），请求根本没发 ⇒ `status_code_2` 永远不是 200 ⇒ 永不命中。接了它等于把判定权交给一个永不发声的工具 |
| `container_security` | kubelet / etcd 通道 | etcd 有 `etcd-unauthenticated-api`（待逐路径核对），kubelet 未核对 | 不整类接 |
| `security_headers` | 逐个头缺失 + 修复建议（Medium/Low） | `http/misconfiguration/http-missing-security-headers`（同一份响应头，**同一事实**） | **不接**（实测后修正理由）：模板确实**按头各出一条**（本地 fixture 实跑 10 条，各带 `matcher-name`），粒度不是问题；问题是它的 severity **固定 `info`**，接上去会把引擎逐头的 Medium/Low 压成 info（报告变差），而且这个判据读的是**同一次响应头**、不是猜测 —— 工具优先要治的是"猜"，不是"读" |
| `subdomain_takeover` | DNS CNAME + 指纹表 | `http/takeovers/*`（73 个） | **不接**：通道不同（模板靠请求该主机的服务错误页，引擎靠 DNS 记录）。目标不在悬挂托管商名下时模板恒 `[]`，会把「DNS 侧确有悬挂」判成干净 |
| `solr_exposure` | `/solr/admin/cores?indexInfo=false&wt=json` 未授权读 | 该端点只出现在 CVE 族（`CVE-2019-0193/0192/27905`、`apache-solr-file-read`，都要参数/payload）；`solr-panel-exposure` 探面板 | **回退**（不同事实） |
| `confluence_exposure` | `/rest/applinks/1.0/manifest` + `/rest/api/content?limit=1` | `/rest/applinks` 全库 0 命中；`/rest/api/content` 只在 `confluence-xslt-macro-ssrf` | **回退**（无同事实模板） |
| `log4shell` | `${sys:java.version}` 等**内联回显**判定 | 库内 log4j 模板走 OAST/interactsh **外带**通道 | 不接（通道不同；无外带服务器时恒静默） |
| `open_redirect` | 参数级 31 条 payload 看 Location/meta/js | 通用模板 `open-redirect-generic`（`http/vulnerabilities/generic/`，medium，matcher 只看本目标 `Location` 头含 `oast.me` + status 301/302/307/308，不依赖外部回连）；`dast/vulnerabilities/redirect/` 两条需 `-dast` ⇒ 恒不执行 | **仍不接（理由已改写）**：`generic/` 目录不在任何已跑线（CVE 线 critical,high / 面板线不含 `generic/` / 低档线 low,info），medium 档模板不会被加载 ⇒ 仍是"接了但永不触发"；要用须先加一条定向 medium 线 |
| `mobile_static` | APK/IPA 静态特征 | 库内无对应模板族 | 保持 `none` |

**本轮已落地的两条通道（实测证据同 2.5 节口径）**

| 引擎 | 通道 | 模板 | 实测 |
| --- | --- | --- | --- |
| `nacos_exposure` | 用户列表 `/nacos/v1/auth/users` | `nacos-authentication-bypass` | `hit=1, errors=0, requests=3`（本地 fixture 返回 `{"username":…}`）|
| `container_platform_exposure` | 目录枚举 `/v2/_catalog` | `docker-registry` | `hit=1, errors=0, requests=1` |

两条都按**通道级**接线：命中 ⇒ 工具结论；工具跑过且未命中 ⇒ 该通道闭嘴；工具没跑 ⇒ 自研兜底。
同引擎的其它通道（nacos 配置中心、k8s `/version`）**仍走自研**，因为对应模板不在已跑目录内。

> 记账缺陷顺带修掉：命中身份（`_hit_key`）原先只有 `(template, matched-at)`，
> 一个模板带多个具名 matcher 时会为每个 matcher 各出一条结果（上面实测 10 条），
> 旧键把它们压成 1 条且**不计 dropped_hits**（它被当成重复，不是超上界）。
> 现在身份是 `(template, matched-at, matcher)`。

### 4.6.2 第四个判据：工具结论必须是**引擎结论的超集**才能替代

接线默认是"替代"（工具命中 ⇒ 工具结论；工具跑过且干净 ⇒ 引擎闭嘴）。这只在
**工具命中意味着引擎本该报**（即工具结论 ⊇ 引擎结论）时才成立。两个反例（2026-11-19 读代码实测）：

| 引擎 | 引擎判的命题 | 对应 CVE 模板判的命题 | 能否替代 |
| --- | --- | --- | --- |
| `spring4shell` | "class.module 参数引起 Spring 绑定异常" ⇒ 标题写的就是 **疑似(参数解析特征)**，Medium/置信中 | `CVE-2022-22965` 真打 JSP webshell 验 RCE，critical | **否**：模板干净 ≠ 没有解析特征；替代会静默丢掉一个独立成立的弱结论 |
| `shiro_rememberme` | 正常请求/Cookie 回 `rememberMe=deleteMe` ⇒ **框架指纹**，Medium | `CVE-2016-4437` 用默认密钥真打反序列化 RCE，high | **否**：指纹 ≠ 可利用；大量站点有指纹而无默认密钥 |

结论：这类引擎需要的是**模式 C（只追加不替代）**——工具命中 ⇒ 追加/升级为工具结论；
工具未命中 ⇒ **保留**引擎自己的（弱）结论。模式 C 现**已实现**：`core/tool_judges.py` 的
`tool_upgrades()`（语义由 `test_mode_c_*` 三条用例钉住）⇒ 已核对的引擎走模式 C（只追加），
未核对的仍不接线。
反面教训写在这里，比写在某个人的记忆里有用：**"工具更强"不等于"工具能覆盖我的命题"**，
方向搞反一次，就是一类静默漏报。

### 4.6.1 这条核对暴露的架构约束：切片是**目录级**

`record_hits(slices=...)` 由调用方（recon 的两条 nuclei 行）声明本次跑了哪些**目录**。
因此：

* 只有「该引擎要判的全部事实都落在已跑目录内」时，才允许整类接；
* 需要 `http/vulnerabilities/other` 这类从未跑过的目录的通道，`lookup` 恒 `None`——
  接了等于没接（无报错、无结论，最难发现）；
* 多通道引擎（一个 `scan()` 探多个产品/端点）**不能整类接**：目录级覆盖只能回答
  "这个目录跑过"，不能回答"这条模板跑过"。

**2026-11-20 实测：`-t <目录>` 是递归的**（`nuclei -t http/exposures -tl` ⇒ 707 条，
而该目录**顶层 yaml 为 0**，全在 `apis/`、`configs/` 等子目录）⇒ 目录级切片对"子目录里的模板"
依然成立，`swagger_api_doc` 要求 `http/exposures` 不是假覆盖。
另两处同批修掉的真缺陷：

* **CVE 线的切片曾"过度声明"**：原来登记 `("http/cves", "severity:critical,high")`，
  但默认 `nuclei_include_cve_templates=False` 时 `_select_nuclei_template_dirs` 会把 cves **剔除**
  ⇒ 声明了一个从未加载的目录。现在只声明实际过滤条件 `("severity:critical,high",)`，
  守卫 `test_recon_cve_line_declares_its_slice` 连"不得出现 http/cves"一起钉住。
* **降级路径没写质量快照**：超时/异常分支只记账不写 `_LAST_QUALITY`，调用方会读到
  **上一次成功运行**的 `degraded=False` ⇒ `record_hits(degraded=False)` ⇒ 面板线 0 命中
  被当成"工具说干净" ⇒ 引擎闭嘴。现已在 `_nuclei_degrade()` 内统一写 `degraded=True`，
  守卫 `test_degraded_paths_write_quality_snapshot`。

**2026-11-21 已落地**：`cve_nuclei.py` 显式路径判定改为 `os.path.isdir(p) or os.path.isfile(p)`
（实测 `nuclei -t <单个 yaml>` 正常加载，count=3 含 variant）。
守卫：`tests/test_template_file_granularity.py`（口径 + warning 文案不消失）。
`spring_actuator` 现在可以真接——但 severity=info 会被 CVE 线过滤，需要定向行的 severity 含 info
（类似 TLS 线的做法），或并入 TLS 线。落点与代价已写清，未在当日实施。
**实施注记（2026-11-20，尚未改动代码，先写清落点）**：`cve_nuclei.py` 里显式目录校验用的是
`os.path.isdir`，传文件路径会被 logger.warning（“指定的模板目录不存在，忽略”）**静默丢弃** ⇒
「文件粒度切片」目前做不到。改动只有两处：① 校验改成 `os.path.isdir(p) or os.path.isfile(p)`；
② recon 里新增一条**定向行**（`template_dirs=["<...>/technologies/springboot-actuator.yaml"]`，
切片字面量写该文件路径），引擎侧 `nuclei_required_slices` 与它逐字对齐。
风险：nuclei 的 `-t` 接受文件，但**同一行混用目录与文件**时的加载计数要在日志里验一次（>0 才算数）。

修正方向（未实现，写下来防走偏）：把切片粒度下沉到**模板文件**——
recon 用显式 `-t <file>` 起定向行，`record_hits` 记录这些文件路径当切片，
`require_slices` 就能精确到"这条模板是否真跑过"。这比目录级强，且不需要改 `lookup` 的语义。

### 4.7 partial 档首批核对结果（11 项，2026-11-20；2026-11-22 批次9 追加 12 项）

对 `MAP` 里 48 个 partial 条目先核了 11 个（其余列在末尾「未核对」）。判据仍是"同一事实 + 结论方向"：

| 引擎 | 结论 | 依据（模板 vs 引擎命题） |
| --- | --- | --- |
| `tls_security` | **已按 C 接线（2026-11-22 落线，2026-11-23 修复运行时排除）** | `ssl/` 六件套（expired/self-signed/untrusted/mismatched/revoked/weak-cipher，全 low）与引擎证书面同事实 ⇒ `_TOOL_BACKING_MAP` 逐档背书；2026-11-23 修复两处：①TLS 线漏传 `exclude_severity` ⇒ info 档模板（mismatched 等 32 个）被默认排除；②背书表死键 `tls_cert_mismatch` 改名 `tls_cert_hostname_mismatch` 与引擎产出对齐；协议/套件档仍自研（tls-version/deprecated-tls 只有 extractor 无 matcher） |
| `source_code_leak` | **已按 C 接线（2026-11-20）** | 5 个模板与引擎 6/7 条路径同事实（`git-config`、`exposed-svn`、`ds-store-file`、`exposed-gitignore`、`idea-folder-exposure`），但引擎还有 `.git/HEAD` 一条（全库无模板探它）⇒ 工具干净不能闭嘴，只能追加 |
| `ssti` | **已按 C 接线（2026-11-22）**（只能 C：2026-11-22 批次9 实文核对；原结论 NOT 已作废） | 通用模板 `twig-php-ssti`（`http/vulnerabilities/other/`，high）的 matcher 是算术带内回显 `{{1337*1338}}`→1788906 且 status≠404，与引擎 L1（`L1_PAYLOADS` + `L1_VERIFY_PAIRS`）**同一事实** ⇒ 只能模式 C 追加。**背书范围**：只给 L1 算术行且 `calc_verified` 为真的行补工具出处，L2（配置泄露）/ L3（RCE 实锤）不背书；`NUCLEI_REQUIRED_SLICES = ("severity:critical,high",)`。但它只覆盖 Twig + 固定参数 `search_key` 一支，引擎覆盖 16 种模板引擎 ⇒ 其余通道仍自研。`dast/vulnerabilities/ssti/` 那 24 个文件需 `-dast` ⇒ 恒不执行，不作背书 |
| `dns_security` | **NOT（极性相反）** | 模板 `dns/spf-record-detect` 命中=**有** SPF，引擎报=**没有** SPF；AXFR/接管无模板 |
| `request_smuggling` | **已按 C 接线（2026-11-23，推翻旧 NOT）** | `cl-te-http-smuggling`（low，TLS/低档线双线放行）的 CL+TE 冲突探测与引擎走私前缀回显/连接污染是同一命题（旧 NOT 写于"smuggler 未进治目"时期，当时未核对 nuclei 侧模板）；只背书「CL.TE确认」行（含边缘页 Info 变体）；te-cl 无引擎行、疑似/h2c 行不背书 |
| `weak_credential` | **只能 C** | `http/default-logins/*` 全是产品专用端点+专用凭据，不覆盖引擎对任意 `/login` 的通用小字典结论 |
| `cors` | **只能 C** | `cors-misconfig` 只认"反射+凭据"；引擎的 `ACAO:*` 与 preflight 通配不在其判据内 |
| `crlf` | **只能 C** | 模板只打固定参数名+固定 payload；引擎打任意参数 40+ payload |
| `host_header` | **已按 C 接线（2026-11-22）** | `host-header-injection`（generic/ info，TLS/低档线放行）与引擎 Host 头反射线同事实同通道 ⇒ 同源背书「Host 头反射」行（same-origin）；重定向劫持/vhost/密码重置劫持无模板仍自研 |
| `cache_poison` | **已按 C 接线（2026-11-22）** | `cache-poisoning`（generic/ low，TLS/低档线放行）两阶段回放与引擎头反射线同一回放同一事实 ⇒ 同源背书「缓存投毒-头反射」行；缓存策略缺失/public 与缓存欺骗/键污染仍自研 |
| `shiro_rememberme` | **只能 C** | `CVE-2016-4437` 靠 interactsh DNS 回连判"默认密钥可利用"；不接 OAST 时永不命中，不能否定指纹结论 |
| `verb_tampering` | **已按 C 接线（2026-11-22）** | `http-trace`（http/miscellaneous/，info，低档文件线放行）的 OPTIONS→Allow 含 TRACE 与引擎 Allow 头判据**同一事实同一通道** ⇒ 同源背书「TRACE 开启」行；模板不判 PUT/DELETE ⇒ 覆盖窄于引擎，其余支自研 |
| `spring_cloud_gateway` | **已按 C 接线（2026-11-22）** | `springboot-gateway`（medium，暴露面板线放行）要求 application/json 响应头且只探 2 路径，窄于引擎 3 路径 ⇒ 只认同一路径，命中即补出处 |
| `open_redirect` | **已按 C 接线（2026-11-22）** | `open-redirect-generic`（medium，medium 定向线真加载）只测 Location 头通道 ⇒ 同一主机+同一通道（Location）对齐背书；Meta/JS/JSON 回显与 Low 疑似行不背书 |
| `exposure_fingerprint` | **已按 C 接线（2026-11-23）** | 7 个同事实模板（nacos×3 / solr×2 / prometheus×2）按 origin+端点级路径相等背书，切片=面板线三切片；Confluence 内容读取与 Solr 版本信息无同事实模板纯自研；原批次11"模式A"结论作废（面板线实测 matched=0 假阴性） |
| `xss` | **已按 C 接线（2026-11-23）** | `top-xss-params`（high，CVE 线）背书「XSS-反射型」行、`xss-fuzz`（medium，中危线）背书「XSS-JS执行」行、`xss-uri-reflected`（low，TLS/低档线加线放行）背书「XSS-疑似」行；同源+端点级路径相等门（参数级/payload 门控不可行）；DOM 行不背书；存储/表单跟踪支仍自研 |
| `cmdi` | **已按 C 接线（2026-11-23，有限）** | `header-command-injection`（critical，CVE 线）与引擎汇点 token（uid=/gid=/root:x:0:0）互证 ⇒ 只背书「命令注入-CMD执行」行，scope=cross-vector-same-sink（模板通道=请求头，引擎通道=参数）；时间盲注/疑似行不背书 |
| `graphql` | **已按 C 接线（2026-11-23）** | 批量/建议/面板族 6 条（info/low，面板线放行）origin 级背书「别名碰撞 / 请求级批量 / 字段建议泄漏 / 端点发现」行；内省/递归/敏感字段/IDOR 无同事实模板 ⇒ 不背书 |
| `crlf` | **已按 C 接线（2026-11-23）** | `crlf-injection-generic`（low，TLS/低档线）与引擎 CRLF→响应头注入同一汇点（Set-Cookie 头注入，8 探针含 unicode 变体）⇒ 同 origin 背书「响应拆分/编码绕过」行；body 弱回显/日志伪造引擎不产出；dast 版恒不执行 |
| `cors` | **已按 C 接线（2026-11-23）** | `cors-misconfig`（info，TLS 线 + 低档线加线放行）matcher 要求 ACAO 回显 AND ACAC:true ⇒ 只背书「CORS Origin 反射」且 acac=true 行；通配/白名单/null/预检语义仍自研 |
| `oauth` | **已按 C 接线（2026-11-23）** | `oauth-authorization-server-exposure`（info，miscellaneous 整目录）origin 级背书「OAuth 端点发现」行（RFC 8414 元数据端点 vs authorize/token ⇒ 路径不同，同 graphiql 先例）；授权流攻击行不背书 |
| `info_leak` | **已按 C 接线（2026-11-23 追加）** | misc 信息文件族七模板（security-txt/robots×2/sitemap/dir-listing×2/email-extractor）path 级精确对齐背书「信息文件/目录列表(限根路径)/email」行；security.txt 事实行为本日新增（RFC contact:/expires: 语义判据）；git-config/svn 等 exposures 族早前已接 |
| `xxe` / `ssrf` / `lfi`（2026-11-21 实文核对）| **只能 C**（其中 `lfi` **已按 C 接线（2026-11-22）**；`xxe` / `ssrf` 仍未接线） | `generic-blind-xxe`（high，只测根路径 POST 外带 1 条通道）；`oob-param-based-interaction`（**info** ⇒ 现有线放行不了，需定向行）；`generic-linux/windows/j2ee-lfi`（high，但只打根路径+固定参数名，模板结论 ⊉ 引擎结论）。**必须精确 id**："lfi" 子串会撞 gradio/harman/nodogsplash/avcon6 等产品专用模板。`lfi` 接线：可背书 `generic-linux-lfi` / `generic-windows-lfi` / `generic-j2ee-lfi`（`http/vulnerabilities/generic/`，high），只给 `file_read` 为真且非 Base64 的明文文件内容回显行补出处；`NUCLEI_REQUIRED_SLICES = ("severity:critical,high",)` |
| `xss`（dalfox）| **NOT** | dalfox 是 `wiring: declared_only`，生产链执行 **0 次**（自研 145 次）＝纸面声明；且不是 template_any 载体。nuclei generic xss 是固定参数名+confirm() 回显，与引擎"任意参数+浏览器验证"不构成超集 |
| `cmdi` | **NOT** | 库内无通用命令注入模板——只有产品固定端点与 CVE-2021-41773/42013 固定路径。原 MAP 理由"nuclei 有命令注入模板"与实况不符，已修正 |
| `dependency_manifest` | **已按 C 接线（2026-11-22）**（只能 C） | 可背书 12 个清单/锁文件暴露模板：`package-json` / `composer-config` / `pipfile-config` / `symfony-lock-exposure` / `python-requirements-disclosure` / `go-mod-disclosure` / `github-gemfile-files` / `gradle-libs` / `yarn-lock` / `yarn-integrity-disclosure` / `bun-lock` / `pnpm-lock`（全部落在 `http/exposures/` ⇒ `NUCLEI_REQUIRED_SLICES = ("http/exposures",)`）。只给「依赖审计：信息暴露」行补出处；「危险依赖版本」行**不背书**（模板只判文件暴露、判不了版本区间，库内 0 条版本区间模板） |

> 两个可直接落地的候选（`source_code_leak`）、两个必须先加线（`tls_security`），
> 其余一律不进替代路径。**"partial 档"只是"声称有工具"，不是"能交判定权"**。

**2026-11-22 批次9 已核对 12 项**（结论写进 `scripts/engine_tool_coverage.py` 的
`VERIFIED_TEMPLATE`，NOT 也写行——留白才会被误当成"还没查"）：`lfi`（只能 C，generic-linux/windows/j2ee-lfi）、
`rfi`（NOT，通用模板要 `-dast` 且依赖外部 rfi.nessus.org）/`ssi_injection`（NOT，全库 0 条）/
`el_injection`（NOT，仅错误页 info 类模板）/`view_state`（NOT，全库 0 条 MAC 校验模板）/
`backend_component_cve`（NOT，`version_lt`/`version_gte` 全库 0 命中）/
`dotnet_deserialization`（NOT，命中全为 CVE 专用且 `http/cves/` 默认不加载）/
`struts2_ognl`（NOT，`struts-ognl-console` severity=unknown ⇒ 任何白名单不可达）/
`fastjson_deserialization`（假覆盖不背书：8 条 critical 全靠 interactsh，本机
`NUCLEI_NO_INTERACTSH=1` ⇒ 恒不命中）/`spring4shell`（只能 C，OAST vs 引擎报错指纹，不同事实）/
`spring_cloud_gateway`（只能 C，`springboot-gateway` 要求 application/json 响应头且只探 2 路径，
窄于引擎 3 路径 ⇒ 模板结论不是引擎结论的超集）/`dependency_manifest`（只能 C 覆盖"清单文件暴露"
一支，版本判定纯自研）。

**未核对：0 项（2026-11-22 批次11 收口）**。上列 24 项已全部实文核对并写入
`scripts/engine_tool_coverage.py` 的 `VERIFIED_TEMPLATE`（NOT 也写行——留白才会被误当成
"还没查"）。此后新增引擎按同一批次流程**先核对再接线**；新增核对直接追加批次区块。

### 4.7.1 模式C 背书的粒度（2026-11-23 三类定案）

模式C 背书只回答"工具与引擎说的是不是同一件事"。粒度**按引擎家族分三类**，
不搞一把尺子：

| 粒度类 | 判据 | 适用引擎 |
| --- | --- | --- |
| ①端点级路径相等 | 命中 `matched-at` 归一化 path == 引擎行 path（同 origin） | `ssti`（另加模板引擎家族 token 门控）、`spring_cloud_gateway`、`exposure_fingerprint`（另加逐 id 语义收口表）、`xss`（另加引擎自证行门控：只背书反射型/JS执行强证据行） |
| ②同文件+同内容特征+同 origin | 文件 token（etc/passwd / win.ini / web.xml）+ 特征 token（root:x:0:0: 等）双通道互证 | `lfi`（路径型命中可作跨向量同文件，scope=cross-vector-same-file） |
| ③同 origin + 同通道 | 模板只测一条响应通道，与该通道的引擎行对齐 | `open_redirect`（Location 头）、`host_header`（Host 头反射）、`cache_poison`（缓存头反射）、`verb_tampering`（Allow 头） |
| ③′同 origin + 同汇点 | 模板与引擎注入向量不同但汇点 token 重叠 | `cmdi`（scope=cross-vector-same-sink，evidence 必含 uid=/gid=/root:x:0:0）；`graphql`（origin 级，模板恒打固定路径） |

定三类而非一刀切的两个硬性原因：
* nuclei 命中项的 `url` 字段**只有 host**，路径与参数都在 `matched-at` 里
  （`src/vulnclaw/modules/vuln_scanner/cve_nuclei.py:713-717`）⇒ 引擎侧只能先把
  `matched-at` 归一化出（path, query 参数名）再与引擎自己的端点比对；
* 模板 payload 域与引擎 payload 域常不同（`open-redirect-generic` 打 oast.me，
  引擎打真实外域），按"参数名/payload 相等"比对会永远 0 背书 ⇒ 只能降级到
  通道级对齐；而 `lfi` 有规范文件内容这种**强特征**，就能撑起跨向量互证。

守卫：`test_ssti_backing_endorses_same_fact_without_changing_severity` /
`test_lfi_backing_endorses_file_read_row_without_changing_severity` /
`test_dependency_manifest_backing_endorses_exposure_row_only` /
`test_open_redirect_backing_endorses_same_origin_without_changing_severity` /
`test_verb_tampering_backing_endorses_same_origin_without_changing_severity` /
`test_host_header_backing_endorses_same_origin_without_changing_severity` /
`test_cache_poison_backing_endorses_same_origin_without_changing_severity` /
`test_exposure_fingerprint_backing_endorses_same_endpoint_only` /
`test_xss_backing_endorses_reflect_row_same_endpoint` /
`test_cmdi_backing_endorses_cmd_exec_row_with_sink_tokens` /
`test_graphql_backing_endorses_batching_and_discovery_rows`。

**已按 C 接线的引擎（22 个，2026-11-20→11-23）**：`source_code_leak` / `ssti` / `lfi` /
`dependency_manifest` / `spring_cloud_gateway` / `open_redirect` / `verb_tampering` /
`host_header` / `cache_poison` / `exposure_fingerprint` / `xss` / `cmdi` / `graphql` /
`tls_security` / `shiro_rememberme` / `subdomain_takeover` / `ssrf`（本机恒不命中，账面如实）/ `crlf` / `cors` / `oauth` / `request_smuggling` / `info_leak`。
审计还裁定**三处如实不接**：`jwt`（全库无 alg:none/HS256 混淆/弱密钥/kid/jku 攻击模板，
`jwt-token` severity=unknown 任何线不可达）、`deserialization` 通用判定（generic 目录
0 条反序列化模板；fastjson-* 为 interactsh OOB 判据且本机恒不命中）、
`GraphQLIntrospectionEngine`（introspection 无独立模板）。

### 4.8 2026-11-22 批次9：三条"模板存在但永不触发"的通用前提（实测）

核对 12 个引擎时抽出的**根因级**事实——它们不是某个引擎的问题，而是"库里有模板
≠ 生产链会加载它"的三条通用前提。凡是按模板 id 接线的，先过这三条：

| 前提 | 实测 | 后果 |
| --- | --- | --- |
| **dast 模板需显式 `-dast`** | `nuclei -h` 有 `-dast`（"enable / run dast (fuzz) nuclei templates"）；生产链 `cve_nuclei.py` 的 args 构造里**从不传** `-dast`（`grep -- '-dast' src/ scripts/` ⇒ 0 命中）。实测 `-t generic/crlf-injection-generic.yaml -t dast/crlf/crlf-injection.yaml` ⇒ `Templates: 1`（dast 那条被丢弃）；只给 dast 文件 ⇒ "no templates provided for scan" | 任何 `dast/` 模板写进 `template_dirs` 只是**恒不执行的假切片**——已从 `phases_recon.py` 的 TLS 索引线与低档文件线清除（改用同 matcher 的 `http/vulnerabilities/generic/crlf-injection-generic.yaml`），守卫 `test_recon_has_tls_index_line_with_matching_slice` 同时钉住"dast 不得再出现" |
| **severity=unknown 的模板不可达** | `struts-ognl-console.yaml` severity 写 `unknown` ⇒ 加 `-severity critical,high` 即 "no templates provided for scan"；不加 severity 过滤才执行 | 任何 `-severity` 白名单都放行不到它 ⇒ 该模板不能作为任何背书 |
| **`-no-interactsh` 不拦加载、只拦命中** | fastjson 目录带 `-no-interactsh` ⇒ `Templates: 8 / Requests: 11`（照发，只是没有回连） | 判据靠 interactsh 回连的模板在本机**恒不命中 = 假覆盖**：fastjson 8 条 critical、`CVE-2022-22965`。本机 `.env` `NUCLEI_NO_INTERACTSH=1` ⇒ 生产链自动加 `-no-interactsh` ⇒ 这些模板只写"不背书"，不接 |

结论：**"模板存在"不等于"结论会被工具判出来"**。按本规范 2.5，只有"路径同一 +
matcher 同一事实 + 工具没测到时必须落 None"三问全过，才算可接；本表是 2.5 的前置体检。

## 5. 守卫清单（改这块必看）

| 守卫 | 钉住什么 |
| --- | --- |
| `test_no_ai_verdict_drop_gate` | 三处 nuclei 落库点不得用 `ai_verdict` 等值丢弃 |
| `test_every_wired_engine_has_verified_template` | 已接线 ⊆ 已核对模板（防「接了但没核对」）|
| `test_uncovered_slice_falls_back_instead_of_claiming_clean` | 未覆盖切片必须 `None`，不许 `[]` |
| `test_degraded_run_is_treated_as_unknown` | degraded 必须 `None` |
| `test_labeled_metric_lines_are_detected` | 带标签的 Prometheus 指标必须命中（旧正则漏报）|
| `test_require_slice_*` / `test_later_clean_run_clears_degraded` | 切片与质量闸的边界语义 |
| `test_spring_actuator_is_not_tool_first` | 假覆盖回退不许被重新接回（模板不在任何已跑切片内）|
| `test_required_slices_are_declared_by_a_producer` | 每个 `require_slices` 字面量必须被某个生产点登记（防死要求）|
| `test_recon_cve_line_declares_its_slice` | CVE 线只声明实际过滤条件，且不得声明 `http/cves`（防过度声明）|
| `test_degraded_paths_write_quality_snapshot` | 降级路径必须把 `_LAST_QUALITY` 置 `degraded=True`（防"没跑"读成"干净"）|
| `test_sqli_tool_first.py`（9 条）| sqlmap 基础层：executed=False⇒None、干净必须肯定式、`(url,param)` 三重隔离 |
| `test_recon_has_tls_index_line_with_matching_slice` | TLS/低档线的切片字面量必须与 `template_dirs` 对齐，且 **dast 假切片不得复活**（nuclei 不传 `-dast` ⇒ dast 模板恒不执行）|
| `test_map_and_verified_template_have_no_duplicate_keys` | 覆盖率表的 `MAP` / `VERIFIED_TEMPLATE` 不得有重复键（AST 静态查重；曾出现 `shiro_rememberme` 写两遍、后者静默覆盖前者）|
