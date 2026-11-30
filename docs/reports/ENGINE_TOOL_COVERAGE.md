# 引擎 x 现成工具 覆盖率对照表

> 由 `scripts/engine_tool_coverage.py` 生成，**不要手改**。改口径请改脚本里的 MAP。

## 结论（先说数）

| 档位 | 含义 | 引擎数 | 占比 |
| --- | --- | --- | --- |
| full | 完全可替代（工具给结论） | 17 | 17% |
| partial | 部分覆盖（工具 + 自研补充） | 55 | 54% |
| none | 无现成实现（只能自研） | 29 | 29% |
| ungated | 需凭据/特定环境 | 0 | 0% |

引擎总数：**101**（来自 engines/*.py 的 name 属性）。

## 实测接线（源码级，可证伪）

| 口径 | 数量 | 占比 |
| --- | --- | --- |
| 声称该用工具的引擎（MAP 里有工具名） | 72 | — |
| 其中**源码里真有调用点**的 | 25 | 35% |
| 声称 full（工具能给结论）的引擎 | 17 | — |
| 其中**真接线**的 | 6 | 35% |

> 判定口径：引擎源文件里同时出现**调用标记**（run_tool / get_tool_path / Adapter / run_nuclei_async / tool_triage / mark_tool）与**工具名**，才计为已接线；只能证明「有调用点」，不能证明「调用点覆盖了全部判定」，所以叫实测接线，不叫替换完成。

## 本地可用的 nuclei 模板存量（离线实测）

| 模板类别 | 条数 |
| --- | --- |
| http/cves | 4320 |
| http/exposed-panels | 1575 |
| http/misconfiguration | 981 |
| http/default-logins | 307 |
| http/exposures | 707 |
| http/technologies | 917 |
| http/takeovers | 73 |
| cloud/kubernetes | 43 |
| network | 282 |
| ssl | 38 |
| total | 13742 |

## 工具治目里已声明的能力（可直接调用）

| 工具 | capability |
| --- | --- |
| EHole | fingerprint |
| __ctf_fixture__ | local_fixture |
| __ctf_scanner__ | ctf_scan_wrapper |
| amass | subdomain_enum |
| anew | endpoint_discovery |
| arjun | param_discovery |
| cdncheck | fingerprint |
| codeql | sast |
| curl | web_probe |
| dalfox | xss_deep |
| feroxbuster | dir_brute |
| ffuf | dir_brute |
| fscan | port_scan |
| gau | endpoint_discovery |
| gitleaks | secret_scan |
| httpx | liveness |
| interactsh-client | oob |
| katana | endpoint_discovery |
| mitmdump | http_capture |
| naabu | port_scan |
| nikto | web_probe |
| nmap | port_scan |
| nuclei | template_scan |
| rad | endpoint_discovery |
| rustscan | port_scan |
| semgrep | sast |
| slither | sast |
| sqlmap | sqli_deep |
| subfinder | subdomain_enum |
| trivy | sast |
| trufflehog | secret_scan |
| unfurl | endpoint_discovery |
| wevtutil | host_forensics |
| ysoserial | java_deser_payload |
| zap | web_scan |

## 逐引擎对照

| 引擎 | 档位 | 主判据工具 | 实测接线 | 模板核对 | 说明 |
| --- | --- | --- | --- | --- | --- |
| admin_console_exposure | full | nuclei | ❌ 未接线 | — | nuclei exposed-panels 大类 |
| backup_file_leak | full | nuclei | ❌ 未接线 | — | nuclei exposures 707 条覆盖备份文件 |
| confluence_exposure | full | nuclei | ❌ 未接线 | — | nuclei exposed-panels 大类 |
| container_platform_exposure | full | nuclei | ✅ nuclei | nuclei docker-registry -> /v2/_catalog（实测 2026-11-19: -id 定向, errors=0, requests=1, hit=1；仅目录枚举通道，k8s /version 通道仍自研） | registry 目录枚举通道由 docker-registry 模板判；k8s /version 通道仍自研 |
| container_security | full | trivy config / trivy k8s | ❌ 未接线 | — | 容器配置风险属 trivy 域；kube-hunter 已停维并指向 trivy |
| exposure_fingerprint | full | nuclei | ✅ nuclei | 已接线（模式C，2026-11-23）：7 个同事实模板按 origin+端点级路径相等收口背书 — nacos-auth-bypass(critical, http/vulnerabilities/other/)/nacos-authentication-bypass(critical, http/misconfiguration/)/nacos-info-leak(high, http/vulnerabilities/other/) 覆盖 Nacos 用户列表与配置中心面；solr-admin-query(high, http/misconfiguration/solr-query-dashboard.yaml)/solr-panel-exposure(info, http/exposed-panels/) 覆盖 Solr Admin 未授权面；prometheus-metrics(medium, http/exposures/configs/)/prometheus-log(low, http/misconfiguration/prometheus/) 覆盖 /metrics 与 /prometheus、/actuator/prometheus 面；NUCLEI_REQUIRED_SLICES=("http/exposed-panels","http/misconfiguration","http/exposures") 只写面板线实际登记的三切片（绝不混入 CVE 线 severity 切片，AND 子集判定缺席即整引擎退自研）；只补 judged_by/template_id/tool_severity/tool_endorsement_scope(same-endpoint)，不改档位、不新增条目、不闭嘴；⚠ 全库无 Confluence 内容读取/AppLinks 模板、无 Solr info/system 版本模板 ⇒ 这三个 type 如实纯自研；intrusive 模板 nacos-create-user（POST+DELETE 改状态）与 dast 模板不接 | 已接线（模式C，2026-11-23）：7 个同事实模板（nacos-auth-bypass/nacos-authentication-bypass/nacos-info-leak/solr-admin-query/solr-panel-exposure/prometheus-metrics/prometheus-log）按 origin+端点级路径相等背书，切片=面板线三切片；已核对明细 docker-registry(medium)/kubernetes-pods-api(critical)/unauth-etcd-server(high)/prometheus-unauth(high)/grafana-unauth-access(high)/solr-admin-query(high)/confluence-dashboard(low)，均在 http/misconfiguration+http/exposed-panels ⇒ 暴露面板线放行；只补 judged_by/template_id/tool_severity/tool_endorsement_scope(same-endpoint)，不改档位、不新增条目、不闭嘴；Confluence 内容读取/AppLinks 与 Solr info/system 版本信息无同事实模板纯自研；intrusive 模板 nacos-create-user 与 dast 模板不接 |
| graphql_introspection | full | 自研 | ❌ 未接线 | — | 库内无 introspection 判定模板（原 MAP 假覆盖，已回退） |
| iac_misconfig | full | trivy config | ✅ trivy config | trivy config 适配器（实测 2026-11-19: 本地 Dockerfile+特权 Pod ⇒ 24 条, 全部 judged_by=tool:trivy） | 已接（适配器） |
| mobile_static | full | MobSF / androguard | ❌ 未接线 | — | manifest/权限/flag 由工具给事实；自研解析器只留兜底 |
| nacos_exposure | full | nuclei | ✅ nuclei | nuclei nacos-authentication-bypass -> /nacos/v1/auth/users（实测 2026-11-19: -id 定向, errors=0, requests=3, hit=1；仅用户列表通道，配置通道仍自研） | nuclei exposed-panels 大类 |
| prometheus_metrics | full | nuclei | ❌ 未接线 | — | nuclei exposed-panels/prometheus-exposed-panel |
| solr_exposure | full | nuclei | ❌ 未接线 | — | nuclei exposed-panels 大类 |
| spring_actuator | full | nuclei | ❌ 未接线 | （已回退 2026-11-20，假覆盖）模板 springboot-actuator 在 http/technologies/, severity=info，不在任何已跑切片内 | nuclei exposed-panels/spring-actuator 模板 |
| sqli | full | sqlmap | ❌ 未接线 | — | 深度注入由 sqlmap 主判；我们只做归一化与风险定级 |
| subdomain_takeover | full | nuclei | ✅ nuclei | nuclei http/takeovers 73 条（github-takeover 等 72×high；godaddy=medium、uptimerobot=low 由 TLS 线 low,info 放行——盲点已补；2026-11-22 随机抽 12 条复核：全部 dsl 双条件 + Host!=ip，结构一致；泛解析差分仍由引擎兜底） | nuclei http/takeovers 73 条模板 |
| swagger_api_doc | full | nuclei | ✅ nuclei | nuclei openapi -> /openapi.json（实测 2026-11-19: -id 定向, errors=0, engine=1） | nuclei exposures/swagger 模板（1575 条 panels 内） |
| websocket_security | full | 自研 | ❌ 未接线 | — | CSWSH 任意 Origin 接受判定；库内无同事实模板（NOT） |
| ad_enum | partial | impacket / ldap3 / Certipy（未声明） | ❌ 未接线 | （2026-11-22 批次11 核对，nuclei 侧不背书）nuclei ldap-anonymous-login-detect（javascript/misconfiguration/ldap/ severity=medium）/ ldap-metadata（javascript/enumeration/ldap/ severity=info）/ smb-enum / smb-enum-domains（javascript/enumeration/smb/ severity=info）全在 javascript/ 协议目录 ⇒ 生产链 _want 只有 http/ssl/dns/network ⇒ 恒不执行=假覆盖 ⇒ 不背书（且只做匿名登录+元数据，不做域用户枚举）；AD 枚举走 impacket / ldap3 / Certipy（后两者未在治目声明），AD CS ESC1-17 未覆盖 | nuclei 侧 LDAP/SMB 枚举模板（ldap-anonymous-login-detect / ldap-metadata / smb-enum / smb-enum-domains）全在 javascript/ 协议目录 ⇒ 生产链 _want 不含 javascript ⇒ 恒不执行=假覆盖 ⇒ 不背书（且只做匿名登录+元数据，不做域用户枚举）；AD 枚举走 impacket/ldap3/Certipy（后两者未在治目声明），AD CS ESC1-17 未覆盖 |
| api_security | partial | kiterunner（未声明） / nuclei | ❌ 未接线 | nuclei graphql-alias-batching / graphql-array-batching（http/misconfiguration/graphql/ severity=info，暴露面板线放行；alias 批处理要求 body 同时出现 6 个别名键 ⇒ 模式C）；⚠ 覆盖面窄于引擎（引擎 100 alias DoS 量级）；file-nginx-rate-limiting 在 file/ 协议目录 ⇒ 生产链 _want 不含 file ⇒ 恒不执行 ⇒ 不背书；库内无速率绕过/JWT 重放模板 ⇒ 限流与重放面仍自研（kiterunner 未在治目声明） | graphql-alias-batching / graphql-array-batching（http/misconfiguration/graphql/，info；6 alias 批处理，模式C，暴露面板线放行）——覆盖面窄于引擎（引擎 100 alias DoS）；⚠ file-nginx-rate-limiting 在 file/ 协议目录 ⇒ 生产链恒不执行 ⇒ 不背书；无速率绕过/JWT 重放模板 ⇒ 限流与重放面仍自研 |
| api_version | partial | none | ❌ 未接线 | — | NOT：无同事实模板（批次8 实文核对）；跨版本端点共存/头降级判定纯自研 |
| auth_enumeration | partial | nuclei | ❌ 未接线 | nuclei gitlab-api-user-enum（medium）/ gitlab-user-enum（info）/ gitea-userenum（low）/ drupal-user-enum-ajax（info），均在 http/misconfiguration/ ⇒ 暴露面板线放行 ⇒ 模式C；⚠ 只覆盖单产品 API/后台枚举，通用登录表单响应差分与时序差分无模板 ⇒ 覆盖面窄于引擎 | gitlab-api-user-enum（medium）/ gitlab-user-enum（info）/ gitea-userenum（low）/ drupal-user-enum-ajax（info），均在 http/misconfiguration/ ⇒ 暴露面板线放行 ⇒ 模式C；只覆盖单产品 API 枚举，通用登录表单响应/时序差分无模板 ⇒ 覆盖面窄于引擎 |
| backend_component_cve | partial | （无版本区间模板，NOT） | ❌ 未接线 | （2026-11-22 批次9 核对，NOT）全库 0 条版本区间模板（version_lt / version_gte 均 0 命中）⇒ 后端组件版本判定纯自研 | 全库 0 条 version_lt/version_gte 版本区间模板 ⇒ 后端组件版本判定纯自研 |
| cache_poison | partial | nuclei | ✅ nuclei | nuclei cache-poisoning（已接线（模式C，2026-11-22）；http/vulnerabilities/generic/ severity=low，TLS/低档线放行；matcher=两阶段回放：带注入头（X-Forwarded-Host 等）请求后第二次无注入头请求的响应仍含注入值 ⇒ 与引擎 _test_cache_poisoning 头反射线同一回放同一事实 ⇒ 同源对齐，范围 same-origin；只给「缓存投毒-头反射」行补出处，不改档位、不闭嘴；响应差异(Info)/Cache-Control 静态线/缓存欺骗/键污染行不背书；cache-poisoning-xss 与 nextjs/wordpress 产品变体不接） | cache-poisoning（generic/ low，TLS 线放行）——已接线（模式C，2026-11-22）：同源背书「缓存投毒-头反射」行；cache-poisoning-xss 与产品变体不接；欺骗/键污染/Cache-Control 静态线自研 |
| cloud_container_exposure | partial | nuclei / trivy k8s | ❌ 未接线 | nuclei unauth-etcd-server（2026-11-22 批次11 核对；http/misconfiguration/kubernetes/ severity=high，暴露面板线放行；GET /v2/keys/ ⇒ body 含 "node":/"key:" ⇒ 模式C，但只判 etcd 一面）；⚠ metadata-service-aws/azure/gcp（http/misconfiguration/proxy/ severity=critical）判「代理转发型元数据滥用」≠ 目标自身元数据 ⇒ 不背书；⚠ cloud/ 663 条不在生产链 _want ⇒ 恒不执行=假覆盖；活体元数据探测仍自研（trivy k8s 只做镜像配置审计） | unauth-etcd-server（http/misconfiguration/kubernetes/，high；GET /v2/keys/ ⇒ body 含 "node":/"key":，模式C，暴露面板线放行）——只判 etcd 一面；⚠ metadata-service-{aws,azure,gcp}（http/misconfiguration/proxy/，critical）判代理转发型元数据滥用 ≠ 目标自身元数据 ⇒ 不背书；⚠ cloud/ 663 条不在生产链 _want ⇒ 恒不执行=假覆盖；活体元数据探测仍自研 |
| cmdi | partial | nuclei | ✅ nuclei | nuclei header-command-injection（已接线（模式C，2026-11-23，有限接线）；http/fuzzing/ severity=critical，CVE 线 critical,high 放行；matcher=请求头注入 ⇒ 响应体含 uid=/gid=/groups= 或 root:.*:0:0，与引擎 _CMD_EXEC_SIGNS 汇点 token 完全重叠 ⇒ 只给「命令注入-CMD执行」且 evidence 含 uid=/gid=/root:x:0:0 的行补出处，scope=cross-vector-same-sink（模板通道=请求头，引擎通道=query 参数，向量不同）；时间盲注/疑似行不背书；⚠ unix-command-injection 在 dast/vulnerabilities/injection/ 需 -dast ⇒ 恒不执行，不背书；参数/延时/OOB 通道仍自研） | header-command-injection（http/fuzzing/，critical；请求头注入 ⇒ body 含 uid=/gid=/groups=）——已接线（模式C，2026-11-23，cross-vector-same-sink 汇点互证），CVE 线 critical,high 放行；⚠ unix-command-injection 在 dast/ 需 -dast ⇒ 恒不执行 ⇒ 不背书；只判头注入一支，参数/延时/OOB 通道仍自研 |
| cors | partial | nuclei | ✅ nuclei | nuclei cors-misconfig（已接线（模式C，2026-11-23）；http/vulnerabilities/generic/cors-misconfig.yaml severity=info，TLS 索引线 + 低档文件线（2026-11-23 加线）放行；matcher=ACAO 回显攻击 Origin AND ACAC:true；只给「CORS Origin 反射」且 acac=true 的行补出处（origin 级，scope same-origin），通配/白名单/null/方法/头/Max-Age 语义仍自研） | nuclei cors-misconfig——已接线（模式C，2026-11-23）：同 origin 背书「CORS Origin 反射」且 ACAC:true 行（模板 matcher 要求反射+凭据）；通配/白名单/null/方法/头/Max-Age 仍自研 |
| crlf | partial | nuclei | ✅ nuclei | nuclei crlf-injection-generic（已接线（模式C，2026-11-23）；http/vulnerabilities/generic/crlf-injection-generic.yaml severity=low，由 TLS 索引线/低档文件线（severity=low,info）放行；matcher 与 dast 版逐字相同（Set-Cookie 响应头注入，8 探针含 %E5%98%8D unicode 变体）；给「CRLF注入-响应拆分/编码绕过」行补出处——引擎行事实=新响应头出现（_header_injection_hit）与模板同一汇点，payload token 不同 ⇒ 按「同 origin+同汇点通道」对齐（scope same-origin）；模板 low 不降引擎 Critical/High；body 弱回显/日志伪造引擎不产出；⚠ dast/vulnerabilities/crlf/ 那条需 -dast ⇒ 恒不执行，不背书） | nuclei crlf-injection-generic（http/vulnerabilities/generic/，low；matcher 与 dast 版逐字相同，已加入低档文件线与 TLS 线）——已接线（模式C，2026-11-23）：同 origin+CRLF→响应头注入汇点背书「响应拆分/编码绕过」行；⚠ dast/vulnerabilities/crlf/ 需 -dast ⇒ 恒不执行 |
| csrf | partial | （无 CSRF 防护缺失模板，NOT） | ❌ 未接线 | — | 有 token 即跳过/无 token 判定纯自研；csrfguard-detect 判组件部署≠缺失 |
| deep_chimera | partial | none | ❌ 未接线 | — | NOT：无同事实模板（批次8 实文核对）；多层编码剥离判定纯自研 |
| dependency_manifest | partial | osv-scanner（未声明） | ❌ 未接线 | 已接线（模式C，2026-11-22）：只给「依赖清单泄露（依赖审计：信息暴露）」行补工具出处，危险依赖版本行不背书（模板判不了版本区间）；清单暴露模板 25 个，25/25 均在暴露面板线切片覆盖范围内（面板线切片含 http/exposures 与 http/misconfiguration，severity 覆盖 critical,high,medium,low,info 且 exclude_severity 为空）：http/exposures/configs 8 个 — package-json,composer-config,pipfile-config,pyproject-toml,python-setup-config,maven-settings-xml-exposure,nuget-config-exposure,symfony-lock-exposure；http/exposures/files 16 个 — yarn-lock,yarn-integrity-disclosure,pnpm-lock,bun-lock,npm-shrinkwrap-exposure,python-requirements-disclosure,pipfile-lock,pyproject-disclosure,go-mod-disclosure,github-gemfile-files,cargo-toml-file,cargo-lock-package,bower-json,gradle-libs,nuget-package-config,pear-registry-exposed；http/misconfiguration 1 个 — typo3-composer；缺口：pom.xml、go.sum、poetry.lock、uv.lock、flake.lock、mix.lock、ivy.xml、*.csproj、build.gradle、environment.yml 等清单无模板 ⇒ 版本/危险依赖判定纯自研 | SBOM 级 CVE 应走 osv/grype；nuclei 只覆盖清单暴露一支（25 个清单暴露模板，25/25 均在暴露面板线切片内）——已接线（模式C，2026-11-22）：只给「依赖清单泄露（依赖审计：信息暴露）」行补工具出处，危险依赖版本行不背书（模板判不了版本区间）；pom.xml、go.sum、poetry.lock、uv.lock、flake.lock、mix.lock、ivy.xml、*.csproj、build.gradle、environment.yml 等清单无模板 ⇒ 版本/危险依赖判定纯自研 |
| deserialization | partial | nuclei / ysoserial（载荷生成） | ❌ 未接线 | nuclei smartbi-deserialization（2026-11-22 批次11 核对；http/vulnerabilities/smartbi/ severity=high，CVE 线放行；matcher=body 含 "H~CxOm~" ⇒ 产品线同一事实 ⇒ 模式C）；⚠ shiro-deserialization-detection（severity=unknown）⇒ 任何白名单不可达；通用 CWE-502 模板全在 http/cves ⇒ 默认不加载 ⇒ 通用反序列化（pickle/O:/rO0AB）判定纯自研（ysoserial 只作载荷生成） | smartbi-deserialization（http/vulnerabilities/smartbi/，high；body 含 "H~CxOm~"，模式C，CVE 线放行）——仅产品线；⚠ shiro-deserialization-detection（severity=unknown）⇒ 不可达；通用 CWE-502 模板全在 http/cves ⇒ 默认不加载 ⇒ 通用反序列化判定纯自研（ysoserial 只作载荷生成） |
| dns_security | partial | nuclei dns | ❌ 未接线 | — | nuclei dns 31 条 |
| dotnet_deserialization | partial | （无通用.NET反序列化模板，NOT） | ❌ 未接线 | （2026-11-22 批次9 核对，NOT）库内 .NET 反序列化命中全为 CVE 专用（http/cves/2026/CVE-2026-58644、2025/CVE-2025-{49533,53770,53771}、2021/CVE-2021-{26295,35464}），cves 目录默认不加载 ⇒ .NET 反序列化通用判定纯自研 | 库内命中全为 CVE 专用（http/cves/），cves 目录默认不加载 ⇒ .NET 反序列化通用判定纯自研 |
| el_injection | partial | （无EL注入模板，NOT） | ❌ 未接线 | （2026-11-22 批次9 核对，NOT）仅 expressionengine-detect（technologies/）与 expression-engine-exception（exposures/logs/ 错误页 info）⇒ 均非注入判定，EL 注入纯自研 | 仅 expressionengine-detect 与 expression-engine-exception（错误页 info）⇒ 非注入判定，EL 注入纯自研 |
| fastjson_deserialization | partial | nuclei | ❌ 未接线 | （2026-11-22 批次9 核对，假覆盖不背书）fastjson-1-2-{24,41,42,43,47,62,67,68}-rce 在 http/vulnerabilities/fastjson/ severity=critical（CVE 线可加载），但判据纯 interactsh DNS 回连；本机 .env NUCLEI_NO_INTERACTSH=1 ⇒ 生产链加 -no-interactsh ⇒ 8 条恒不命中=假覆盖，不作背书；引擎 autoType 载荷回显指纹纯自研；另 http/vulnerabilities/hikvision/hikvision-fastjson-rce、http/vulnerabilities/other/vlife-fastjson-rce、http/vulnerabilities/seeyon/seeyon-oa-fastjson-rce 3 条产品线模板同为 interactsh 判据 ⇒ 同恒不命中；库内无带内 fastjson RCE 判据模板（http/technologies/fastjson-version.yaml 仅版本指纹） | 8 条 critical 全靠 interactsh 回连；本机 NUCLEI_NO_INTERACTSH=1 ⇒ 恒不命中=假覆盖；引擎 autoType 回显指纹纯自研 |
| file_upload | partial | nuclei | ❌ 未接线 | nuclei exposed-jquery-file-upload（http/misconfiguration/ severity=critical，CVE 线放行；GET /jquery-file-upload/server/php/ ⇒ body 以 {"files": 开头）+ exposed-file-upload-form（http/miscellaneous/ severity=info，低档文件线放行；页面含 type="file" 且 id="file"）⇒ 模式C；⚠ 只判「暴露表单/端点」，不测文件类型与内容校验 ⇒ 覆盖面窄于引擎 | exposed-jquery-file-upload（http/misconfiguration/，critical；body 以 {"files": 开头）+ exposed-file-upload-form（http/miscellaneous/，info；页面含 type="file"）⇒ 模式C（CVE 线 + 低档文件线放行）；模板只判「暴露表单/端点」，不测文件类型与内容校验 ⇒ 覆盖面窄于引擎 |
| graphql | partial | nuclei | ✅ nuclei | 已接线（模式C，2026-11-23）：graphql-alias-batching / graphql-array-batching / graphql-field-suggestion（info）+ graphiql-exposure / graphql-voyager / apollo-sandbox-ui-exposed（low）六条，http/misconfiguration/ 面板线放行；origin 级对齐（模板恒打 /graphql、/api/graphql 固定路径，引擎端点是真实发现端点）；只给「别名碰撞攻击 / 请求级批量 / 字段建议泄漏 / 端点发现」行补出处；内省开启/递归查询/敏感字段/IDOR 无同事实模板 ⇒ 不背书；graphql-playground severity=unknown ⇒ 不可达不接；get-method / directive-overloading 无对应引擎 finding ⇒ 不接；无 introspection 模板、无注入测试 ⇒ 覆盖面窄于引擎 | http/misconfiguration/graphql/ 9 条：alias-batching / array-batching / get-method / field-suggestion / directive-overloading（info）+ graphiql-exposure / graphql-voyager / apollo-sandbox（low）+ graphql-playground（unknown ⇒ 不可达）；info/low 由暴露面板线放行 ⇒ 已接线（模式C，2026-11-23，origin 级背书批量/建议/端点发现行）；无 introspection 模板、无注入测试 ⇒ 覆盖面窄于引擎 |
| host_header | partial | nuclei | ✅ nuclei | nuclei host-header-injection（已接线（模式C，2026-11-22）；http/vulnerabilities/generic/ severity=info，TLS/低档线放行；matcher=GET BaseURL 带 Host: {{randstr}}.tld ⇒ 响应体回显注入主机名且 200，与引擎 _test_host_reflection 的 Host 头探针同事实同通道 ⇒ 同源对齐，范围 same-origin；只给「Host 头反射」行补 judged_by/template_id/tool_severity/tool_endorsement_scope，不改 severity/type/confidence、不新增条目、不闭嘴；重定向劫持/vhost/密码重置/缓存投毒提示行不背书） | host-header-injection（generic/ info，TLS 线放行）——已接线（模式C，2026-11-22）：同源背书「Host 头反射」行；重定向/重置/vhost 自研 |
| http2_ws | partial | nuclei | ❌ 未接线 | — | nuclei http2/websocket 模板 |
| info_leak | partial | nuclei | ✅ nuclei | nuclei git-config / exposed-svn / svn-wc-db（medium）/ exposed-gitignore / idea-folder-exposure（info）/ ds-store-file（low），均在 http/exposures/configs 与 http/exposures/files ⇒ 暴露面板线放行 ⇒ 模式C（2026-11-22 批次11 核对）；.env 另由 generic-env（generic/ severity=high，CVE 线放行，模式A）覆盖 ⇒ 实测 .env 有模板；⚠ .aws/.ssh/.bash_history 无模板 ⇒ 覆盖面窄于引擎；另 express-stack-trace + dont-panic-traceback（misconfiguration/ 通用 traceback，面板线放行）+ flask-debug-toolbar/django-debug-exposure/struts-debug-mode 等框架 debug 模板（只追加；不得按 "debug" 子串批量接 id）；2026-11-23 追加接线：security-txt/robots-txt/robots-txt-endpoint/sitemap-detect/dir-listing/directory-listing/email-extractor 七模板（http/miscellaneous/ 整目录双线放行）——信息文件行 path 级精确对齐背书（security.txt 行为本日新增事实行），目录列表行限根路径，email 行同 URL 同命题 | git-config / exposed-svn / svn-wc-db（medium）/ exposed-gitignore / idea-folder-exposure（info）/ ds-store-file（low），均在 http/exposures/configs 与 http/exposures/files ⇒ 暴露面板线放行 ⇒ 模式C；.env 另由 generic-env（generic/ high，CVE 线放行，批次7 模式A）覆盖 ⇒ 实测 .env 有模板；⚠ .aws/.ssh/.bash_history 无模板 ⇒ 覆盖面窄于引擎，业务语义泄露自研 |
| js_library_cve | partial | （无JS库版本CVE模板，NOT） | ❌ 未接线 | （2026-11-22 批次11 核对，NOT）js-libraries-detect 在 headless/technologies/（info，需 -headless ⇒ 生产链恒不执行=假覆盖，且只做版本指纹不做 CVE 映射）；JS 框架版本→CVE 映射模板全在 http/cves ⇒ 默认不加载；http/technologies/ 指纹模板多 info ⇒ 被 CVE 线 critical,high 滤掉 ⇒ 无版本→CVE 映射模板 ⇒ 版本→CVE 判定纯自研 | js-libraries-detect 在 headless/technologies/（info，需求 -headless ⇒ 生产链恒不执行=假覆盖）；JS 框架 CVE 映射模板全在 http/cves ⇒ 默认不加载；http/technologies/ 指纹模板多 info ⇒ 被 CVE 线 critical,high 滤掉 ⇒ 无版本→CVE 映射模板，结论 NOT ⇒ 版本→CVE 判定纯自研 |
| jwt | partial | nuclei | ❌ 未接线 | nuclei genieacs-default-jwt（2026-11-22 批次11 核对；http/misconfiguration/ severity=high，CVE 线 + 暴露面板线放行；matcher=body 含 "provision":/"provisionArgs": 与 JWT Secret 提示 ⇒ 固定默认密钥同一事实 ⇒ 模式C）；⚠ 通用弱密钥/alg:none/KID/JKU 模板只在 http/cves ⇒ 默认不加载；jwt-token（http/exposures/tokens/generic/ severity=unknown 且无 matcher）⇒ 任何白名单不可达 ⇒ 两条都不背书；JWT 攻击判定主体仍自研 | genieacs-default-jwt（http/misconfiguration/，high；固定默认密钥 ⇒ body 含 provision/provisionArgs 与 JWT Secret 提示，模式C，CVE 线 + 暴露面板线放行）；⚠ 通用弱密钥/alg:none/KID/JKU 模板只在 http/cves ⇒ 默认不加载；jwt-token（http/exposures/tokens/generic/，severity=unknown 且无 matcher）⇒ 任何 severity 白名单不可达 ⇒ 不背书；JWT 攻击判定主体仍自研 |
| ldap | partial | （无 LDAP 注入模板，NOT） | ❌ 未接线 | （2026-11-22 批次11 核对，NOT）库内 ldap 命中 14 条全是另一事实：http/cves 产品 CVE（LDAP 作 RCE 向量）+ LDAP 管理面板暴露（ldap-account-manager-panel / phpldapadmin-panel / unauth-ldap-account-manager）+ 域信息泄露（glpi-status-ldap-domain-disclosure）+ 产品 XSS（phpldapadmin-xss / ldap-wp-login-xss）⇒ 无 LDAP filter 注入模板 ⇒ LDAP 注入判定纯自研 | 库内 ldap 命中 14 条全是另一事实：http/cves 产品 CVE（LDAP 作 RCE 向量）+ LDAP 管理面板暴露（ldap-account-manager-panel / phpldapadmin-panel / unauth-ldap-account-manager）+ 域信息泄露（glpi-status-ldap-domain-disclosure）+ 产品 XSS（phpldapadmin-xss / ldap-wp-login-xss）⇒ 无 LDAP filter 注入模板 ⇒ LDAP 注入判定纯自研 |
| lfi | partial | nuclei | ✅ nuclei | nuclei generic-linux-lfi + generic-windows-lfi + generic-j2ee-lfi（已接线（模式C，2026-11-22）；http/vulnerabilities/generic/ severity=high，CVE 线加载 http/ 全部二级目录 ⇒ 可放行；matcher 为规范文件内容回显 root:x:0:0/win.ini/web.xml，与引擎 FILE_INCLUDE_INDICATORS 强证据线同事实；high 不降引擎 High；.env/Base64/目录列表/php://filter 通道仍自研；⚠ dast/vulnerabilities/lfi/ 三条需 -dast ⇒ 恒不执行，不背书） | nuclei generic-linux-lfi + generic-windows-lfi + generic-j2ee-lfi（http/vulnerabilities/generic/，high）——已接线（模式C，2026-11-22）：只给 file_read=True 的明文文件内容回显行补工具出处，不改档位、不闭嘴；⚠ dast/ 三条需 -dast ⇒ 恒不执行；.env/Base64/目录列表通道仍自研 |
| log4shell | partial | 自研 | ❌ 未接线 | — | nuclei 官方 Log4Shell 模板判据纯 interactsh 且官方两条在 http/cves 默认不加载 ⇒ 本机恒不命中=假覆盖；库内无带内替代模板 ⇒ 引擎 lookup 内联回显指纹 + 时序侧信道 + 本机 selfhost 回环三层自研 |
| oauth | partial | nuclei | ✅ nuclei | nuclei oauth-authorization-server-exposure（已接线（模式C，2026-11-23）；http/miscellaneous/oauth-authorization-server-exposure.yaml severity=info，TLS 索引线 + 低档文件线整目录放行；matcher=GET /.well-known/oauth-authorization-server ⇒ body 含 issuer+authorization_endpoint 且 200；只给「OAuth 端点发现」行补出处——模板探 RFC 8414 元数据端点、引擎探 authorize/token ⇒ 路径不同，按同主机 OAuth 暴露面 origin 级对齐（scope same-origin，同 graphql graphiql-exposure 先例）；redirect_uri 绕过/scope/client_id 授权流行无同事实模板不背书；ssrf-via-oauth-misconfig（medium）两条线滤掉 medium 刻意不接） | oauth-authorization-server-exposure（info，TLS/低档线放行）——已接线（模式C，2026-11-23）：origin 级背书「OAuth 端点发现」行（同 graphql graphiql-exposure 先例）；ssrf-via-oauth-misconfig（medium，interactsh）刻意不接——两条线 severity=low,info 滤掉 medium ⇒ 永不命中的假覆盖（springboot-actuator 同型）；OAuth 授权流语义判定仍自研 |
| open_redirect | partial | nuclei | ✅ nuclei | nuclei open-redirect-generic（已接线（模式C，2026-11-22）；http/vulnerabilities/generic/ severity=medium，medium 档定向 nuclei 线（_med_slices 含 http/vulnerabilities）已真加载 ⇒ 不再是假覆盖；matcher 只看本目标响应的 Location 头含 oast.me 字面量 ⇒ 无外部回连依赖；模板事实=根路径族 GET /<payload> ⇒ 3xx 且 Location 含 oast.me，引擎事实=recon 端点+真实参数 ⇒ Location 含外部域名 ⇒ payload 域不同，不能按端点/参数名比对，只按「同一主机+同一通道（Location 头）」对齐；只给 Location 通道行补 judged_by/template_id/tool_severity/tool_endorsement_scope，不改 severity/type/confidence、不新增条目、不闭嘴；Meta/JS/JSON 回显与 Low 疑似行不背书；⚠ dast/vulnerabilities/redirect/ 两条需 -dast ⇒ 恒不执行，不背书） | open-redirect-generic（http/vulnerabilities/generic/，medium）——已接线（模式C，2026-11-22）：只给 Location 通道行补工具出处，不改档位、不闭嘴；背书粒度=同一主机+同一通道（Location 头），Meta/JS/JSON 回显与 Low 疑似行不背书；⚠ dast/vulnerabilities/redirect/ 需 -dast ⇒ 恒不执行，不背书 |
| parsing_shadow | partial | nuclei | ❌ 未接线 | nuclei nginx-status-403-bypass（模式C；http/misconfiguration/nginx/ severity=low）+ apache-tomcat-manager-path-normalization（模式C；http/misconfiguration/apache/ severity=info）；只背书路径变体绕过拒绝这一支，鉴权布尔参数/HPP 分支仍自研 | nuclei nginx-status-403-bypass + apache-tomcat-manager-path-normalization（模式C；http/misconfiguration/ low+info，面板线放行）；鉴权语义分歧/HPP 仍自研 |
| phishing_domain | partial | （无同事实钓鱼域名模板，NOT） | ❌ 未接线 | （2026-11-22 批次11 核对，NOT）http/osint/phishing/ 400 条（severity=info 399 + 1 条未写 severity，0 条 critical/high）且判「页面内容像某品牌」＝另一事实；http/osint 只在 CVE 线（critical,high）可达 ⇒ 该目录恒不可达 ⇒ 无同形字/typosquat 同事实模板 ⇒ 同形字域名枚举仍自研（dnstwist 未在治目声明） | http/osint/phishing/ 400 条（severity=info 399 + 1 条未写 severity，0 条 critical/high）且判「页面内容像某品牌」＝另一事实；http/osint 只在 CVE 线（critical,high）可达 ⇒ 该目录恒不可达 ⇒ 无同事实（同形字/typosquat 域名）模板 ⇒ NOT ⇒ 同形字域名枚举仍自研（dnstwist 未在治目声明） |
| protocol_fuzz | partial | （无协议层 fuzz 模板，NOT） | ❌ 未接线 | （2026-11-22 批次11 核对，NOT）http/fuzzing/ 12 条全是 HTTP 层 fuzz（header-command-injection / cache-poisoning-fuzz / linux-lfi-fuzzing / windows-lfi-fuzzing / prestashop-module-fuzz / waf-fuzz / mdb-database-file / ssrf-via-proxy / wordpress-* / xff-403-bypass），network/**/fuzz 实测 0 条 ⇒ 无协议层畸形报文模板 ⇒ NOT；ffuf 是目录爆破（capability=dir_brute）≠ 协议 fuzz ⇒ 协议层 fuzz 判定纯自研 | http/fuzzing/ 12 条全是 HTTP 层 fuzz（header-command-injection/cache-poisoning-fuzz/linux-lfi-fuzzing/windows-lfi-fuzzing/prestashop-module-fuzz/waf-fuzz/mdb-database-file/ssrf-via-proxy/wordpress-*/xff-403-bypass），network/**/fuzz 实测 0 条 ⇒ 无协议层畸形报文模板 ⇒ NOT；ffuf 是目录爆破（capability=dir_brute）≠ 协议 fuzz ⇒ 协议层 fuzz 判定纯自研 |
| prototype_pollution | partial | （无原型污染模板，NOT） | ❌ 未接线 | （2026-11-22 批次11 核对，NOT）唯一模板 prototype-pollution-check 在 headless/（severity=medium），nuclei 执行 headless 模板需 -headless，而生产链 args 从不传该开关 ⇒ 恒不执行=假覆盖 ⇒ 不背书 ⇒ 原型污染判定纯自研 | 唯一模板 prototype-pollution-check 在 headless/（medium）；生产链从不传 -headless ⇒ 恒不执行=假覆盖 ⇒ 不背书/结论 NOT ⇒ 原型污染判定纯自研 |
| re_static | partial | （无静态分析模板，NOT） | ❌ 未接线 | （2026-11-22 批次11 核对，NOT）全库 0 条 PE/ELF/Mach-O/APK/DEX/YARA 静态分析模板 ⇒ nuclei 侧无同事实模板 ⇒ NOT；二进制/APK 静态判定纯自研（源码侧另走 SAST：semgrep / codeql，治目已声明 capability=sast） | 全库 0 条 PE/ELF/Mach-O/APK/DEX/YARA 静态分析模板 ⇒ nuclei 侧无同事实模板 ⇒ NOT；二进制/APK 静态判定纯自研（源码侧另走 SAST：semgrep / codeql，治目已声明 capability=sast） |
| request_smuggling | partial | nuclei | ✅ nuclei | cl-te-http-smuggling.yaml（http/vulnerabilities/smuggling/，low）：matcher=第二响应含 GPOST（CL.TE desync）；判定性复现需前后端分离靶场，基线以 CHECK_ONLY 记录 | cl-te-http-smuggling（smuggling/ low，TLS/低档线双线放行）——已接线（模式C，2026-11-23）：同 origin 背书「CL.TE确认」行（含边缘页 Info 变体）；te-cl 引擎无 TE.CL 探针行不接；h2c 自研 |
| rfi | partial | （无通用RFI模板，NOT） | ❌ 未接线 | （2026-11-22 批次9 核对，NOT）库内唯一通用 RFI 模板 generic-rfi 在 dast/vulnerabilities/rfi/（需 -dast ⇒ 恒不执行），且 payload 指向外部 rfi.nessus.org ⇒ 恒不命中；http/ 下其余 rfi 命中均为产品固定端点 ⇒ 引擎 getaddrinfo 弱证据线纯自研 | 库内唯一通用模板 generic-rfi 需 -dast 且依赖外部 rfi.nessus.org ⇒ 恒不命中；其余命中均为产品固定端点 ⇒ 引擎 getaddrinfo 弱证据线纯自研 |
| security_headers | partial | nuclei / nikto | ❌ 未接线 | — | 缺失/弱值主判线交 nuclei（模式A）；includeSubDomains/Cookie/评分线自研 |
| shiro_rememberme | partial | nuclei | ✅ nuclei | nuclei shiro-detect（模式C 背书；http/technologies/shiro-detect.yaml severity=info，由 TLS 索引线放行——2026-11-23 修复 exclude_severity 漏传前该模板实际被运行时排除，修复后切片才真满足；matcher=word header "rememberMe=deleteMe" 与引擎同通道同一事实；模板 info 不降引擎 Medium；CVE-2016-4437 不接——interactsh+默认密钥，永不命中=假覆盖） | nuclei shiro-detect（模式C，已接线；http/technologies/ info 由 TLS 索引线放行）；CVE-2016-4437 不接——interactsh+默认密钥 ⇒ 恒不命中 |
| source_code_leak | partial | nuclei | ✅ nuclei | nuclei git-config/exposed-svn/svn-wc-db/ds-store-file/exposed-gitignore/idea-folder-exposure（模式C 背书；切片 http/exposures 实测递归 707 条） | nuclei exposures 覆盖常见 .git/.svn；混淆目录仍自研 |
| spring4shell | partial | nuclei | ❌ 未接线 | nuclei CVE-2022-22965（2026-11-22 批次9 核对；http/cves/2022/ severity=critical，需定向 -id 行放行 http/cves/2022/CVE-2022-22965.yaml；matcher 为 interactsh OAST 回连，与引擎「class.module 参数引起 Spring 绑定异常」报错指纹不同事实 ⇒ 只能模式C；且本机 -no-interactsh ⇒ 恒不命中；库内另有 dast/cves/2022/CVE-2022-22965.yaml 变体但 dast 需 -dast ⇒ 生产链不执行 ⇒ 双重失效；库内无非 OAST 的 spring4shell 判据模板） | CVE-2022-22965（http/cves/2022/，critical）OAST 回连 vs 引擎 class.module 报错指纹 ⇒ 模式C；需定向行放行且本机 -no-interactsh ⇒ 恒不命中 |
| spring_cloud_gateway | partial | nuclei | ✅ nuclei | nuclei springboot-gateway（已接线（模式C，2026-11-22）；http/misconfiguration/springboot/ severity=medium，暴露面板线含 http/misconfiguration ⇒ 放行；matcher 要求响应头 application/json 且只探 2 条路径，引擎探 3 条路径 ⇒ 模板结论不是引擎结论的超集 ⇒ 只追加不替代：同一路径命中才给引擎行补 judged_by/template_id/tool_severity，不改 severity/type/confidence、不新增条目、不闭嘴） | nuclei springboot-gateway（http/misconfiguration/springboot/，medium）覆盖面窄于引擎（要求 application/json 响应头 + 2 路径 vs 引擎 3 路径）⇒ 已接线（模式C，2026-11-22）：只在同一路径上给引擎行补工具出处，不改档位、不闭嘴；暴露面板线已放行 misconfiguration |
| ssi_injection | partial | （无SSI注入模板，NOT） | ❌ 未接线 | （2026-11-22 批次9 核对，NOT）全库 0 条 server-side include 模板 ⇒ SSI 注入判定纯自研 | 全库 0 条 server-side include 模板 ⇒ SSI 注入判定纯自研 |
| ssrf | partial | nuclei + interactsh | ✅ nuclei, interactsh | （2026-11-22 批次10 核对：模式C 背书在本机恒不命中，不作背书）nuclei oob-param-based-interaction / oob-header-based-interaction / request-based-interaction / xmlrpc-pingback-ssrf 判据全为 interactsh（http/vulnerabilities/generic/ severity=info，由 TLS 索引线放行）；本机 .env NUCLEI_NO_INTERACTSH=1 ⇒ 生产链加 -no-interactsh ⇒ 加载但恒不命中=假覆盖；xmlrpc-pingback 是 WP 专用另一件事；引擎 OOB 实判走自研本机 selfhost 回环（core/oob_channel.py） | nuclei OAST 模板（oob-param-based-interaction 等）判据纯 interactsh ⇒ 本机 -no-interactsh 恒不命中=背书失效；OOB 实判走自研本机 selfhost 回环（core/oob_channel.py）；内网可达性推导仍自研 |
| ssti | partial | nuclei | ✅ nuclei | nuclei twig-php-ssti（已接线（模式C，2026-11-22）；http/vulnerabilities/other/ severity=high，CVE 线加载 http/ 全部二级目录 ⇒ 可放行；matcher 为算术带内回显 {{1337*1338}}→1788906 且 status≠404，与引擎 L1 同一事实；仅 Twig + 固定参数 search_key 一支，引擎覆盖 16 种模板引擎 ⇒ 其余通道仍自研；⚠ dast/vulnerabilities/ssti/ 实为 24 个文件需 -dast ⇒ 恒不执行，不背书） | nuclei twig-php-ssti（http/vulnerabilities/other/，high）算术带内回显与引擎 L1 同一事实⇒已接线（模式C，2026-11-22）：只给 calc_verified 的 L1 行补工具出处，L2/L3 不背书；仅 Twig+固定参数一支，16 种引擎其余通道仍自研；⚠ dast/vulnerabilities/ssti/* 需 -dast ⇒ 恒不执行 |
| state_chain | partial | none | ❌ 未接线 | — | NOT：无同事实模板（批次8 实文核对）；二阶/越序判定纯自研 |
| struts2_ognl | partial | （无通用Struts2 OGNL模板，NOT） | ❌ 未接线 | （2026-11-22 批次9 核对，NOT）struts-ognl-console.yaml severity=unknown ⇒ 任何 -severity 白名单都不可达；真模板 CVE-2017-5638 / CVE-2018-11776 在 http/cves/ 而 cves 目录默认不加载 ⇒ Struts2 OGNL 判定纯自研 | struts-ognl-console severity=unknown ⇒ 任何 severity 白名单不可达；真模板在 http/cves/ 默认不加载 ⇒ Struts2 OGNL 判定纯自研 |
| tls_security | partial | nuclei | ✅ nuclei | nuclei ssl: expired-ssl/self-signed-ssl/untrusted-root/mismatched/revoked/weak-cipher-suites（模式C 背书，模板 low 不降引擎 High；2026-11-23：TLS 线 exclude_severity 漏传已修——info 档模板（mismatched 等 32 个）与 shiro-detect/oob-param 此前被 -exclude-severity info 运行时排除；背书表死键 tls_cert_mismatch 已改名 tls_cert_hostname_mismatch 与引擎产出 type 对齐；tls-version/deprecated-tls 只有 extractor 无 matcher） | nuclei ssl 六件套已按模式C 背书；2026-11-23 修复 TLS 线 exclude_severity 漏传（info 档此前被默认排除）+ 死键 tls_cert_mismatch 改名 tls_cert_hostname_mismatch；密码套件矩阵仍由引擎自研（tls-version/deprecated-tls 无 matcher） |
| verb_tampering | partial | nuclei | ✅ nuclei | nuclei http-trace（已接线（模式C，2026-11-22）；http/miscellaneous/http-trace.yaml severity=info；matcher=①TRACE 响应体含 "TRACE / HTTP" ②OPTIONS 的 Allow 头含 TRACE ⇒ 与引擎 OPTIONS→Allow→TRACE 同一事实同一通道；info 不降引擎 Medium；只给「TRACE 开启」行补 judged_by/template_id/tool_severity/tool_endorsement_scope（same-origin），不改 severity/type/confidence、不新增条目、不闭嘴；⚠ 只判 TRACE，不判 PUT/DELETE ⇒ 覆盖面窄于引擎，其余支仍自研；options-method 只有 extractor 无 matcher，不接） | http-trace（http/miscellaneous/，info；TRACE/OPTIONS ⇒ body 含 "TRACE / HTTP" 或 Allow 头含 TRACE）——已接线（模式C，2026-11-22）：同源背书「TRACE 开启」行；低档文件线放行该文件与 http/miscellaneous 整目录；模板只判 TRACE，不判 PUT/DELETE ⇒ 覆盖面窄于引擎，其余支仍自研 |
| view_state | partial | （无ViewState模板，NOT） | ❌ 未接线 | （2026-11-22 批次9 核对，NOT）全库 0 条 ViewState MAC 校验模板（enablemacvalidation / mac validation 均 0 命中）⇒ ViewState 反序列化判定纯自研 | 全库 0 条 ViewState MAC 校验模板 ⇒ ViewState 反序列化判定纯自研 |
| weak_credential | partial | nuclei default-logins | ❌ 未接线 | — | nuclei 默认口令模板 307 条可作主判据；我们的基线差分可作补充 |
| web_cache_deception | partial | （无 Web 缓存欺骗模板，NOT） | ❌ 未接线 | （2026-11-22 批次11 核对，NOT）全库 0 条 cache deception 模板；cache 类命中全是另一事实（http/fuzzing/cache-poisoning-fuzz、generic/cache-poisoning(+xss)、akamai/cdn 缓存投毒）⇒ 缓存欺骗判定纯自研 | 全库 0 条 cache deception 模板；cache 类命中全是另一事实（http/fuzzing/cache-poisoning-fuzz、generic/cache-poisoning(+xss)、akamai/cdn 缓存投毒）⇒ 缓存欺骗判定纯自研 |
| xpath_injection | partial | （无 XPath 注入模板，NOT） | ❌ 未接线 | （2026-11-22 批次11 核对，NOT）全库 0 条 xpath 模板（此前命中的 2 条 cucm 是 XML API 枚举的 "xml" 子串误撞）⇒ XPath 注入判定纯自研 | 全库 0 条 xpath 模板（实测文件名检索 0 命中）；此前命中的 2 条 cucm 是 XML API 枚举（"xml" 子串误撞）⇒ XPath 注入判定纯自研 |
| xss | partial | dalfox / nuclei | ✅ nuclei | 已接线（模式C，2026-11-23）：top-xss-params（http/vulnerabilities/generic/ severity=high，CVE 线放行；38 参数 × svg/onload 载荷回显）背书「XSS-反射型」行 + xss-fuzz（同目录 severity=medium，medium 定向线放行）背书「XSS-JS执行」行 + xss-uri-reflected（同目录 severity=low，2026-11-23 收尾加线：TLS/低档白名单显式加载该文件）背书「XSS-疑似」行；同源+端点级路径相等门（模板一次塞 38/60 个参数 ⇒ 参数级不可行；payload token 门控不可行 ⇒ 用引擎自证行门控）；DOM 行不背书；存储/表单跟踪支仍自研（dalfox 只作第二意见） | top-xss-params（http/vulnerabilities/generic/，high；38 参 × svg/onload 载荷回显，CVE 线放行）+ xss-fuzz（同目录，medium，medium 定向线放行）——已接线（模式C，2026-11-23）：反射行/JS执行行按同源+端点级路径相等背书；疑似行由 xss-uri-reflected（low，TLS/低档线放行）背书；存储/表单跟踪支仍自研（dalfox 只作第二意见） |
| xxe | partial | nuclei | ❌ 未接线 | （2026-11-22 批次11 核对，假覆盖不背书/结论 NOT）nuclei generic-blind-xxe（http/vulnerabilities/generic/ severity=high，CVE 线可加载 ⇒ 模式C 通道）但判据纯 interactsh 回连；本机 .env NUCLEI_NO_INTERACTSH=1 ⇒ 生产链加 -no-interactsh ⇒ 加载但恒不命中=假覆盖 ⇒ 不作背书；⚠ generic-xxe 在 dast/vulnerabilities/xxe/ 需 -dast ⇒ 恒不执行；带内回显线库内无模板 ⇒ 引擎 OOB 实判走自研本机 selfhost 回环 | generic-blind-xxe（generic/ high，模式C 通道但判据纯 interactsh 盲打；本机 NUCLEI_NO_INTERACTSH=1 ⇒ 生产链 -no-interactsh ⇒ 恒不命中=假覆盖 ⇒ 不作背书/结论 NOT）；⚠ generic-xxe 在 dast/ 需 -dast ⇒ 恒不执行；带内回显线库内无模板仍自研 |
| api_version_diff | none | — | — | — | 版本差异比对自研 |
| authz_idor | none | — | — | — | 授权越权双会话判定自研（需双身份会话上下文，无通用工具等价） |
| business_logic | none | — | — | — | 业界无通用开源实现（ZAP/Burp 靠人） |
| business_probe | none | — | — | — | 同上 |
| cross_subdomain | none | — | — | — | 跨子域信任关系自研 |
| css_exfiltration | none | — | — | — | 无通用工具 |
| dns_rebinding | none | — | — | — | 需自建 DNS，无通用工具 |
| dom_clobbering | none | — | — | — | 无通用工具 |
| form_post_probe | none | — | — | — | 表单语义相关，无通用工具 |
| form_stored_xss | none | — | — | — | 存储型 XSS 需回读验证，无通用工具 |
| hpp | none | — | — | — | 业界无通用开源实现（参数污染靠手工） |
| idor | none | — | — | — | 需业务语义与双身份，无通用工具 |
| idor_dual_session | none | — | — | — | 同上（这是我们的护城河） |
| jsonp_hijacking | none | — | — | — | 无通用工具 |
| llm_agent_injection | none | — | — | — | 同上 |
| llm_injection | none | — | — | — | LLM 提示注入评测无工业工具 |
| mass_assignment | none | — | — | — | 无通用工具 |
| metamorphic | none | — | — | — | 自研元变换判据 |
| mobile_api | none | — | — | — | 移动 API 语义（BOLA/明文/令牌）无通用工具 |
| nosql | none | — | — | — | nosqlmap 维护停滞，未可达成熟度 |
| ot_probe | none | — | — | — | 工控协议探测，自研 |
| password_reset | none | — | — | — | 业务流程相关 |
| playbook_gen | none | — | — | — | 编排层，自研 |
| race_condition | none | — | — | — | 并发竞态需业务语义（Turbo Intruder 是人工用法，非通用工具） |
| rate_limit | none | — | — | — | 无通用工具（需业务配额语义） |
| schema_fuzz | none | — | — | — | OpenAPI 契约驱动 fuzz 自研（无现成开源等价实现） |
| sequence_chain | none | — | — | — | 多步序列/幂等重放无通用工具 |
| session | none | — | — | — | 会话固定/过期语义绑业务 |
| stored_tracker | none | — | — | — | 存储跟踪是自研基础设施 |

## 怎么用这张表

1. `full` 的引擎：把判定改为「调工具 + 归一化」，自研判据降为兜底，并在 finding 上标 `judged_by`。
2. `partial` 的引擎：先接工具拿到它擅长的部分，自研只补工具给不出的（表里已写缺哪块）。
3. `none` 的引擎：这些是护城河（业务逻辑/编排/证据链），不要为了「统一架构」硬接工具。
4. `ungated`/需凭据的：只在有授权凭据时跑，报告里必须标「未覆盖」而不是「没问题」。
5. **判定权与出处的完整口径见 [ENGINE_TOOL_JUDGE_POLICY.md](../ENGINE_TOOL_JUDGE_POLICY.md)**：
   三条口径、接工具三问（含三次撞车案例）、degraded 阈值、出处四层、守卫清单。
   本表只回答「数字是多少」，那份文档回答「为什么这样接」。
