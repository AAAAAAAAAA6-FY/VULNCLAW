# 引擎适用条件登记表（ENGINE_APPLICABILITY）

> 由 scripts/eval_infra_bootstrap.py 生成（P2-10，幂等产物）；勿手改。
> can_detect 段缺失的引擎标 UNVERIFIED（登记 29 个）

| 引擎 | 类 | 模块 | can_detect | cannot_detect |
|---|---|---|---|---|
| ad_enum | ADEnumEngine | vulnclaw.engines.ad_enum_engine | Guarded, read-only LDAP Active Directory and optional SMB enumeration |  |
| admin_console_exposure | AdminConsoleExposureEngine | vulnclaw.engines.framework_zero_day_engines_2 | 常见中间件管理控制台未授权暴露（WebLogic/Tomcat/JBoss/Jenkins） |  |
| api_security | APISecurityEngine | vulnclaw.engines.api_security_engines | API 安全深度检测（GraphQL DoS、速率限制绕过、JWT 重放） |  |
| api_version | APIVersionEngine | vulnclaw.engines.api_version | UNVERIFIED |  |
| api_version_diff | APIVersionDiffEngine | vulnclaw.engines.auxiliary_engines | UNVERIFIED |  |
| auth_enumeration | AuthEnumerationEngine | vulnclaw.engines.leak_logic_engines | 登录/注册用户枚举检测（scan 型：存在/不存在用户响应差异，保守标注） |  |
| authz_idor | AuthzIDOREngine | vulnclaw.engines.auth_credential_engines | - can_detect: 登录响应可提取凭据（token/cookie）、存在按身份返回资源清单的   端点时，跨身份访问同一资源读到属主敏感内容的越权。 | 无法登录（fail-closed 返回 []）；清单端点不存在/不回资源 ID；   响应不含敏感标记键值形态的越权。 |
| backend_component_cve | BackendComponentFingerprintEngine | vulnclaw.engines.logic_leak_engines_2 | 后端组件版本指纹与已知 CVE 匹配（CWE-1104 有漏洞组件）。 |  |
| backup_file_leak | BackupFileLeakEngine | vulnclaw.engines.logic_leak_engines_2 | 敏感文件 / 备份 / 源码 / 环境变量泄露检测（字节魔数 + 固定指纹） |  |
| business_logic | BusinessLogicEngine | vulnclaw.engines.input_business_engines | 2026-09-15 评审补录） - can_detect: 覆盖支付金额/数量、角色、状态、订单、优惠券等业务参数篡改检测，以及端点发现与 API 流程顺序逻辑；可启用 AI 辅助业务逻辑分析（EN | 需多用户会话/登录态协同的复杂竞争条件与重放链条覆盖有限；后端不校验导致的等价于常规越权的场景需业务上下文判断；无法枚举的私有业务接口会漏。 |
| business_probe | BusinessLogicEngine | vulnclaw.engines.business_logic_engine | 业务不变量检测：边界探针 + 幂等性差分 + 业务不变量判定层。 |  |
| cache_poison | CachePoisonEngine | vulnclaw.engines.http_engines | UNVERIFIED |  |
| cloud_container_exposure | CloudAndContainerExposureEngine | vulnclaw.engines.framework_zero_day_engines_2 | K8s 控制面 / kubelet / etcd 暴露 + 云元数据直连暴露（结构化判定）。 |  |
| cmdi | CMDIEngine | vulnclaw.engines.web_injection_engines | 2026-09-15 评审补录） - can_detect: 向命令类参数（cmd/exec/run/command/ping 等）注入分隔符/管道/反引号/命令替换 payload，基于回显特征、命 | 命令无回显且无外带通道时仅时间基盲注可判定、其它 payload 失效；WAF 转义或过滤元字符；输出被统一过滤抹平回显差异时可靠性下降。 |
| confluence_exposure | ConfluenceExposureEngine | vulnclaw.engines.middleware_exposure_engines | Atlassian Confluence 未授权 REST 内容读取检测 |  |
| container_platform_exposure | ContainerPlatformExposureEngine | vulnclaw.engines.framework_zero_day_engines_2 | Docker Registry v2 / Kubernetes API 未授权暴露（结构化判定，低误报） |  |
| container_security | ContainerSecurityEngine | vulnclaw.engines.container_engines | 容器/Kubernetes 配置风险检测引擎（暴露面 + 清单上下文双通道） |  |
| cors | CORSEngine | vulnclaw.engines.input_header_engines | UNVERIFIED |  |
| crlf | CRLFEngine | vulnclaw.engines.input_header_engines | UNVERIFIED |  |
| cross_subdomain | CrossSubdomainEngine | vulnclaw.engines.cross_subdomain_engines | Evidence-bundle cross-subdomain analyser. Emits Low/manual findings only. |  |
| csrf | CSRFEngine | vulnclaw.engines.http_advanced_engines | CSRF 防护缺失检测引擎（scan 型：解析 HTML 表单的 Token 防护） |  |
| css_exfiltration | CssExfiltrationEngine | vulnclaw.engines.web_advanced_engines | CSS Exfiltration 探测引擎（CSS 值上下文反射 / CSS 数据外泄风险） |  |
| deep_chimera | DeepChimeraEngine | vulnclaw.engines.deep_chimera | 深藏复合漏洞引擎——多层编码剥离注入 / Polyglot 语义破坏 / 多弱信号聚合确认。 |  |
| dependency_manifest | DependencyManifestEngine | vulnclaw.engines.dependency_manifest_engine | 依赖清单文件暴露 + 危险依赖版本识别（npm/pip/maven/ruby/go/composer/.NET） |  |
| deserialization | DeserializationEngine | vulnclaw.engines.deserialization | 2026-09-15 评审补录） - can_detect: 基于响应文本/头/Cookie/URL 中的被动特征正则识别 Java/PHP/Python 反序列化暴露（Jackson/fastjso | 需构造并回显 gadget 链的主动利用超出被动特征范围；序列化数据被 base64/加密包裹导致特征不可见；实际存在但无任何特征暴露的反序列化入口会漏检。 |
| dns_rebinding | DnsRebindingEngine | vulnclaw.engines.net_tls_dns_engines | DNS Rebinding 探测引擎（TOCTOU 竞争逻辑） |  |
| dns_security | DnsSecurityEngine | vulnclaw.engines.net_tls_dns_engines | DNS/邮件安全检测（SPF/DKIM/DMARC、AXFR 区域传送、子域名接管、DNSSEC） |  |
| dom_clobbering | DOMClobberingEngine | vulnclaw.engines.dom_clobbering | DOM Clobbering 攻击面检测引擎（scan 型）。 |  |
| dotnet_deserialization | DotNetDeserializationEngine | vulnclaw.engines.dotnet_deserialization | .NET 反序列化漏洞检测（CWE-502）：BinaryFormatter / LosFormatter / Json.NET 等 |  |
| el_injection | ELInjectionEngine | vulnclaw.engines.input_injection_engines | UNVERIFIED |  |
| exposure_fingerprint | ExposureFingerprintEngine | vulnclaw.engines.exposure_fingerprint_engine | 规则驱动的中间件/平台未授权暴露检测（合并 nacos/solr/confluence 等）。 |  |
| fastjson_deserialization | FastjsonDeserializationEngine | vulnclaw.engines.framework_zero_day_engines | 2026-09-15 评审补录） - can_detect: 向 JSON 数据注入 @type autoType payload（AutoCloseable/Class/JdbcRowSetImpl | 关闭 autoType 或 fail-fast 不抛错的版本无报错指纹会漏检；盲打无回显场景；gadget 链二次利用在目标不出网时无法确认 RCE。 |
| file_upload | FileUploadEngine | vulnclaw.engines.input_content_engines | UNVERIFIED |  |
| form_post_probe | FormPostEngine | vulnclaw.engines.form_post_engines | Replay observed form fields with POST probes (conservative, fail-closed). |  |
| form_stored_xss | FormStoredXSSEngine | vulnclaw.engines.form_post_engines | Stored XSS via form postback (re-fetch proves persistence). |  |
| graphql | GraphQLEngine | vulnclaw.engines.net_graphql_engines | UNVERIFIED |  |
| graphql_introspection | GraphQLIntrospectionEngine | vulnclaw.engines.logic_leak_engines_2 | GraphQL introspection 探测（__schema 可查询 => 接口边界泄露） |  |
| host_header | HostHeaderEngine | vulnclaw.engines.http_engines | UNVERIFIED |  |
| hpp | HPPEngine | vulnclaw.engines.input_header_engines | HTTP Parameter Pollution（HPP）检测引擎 |  |
| http2_ws | HTTP2WebSocketEngine | vulnclaw.engines.auxiliary_engines | UNVERIFIED |  |
| iac_misconfig | IacMisconfigEngine | vulnclaw.engines.iac_misconfig_engine | 对**本地目录**做 IaC / 配置审计（Terraform / K8s manifest / Dockerfile 等）。 |  |
| idor | IDOREngine | vulnclaw.engines.auth_idor_engines | 2026-09-15 评审补录） - can_detect: 遍历 ID 类参数（id/user_id/order/uuid/account 等）尝试越权访问，结合 admin/privilege 关 | 未登录一律 403 无法形成基线对比的场景；UUID/随机 token 等不可枚举的标识；仅存在于 POST body 且参数探索不可达的对象；需多用户会话协同 |
| idor_dual_session | DualSessionOracleEngine | vulnclaw.engines.biz_oracle_engines | UNVERIFIED |  |
| info_leak | InfoLeakEngine | vulnclaw.engines.input_content_engines | UNVERIFIED |  |
| js_library_cve | JsLibraryCveEngine | vulnclaw.engines.logic_leak_engines_2 | 前端 JS 依赖版本识别与已知漏洞匹配（CWE-1104 使用有漏洞组件） |  |
| jsonp_hijacking | JSONPHijackingEngine | vulnclaw.engines.web_advanced_engines | 检测 JSONP 端点 + 返回数据敏感性，输出数据劫持风险。 |  |
| jwt | JWTEngine | vulnclaw.engines.auth_token_engines | UNVERIFIED |  |
| ldap | LDAPEngine | vulnclaw.engines.input_injection_engines | UNVERIFIED |  |
| lfi | LFIEngine | vulnclaw.engines.web_file_engines | UNVERIFIED |  |
| llm_agent_injection | LLMAgentInjectionEngine | vulnclaw.engines.llm_security_engines | RAG / AI Agent 层注入检测（scan 型，目标级探测）。 |  |
| llm_injection | LLMInjectionEngine | vulnclaw.engines.llm_security_engines | LLM 应用安全：Prompt Injection / 系统提示词泄露检测 |  |
| log4shell | Log4ShellEngine | vulnclaw.engines.framework_zero_day_engines | 2026-09-15 评审补录） - can_detect: 基于 ${lookup} 内联解析值回显比对（sys:java.version / java:version / sys:os.name  | 无回显（blind）场景且无外带回显通道时无法判定；RCE 深度利用（反弹 shell/文件写入/远程加载 class）不在本引擎范围；${...} 被旋转或净 |
| mass_assignment | MassAssignmentEngine | vulnclaw.engines.api_security_engines | 批量赋值（Mass Assignment / 自动绑定）检测引擎 |  |
| metamorphic | MetamorphicEngine | vulnclaw.engines.metamorphic_engines | 元orphic 不变量探针 v1.0（跨业务通用的逻辑漏洞元规则）。 |  |
| mobile_api | MobileAPIEngine | vulnclaw.engines.mobile_engines | 移动端 API 安全检测引擎 - 弱认证 / 明文传输 / 越权。 |  |
| mobile_static | MobileStaticEngine | vulnclaw.engines.mobile_static_engine | Offline static analysis of Android APK manifests, components, permissions, and native libraries |  |
| nacos_exposure | NacosExposureEngine | vulnclaw.engines.middleware_exposure_engines | Nacos 管理面未授权访问检测（CVE-2021-29441 / 未授权接口泄露） |  |
| nosql | NoSQLEngine | vulnclaw.engines.web_injection_engines | UNVERIFIED |  |
| oauth | OAuthEngine | vulnclaw.engines.auth_token_engines | 2026-09-15 评审补录） - can_detect: 识别标准 OAuth2/OIDC authorize 与 token 端点，针对 redirect_uri 回调地址篡改/开放性重定向等常 | 需强制人工浏览器登录/二次授权确认的流程无法纯探测完成；依赖真实 client_secret 或强签名绑定做深度验证的场景受限；私有/非标 OAuth 实现不在 |
| open_redirect | OpenRedirectEngine | vulnclaw.engines.http_engines | UNVERIFIED |  |
| ot_probe | OTProbeEngine | vulnclaw.engines.ot_probe_engine | OT 工控协议只读探测（Modbus TCP + EtherNet/IP ListIdentity）。 |  |
| parsing_shadow | ParsingShadowEngine | vulnclaw.engines.parsing_shadow | 解析差异/语义分歧检测（鉴权参数语义分歧 + 路径归一化分歧） |  |
| password_reset | PasswordResetEngine | vulnclaw.engines.auth_credential_engines | 1. 密码重置/忘记密码端点发现（forgot-password, reset-password, /password/reset 等） |  |
| phishing_domain | PhishingDomainEngine | vulnclaw.engines.phishing_domain_engine | `check()` 留空桩：域名仿冒是"按主机判定"的，与参数无关 |  |
| prometheus_metrics | PrometheusMetricsExposureEngine | vulnclaw.engines.logic_leak_engines_2 | 【2026-11-19 实测后刻意不接工具优先】（唯一一个回退的引擎）： |  |
| protocol_fuzz | ProtocolFuzzEngine | vulnclaw.engines.protocol_fuzz_engine | 受控协议 fuzzing（`boofuzz`，**默认关**；白名单 + 预算双重约束）。 |  |
| prototype_pollution | PrototypePollutionEngine | vulnclaw.engines.web_advanced_engines | 原型链污染检测引擎（Node/Express 优先；黑盒保守判定） |  |
| race_condition | RaceConditionEngine | vulnclaw.engines.http_engines | UNVERIFIED |  |
| rate_limit | RateLimitEngine | vulnclaw.engines.logic_leak_engines_2 | 登录接口爆破/速率限制缺失检测（非破坏性：仅用随机不存在的账号） |  |
| re_static | REStaticEngine | vulnclaw.engines.re_static_engine | Extract lightweight, evidence-bearing metadata from a local artifact. |  |
| redis_unauth | RedisUnauthEngine | vulnclaw.engines.redis_probe_engine | 未授权 Redis 只读探针：PING+INFO+DBSIZE+CONFIG GET databases。 |  |
| request_smuggling | RequestSmugglingEngine | vulnclaw.engines.auxiliary_engines | UNVERIFIED |  |
| rfi | RFIEngine | vulnclaw.engines.web_injection_engines | 1. 注入指向不存在域名的远程 URL，若后端尝试解析/包含远程资源， |  |
| schema_fuzz | SchemaFuzzEngine | vulnclaw.engines.api_security_engines | 契约驱动模糊测试（2026-11-23，盘点「契约驱动测试 1 周」的首批闭环）。 |  |
| second_order_injection | SecondOrderInjectionEngine | vulnclaw.engines.second_order_injection_engines | Second-order injection (write now, oracle fires on readback path) |  |
| security_headers | SecurityHeadersEngine | vulnclaw.engines.http_engines | UNVERIFIED |  |
| sequence_chain | SequenceChainEngine | vulnclaw.engines.sequence_engines | 多步序列 / 并发竞态漏洞引擎 v1.0（不进通用调度池，编排按预算调用） |  |
| session | SessionEngine | vulnclaw.engines.auth_token_engines | UNVERIFIED |  |
| shiro_rememberme | ShiroRememberMeEngine | vulnclaw.engines.framework_zero_day_engines_2 | Apache Shiro rememberMe 指纹检测（CVE-2016-4437 反序列化前奏） |  |
| solr_exposure | SolrExposureEngine | vulnclaw.engines.middleware_exposure_engines | Apache Solr Admin 未授权访问检测（CVE-2019-0193 / Config API 风险前置） |  |
| source_code_leak | SourceCodeLeakEngine | vulnclaw.engines.leak_logic_engines | UNVERIFIED |  |
| spring4shell | Spring4ShellEngine | vulnclaw.engines.framework_zero_day_engines | Spring4Shell / CVE-2022-22965 探测（class.module 参数注入报错指纹，保守判定） |  |
| spring_actuator | SpringActuatorEngine | vulnclaw.engines.leak_logic_engines | Spring Boot 未授权 Actuator 端点暴露检测 |  |
| spring_cloud_gateway | SpringCloudGatewayEngine | vulnclaw.engines.framework_zero_day_engines_2 | Spring Cloud Gateway actuator 路由端点探测（CVE-2022-22947 前置） |  |
| sqli | SQLiEngine | vulnclaw.engines.web_injection_engines | UNVERIFIED |  |
| ssi_injection | SSIInjectionEngine | vulnclaw.engines.web_advanced_engines | SSI 注入检测引擎（Token 报错回显 + DATE_LOCAL 回显 + /etc/passwd 包含） |  |
| ssrf | SSRFEngine | vulnclaw.engines.net_ssrf_engines | 2026-09-15 评审补录） - can_detect: HTTP/HTTPS 内网 IP/段回连（127.0.0.1、10/172/192 段、IPv6）、file:// 本地文件读取、云元数据 | 服务端不出网且无任何回显时无法确认（OOB 无效）；加密/不可解包的 HTTPS 链路中回连特征不可见；WAF 拦截使注入参数不生效；非参数级上下文（纯 GET |
| ssti | SSTIEngine | vulnclaw.engines.web_injection_engines | 2026-09-15 评审补录） - can_detect: 依赖 L0 反射门禁确认参数值到达模板渲染层后，L1/L2 盲打 payload 匹配、L3 升级 RCE 实锤（注入确认或已暴露引擎签名 | 参数值无回显（L0 反射门禁失败）则直接跳过；纯前端客户端模板注入；自定义模板引擎不在签名覆盖内；加密/压缩响应掩盖特征。 |
| state_chain | StateChainEngine | vulnclaw.engines.state_chain | UNVERIFIED |  |
| stored_param_chain | StoredParamChainEngine | vulnclaw.engines.stored_param_chain_engines | GET-param stored->readback chain (write+readback pairing, marker reflection) |  |
| stored_tracker | StoredPayloadTrackerEngine | vulnclaw.engines.stored_tracker | 存储型漏洞追踪（注入标记 → 定位消费端点 → 回读检测未转义/报错 → 二次标记验证） |  |
| struts2_ognl | Struts2OGNLEngine | vulnclaw.engines.framework_zero_day_engines | Struts2 OGNL 表达式注入（数学运算回显水印 + 报错指纹） |  |
| subdomain_takeover | SubdomainTakeoverEngine | vulnclaw.engines.subdomain_takeover | 每个指纹 = (服务名, 响应特征正则, 处置建议)。正则**必须足够具体**： |  |
| swagger_api_doc | SwaggerApiDocEngine | vulnclaw.engines.logic_leak_engines_2 | Swagger UI / OpenAPI / api-docs 文档暴露（API 面测绘） |  |
| symbolic_logic | SymbolicLogicEngine | vulnclaw.engines.symbolic_engine | 符号执行逻辑洞引擎（越权 / 金额篡改 / 数量越界 / 流程跳跃 / 幂等 / 溢出）。 |  |
| tls_security | TlsSecurityEngine | vulnclaw.engines.net_tls_dns_engines | TLS/SSL 传输层安全检测（废弃协议 / 弱加密套件 / 证书无效或过期） |  |
| ua_gate | UAGateEngine | vulnclaw.engines.ua_gate_engine | UNVERIFIED |  |
| verb_tampering | VerbTamperingEngine | vulnclaw.engines.logic_leak_engines_2 | UNVERIFIED |  |
| view_state | ViewStateEngine | vulnclaw.engines.framework_zero_day_engines | .NET ViewState MAC 校验缺失检测（scan 型：篡改 __VIEWSTATE 观察回显） |  |
| weak_credential | WeakCredentialEngine | vulnclaw.engines.auth_credential_engines | 2026-09-15 评审补录） - can_detect: 仅对明确识别出的登录端点（/login、/admin/login 等 LOGIN_PATHS 覆盖）尝试常见默认凭据与极弱口令（DEFAU | 需验证码/滑块/人机交互的登录；不在字典内的非默认凭据或企业专有口令；启用多因素认证的端点；路径不在 LOGIN_PATHS 覆盖范围的自定义登录接口。 |
| web_cache_deception | WebCacheDeceptionEngine | vulnclaw.engines.http_advanced_engines | 检测链：路径混淆（动态页被 .css 后缀命中并返回相同内容）+ 缓存证据头。 |  |
| websocket_security | WebSocketSecurityEngine | vulnclaw.engines.websocket_security | UNVERIFIED |  |
| xpath_injection | XPathInjectionEngine | vulnclaw.engines.web_advanced_engines | XPath 注入检测引擎（XML/XPath 后端：Java/ASP.NET/PHP SimpleXML） |  |
| xss | XSSEngine | vulnclaw.engines.web_xss_engines | UNVERIFIED |  |
| xxe | XXEEngine | vulnclaw.engines.net_ssrf_engines | UNVERIFIED |  |
