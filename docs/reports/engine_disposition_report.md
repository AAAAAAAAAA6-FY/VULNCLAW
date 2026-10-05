# 边缘引擎处置建议（G.2 盘点报告）

生成时间：2026-10-05 20:16:47  
盘点引擎总数：**87** ｜ 靶场未覆盖·不可判死：**58** ｜ 需补样本/存疑：**19** ｜ 保留：**10**  
命中统计参考报告：report_http___127_0_0_1_18080_20261004_123436_32124798300.json (archived), report_https___signup_ticketmaster_com_bugbountytest_20260929_043212_182776336200.json (archived), report_https___signup_ticketmaster_com_bugbountytest_20260929_015908_16864214800.json (archived)
引擎集合口径：`ENGINE_REGISTRY`（87 个） ｜ AST 口径多出且已剔除：15 个 ｜ 仅有注册名、无 AST 信息：api_version, deep_chimera, parsing_shadow, state_chain, symbolic_logic, websocket_security

> 本报告由 `scripts/engine_audit.py` 生成，**只出报告不改代码**。

> ## ⚠️ 方法局限（必读）
>
> 1. **零命中 ≠ 引擎无用**。当前唯一可用靶场是 local_lab，只覆盖 XSS/SQLi/SSTI/LFI/CMDI/NoSQL/LDAP/反序列化/.env/重定向/CORS/上传 等十余类；
>    Fastjson、Struts2、Shiro、Solr、Nacos、Confluence、JSONP、XPath 等引擎在该靶场上**永远不可能命中**，属靶场覆盖偏差。
> 2. **引用数少 ≠ 没人用**。引擎靠 glob 自动发现 + `ENGINE_REGISTRY` 按 name 注册，无需显式引用，引用数不再作为「无用」证据。
> 3. 因此**本报告不产出任何「可下线」结论**。判定去留必须先有对应场景的 fixture 与检出率基线（任务卡 G.1），在此之前一律保留。

## 汇总

| 分类 | 数量 | 说明 |
|---|---|---|
| 靶场未覆盖·不可判死 | 58 | 现有靶场无法评估，需先补场景 fixture（G.1） |
| 需补样本/存疑 | 19 | 类别被靶场覆盖但零命中，可能是引擎弱或样例不典型 |
| 保留 | 10 | 近期有命中，确认有效 |
| 可下线结论 | **0** | 无足够依据，**不建议下线任何引擎** |

## 明细

| 引擎名 | 类 | 文件 | 引用数 | 近扫描命中 | 代码行 | 复杂度 | 建议 |
|---|---|---|---|---|---|---|---|
| `css_exfiltration` | CssExfiltrationEngine | web_advanced_engines.py | 2 | 0 | 95 | 低 | 靶场未覆盖·不可判死 |
| `container_platform_exposure` | ContainerPlatformExposureEngine | framework_zero_day_engines_2.py | 3 | 0 | 66 | 低 | 靶场未覆盖·不可判死 |
| `dom_clobbering` | DOMClobberingEngine | dom_clobbering.py | 3 | 0 | 115 | 低 | 靶场未覆盖·不可判死 |
| `js_library_cve` | JsLibraryCveEngine | logic_leak_engines_2.py | 3 | 0 | 126 | 低 | 靶场未覆盖·不可判死 |
| `jsonp_hijacking` | JSONPHijackingEngine | web_advanced_engines.py | 3 | 0 | 149 | 低 | 靶场未覆盖·不可判死 |
| `prometheus_metrics` | PrometheusMetricsExposureEngine | logic_leak_engines_2.py | 3 | 0 | 43 | 低 | 靶场未覆盖·不可判死 |
| `spring_cloud_gateway` | SpringCloudGatewayEngine | framework_zero_day_engines_2.py | 3 | 0 | 48 | 低 | 靶场未覆盖·不可判死 |
| `view_state` | ViewStateEngine | framework_zero_day_engines.py | 3 | 0 | 82 | 低 | 靶场未覆盖·不可判死 |
| `web_cache_deception` | WebCacheDeceptionEngine | http_advanced_engines.py | 3 | 0 | 111 | 低 | 靶场未覆盖·不可判死 |
| `admin_console_exposure` | AdminConsoleExposureEngine | framework_zero_day_engines_2.py | 4 | 0 | 49 | 低 | 靶场未覆盖·不可判死 |
| `confluence_exposure` | ConfluenceExposureEngine | middleware_exposure_engines.py | 4 | 0 | 76 | 低 | 靶场未覆盖·不可判死 |
| `exposure_fingerprint` | ExposureFingerprintEngine | exposure_fingerprint_engine.py | 4 | 0 | 118 | 低 | 靶场未覆盖·不可判死 |
| `nacos_exposure` | NacosExposureEngine | middleware_exposure_engines.py | 4 | 0 | 88 | 低 | 靶场未覆盖·不可判死 |
| `shiro_rememberme` | ShiroRememberMeEngine | framework_zero_day_engines_2.py | 4 | 0 | 67 | 低 | 靶场未覆盖·不可判死 |
| `solr_exposure` | SolrExposureEngine | middleware_exposure_engines.py | 4 | 0 | 76 | 低 | 靶场未覆盖·不可判死 |
| `ssi_injection` | SSIInjectionEngine | web_advanced_engines.py | 4 | 0 | 118 | 低 | 需补样本/存疑 |
| `struts2_ognl` | Struts2OGNLEngine | framework_zero_day_engines.py | 4 | 0 | 100 | 低 | 靶场未覆盖·不可判死 |
| `subdomain_takeover` | SubdomainTakeoverEngine | subdomain_takeover.py | 4 | 0 | 169 | 中 | 靶场未覆盖·不可判死 |
| `swagger_api_doc` | SwaggerApiDocEngine | logic_leak_engines_2.py | 4 | 0 | 62 | 低 | 靶场未覆盖·不可判死 |
| `verb_tampering` | VerbTamperingEngine | logic_leak_engines_2.py | 4 | 0 | 52 | 低 | 靶场未覆盖·不可判死 |
| `xpath_injection` | XPathInjectionEngine | web_advanced_engines.py | 4 | 0 | 103 | 低 | 需补样本/存疑 |
| `backend_component_cve` | BackendComponentFingerprintEngine | logic_leak_engines_2.py | 5 | 0 | 135 | 低 | 靶场未覆盖·不可判死 |
| `backup_file_leak` | BackupFileLeakEngine | logic_leak_engines_2.py | 5 | 0 | 72 | 低 | 需补样本/存疑 |
| `fastjson_deserialization` | FastjsonDeserializationEngine | framework_zero_day_engines.py | 5 | 0 | 85 | 低 | 需补样本/存疑 |
| `password_reset` | PasswordResetEngine | auth_credential_engines.py | 5 | 0 | 147 | 低 | 靶场未覆盖·不可判死 |
| `rate_limit` | RateLimitEngine | logic_leak_engines_2.py | 5 | 0 | 61 | 低 | 靶场未覆盖·不可判死 |
| `source_code_leak` | SourceCodeLeakEngine | leak_logic_engines.py | 5 | 0 | 94 | 低 | 需补样本/存疑 |
| `symbolic_logic` |  |  | 5 | 0 | 0 | 低 | 靶场未覆盖·不可判死 |
| `tls_security` | TlsSecurityEngine | net_tls_dns_engines.py | 5 | 0 | 486 | 高 | 靶场未覆盖·不可判死 |
| `auth_enumeration` | AuthEnumerationEngine | leak_logic_engines.py | 6 | 0 | 95 | 低 | 靶场未覆盖·不可判死 |
| `cloud_container_exposure` | CloudAndContainerExposureEngine | framework_zero_day_engines_2.py | 6 | 0 | 120 | 低 | 靶场未覆盖·不可判死 |
| `deep_chimera` |  |  | 6 | 0 | 0 | 低 | 靶场未覆盖·不可判死 |
| `dns_rebinding` | DnsRebindingEngine | net_tls_dns_engines.py | 6 | 0 | 179 | 中 | 靶场未覆盖·不可判死 |
| `llm_agent_injection` | LLMAgentInjectionEngine | llm_security_engines.py | 6 | 0 | 173 | 中 | 需补样本/存疑 |
| `mass_assignment` | MassAssignmentEngine | api_security_engines.py | 6 | 0 | 185 | 中 | 靶场未覆盖·不可判死 |
| `spring4shell` | Spring4ShellEngine | framework_zero_day_engines.py | 6 | 0 | 59 | 低 | 靶场未覆盖·不可判死 |
| `spring_actuator` | SpringActuatorEngine | leak_logic_engines.py | 6 | 0 | 91 | 低 | 靶场未覆盖·不可判死 |
| `stored_tracker` | StoredPayloadTrackerEngine | stored_tracker.py | 6 | 0 | 224 | 中 | 靶场未覆盖·不可判死 |
| `container_security` | ContainerSecurityEngine | container_engines.py | 7 | 0 | 120 | 低 | 靶场未覆盖·不可判死 |
| `metamorphic` | MetamorphicEngine | metamorphic_engines.py | 7 | 0 | 510 | 高 | 靶场未覆盖·不可判死 |
| `prototype_pollution` | PrototypePollutionEngine | web_advanced_engines.py | 7 | 0 | 217 | 中 | 靶场未覆盖·不可判死 |
| `weak_credential` | WeakCredentialEngine | auth_credential_engines.py | 7 | 0 | 245 | 中 | 靶场未覆盖·不可判死 |
| `http2_ws` | HTTP2WebSocketEngine | auxiliary_engines.py | 8 | 0 | 147 | 低 | 靶场未覆盖·不可判死 |
| `llm_injection` | LLMInjectionEngine | llm_security_engines.py | 8 | 0 | 71 | 低 | 需补样本/存疑 |
| `request_smuggling` | RequestSmugglingEngine | auxiliary_engines.py | 8 | 0 | 129 | 低 | 靶场未覆盖·不可判死 |
| `hpp` | HPPEngine | input_header_engines.py | 9 | 0 | 126 | 低 | 靶场未覆盖·不可判死 |
| `parsing_shadow` |  |  | 9 | 0 | 0 | 低 | 靶场未覆盖·不可判死 |
| `api_security` | APISecurityEngine | api_security_engines.py | 11 | 0 | 300 | 中 | 靶场未覆盖·不可判死 |
| `api_version_diff` | APIVersionDiffEngine | auxiliary_engines.py | 11 | 0 | 72 | 低 | 靶场未覆盖·不可判死 |
| `api_version` |  |  | 12 | 0 | 0 | 低 | 靶场未覆盖·不可判死 |
| `host_header` | HostHeaderEngine | http_engines.py | 12 | 0 | 365 | 中 | 靶场未覆盖·不可判死 |
| `websocket_security` |  |  | 12 | 0 | 0 | 低 | 靶场未覆盖·不可判死 |
| `graphql_introspection` | GraphQLIntrospectionEngine | logic_leak_engines_2.py | 14 | 0 | 45 | 低 | 靶场未覆盖·不可判死 |
| `sequence_chain` | SequenceChainEngine | sequence_engines.py | 14 | 0 | 349 | 中 | 靶场未覆盖·不可判死 |
| `security_headers` | SecurityHeadersEngine | http_engines.py | 15 | 0 | 419 | 高 | 靶场未覆盖·不可判死 |
| `dotnet_deserialization` | DotNetDeserializationEngine | dotnet_deserialization.py | 17 | 0 | 254 | 中 | 需补样本/存疑 |
| `idor_dual_session` | DualSessionOracleEngine | biz_oracle_engines.py | 19 | 0 | 112 | 低 | 靶场未覆盖·不可判死 |
| `log4shell` | Log4ShellEngine | framework_zero_day_engines.py | 19 | 0 | 97 | 低 | 靶场未覆盖·不可判死 |
| `rfi` | RFIEngine | web_injection_engines.py | 20 | 0 | 122 | 低 | 需补样本/存疑 |
| `state_chain` |  |  | 20 | 0 | 0 | 低 | 靶场未覆盖·不可判死 |
| `business_logic` | BusinessLogicEngine | input_business_engines.py | 22 | 0 | 977 | 高 | 靶场未覆盖·不可判死 |
| `el_injection` | ELInjectionEngine | input_injection_engines.py | 23 | 0 | 316 | 中 | 需补样本/存疑 |
| `nosql` | NoSQLEngine | web_injection_engines.py | 25 | 0 | 202 | 中 | 需补样本/存疑 |
| `open_redirect` | OpenRedirectEngine | http_engines.py | 25 | 0 | 325 | 中 | 需补样本/存疑 |
| `info_leak` | InfoLeakEngine | input_content_engines.py | 29 | 0 | 478 | 高 | 需补样本/存疑 |
| `csrf` | CSRFEngine | http_advanced_engines.py | 32 | 0 | 98 | 低 | 靶场未覆盖·不可判死 |
| `ssti` | SSTIEngine | web_injection_engines.py | 46 | 0 | 463 | 高 | 需补样本/存疑 |
| `oauth` | OAuthEngine | auth_token_engines.py | 48 | 0 | 513 | 高 | 靶场未覆盖·不可判死 |
| `deserialization` | DeserializationEngine | deserialization.py | 50 | 0 | 405 | 高 | 需补样本/存疑 |
| `jwt` | JWTEngine | auth_token_engines.py | 52 | 0 | 634 | 高 | 靶场未覆盖·不可判死 |
| `ldap` | LDAPEngine | input_injection_engines.py | 53 | 0 | 380 | 中 | 需补样本/存疑 |
| `lfi` | LFIEngine | web_file_engines.py | 69 | 0 | 412 | 高 | 需补样本/存疑 |
| `graphql` | GraphQLEngine | net_graphql_engines.py | 92 | 0 | 830 | 高 | 靶场未覆盖·不可判死 |
| `xxe` | XXEEngine | net_ssrf_engines.py | 103 | 0 | 355 | 中 | 靶场未覆盖·不可判死 |
| `xss` | XSSEngine | web_xss_engines.py | 105 | 0 | 716 | 高 | 需补样本/存疑 |
| `sqli` | SQLiEngine | web_injection_engines.py | 123 | 0 | 958 | 高 | 需补样本/存疑 |
| `session` | SessionEngine | auth_token_engines.py | 1769 | 0 | 255 | 中 | 靶场未覆盖·不可判死 |
| `crlf` | CRLFEngine | input_header_engines.py | 17 | 1 | 437 | 高 | 保留 |
| `file_upload` | FileUploadEngine | input_content_engines.py | 21 | 1 | 648 | 高 | 保留 |
| `cors` | CORSEngine | input_header_engines.py | 31 | 1 | 320 | 中 | 保留 |
| `dns_security` | DnsSecurityEngine | net_tls_dns_engines.py | 5 | 2 | 360 | 中 | 保留 |
| `cache_poison` | CachePoisonEngine | http_engines.py | 12 | 2 | 342 | 中 | 保留 |
| `cmdi` | CMDIEngine | web_injection_engines.py | 46 | 2 | 429 | 高 | 保留 |
| `mobile_api` | MobileAPIEngine | mobile_engines.py | 4 | 3 | 198 | 中 | 保留 |
| `idor` | IDOREngine | auth_idor_engines.py | 70 | 8 | 638 | 高 | 保留 |
| `race_condition` | RaceConditionEngine | http_engines.py | 15 | 11 | 184 | 中 | 保留 |
| `ssrf` | SSRFEngine | net_ssrf_engines.py | 78 | 11 | 650 | 高 | 保留 |

## 下一步

1. '需补样本' 项先由 G.1 补正反例 fixture，跑出真实检出率再决定去留。
2. 本报告**不产出任何「可下线」结论**：判定引擎去留必须先有对应场景的 fixture 与检出率基线（G.1），在此之前一律保留，脚本也不会自动删除。
3. 任何下线动作后需重跑 8090/8091 靶场，确认检出基线不回退。
