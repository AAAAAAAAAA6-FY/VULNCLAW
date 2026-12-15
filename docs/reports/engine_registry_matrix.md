# 引擎注册一致性矩阵（G.3）

> 由 `scripts/engine_registry_check.py` 生成，**只核对不改注册**。
> 三方：A 引擎类定义（`engines/*.py`）｜ B 导出（`engines/__init__.py`）｜ C 任务池（`phases_taskgen.py`）。
> 注意：这里是静态注册矩阵；继承得到的名称、模块常量名称或动态注册可能不在 静态表中。运行时实际发现/实例化数量以扫描报告的 `engine_inventory` 为准。

引擎总数：**105**

| 状态 | 数量 | 含义 |
|---|---|---|
| OK（已接入注册/调度链路） | 105 | 已出现在 __init__ 导入/导出、taskgen 调度池，或已声明为「故意不调度」（`_known_unscheduled`）；引擎实际为 glob 自动发现，未显式导出属正常 |
| 两处均缺（需确认是否跑得到） | 0 | 既未导出也未入任何池（连 `_known_unscheduled` 都没声明）→**扫描时根本跑不到** |

## 明细

| 引擎名 | 文件 | 类 | 在 __init__ | 在 __all__ | 在任务池 | 已声明未调度 | 状态 |
|---|---|---|---|---|---|---|---|
| `ad_enum` | ad_enum_engine.py | ADEnumEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `admin_console_exposure` | framework_zero_day_engines_2.py | AdminConsoleExposureEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `api_security` | api_security_engines.py | APISecurityEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `api_version` | api_version.py | APIVersionEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `api_version_diff` | auxiliary_engines.py | APIVersionDiffEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `auth_enumeration` | leak_logic_engines.py | AuthEnumerationEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `authz_idor` | auth_credential_engines.py | AuthzIDOREngine | 否 | 否 | 是 | 否 | OK（已接入注册/调度链路） |
| `backend_component_cve` | logic_leak_engines_2.py | BackendComponentFingerprintEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `backup_file_leak` | logic_leak_engines_2.py | BackupFileLeakEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `business_logic` | input_business_engines.py | BusinessLogicEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `business_probe` | business_logic_engine.py | BusinessLogicEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `cache_poison` | http_engines.py | CachePoisonEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `cloud_container_exposure` | framework_zero_day_engines_2.py | CloudAndContainerExposureEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `cmdi` | web_injection_engines.py | CMDIEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `confluence_exposure` | middleware_exposure_engines.py | ConfluenceExposureEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `container_platform_exposure` | framework_zero_day_engines_2.py | ContainerPlatformExposureEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `container_security` | container_engines.py | ContainerSecurityEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `cors` | input_header_engines.py | CORSEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `crlf` | input_header_engines.py | CRLFEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `cross_subdomain` | cross_subdomain_engines.py | CrossSubdomainEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `csrf` | http_advanced_engines.py | CSRFEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `css_exfiltration` | web_advanced_engines.py | CssExfiltrationEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `deep_chimera` | deep_chimera.py | DeepChimeraEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `dependency_manifest` | dependency_manifest_engine.py | DependencyManifestEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `deserialization` | deserialization.py | DeserializationEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `dns_rebinding` | net_tls_dns_engines.py | DnsRebindingEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `dns_security` | net_tls_dns_engines.py | DnsSecurityEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `dom_clobbering` | dom_clobbering.py | DOMClobberingEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `dotnet_deserialization` | dotnet_deserialization.py | DotNetDeserializationEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `el_injection` | input_injection_engines.py | ELInjectionEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `exposure_fingerprint` | exposure_fingerprint_engine.py | ExposureFingerprintEngine | 是 | 否 | 是 | 否 | OK（已接入注册/调度链路） |
| `fastjson_deserialization` | framework_zero_day_engines.py | FastjsonDeserializationEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `file_upload` | input_content_engines.py | FileUploadEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `form_post_probe` | form_post_engines.py | FormPostEngine | 否 | 否 | 是 | 否 | OK（已接入注册/调度链路） |
| `form_stored_xss` | form_post_engines.py | FormStoredXSSEngine | 否 | 否 | 是 | 否 | OK（已接入注册/调度链路） |
| `graphql` | net_graphql_engines.py | GraphQLEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `graphql_introspection` | logic_leak_engines_2.py | GraphQLIntrospectionEngine | 是 | 是 | 否 | 是（故意不调度） | OK（已接入注册/调度链路） |
| `host_header` | http_engines.py | HostHeaderEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `hpp` | input_header_engines.py | HPPEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `http2_ws` | auxiliary_engines.py | HTTP2WebSocketEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `iac_misconfig` | iac_misconfig_engine.py | IacMisconfigEngine | 是 | 是 | 否 | 是（故意不调度） | OK（已接入注册/调度链路） |
| `idor` | auth_idor_engines.py | IDOREngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `idor_dual_session` | biz_oracle_engines.py | DualSessionOracleEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `info_leak` | input_content_engines.py | InfoLeakEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `js_library_cve` | logic_leak_engines_2.py | JsLibraryCveEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `jsonp_hijacking` | web_advanced_engines.py | JSONPHijackingEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `jwt` | auth_token_engines.py | JWTEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `ldap` | input_injection_engines.py | LDAPEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `lfi` | web_file_engines.py | LFIEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `llm_agent_injection` | llm_security_engines.py | LLMAgentInjectionEngine | 是 | 否 | 是 | 否 | OK（已接入注册/调度链路） |
| `llm_injection` | llm_security_engines.py | LLMInjectionEngine | 是 | 否 | 是 | 否 | OK（已接入注册/调度链路） |
| `log4shell` | framework_zero_day_engines.py | Log4ShellEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `mass_assignment` | api_security_engines.py | MassAssignmentEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `metamorphic` | metamorphic_engines.py | MetamorphicEngine | 是 | 否 | 是 | 否 | OK（已接入注册/调度链路） |
| `mobile_api` | mobile_engines.py | MobileAPIEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `mobile_static` | mobile_static_engine.py | MobileStaticEngine | 是 | 是 | 否 | 是（故意不调度） | OK（已接入注册/调度链路） |
| `nacos_exposure` | middleware_exposure_engines.py | NacosExposureEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `nosql` | web_injection_engines.py | NoSQLEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `oauth` | auth_token_engines.py | OAuthEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `open_redirect` | http_engines.py | OpenRedirectEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `ot_probe` | ot_probe_engine.py | OTProbeEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `parsing_shadow` | parsing_shadow.py | ParsingShadowEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `password_reset` | auth_credential_engines.py | PasswordResetEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `phishing_domain` | phishing_domain_engine.py | PhishingDomainEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `prometheus_metrics` | logic_leak_engines_2.py | PrometheusMetricsExposureEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `protocol_fuzz` | protocol_fuzz_engine.py | ProtocolFuzzEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `prototype_pollution` | web_advanced_engines.py | PrototypePollutionEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `race_condition` | http_engines.py | RaceConditionEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `rate_limit` | logic_leak_engines_2.py | RateLimitEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `re_static` | re_static_engine.py | REStaticEngine | 是 | 是 | 否 | 是（故意不调度） | OK（已接入注册/调度链路） |
| `redis_unauth` | redis_probe_engine.py | RedisUnauthEngine | 否 | 否 | 是 | 否 | OK（已接入注册/调度链路） |
| `request_smuggling` | auxiliary_engines.py | RequestSmugglingEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `rfi` | web_injection_engines.py | RFIEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `schema_fuzz` | api_security_engines.py | SchemaFuzzEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `second_order_injection` | second_order_injection_engines.py | SecondOrderInjectionEngine | 否 | 否 | 是 | 否 | OK（已接入注册/调度链路） |
| `security_headers` | http_engines.py | SecurityHeadersEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `sequence_chain` | sequence_engines.py | SequenceChainEngine | 是 | 否 | 是 | 否 | OK（已接入注册/调度链路） |
| `session` | auth_token_engines.py | SessionEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `shiro_rememberme` | framework_zero_day_engines_2.py | ShiroRememberMeEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `solr_exposure` | middleware_exposure_engines.py | SolrExposureEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `source_code_leak` | leak_logic_engines.py | SourceCodeLeakEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `spring4shell` | framework_zero_day_engines.py | Spring4ShellEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `spring_actuator` | leak_logic_engines.py | SpringActuatorEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `spring_cloud_gateway` | framework_zero_day_engines_2.py | SpringCloudGatewayEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `sqli` | web_injection_engines.py | SQLiEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `ssi_injection` | web_advanced_engines.py | SSIInjectionEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `ssrf` | net_ssrf_engines.py | SSRFEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `ssti` | web_injection_engines.py | SSTIEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `state_chain` | state_chain.py | StateChainEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `stored_param_chain` | stored_param_chain_engines.py | StoredParamChainEngine | 否 | 否 | 是 | 否 | OK（已接入注册/调度链路） |
| `stored_tracker` | stored_tracker.py | StoredPayloadTrackerEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `struts2_ognl` | framework_zero_day_engines.py | Struts2OGNLEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `subdomain_takeover` | subdomain_takeover.py | SubdomainTakeoverEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `swagger_api_doc` | logic_leak_engines_2.py | SwaggerApiDocEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `symbolic_logic` | symbolic_engine.py | SymbolicLogicEngine | 是 | 是 | 否 | 是（故意不调度） | OK（已接入注册/调度链路） |
| `tls_security` | net_tls_dns_engines.py | TlsSecurityEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `ua_gate` | ua_gate_engine.py | UAGateEngine | 否 | 否 | 是 | 否 | OK（已接入注册/调度链路） |
| `verb_tampering` | logic_leak_engines_2.py | VerbTamperingEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `view_state` | framework_zero_day_engines.py | ViewStateEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `weak_credential` | auth_credential_engines.py | WeakCredentialEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `web_cache_deception` | http_advanced_engines.py | WebCacheDeceptionEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `websocket_security` | websocket_security.py | WebSocketSecurityEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `xpath_injection` | web_advanced_engines.py | XPathInjectionEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `xss` | web_xss_engines.py | XSSEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |
| `xxe` | net_ssrf_engines.py | XXEEngine | 是 | 是 | 是 | 否 | OK（已接入注册/调度链路） |

## 处置原则

1. 「两处均缺」= 引擎定义了但既没导入 `__init__.py`、没入调度池、连 `_known_unscheduled` 都没声明 → **扫描时根本跑不到**，需确认是遗漏注册还是已废弃（废弃则由人决定下线，脚本不自动删）。
2. 「在任务池 = 否 / 已声明未调度 = 是」= **故意不独立调度**，不是缺陷。
   `_known_unscheduled` 装的是两类：ⓐ 能力由别的引擎内部承接；ⓑ 样本型引擎（`requires_artifact=True`，吃本地样本不吃 URL，永远不该进 URL 池）。判红是误报——会误报的守卫必然被加白名单绕过。
3. 「在 `__all__` = 否」≠ 未注册（`ENGINE_REGISTRY` 由 `globals()` 汇总，只看**是否被 import**）；`__all__` 只影响 `import *` 的再导出面。
4. 本表三列均为 **AST 结构判据**：只看 import 名单、`__all__` 字面量、引擎位字面量。**注释 / docstring / 任意字符串字面量都不算**——旧实现用裸子串，写一句提到引擎名的注释就能通过（`sqli` 曾因此假绿）。
5. 任何补齐动作后需重跑 `pytest tests/test_engines_core.py` 与 `python scripts/benchmark.py`，确认不回归；改判据后必须重跑 `python scripts/engine_registry_check.py` 重生成本文件。
