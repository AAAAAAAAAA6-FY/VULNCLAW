# ENGINE_VERIFICATION.md — 引擎验证状态登记（astra 阶段①-1）

> 本文件由 `scripts/engine_verification_registry.py` 生成，勿手改；重跑幂等。
>
> 口径：运行时加载面 = `core/scanner.get_engine_inventory()`；静态普查 = engines/ 全部 `*Engine` 类（排除 BaseEngine）。

| 指标 | 值 |
|---|---|
| 静态 *Engine 类数（含子目录） | 107 |
| 运行时引擎数（加载面） | 105 |
| 已验证（fixture+测试引用）（confirmed） | 87 |
| 已测试（专项单测，无 fixture）（tested_no_fixture） | 18 |
| 仅 benchmark 声明（mapped_only） | 0 |
| 未验证（untested） | 0 |
| 覆盖率（confirmed+tested_no_fixture）/（105−unmapped） | 105/105 = 100.0% |

## 引擎逐条状态

| 引擎 | 类 | 能力 | 状态 | fixture | 测试引用 |
|---|---|---|---|---|---|
| admin_console_exposure | AdminConsoleExposureEngine | scan+check | 已验证（fixture+测试引用） | admin_console_exposure.yaml | test_engine_priority_registry.py, test_engines_core.py, test_profile_scope.py |
| api_security | APISecurityEngine | scan+check | 已验证（fixture+测试引用） | api_security.yaml | test_benchmark_eval.py, test_core_imports.py, test_engine_priority_registry.py 等 |
| api_version | APIVersionEngine | scan+check | 已验证（fixture+测试引用） | api_version.yaml | test_core_imports.py, test_engine_priority_registration.py, test_engine_priority_registry.py 等 |
| api_version_diff | APIVersionDiffEngine | scan+check | 已验证（fixture+测试引用） | api_version_diff.yaml | test_core_imports.py, test_engine_priority_registration.py, test_engines_core.py 等 |
| auth_enumeration | AuthEnumerationEngine | scan+check | 已验证（fixture+测试引用） | auth_enumeration.yaml | test_core_imports.py, test_engine_plan.py, test_engine_priority_registry.py 等 |
| backend_component_cve | BackendComponentFingerprintEngine | scan+check | 已验证（fixture+测试引用） | backend_component_cve.yaml | test_core_imports.py, test_engines_core.py, test_version_regression_matrix.py |
| backup_file_leak | BackupFileLeakEngine | scan+check | 已验证（fixture+测试引用） | backup_file_leak.yaml | test_business_invariants.py, test_core_imports.py, test_engine_plan.py 等 |
| business_logic | BusinessLogicEngine | scan+check | 已验证（fixture+测试引用） | business_logic.yaml | test_bizlogic_fixture_proof.py, test_business_invariants.py, test_business_logic_engine.py 等 |
| cache_poison | CachePoisonEngine | scan+check | 已验证（fixture+测试引用） | cache_poison.yaml | test_cache_deception_guard.py, test_core_imports.py, test_engine_adversarial.py 等 |
| cloud_container_exposure | CloudAndContainerExposureEngine | scan+check | 已验证（fixture+测试引用） | cloud_container_exposure.yaml | test_cloud_exposure_hardening.py, test_cloud_metrics_overlap.py, test_engines_core.py 等 |
| cmdi | CMDIEngine | check | 已验证（fixture+测试引用） | cmdi.yaml | test_ai_plan_and_dom.py, test_baseline_comparison.py, test_core_imports.py 等 |
| confluence_exposure | ConfluenceExposureEngine | scan+check | 已验证（fixture+测试引用） | confluence_exposure.yaml, confluence_exposure_negative.json, confluence_exposure_positive.json | test_engines_core.py |
| container_platform_exposure | ContainerPlatformExposureEngine | scan+check | 已验证（fixture+测试引用） | container_platform_exposure.yaml | test_cloud_exposure_hardening.py, test_engine_priority_registry.py, test_engines_core.py 等 |
| container_security | ContainerSecurityEngine | scan+check | 已验证（fixture+测试引用） | container_security.yaml | test_container_engine_exposure.py, test_engine_priority_registry.py, test_engines_core.py |
| cors | CORSEngine | scan+check | 已验证（fixture+测试引用） | cors.yaml | test_core_imports.py, test_cors_engine_budget.py, test_cross_subdomain_engine_guard.py 等 |
| crlf | CRLFEngine | check | 已验证（fixture+测试引用） | crlf.yaml | test_core_imports.py, test_engine_priority_registry.py, test_engines_core.py 等 |
| csrf | CSRFEngine | scan+check | 已验证（fixture+测试引用） | csrf.yaml | test_capability_triggers.py, test_core_imports.py, test_engine_priority_registry.py 等 |
| css_exfiltration | CssExfiltrationEngine | scan+check | 已验证（fixture+测试引用） | css_exfiltration.yaml | test_core_imports.py, test_css_exfiltration.py, test_fast_profile_coverage.py 等 |
| deep_chimera | DeepChimeraEngine | scan+check | 已验证（fixture+测试引用） | deep_chimera.yaml | test_core_imports.py, test_cost_model.py, test_deep_chimera.py 等 |
| deserialization | DeserializationEngine | scan+check | 已验证（fixture+测试引用） | deserialization.yaml | test_ai_plan_and_dom.py, test_benchmark_eval.py, test_core_imports.py 等 |
| dns_rebinding | DnsRebindingEngine | scan+check | 已验证（fixture+测试引用） | dns_rebinding.yaml | test_core_imports.py, test_dns_rebinding.py, test_engines_offline_oracle.py 等 |
| dns_security | DnsSecurityEngine | scan+check | 已验证（fixture+测试引用） | dns_security.yaml | test_core_imports.py, test_engines_core.py, test_engines_offline_oracle.py 等 |
| dom_clobbering | DOMClobberingEngine | scan+check | 已验证（fixture+测试引用） | dom_clobbering.yaml | test_core_imports.py, test_fast_profile_coverage.py, test_gt_mapping_real_names.py 等 |
| dotnet_deserialization | DotNetDeserializationEngine | scan+check | 已验证（fixture+测试引用） | dotnet_deserialization.yaml | test_core_imports.py, test_core_registry.py, test_deser_reflection_guard.py 等 |
| el_injection | ELInjectionEngine | check | 已验证（fixture+测试引用） | el_injection.yaml | test_core_imports.py, test_el_deadline_determinism.py, test_engine_deadline_determinism_h.py 等 |
| exposure_fingerprint | ExposureFingerprintEngine | scan+check | 已验证（fixture+测试引用） | exposure.yaml | test_core_imports.py, test_engines_core.py, test_fast_profile_coverage.py 等 |
| fastjson_deserialization | FastjsonDeserializationEngine | check | 已验证（fixture+测试引用） | fastjson.yaml, oob_mock_fastjson_negative.json, oob_mock_fastjson_positive.json | test_core_imports.py, test_engine_deadline_determinism_h.py, test_engine_plan.py 等 |
| file_upload | FileUploadEngine | scan+check | 已验证（fixture+测试引用） | file_upload.yaml | test_ai_plan_and_dom.py, test_benchmark_eval.py, test_core_imports.py 等 |
| graphql | GraphQLEngine | scan+check | 已验证（fixture+测试引用） | graphql.yaml | test_ai_plan_and_dom.py, test_core_imports.py, test_engine_adversarial.py 等 |
| graphql_introspection | GraphQLIntrospectionEngine | scan+check | 已验证（fixture+测试引用） | graphql_introspection.yaml | test_capability_audit.py, test_core_imports.py, test_engine_priority_registration.py 等 |
| host_header | HostHeaderEngine | scan+check | 已验证（fixture+测试引用） | host_header.yaml | test_core_imports.py, test_engine_adversarial.py, test_engine_priority_registry.py 等 |
| hpp | HPPEngine | check | 已验证（fixture+测试引用） | hpp.yaml | test_core_imports.py, test_engine_priority_registry.py, test_engines_core.py 等 |
| http2_ws | HTTP2WebSocketEngine | scan+check | 已验证（fixture+测试引用） | http2_ws.yaml | test_core_imports.py, test_engines_core.py, test_engines_offline_oracle.py 等 |
| idor | IDOREngine | scan+check | 已验证（fixture+测试引用） | idor.yaml | test_ai_plan_and_dom.py, test_candidate_determinism.py, test_candidate_family_wiring.py 等 |
| idor_dual_session | DualSessionOracleEngine | check | 已验证（fixture+测试引用） | idor_dual_session.yaml | test_biz_oracle.py, test_core_imports.py, test_coverage_fallback.py 等 |
| info_leak | InfoLeakEngine | scan+check | 已验证（fixture+测试引用） | info_leak.yaml | test_benchmark_eval.py, test_business_invariants.py, test_core_imports.py 等 |
| js_library_cve | JsLibraryCveEngine | scan+check | 已验证（fixture+测试引用） | js_library_cve.yaml | test_core_imports.py, test_engine_plan.py, test_engines_core.py 等 |
| jsonp_hijacking | JSONPHijackingEngine | scan+check | 已验证（fixture+测试引用） | jsonp_hijacking.yaml | test_core_imports.py, test_engine_priority_registry.py, test_engines_core.py 等 |
| jwt | JWTEngine | scan+check | 已验证（fixture+测试引用） | auth.yaml, jwt.yaml | test_ai_plan_and_dom.py, test_core_imports.py, test_core_registry.py 等 |
| ldap | LDAPEngine | check | 已验证（fixture+测试引用） | ldap.yaml | test_core_imports.py, test_el_deadline_determinism.py, test_engine_adversarial.py 等 |
| lfi | LFIEngine | check | 已验证（fixture+测试引用） | lfi.yaml | test_ai_plan_and_dom.py, test_baseline_comparison.py, test_benchmark_eval.py 等 |
| llm_agent_injection | LLMAgentInjectionEngine | scan+check | 已验证（fixture+测试引用） | llm_agent_injection.yaml | test_core_imports.py, test_engine_plan.py, test_fast_profile_coverage.py 等 |
| llm_injection | LLMInjectionEngine | scan+check | 已验证（fixture+测试引用） | llm_injection.yaml | test_core_imports.py, test_engine_plan.py, test_fast_profile_coverage.py 等 |
| log4shell | Log4ShellEngine | check | 已验证（fixture+测试引用） | log4shell.yaml, oob_mock_log4shell_negative.json, oob_mock_log4shell_positive.json | test_benchmark_eval.py, test_core_imports.py, test_engine_deadline_determinism_h.py 等 |
| mass_assignment | MassAssignmentEngine | scan+check | 已验证（fixture+测试引用） | mass_assignment.yaml | test_core_imports.py, test_engines_core.py, test_fast_profile_coverage.py |
| metamorphic | MetamorphicEngine | check | 已验证（fixture+测试引用） | metamorphic.yaml | test_batch1_disclosure_guards.py, test_benchmark_oracle_adapter_guard.py, test_engine_allowlist_empty_guard.py 等 |
| mobile_api | MobileAPIEngine | scan+check | 已验证（fixture+测试引用） | mobile_api.yaml | test_core_imports.py, test_engine_priority_registration.py, test_engines_core.py 等 |
| nacos_exposure | NacosExposureEngine | scan+check | 已验证（fixture+测试引用） | nacos_exposure.yaml, nacos_exposure_negative.json, nacos_exposure_positive.json | test_bundle_tool_first_gap.py, test_engines_core.py, test_tool_first_engine.py |
| nosql | NoSQLEngine | check | 已验证（fixture+测试引用） | nosql.yaml | test_core_imports.py, test_engine_adversarial.py, test_engine_priority_registry.py 等 |
| oauth | OAuthEngine | scan+check | 已验证（fixture+测试引用） | oauth.yaml | test_core_imports.py, test_engine_priority_registration.py, test_engine_priority_registry.py 等 |
| open_redirect | OpenRedirectEngine | scan+check | 已验证（fixture+测试引用） | open_redirect.yaml | test_core_imports.py, test_engine_adversarial.py, test_engine_deadline_determinism_i.py 等 |
| parsing_shadow | ParsingShadowEngine | scan+check | 已验证（fixture+测试引用） | parsing_shadow.yaml | test_engine_priority_registry.py, test_parsing_shadow.py |
| password_reset | PasswordResetEngine | scan+check | 已验证（fixture+测试引用） | password_reset.yaml | test_core_imports.py, test_coverage_fallback.py, test_engines_core.py 等 |
| prometheus_metrics | PrometheusMetricsExposureEngine | scan+check | 已验证（fixture+测试引用） | prometheus_metrics.yaml | test_ai_plan_and_dom.py, test_core_imports.py, test_engine_priority_registry.py 等 |
| prototype_pollution | PrototypePollutionEngine | check | 已验证（fixture+测试引用） | prototype_pollution.yaml | test_core_imports.py, test_engine_priority_registry.py, test_engines_core.py 等 |
| race_condition | RaceConditionEngine | check | 已验证（fixture+测试引用） | race_condition.yaml | test_core_imports.py, test_engine_priority_registry.py, test_fast_profile_coverage.py 等 |
| rate_limit | RateLimitEngine | scan+check | 已验证（fixture+测试引用） | rate_limit.yaml | test_core_imports.py, test_distributed_coordinator.py, test_engine_priority_registration.py 等 |
| request_smuggling | RequestSmugglingEngine | scan+check | 已验证（fixture+测试引用） | request_smuggling.yaml | test_core_imports.py, test_coverage_fallback.py, test_engine_deep_behavior.py 等 |
| rfi | RFIEngine | check | 已验证（fixture+测试引用） | rfi.yaml | test_core_imports.py, test_engine_priority_registry.py, test_engine_reachability_single_source.py 等 |
| security_headers | SecurityHeadersEngine | scan+check | 已验证（fixture+测试引用） | security_headers.yaml | test_advisory_separation.py, test_budget_floor_guard.py, test_core_imports.py 等 |
| sequence_chain | SequenceChainEngine | check | 已验证（fixture+测试引用） | sequence_chain.yaml | test_core_imports.py, test_coverage_fallback.py, test_engines_offline_oracle.py 等 |
| session | SessionEngine | scan+check | 已验证（fixture+测试引用） | session.yaml | test_adaptive_wiring.py, test_app_model_wiring.py, test_auth_session_pool.py 等 |
| shiro_rememberme | ShiroRememberMeEngine | scan+check | 已验证（fixture+测试引用） | shiro_rememberme.yaml | test_core_imports.py, test_engine_plan.py, test_engine_priority_registry.py 等 |
| solr_exposure | SolrExposureEngine | scan+check | 已验证（fixture+测试引用） | solr_exposure.yaml, solr_exposure_negative.json, solr_exposure_positive.json | test_coverage_fallback.py, test_engines_core.py |
| source_code_leak | SourceCodeLeakEngine | scan+check | 已验证（fixture+测试引用） | source_code_leak.yaml | test_confirmation_state_machine.py, test_core_imports.py, test_engine_priority_registry.py 等 |
| spring4shell | Spring4ShellEngine | check | 已验证（fixture+测试引用） | spring4shell.yaml | test_engine_deadline_determinism_h.py, test_engine_priority_registry.py, test_engines_core.py 等 |
| spring_actuator | SpringActuatorEngine | scan+check | 已验证（fixture+测试引用） | spring_actuator.yaml | test_core_imports.py, test_engine_priority_registry.py, test_fast_profile_coverage.py 等 |
| spring_cloud_gateway | SpringCloudGatewayEngine | scan+check | 已验证（fixture+测试引用） | spring_cloud_gateway.yaml | test_engine_priority_registry.py, test_engines_core.py, test_tool_first_engine.py |
| sqli | SQLiEngine | check | 已验证（fixture+测试引用） | sqli.yaml | test_agent_audit_trail.py, test_ai_plan_and_dom.py, test_asset_monitor.py 等 |
| ssi_injection | SSIInjectionEngine | check | 已验证（fixture+测试引用） | ssi_injection.yaml | test_core_imports.py, test_engine_priority_registry.py, test_fast_profile_coverage.py 等 |
| ssrf | SSRFEngine | check | 已验证（fixture+测试引用） | ssrf.yaml | test_ai_plan_and_dom.py, test_asset_monitor.py, test_baseline_comparison.py 等 |
| ssti | SSTIEngine | check | 已验证（fixture+测试引用） | ssti.yaml | test_ai_plan_and_dom.py, test_baseline_comparison.py, test_benchmark_eval.py 等 |
| state_chain | StateChainEngine | scan+check | 已验证（fixture+测试引用） | state_chain.yaml | test_core_imports.py, test_engine_priority_registry.py, test_fast_profile_coverage.py 等 |
| stored_tracker | StoredPayloadTrackerEngine | scan+check | 已验证（fixture+测试引用） | stored_tracker.yaml | test_core_imports.py, test_coverage_fallback.py, test_fast_profile_coverage.py 等 |
| struts2_ognl | Struts2OGNLEngine | check | 已验证（fixture+测试引用） | oob_mock_struts2_negative.json, oob_mock_struts2_positive.json, struts2_ognl.yaml | test_core_imports.py, test_engine_deadline_determinism_h.py, test_engine_priority_registry.py 等 |
| subdomain_takeover | SubdomainTakeoverEngine | scan+check | 已验证（fixture+测试引用） | subdomain_takeover.yaml | test_core_imports.py, test_coverage_fallback.py, test_fast_profile_coverage.py |
| swagger_api_doc | SwaggerApiDocEngine | scan+check | 已验证（fixture+测试引用） | swagger_api_doc.yaml | test_ai_plan_and_dom.py, test_bundle_tool_first_gap.py, test_core_imports.py 等 |
| symbolic_logic | SymbolicLogicEngine | scan+check | 已验证（fixture+测试引用） | symbolic_logic.yaml | test_benchmark_oracle_adapter_guard.py, test_capability_audit.py, test_core_imports.py 等 |
| tls_security | TlsSecurityEngine | scan+check | 已验证（fixture+测试引用） | tls_security.yaml | test_core_imports.py, test_coverage_fallback.py, test_engines_core.py 等 |
| verb_tampering | VerbTamperingEngine | scan+check | 已验证（fixture+测试引用） | verb_tampering.yaml | test_core_imports.py, test_engine_priority_registry.py, test_engines_core.py 等 |
| view_state | ViewStateEngine | scan+check | 已验证（fixture+测试引用） | view_state.yaml | test_core_imports.py, test_engine_priority_registry.py, test_engines_core.py 等 |
| weak_credential | WeakCredentialEngine | scan+check | 已验证（fixture+测试引用） | weak_credential.yaml | test_budget_core_grace_guard.py, test_budget_floor_guard.py, test_core_imports.py 等 |
| web_cache_deception | WebCacheDeceptionEngine | scan+check | 已验证（fixture+测试引用） | web_cache_deception.yaml | test_core_imports.py, test_engine_adversarial.py, test_engine_priority_registry.py 等 |
| websocket_security | WebSocketSecurityEngine | scan+check | 已验证（fixture+测试引用） | websocket_security.yaml | test_core_imports.py, test_engine_adversarial.py, test_engine_priority_registry.py 等 |
| xpath_injection | XPathInjectionEngine | check | 已验证（fixture+测试引用） | xpath_injection.yaml | test_core_imports.py, test_engine_deadline_determinism_i.py, test_engine_priority_registry.py 等 |
| xss | XSSEngine | check | 已验证（fixture+测试引用） | xss.yaml | test_adjudication.py, test_agent_node_cancel_flush.py, test_ai_plan_and_dom.py 等 |
| xxe | XXEEngine | check | 已验证（fixture+测试引用） | xxe.yaml | test_benchmark_eval.py, test_core_imports.py, test_cost_model.py 等 |
| ad_enum | ADEnumEngine | scan+check | 已测试（专项单测，无 fixture） | — | test_ad_enum_guard.py, test_ad_enum_new_paths.py, test_core_imports.py 等 |
| authz_idor | AuthzIDOREngine | scan+check | 已测试（专项单测，无 fixture） | — | test_auth_scan.py, test_capability_audit.py, test_engine_deep_gap_c.py 等 |
| business_probe | BusinessLogicEngine | scan+check | 已测试（专项单测，无 fixture） | — | test_bizlogic_fixture_proof.py, test_business_invariants.py, test_business_logic_engine.py 等 |
| cross_subdomain | CrossSubdomainEngine | scan+check | 已测试（专项单测，无 fixture） | — | test_core_imports.py, test_cross_subdomain_engine_guard.py, test_engine_count_snapshot_guard.py 等 |
| dependency_manifest | DependencyManifestEngine | scan+check | 已测试（专项单测，无 fixture） | — | test_core_imports.py, test_dependency_manifest.py, test_dependency_manifest_endpoints.py 等 |
| form_post_probe | FormPostEngine | scan+check | 已测试（专项单测，无 fixture） | — | test_core_imports.py, test_engine_deadline_determinism_g.py, test_engine_deep_gap_d.py 等 |
| form_stored_xss | FormStoredXSSEngine | scan+check | 已测试（专项单测，无 fixture） | — | test_core_imports.py, test_engine_deadline_determinism_g.py, test_engine_deep_gap_d.py |
| iac_misconfig | IacMisconfigEngine | scan+check | 已测试（专项单测，无 fixture） | — | test_capability_audit.py, test_core_imports.py, test_engine_deep_gap_b.py 等 |
| mobile_static | MobileStaticEngine | scan+check | 已测试（专项单测，无 fixture） | — | test_ad_enum_guard.py, test_capability_audit.py, test_core_imports.py 等 |
| ot_probe | OTProbeEngine | scan+check | 已测试（专项单测，无 fixture） | — | test_core_imports.py, test_engine_deep_gap_a.py, test_engine_priority_registration.py 等 |
| phishing_domain | PhishingDomainEngine | scan+check | 已测试（专项单测，无 fixture） | — | test_core_imports.py, test_coverage_fallback.py, test_engine_deep_gap_e.py 等 |
| protocol_fuzz | ProtocolFuzzEngine | scan+check | 已测试（专项单测，无 fixture） | — | test_core_imports.py, test_engine_deep_gap_a.py, test_engine_priority_registration.py 等 |
| re_static | REStaticEngine | scan+check | 已测试（专项单测，无 fixture） | — | test_ad_enum_guard.py, test_capability_audit.py, test_core_imports.py 等 |
| redis_unauth | RedisUnauthEngine | scan+check | 已测试（专项单测，无 fixture） | — | test_b5_convergence_gate.py, test_business_invariants.py, test_core_imports.py 等 |
| schema_fuzz | SchemaFuzzEngine | scan+check | 已测试（专项单测，无 fixture） | — | test_core_imports.py, test_deadfix_p23.py, test_engine_deep_gap_c.py 等 |
| second_order_injection | SecondOrderInjectionEngine | scan+check | 已测试（专项单测，无 fixture） | — | test_core_imports.py, test_engine_deadline_determinism_i.py, test_engine_deep_gap_d.py |
| stored_param_chain | StoredParamChainEngine | scan+check | 已测试（专项单测，无 fixture） | — | test_core_imports.py, test_engine_deep_gap_d.py |
| ua_gate | UAGateEngine | scan+check | 已测试（专项单测，无 fixture） | — | test_global_engine_priority.py, test_ua_gate_engine.py |

## 静态普查有、运行时面未加载（单列，不计入分母）

- `InvariantDiffEngine` @ src/vulnclaw/engines/invariant_diff_engine.py
- `PlaybookEngine` @ src/vulnclaw/engines/playbook_engine.py
- `_ProbeEngine` @ src/vulnclaw/engines/leak_logic_engines.py

## 无 yaml/json fixture 的运行时引擎（专项单测兜底）

- ad_enum
- authz_idor
- business_probe
- cross_subdomain
- dependency_manifest
- form_post_probe
- form_stored_xss
- iac_misconfig
- mobile_static
- ot_probe
- phishing_domain
- protocol_fuzz
- re_static
- redis_unauth
- schema_fuzz
- second_order_injection
- stored_param_chain
- ua_gate
