# 全能扫描器能力审计（capability_audit）

> 本报表由 `scripts/capability_audit.py` 生成（勿手改，可随时重建）。

## 总账

| 指标 | 值 |
| --- | --- |
| 引擎注册总数 | 105 |
| fast 档引擎数 | 84 |
| standard 档引擎数 | 97 |
| fast 中缺 cost 登记数 | 0 |
| 未入档引擎数（豁免成员） | 6 |

## 未入档引擎（全部应为 taskgen 直驱/豁免成员）

- `authz_idor`
- `graphql_introspection`
- `iac_misconfig`
- `mobile_static`
- `re_static`
- `symbolic_logic`

## fast 档引擎清单

| 引擎 | 档位 | cost 登记 |
| --- | --- | --- |
| `ad_enum` | P1 | yes |
| `api_security` | P1 | yes |
| `api_version` | P1 | yes |
| `api_version_diff` | P1 | yes |
| `auth_enumeration` | P1 | yes |
| `backup_file_leak` | P1 | yes |
| `business_logic` | P1 | yes |
| `business_probe` | P1 | yes |
| `cache_poison` | P1 | yes |
| `cmdi` | P0 | yes |
| `cors` | P1 | yes |
| `crlf` | P1 | yes |
| `cross_subdomain` | P1 | yes |
| `csrf` | P1 | yes |
| `css_exfiltration` | P1 | yes |
| `deep_chimera` | P1 | yes |
| `dependency_manifest` | P1 | yes |
| `deserialization` | P0 | yes |
| `dns_rebinding` | P1 | yes |
| `dns_security` | P1 | yes |
| `dom_clobbering` | P1 | yes |
| `dotnet_deserialization` | P1 | yes |
| `el_injection` | P1 | yes |
| `exposure_fingerprint` | P1 | yes |
| `fastjson_deserialization` | P1 | yes |
| `file_upload` | P0 | yes |
| `form_post_probe` | P1 | yes |
| `form_stored_xss` | P1 | yes |
| `graphql` | P1 | yes |
| `host_header` | P1 | yes |
| `hpp` | P1 | yes |
| `http2_ws` | P1 | yes |
| `idor` | P0 | yes |
| `idor_dual_session` | P1 | yes |
| `info_leak` | P1 | yes |
| `js_library_cve` | P1 | yes |
| `jsonp_hijacking` | P1 | yes |
| `jwt` | P0 | yes |
| `ldap` | P1 | yes |
| `lfi` | P0 | yes |
| `llm_agent_injection` | P1 | yes |
| `llm_injection` | P1 | yes |
| `log4shell` | P1 | yes |
| `mass_assignment` | P1 | yes |
| `mobile_api` | P1 | yes |
| `nosql` | P0 | yes |
| `oauth` | P1 | yes |
| `open_redirect` | P0 | yes |
| `password_reset` | P1 | yes |
| `phishing_domain` | P1 | yes |
| `prometheus_metrics` | P1 | yes |
| `prototype_pollution` | P1 | yes |
| `race_condition` | P1 | yes |
| `rate_limit` | P1 | yes |
| `redis_unauth` | P1 | yes |
| `request_smuggling` | P1 | yes |
| `rfi` | P1 | yes |
| `schema_fuzz` | P1 | yes |
| `second_order_injection` | P1 | yes |
| `security_headers` | P1 | yes |
| `sequence_chain` | P1 | yes |
| `session` | P1 | yes |
| `shiro_rememberme` | P1 | yes |
| `source_code_leak` | P1 | yes |
| `spring_actuator` | P1 | yes |
| `sqli` | P0 | yes |
| `ssi_injection` | P1 | yes |
| `ssrf` | P0 | yes |
| `ssti` | P0 | yes |
| `state_chain` | P1 | yes |
| `stored_param_chain` | P1 | yes |
| `stored_tracker` | P1 | yes |
| `struts2_ognl` | P0 | yes |
| `subdomain_takeover` | P1 | yes |
| `swagger_api_doc` | P1 | yes |
| `tls_security` | P1 | yes |
| `verb_tampering` | P1 | yes |
| `view_state` | P1 | yes |
| `weak_credential` | P1 | yes |
| `web_cache_deception` | P1 | yes |
| `websocket_security` | P1 | yes |
| `xpath_injection` | P1 | yes |
| `xss` | P0 | yes |
| `xxe` | P1 | yes |

## standard−fast 差集（standard 语义正确，不进 fast）

| 引擎 | 留在 standard 的理由 |
| --- | --- |
| `admin_console_exposure` | 容器/中间件暴露面：fast 实扫目标面（Web 应用）罕见 |
| `backend_component_cve` | 中间件 CVE 指纹：重负载低命中率，standard 语义 |
| `cloud_container_exposure` | 云/容器暴露面：fast 实扫目标面罕见 |
| `confluence_exposure` | Confluence 专项：目标面窄 |
| `container_platform_exposure` | 容器平台暴露面：fast 实扫目标面罕见 |
| `container_security` | 容器安全：fast 实扫目标面罕见 |
| `metamorphic` | 样本型变异验证引擎，面向评测流水线而非实扫 |
| `nacos_exposure` | Nacos 专项：目标面窄 |
| `parsing_shadow` | 解析器差异影子引擎，面向评测流水线而非实扫 |
| `solr_exposure` | Solr 专项：目标面窄 |
| `spring4shell` | P0 但重负载（高 payload 密度），fast 快档取舍不进 |
| `spring_cloud_gateway` | SCG 专项：目标面窄 |
| `ua_gate` | 未登记 |
