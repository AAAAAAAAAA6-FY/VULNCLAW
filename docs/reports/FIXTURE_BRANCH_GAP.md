# fixture 判定分支覆盖审计

口径：引擎源码里的 finding `type` 字面量数 vs 该引擎 fixture 正例数。
`types > positives` 表示**可能存在未被正例证明可达的判定分支**（线索，需人工确认）。
`oracle_covered: true` 的 fixture 已由单元测试覆盖，不在本表计缺口。

统计：引擎 87 ｜ 疑似缺分支 4

| 引擎 | 正例 | 反例 | type 分支数 | fixture | 分支列表 |
|---|---|---|---|---|---|
| `password_reset` | 3 | 1 | 4 | password_reset.yaml | `密码重置-token未绑定身份（越权重置）`, `密码重置-弱重置令牌特征`, `密码重置-用户枚举面`, `密码重置-缺少速率限制/验证` |
| `security_headers` | 15 | 1 | 16 | security_headers.yaml | `CSP default-src 过于宽泛`, `CSP 允许 unsafe-eval`, `CSP 允许 unsafe-inline`, `CSP 缺乏 default-src`, `Cookie 缺乏 HttpOnly 标志`, `Cookie 缺乏 SameSite 标志`（含动态 type，未计全） |
| `session` | 6 | 1 | 14 | session.yaml | `Cookie 缺少 HttpOnly 标志`, `Cookie 缺少 SameSite 标志`, `Cookie 缺少 Secure 标志`, `PHP类型混淆-校验绕过(松散比较/数组参数)`, `Session Cookie 无过期时间`, `Session ID 为可解码结构（hex 编码内容可预测）` |
| `struts2_ognl` | 2 | 1 | 5 | struts2_ognl.yaml | `Struts2 OGNL注入(S2-045 Content-Type RCE-响应头回证)`, `Struts2 OGNL注入(S2-045 Content-Type 目标级自探针)`, `Struts2 OGNL注入(数学回显)`, `Struts2 OGNL注入-疑似(S2-045 Content-Type 目标级自探针)`, `Struts2 OGNL注入-疑似(报错)` |

## 全部引擎（对照表）

| 引擎 | 正例 | type 分支数 | 判定 |
|---|---|---|---|
| `admin_console_exposure` | 2 | 0 | OK |
| `api_security` | 5 | 5 | OK |
| `api_version` | 2 | 2 | OK |
| `api_version_diff` | 2 | 0 | OK |
| `auth_enumeration` | 2 | 1 | OK |
| `backend_component_cve` | 2 | 0 | OK |
| `backup_file_leak` | 3 | 0 | OK |
| `business_logic` | 17 | 9 | OK |
| `cache_poison` | 9 | 6 | OK |
| `cloud_container_exposure` | 2 | 0 | OK |
| `cmdi` | 8 | 1 | OK |
| `confluence_exposure` | 2 | 2 | OK |
| `container_platform_exposure` | 2 | 0 | OK |
| `container_security` | 2 | 0 | OK |
| `cors` | 11 | 9 | OK |
| `crlf` | 2 | 0 | OK |
| `csrf` | 2 | 1 | OK |
| `css_exfiltration` | 2 | 1 | OK |
| `deep_chimera` | 4 | 1 | OK |
| `deserialization` | 10 | 3 | OK |
| `dns_rebinding` | 2 | 2 | ORACLE(单测覆盖) |
| `dns_security` | 2 | 8 | ORACLE(单测覆盖) |
| `dom_clobbering` | 2 | 2 | OK |
| `dotnet_deserialization` | 2 | 0 | OK |
| `el_injection` | 2 | 0 | OK |
| `exposure_fingerprint` | 4 | 0 | OK |
| `fastjson_deserialization` | 6 | 1 | OK |
| `file_upload` | 6 | 2 | OK |
| `graphql` | 21 | 18 | OK |
| `graphql_introspection` | 2 | 1 | OK |
| `host_header` | 7 | 6 | OK |
| `hpp` | 2 | 1 | OK |
| `http2_ws` | 2 | 5 | ORACLE(单测覆盖) |
| `idor` | 7 | 5 | OK |
| `idor_dual_session` | 3 | 2 | ORACLE(单测覆盖) |
| `info_leak` | 13 | 5 | OK |
| `js_library_cve` | 2 | 0 | OK |
| `jsonp_hijacking` | 3 | 3 | OK |
| `jwt` | 27 | 27 | OK |
| `ldap` | 3 | 1 | OK |
| `lfi` | 7 | 1 | OK |
| `llm_agent_injection` | 2 | 2 | OK |
| `llm_injection` | 4 | 1 | OK |
| `log4shell` | 3 | 2 | OK |
| `mass_assignment` | 2 | 1 | OK |
| `metamorphic` | 3 | 3 | ORACLE(单测覆盖) |
| `mobile_api` | 2 | 0 | OK |
| `nacos_exposure` | 2 | 2 | OK |
| `nosql` | 4 | 1 | OK |
| `oauth` | 7 | 7 | OK |
| `open_redirect` | 2 | 0 | OK |
| `parsing_shadow` | 3 | 2 | OK |
| `password_reset` | 3 | 4 | 疑似缺分支 |
| `prometheus_metrics` | 2 | 1 | OK |
| `prototype_pollution` | 3 | 0 | OK |
| `race_condition` | 3 | 2 | OK |
| `rate_limit` | 2 | 1 | OK |
| `request_smuggling` | 2 | 2 | ORACLE(单测覆盖) |
| `rfi` | 2 | 2 | OK |
| `security_headers` | 15 | 16 | 疑似缺分支 |
| `sequence_chain` | 3 | 3 | ORACLE(单测覆盖) |
| `session` | 6 | 14 | 疑似缺分支 |
| `shiro_rememberme` | 2 | 2 | OK |
| `solr_exposure` | 2 | 2 | OK |
| `source_code_leak` | 3 | 0 | OK |
| `spring4shell` | 2 | 1 | OK |
| `spring_actuator` | 4 | 4 | OK |
| `spring_cloud_gateway` | 2 | 1 | OK |
| `sqli` | 14 | 5 | OK |
| `ssi_injection` | 2 | 2 | OK |
| `ssrf` | 13 | 2 | OK |
| `ssti` | 7 | 0 | OK |
| `state_chain` | 3 | 2 | OK |
| `stored_tracker` | 2 | 2 | ORACLE(单测覆盖) |
| `struts2_ognl` | 2 | 5 | 疑似缺分支 |
| `subdomain_takeover` | 3 | 0 | OK |
| `swagger_api_doc` | 2 | 2 | OK |
| `symbolic_logic` | 4 | 0 | ORACLE(单测覆盖) |
| `tls_security` | 2 | 7 | ORACLE(单测覆盖) |
| `verb_tampering` | 2 | 2 | OK |
| `view_state` | 2 | 1 | OK |
| `weak_credential` | 4 | 2 | OK |
| `web_cache_deception` | 2 | 2 | OK |
| `websocket_security` | 3 | 3 | OK |
| `xpath_injection` | 2 | 1 | ORACLE(单测覆盖) |
| `xss` | 7 | 2 | OK |
| `xxe` | 6 | 0 | OK |
