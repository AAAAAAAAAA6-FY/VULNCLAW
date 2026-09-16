# fixture 判定分支覆盖审计

口径：引擎源码里的 finding `type` 字面量数 vs 该引擎 fixture 正例数。
`types > positives` 表示**可能存在未被正例证明可达的判定分支**（线索，需人工确认）。
`oracle_covered: true` 的 fixture 已由单元测试覆盖，不在本表计缺口。

统计：引擎 86 ｜ 疑似缺分支 13

| 引擎 | 正例 | 反例 | type 分支数 | fixture | 分支列表 |
|---|---|---|---|---|---|
| `api_security` | 2 | 1 | 5 | api_security.yaml | `GraphQL 别名碰撞 DoS`, `GraphQL 别名碰撞 DoS（超时）`, `GraphQL 端点发现`, `JWT 重放攻击风险`, `速率限制绕过风险` |
| `business_logic` | 4 | 2 | 8 | business_logic.yaml | `S3存储桶公开`, `业务逻辑-2FA绕过`, `业务逻辑-参数污染`, `业务逻辑-流程绕过(成功页)`, `业务逻辑-竞态条件(优惠券重复使用)`, `业务逻辑-竞态条件(库存超卖)` |
| `cache_poison` | 2 | 1 | 6 | cache_poison.yaml | `缓存投毒风险（Cache-Control: public）`, `缓存投毒风险（允许缓存）`, `缓存欺骗(Web Cache Deception)`, `缓存策略未配置`, `缓存键包含 Host（潜在缓存投毒）`, `缓存键污染-可缓存参数` |
| `cors` | 4 | 1 | 9 | cors.yaml | `CORS Max-Age 过长`, `CORS Origin 反射`, `CORS Origin 部分反射`, `CORS null Origin 允许`, `CORS 允许所有头`, `CORS 允许所有方法` |
| `graphql` | 3 | 3 | 18 | graphql.yaml | `GraphQL alias 批量(限流绕过面)`, `GraphQL alias 批量变更(越权/限流绕过面)`, `GraphQL 内省关闭-字段猜解暴露`, `GraphQL 内省开启`, `GraphQL 别名碰撞攻击`, `GraphQL 别名碰撞攻击（性能问题）` |
| `host_header` | 2 | 1 | 8 | host_header.yaml | `Host 头反射`, `Host 头注入-内容篡改`, `Host 头注入-反射`, `Host 头注入-密码重置劫持`, `Host 头注入-重定向劫持`, `Host 头注入-链接篡改` |
| `info_leak` | 3 | 2 | 5 | info_leak.yaml | `ASP.NET MVC 版本泄露`, `ASP.NET 版本泄露`, `Server 头版本泄露`, `X-Generator 头泄露技术信息`, `X-Powered-By 头泄露技术栈` |
| `jwt` | 9 | 1 | 25 | jwt.yaml | `Claim 注入（特权提升）`, `Invalid JWT Format`, `JKU 注入（恶意 JWK Set URL）`, `JWK 自包含注入`, `JWT 分析异常`, `JWT 解码失败` |
| `oauth` | 2 | 2 | 7 | oauth.yaml | `OAuth Client ID 篡改`, `OAuth Scope 权限提升`, `OAuth State 参数缺失`, `OAuth 并发授权码竞争`, `OAuth 端点发现`, `authorize` |
| `security_headers` | 2 | 1 | 15 | security_headers.yaml | `CSP default-src 过于宽泛`, `CSP 允许 unsafe-eval`, `CSP 允许 unsafe-inline`, `CSP 缺乏 default-src`, `Cookie 缺乏 HttpOnly 标志`, `Cookie 缺乏 SameSite 标志` |
| `session` | 3 | 1 | 11 | session.yaml | `Cookie 缺少 HttpOnly 标志`, `Cookie 缺少 SameSite 标志`, `Cookie 缺少 Secure 标志`, `Session Cookie 无过期时间`, `Session ID 可能为时间戳`, `Session ID 在 URL 中` |
| `spring_actuator` | 3 | 2 | 4 | spring_actuator.yaml | `Spring Actuator health端点暴露`, `Spring Actuator heapdump批量泄露`, `Spring Actuator 环境配置泄露`, `Spring Actuator 端点暴露` |
| `websocket_security` | 2 | 1 | 3 | websocket_security.yaml | `websocket_cleartext`, `websocket_cswsh`, `websocket_message_echo` |

## 全部引擎（对照表）

| 引擎 | 正例 | type 分支数 | 判定 |
|---|---|---|---|
| `admin_console_exposure` | 2 | 0 | OK |
| `api_security` | 2 | 5 | 疑似缺分支 |
| `api_version` | 2 | 2 | OK |
| `api_version_diff` | 2 | 0 | OK |
| `auth_enumeration` | 2 | 1 | OK |
| `backend_component_cve` | 2 | 0 | OK |
| `backup_file_leak` | 3 | 0 | OK |
| `business_logic` | 4 | 8 | 疑似缺分支 |
| `cache_poison` | 2 | 6 | 疑似缺分支 |
| `cloud_container_exposure` | 2 | 0 | OK |
| `cmdi` | 8 | 0 | OK |
| `confluence_exposure` | 2 | 2 | OK |
| `container_platform_exposure` | 2 | 2 | OK |
| `container_security` | 2 | 0 | OK |
| `cors` | 4 | 9 | 疑似缺分支 |
| `crlf` | 2 | 0 | OK |
| `csrf` | 2 | 1 | OK |
| `css_exfiltration` | 2 | 1 | OK |
| `deep_chimera` | 4 | 1 | OK |
| `deserialization` | 10 | 0 | OK |
| `dns_rebinding` | 2 | 2 | ORACLE(单测覆盖) |
| `dns_security` | 2 | 8 | ORACLE(单测覆盖) |
| `dom_clobbering` | 2 | 2 | OK |
| `dotnet_deserialization` | 2 | 0 | OK |
| `el_injection` | 2 | 0 | OK |
| `exposure_fingerprint` | 4 | 0 | OK |
| `fastjson_deserialization` | 6 | 0 | OK |
| `file_upload` | 6 | 2 | OK |
| `graphql` | 3 | 18 | 疑似缺分支 |
| `graphql_introspection` | 2 | 1 | OK |
| `host_header` | 2 | 8 | 疑似缺分支 |
| `hpp` | 2 | 1 | OK |
| `http2_ws` | 2 | 6 | ORACLE(单测覆盖) |
| `idor` | 7 | 4 | OK |
| `idor_dual_session` | 3 | 1 | ORACLE(单测覆盖) |
| `info_leak` | 3 | 5 | 疑似缺分支 |
| `js_library_cve` | 2 | 0 | OK |
| `jsonp_hijacking` | 3 | 3 | OK |
| `jwt` | 9 | 25 | 疑似缺分支 |
| `ldap` | 3 | 1 | OK |
| `lfi` | 7 | 1 | OK |
| `llm_agent_injection` | 2 | 2 | OK |
| `llm_injection` | 4 | 1 | OK |
| `log4shell` | 3 | 0 | OK |
| `mass_assignment` | 2 | 1 | OK |
| `metamorphic` | 3 | 3 | ORACLE(单测覆盖) |
| `mobile_api` | 2 | 0 | OK |
| `nacos_exposure` | 2 | 2 | OK |
| `nosql` | 4 | 0 | OK |
| `oauth` | 2 | 7 | 疑似缺分支 |
| `open_redirect` | 2 | 0 | OK |
| `parsing_shadow` | 3 | 2 | OK |
| `password_reset` | 3 | 3 | OK |
| `prometheus_metrics` | 2 | 1 | OK |
| `prototype_pollution` | 3 | 0 | OK |
| `race_condition` | 3 | 2 | OK |
| `rate_limit` | 2 | 1 | OK |
| `request_smuggling` | 2 | 3 | ORACLE(单测覆盖) |
| `rfi` | 2 | 2 | OK |
| `security_headers` | 2 | 15 | 疑似缺分支 |
| `sequence_chain` | 3 | 2 | ORACLE(单测覆盖) |
| `session` | 3 | 11 | 疑似缺分支 |
| `shiro_rememberme` | 2 | 2 | OK |
| `solr_exposure` | 2 | 2 | OK |
| `source_code_leak` | 3 | 0 | OK |
| `spring4shell` | 2 | 1 | OK |
| `spring_actuator` | 3 | 4 | 疑似缺分支 |
| `spring_cloud_gateway` | 2 | 1 | OK |
| `sqli` | 14 | 1 | OK |
| `ssi_injection` | 2 | 1 | OK |
| `ssrf` | 13 | 2 | OK |
| `ssti` | 7 | 0 | OK |
| `state_chain` | 3 | 2 | OK |
| `struts2_ognl` | 2 | 2 | OK |
| `subdomain_takeover` | 3 | 0 | OK |
| `swagger_api_doc` | 2 | 2 | OK |
| `symbolic_logic` | 4 | 0 | ORACLE(单测覆盖) |
| `tls_security` | 2 | 7 | ORACLE(单测覆盖) |
| `verb_tampering` | 2 | 2 | OK |
| `view_state` | 2 | 1 | OK |
| `weak_credential` | 4 | 2 | OK |
| `web_cache_deception` | 2 | 2 | OK |
| `websocket_security` | 2 | 3 | 疑似缺分支 |
| `xpath_injection` | 2 | 1 | ORACLE(单测覆盖) |
| `xss` | 7 | 1 | OK |
| `xxe` | 7 | 0 | OK |
