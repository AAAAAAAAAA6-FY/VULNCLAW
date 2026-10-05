# DEPTH 覆盖变异检查报告

- 变异模式：`silent_no_detect`
- 引擎数：**10** ｜ KILLED=**10** ｜ SURVIVED=**0**
- 判定口径：注入变异后，`scripts/fixture_health_check.py` 同口径实跑，
  BAD 相对**同引擎基线**新增 > 0 ⇒ KILLED（守卫生效）；新增 = 0 ⇒ SURVIVED（**假覆盖**）。
- 零源码改动：变异通过 import 后替换引擎 `check`/`scan` 实现，不改`src/`任何文件。

| 引擎 | 实跑 case | 基线 BAD | 变异 BAD | 新增 BAD | 结论 |
|---|---:|---:|---:|---:|---|
| `jwt` | 36 | 0 | 30 | 30 | **KILLED** |
| `graphql` | 24 | 0 | 9 | 9 | **KILLED** |
| `sqli` | 21 | 0 | 14 | 14 | **KILLED** |
| `ssrf` | 20 | 1 | 13 | 12 | **KILLED** |
| `business_logic` | 19 | 0 | 17 | 17 | **KILLED** |
| `cmdi` | 16 | 0 | 8 | 8 | **KILLED** |
| `deserialization` | 16 | 0 | 10 | 10 | **KILLED** |
| `security_headers` | 16 | 0 | 15 | 15 | **KILLED** |
| `info_leak` | 15 | 0 | 13 | 13 | **KILLED** |
| `lfi` | 14 | 0 | 7 | 7 | **KILLED** |

## 新增 BAD 明细（变异引入了哪些本该被拦住的失败）

### jwt — KILLED
- `jwt::jwt_alg_confusion_hs256  -> 假正例（positive 但未检出）`
- `jwt::jwt_alg_none  -> 假正例（positive 但未检出）`
- `jwt::jwt_alg_none_in_body  -> 假正例（positive 但未检出）`
- `jwt::jwt_analysis_exception  -> 假正例（positive 但未检出）`
- `jwt::jwt_aud_tampered  -> 假正例（positive 但未检出）`
- `jwt::jwt_claim_privilege_escalation  -> 假正例（positive 但未检出）`
- `jwt::jwt_decode_failed  -> 假正例（positive 但未检出）`
- `jwt::jwt_exp_missing  -> 假正例（positive 但未检出）`
- `jwt::jwt_exp_too_long  -> 假正例（positive 但未检出）`
- `jwt::jwt_expired_token  -> 假正例（positive 但未检出）`
- `jwt::jwt_iat_in_future  -> 假正例（positive 但未检出）`
- `jwt::jwt_invalid_format_two_segments  -> 假正例（positive 但未检出）`
- `jwt::jwt_jku_advanced_pool_host  -> 假正例（positive 但未检出）`
- `jwt::jwt_jku_injection  -> 假正例（positive 但未检出）`
- `jwt::jwt_jwk_embed  -> 假正例（positive 但未检出）`
- `jwt::jwt_kid_advanced_pool_traversal  -> 假正例（positive 但未检出）`
- `jwt::jwt_kid_cmd_injection  -> 假正例（positive 但未检出）`
- `jwt::jwt_kid_embedded_jwk_ref  -> 假正例（positive 但未检出）`
- `jwt::jwt_kid_path_traversal  -> 假正例（positive 但未检出）`
- `jwt::jwt_kid_selfref  -> 假正例（positive 但未检出）`
- `jwt::jwt_scan_none_forgery_accepted  -> 假正例（positive 但未检出）`
- `jwt::jwt_scan_none_forgery_weak_accept  -> 假正例（positive 但未检出）`
- `jwt::jwt_scan_weak_key_forgery  -> 假正例（positive 但未检出）`
- `jwt::jwt_sensitive_payload_leak  -> 假正例（positive 但未检出）`
- `jwt::jwt_weak_secret_123  -> 假正例（positive 但未检出）`
- `jwt::jwt_weak_secret_admin  -> 假正例（positive 但未检出）`
- `jwt::jwt_weak_secret_cracked  -> 假正例（positive 但未检出）`
- `jwt::jwt_weak_secret_hmac  -> 假正例（positive 但未检出）`
- `jwt::jwt_x5c_embedded  -> 假正例（positive 但未检出）`
- `jwt::jwt_x5u_external  -> 假正例（positive 但未检出）`

### graphql — KILLED
- `graphql::graphql_alias_batching  -> 假正例（positive 但未检出）`
- `graphql::graphql_batch_field_extraction  -> 假正例（positive 但未检出）`
- `graphql::graphql_batch_field_extraction_introspection_driven  -> 假正例（positive 但未检出）`
- `graphql::graphql_endpoint_discovery  -> 假正例（positive 但未检出）`
- `graphql::graphql_endpoint_discovery_via_post_probe  -> 假正例（positive 但未检出）`
- `graphql::graphql_http_batch_supported  -> 假正例（positive 但未检出）`
- `graphql::graphql_introspection_enabled  -> 假正例（positive 但未检出）`
- `graphql::graphql_mutation_idor_batch  -> 假正例（positive 但未检出）`
- `graphql::graphql_sensitive_field_leak  -> 假正例（positive 但未检出）`

### sqli — KILLED
- `sqli::case_insensitive_marker  -> 假正例（positive 但未检出）`
- `sqli::db2_sql_error_disclosure  -> 假正例（positive 但未检出）`
- `sqli::generic_native_error  -> 假正例（positive 但未检出）`
- `sqli::mssql_ole_db_provider_error  -> 假正例（positive 但未检出）`
- `sqli::mssql_unclosed_quote  -> 假正例（positive 但未检出）`
- `sqli::mysql_error_syntax  -> 假正例（positive 但未检出）`
- `sqli::mysql_fetch_warning  -> 假正例（positive 但未检出）`
- `sqli::oracle_ora_error  -> 假正例（positive 但未检出）`
- `sqli::postgres_psql_error  -> 假正例（positive 但未检出）`
- `sqli::sqlite_operational_error  -> 假正例（positive 但未检出）`
- `sqli::sqlite_unterminated_string  -> 假正例（positive 但未检出）`
- `sqli::stacked_query_error  -> 假正例（positive 但未检出）`
- `sqli::union_error_reflected  -> 假正例（positive 但未检出）`
- `sqli::waf_bypass_comment_obfuscated_error  -> 假正例（positive 但未检出）`

### ssrf — KILLED
- `ssrf::cloud_metadata_ami_reflected  -> 假正例（positive 但未检出）`
- `ssrf::dict_protocol_redis  -> 假正例（positive 但未检出）`
- `ssrf::dns_rebind_localtest_me  -> 假正例（positive 但未检出）`
- `ssrf::dns_rebind_nip_io  -> 假正例（positive 但未检出）`
- `ssrf::file_protocol_passwd  -> 假正例（positive 但未检出）`
- `ssrf::file_protocol_winini_registry  -> 假正例（positive 但未检出）`
- `ssrf::gopher_protocol_redis  -> 假正例（positive 但未检出）`
- `ssrf::integer_ip_bypass_reflected  -> 假正例（positive 但未检出）`
- `ssrf::internal_secret_import_param  -> 假正例（positive 但未检出）`
- `ssrf::internal_secret_reflected  -> 假正例（positive 但未检出）`
- `ssrf::redirect_302_to_internal_content  -> 假正例（positive 但未检出）`
- `ssrf::redis_banner_reflected  -> 假正例（positive 但未检出）`

### business_logic — KILLED
- `business_logic::business_batch_operation_bypass  -> 假正例（positive 但未检出）`
- `business_logic::business_cloud_metadata_ssrf  -> 假正例（positive 但未检出）`
- `business_logic::business_coupon_abuse  -> 假正例（positive 但未检出）`
- `business_logic::business_flow_bypass_success_page  -> 假正例（positive 但未检出）`
- `business_logic::business_negative_amount  -> 假正例（positive 但未检出）`
- `business_logic::business_order_idor  -> 假正例（positive 但未检出）`
- `business_logic::business_param_explorer_discovery  -> 假正例（positive 但未检出）`
- `business_logic::business_param_pollution  -> 假正例（positive 但未检出）`
- `business_logic::business_price_bypass_coupon  -> 假正例（positive 但未检出）`
- `business_logic::business_price_tamper_qty  -> 假正例（positive 但未检出）`
- `business_logic::business_race_coupon_reuse  -> 假正例（positive 但未检出）`
- `business_logic::business_race_stock_oversell  -> 假正例（positive 但未检出）`
- `business_logic::business_role_json_is_admin  -> 假正例（positive 但未检出）`
- `business_logic::business_role_privilege_escalation  -> 假正例（positive 但未检出）`
- `business_logic::business_s3_bucket_public  -> 假正例（positive 但未检出）`
- `business_logic::business_skip_payment_step  -> 假正例（positive 但未检出）`
- `business_logic::business_state_machine_bypass  -> 假正例（positive 但未检出）`

### cmdi — KILLED
- `cmdi::command_not_found_reflected  -> 假正例（positive 但未检出）`
- `cmdi::id_command_output_reflected  -> 假正例（positive 但未检出）`
- `cmdi::linux_dist_reflected  -> 假正例（positive 但未检出）`
- `cmdi::listening_socket_reflected  -> 假正例（positive 但未检出）`
- `cmdi::memory_info_reflected  -> 假正例（positive 但未检出）`
- `cmdi::passwd_reflected  -> 假正例（positive 但未检出）`
- `cmdi::whoami_reflected  -> 假正例（positive 但未检出）`
- `cmdi::windows_systeminfo_reflected  -> 假正例（positive 但未检出）`

### deserialization — KILLED
- `deserialization::jackson_attype_marker  -> 假正例（positive 但未检出）`
- `deserialization::java_json_error_sig  -> 假正例（positive 但未检出）`
- `deserialization::java_runtime_serialization_marker  -> 假正例（positive 但未检出）`
- `deserialization::node_serialize_marker  -> 假正例（positive 但未检出）`
- `deserialization::php_serialized_object  -> 假正例（positive 但未检出）`
- `deserialization::php_wakeup_marker  -> 假正例（positive 但未检出）`
- `deserialization::python_pickle_loads  -> 假正例（positive 但未检出）`
- `deserialization::python_reduce_marker  -> 假正例（positive 但未检出）`
- `deserialization::read_object_marker  -> 假正例（positive 但未检出）`
- `deserialization::ruby_marshal_marker  -> 假正例（positive 但未检出）`

### security_headers — KILLED
- `security_headers::cache_control_without_no_cache  -> 假正例（positive 但未检出）`
- `security_headers::cookie_missing_flags  -> 假正例（positive 但未检出）`
- `security_headers::csp_allows_unsafe_eval  -> 假正例（positive 但未检出）`
- `security_headers::csp_allows_unsafe_inline  -> 假正例（positive 但未检出）`
- `security_headers::csp_default_src_wildcard  -> 假正例（positive 但未检出）`
- `security_headers::csp_missing_default_src  -> 假正例（positive 但未检出）`
- `security_headers::hsts_max_age_too_short  -> 假正例（positive 但未检出）`
- `security_headers::hsts_missing_include_subdomains  -> 假正例（positive 但未检出）`
- `security_headers::hsts_without_max_age  -> 假正例（positive 但未检出）`
- `security_headers::missing_all_required_headers  -> 假正例（positive 但未检出）`
- `security_headers::missing_hsts_and_csp  -> 假正例（positive 但未检出）`
- `security_headers::optional_headers_missing_only  -> 假正例（positive 但未检出）`
- `security_headers::referrer_policy_weak  -> 假正例（positive 但未检出）`
- `security_headers::xcto_not_nosniff  -> 假正例（positive 但未检出）`
- `security_headers::xfo_invalid_value  -> 假正例（positive 但未检出）`

### info_leak — KILLED
- `info_leak::aspnet_mvc_version_leak  -> 假正例（positive 但未检出）`
- `info_leak::aspnet_version_leak  -> 假正例（positive 但未检出）`
- `info_leak::directory_listing_enabled  -> 假正例（positive 但未检出）`
- `info_leak::env_file_keywords_exposed  -> 假正例（positive 但未检出）`
- `info_leak::env_file_with_aws_key  -> 假正例（positive 但未检出）`
- `info_leak::git_config_exposed  -> 假正例（positive 但未检出）`
- `info_leak::git_repo_head_exposed  -> 假正例（positive 但未检出）`
- `info_leak::info_leak_backup_archive_zip  -> 假正例（positive 但未检出）`
- `info_leak::log_file_exposed  -> 假正例（positive 但未检出）`
- `info_leak::sensitive_db_dsn_and_github_token  -> 假正例（positive 但未检出）`
- `info_leak::server_header_version_leak  -> 假正例（positive 但未检出）`
- `info_leak::x_generator_leak  -> 假正例（positive 但未检出）`
- `info_leak::x_powered_by_leak  -> 假正例（positive 但未检出）`

### lfi — KILLED
- `lfi::apache_access_log  -> 假正例（positive 但未检出）`
- `lfi::directory_listing  -> 假正例（positive 但未检出）`
- `lfi::dotenv_config  -> 假正例（positive 但未检出）`
- `lfi::env_secrets_disclosure  -> 假正例（positive 但未检出）`
- `lfi::passwd_file_disclosure  -> 假正例（positive 但未检出）`
- `lfi::php_source_disclosure  -> 假正例（positive 但未检出）`
- `lfi::winini_disclosure  -> 假正例（positive 但未检出）`
