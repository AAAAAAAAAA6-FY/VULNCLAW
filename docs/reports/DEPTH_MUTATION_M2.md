# DEPTH 覆盖变异检查报告

- 变异模式：`always_detect`
- 引擎数：**10** ｜ KILLED=**10** ｜ SURVIVED=**0**
- 判定口径：注入变异后，`scripts/fixture_health_check.py` 同口径实跑，
  BAD 相对**同引擎基线**新增 > 0 ⇒ KILLED（守卫生效）；新增 = 0 ⇒ SURVIVED（**假覆盖**）。
- 零源码改动：变异通过 import 后替换引擎 `check`/`scan` 实现，不改`src/`任何文件。

| 引擎 | 实跑 case | 基线 BAD | 变异 BAD | 新增 BAD | 结论 |
|---|---:|---:|---:|---:|---|
| `jwt` | 36 | 0 | 4 | 4 | **KILLED** |
| `graphql` | 24 | 0 | 3 | 3 | **KILLED** |
| `sqli` | 21 | 0 | 7 | 7 | **KILLED** |
| `ssrf` | 20 | 1 | 7 | 7 | **KILLED** |
| `business_logic` | 19 | 0 | 2 | 2 | **KILLED** |
| `cmdi` | 16 | 0 | 8 | 8 | **KILLED** |
| `deserialization` | 16 | 0 | 6 | 6 | **KILLED** |
| `security_headers` | 16 | 0 | 1 | 1 | **KILLED** |
| `info_leak` | 15 | 0 | 2 | 2 | **KILLED** |
| `lfi` | 14 | 0 | 7 | 7 | **KILLED** |

## 新增 BAD 明细（变异引入了哪些本该被拦住的失败）

### jwt — KILLED
- `jwt::generic_session_cookie  -> 假负例（negative 但检出）`
- `jwt::jwt_no_token  -> 假负例（negative 但检出）`
- `jwt::jwt_strong_secret  -> 假负例（negative 但检出）`
- `jwt::no_jwt_token  -> 假负例（negative 但检出）`

### graphql — KILLED
- `graphql::graphql_no_alias_batching  -> 假负例（negative 但检出）`
- `graphql::graphql_no_http_batch  -> 假负例（negative 但检出）`
- `graphql::no_graphql_endpoint  -> 假负例（negative 但检出）`

### sqli — KILLED
- `sqli::empty_response_200  -> 假负例（negative 但检出）`
- `sqli::generic_json_api_no_hit  -> 假负例（negative 但检出）`
- `sqli::non_sql_parameter_no_hit  -> 假负例（negative 但检出）`
- `sqli::redirect_302_no_follow  -> 假负例（negative 但检出）`
- `sqli::server_error_generic_5xx  -> 假负例（negative 但检出）`
- `sqli::waf_block_page  -> 假负例（negative 但检出）`
- `sqli::waf_block_sql_injection_word  -> 假负例（negative 但检出）`

### ssrf — KILLED
- `ssrf::benign_html_site_fetch  -> 假负例（negative 但检出）`
- `ssrf::empty_response_200_fetch  -> 假负例（negative 但检出）`
- `ssrf::non_ssrf_param_name  -> 假负例（negative 但检出）`
- `ssrf::ordinary_fetch_response  -> 假负例（negative 但检出）`
- `ssrf::redirect_302_fetch  -> 假负例（negative 但检出）`
- `ssrf::server_error_5xx_fetch  -> 假负例（negative 但检出）`
- `ssrf::waf_block_403_fetch  -> 假负例（negative 但检出）`

### business_logic — KILLED
- `business_logic::business_normal_checkout  -> 假负例（negative 但检出）`
- `business_logic::business_valid_discount  -> 假负例（negative 但检出）`

### cmdi — KILLED
- `cmdi::benign_command_page  -> 假负例（negative 但检出）`
- `cmdi::empty_response  -> 假负例（negative 但检出）`
- `cmdi::fix_secure_json_api  -> 假负例（negative 但检出）`
- `cmdi::form_json_field  -> 假负例（negative 但检出）`
- `cmdi::redirect_302  -> 假负例（negative 但检出）`
- `cmdi::server_error_5xx  -> 假负例（negative 但检出）`
- `cmdi::static_marketing_page  -> 假负例（negative 但检出）`
- `cmdi::waf_block_403  -> 假负例（negative 但检出）`

### deserialization — KILLED
- `deserialization::fix_secure_headers_response  -> 假负例（negative 但检出）`
- `deserialization::ordinary_application_response  -> 假负例（negative 但检出）`
- `deserialization::redirect_302  -> 假负例（negative 但检出）`
- `deserialization::server_error_generic_5xx  -> 假负例（negative 但检出）`
- `deserialization::static_site_no_deser  -> 假负例（negative 但检出）`
- `deserialization::waf_block_403  -> 假负例（negative 但检出）`

### security_headers — KILLED
- `security_headers::all_required_headers_present  -> 假负例（negative 但检出）`

### info_leak — KILLED
- `info_leak::all_sensitive_paths_404  -> 假负例（negative 但检出）`
- `info_leak::env_file_benign  -> 假负例（negative 但检出）`

### lfi — KILLED
- `lfi::empty_response  -> 假负例（negative 但检出）`
- `lfi::non_file_param_search  -> 假负例（negative 但检出）`
- `lfi::redirect_302  -> 假负例（negative 但检出）`
- `lfi::safe_download_response  -> 假负例（negative 但检出）`
- `lfi::secure_download_octet  -> 假负例（negative 但检出）`
- `lfi::server_error_5xx  -> 假负例（negative 但检出）`
- `lfi::waf_block_403  -> 假负例（negative 但检出）`
