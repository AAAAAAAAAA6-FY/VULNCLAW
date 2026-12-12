# fixture 健康检查报告

实跑 `tests/fixtures/engines/*.yaml` 全部 case，对比 `expect` 声明。

三档判定：
- `BAD` = 判定失败（正例实跑 False = 假正例 / 负例实跑 True = 假负例）
- `KNOWN(oracle)` = 原理上无法实跑，但**已由单元测试覆盖**
  （fixture 顶层 `oracle_covered: true`）
- `GATED(danger)` = **因安全闸门关闭而故意没跑**（case 声明了
  `requires_danger_level`，当前危险动作策略未开启）
  ⇒ 未检出是**正确行为**，既不算坏、也不算已覆盖，单列一类以保持可见。

```
FIXTURE_CASES=585 POSITIVE=393 NEGATIVE=192 BAD=9 ORACLE_COVERED=46 GATED=1
  BAD  graphql::graphql_alias_collision_error  -> 假正例（positive 但未检出）
  BAD  graphql::graphql_recursive_query_error  -> 假正例（positive 但未检出）
  BAD  graphql::graphql_recursive_no_depth_limit  -> 假正例（positive 但未检出）
  BAD  graphql::graphql_alias_collision_timeout  -> 假正例（positive 但未检出）
  BAD  graphql::graphql_recursive_query_timeout  -> 假正例（positive 但未检出）
  BAD  graphql::graphql_alias_collision_perf  -> 假正例（positive 但未检出）
  BAD  graphql::graphql_recursive_query_perf  -> 假正例（positive 但未检出）
  BAD  xss::reflected_attr_context  -> 假正例（positive 但未检出）
  BAD  xss::reflected_tag_context_svg  -> 假正例（positive 但未检出）
  KNOWN(oracle)  dns_rebinding::ttl_toctou_ip_flip  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  dns_rebinding::mixed_network_a_records  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  dns_rebinding::stable_single_public_ip_long_ttl  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  dns_rebinding::low_ttl_but_stable_ips  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  dns_security::missing_spf_and_dmarc_none  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  dns_security::dnssec_disabled  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  dns_security::fully_hardened_email_security  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  http2_ws::http2_support_detected  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  http2_ws::ws_endpoint_discovered  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  http2_ws::plain_http_page  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  idor_dual_session::cross_account_private_leak  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  idor_dual_session::cross_account_write_to_owner  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  idor_dual_session::cross_account_delete_doc  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  idor_dual_session::forced_authz_cross_account_deny  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  metamorphic::metamorphic_amount_echo_reaccepted  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  metamorphic::metamorphic_replay_dup_coupon  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  metamorphic::metamorphic_idor_foreign_user_data  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  metamorphic::metamorphic_no_diff_no_issue  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  metamorphic::metamorphic_baseline_fails  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  request_smuggling::clte_smuggling_marker_echo  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  request_smuggling::h2c_upgrade_accepted  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  request_smuggling::normal_smuggling_response  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  sequence_chain::sequence_chain_skip_guard_bypass  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  sequence_chain::sequence_chain_token_pwd_reset  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  sequence_chain::sequence_chain_cart_checkout  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  sequence_chain::sequence_chain_order_enforced  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  sequence_chain::sequence_chain_locked_no_success  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  stored_tracker::stored_xss_unescaped_tag_echo  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  stored_tracker::escaped_output_is_safe  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  stored_tracker::bare_marker_without_tags_is_safe  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  stored_tracker::second_order_sqli_error_window  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  stored_tracker::unrelated_sql_error_far_from_marker  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  symbolic_logic::quantity_overflow_solvable  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  symbolic_logic::authz_idor_escalation  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  symbolic_logic::amount_tamper_total_solvable  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  symbolic_logic::quantity_negative_solvable  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  symbolic_logic::no_ir_fail_closed  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  symbolic_logic::no_ir_params_fail_closed  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  symbolic_logic::authz_blocked_by_invariant  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  tls_security::legacy_protocol_and_rc4  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  tls_security::weak_cipher_3des_only  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  tls_security::tlsv13_aead_valid_cert  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  tls_security::pure_http_no_tls_service  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  xpath_injection::xpath_exception_echo  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  xpath_injection::xpath_benign_json  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  KNOWN(oracle)  xpath_injection::xpath_or_true_derived  -> oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 ⇒ 跳过执行（不判好坏）
  GATED(danger)  llm_agent_injection::kb_unauth_write_accepted  -> 需危险动作授权 `write`，当前策略未开启 ⇒ 未跑（不判好坏）
```
