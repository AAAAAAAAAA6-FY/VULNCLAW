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
FIXTURE_CASES=583 POSITIVE=394 NEGATIVE=189 BAD=7 ORACLE_COVERED=25 GATED=1
  BAD  idor::numeric_object_identifier  -> 假正例（positive 但未检出）
  BAD  idor::user_id_param  -> 假正例（positive 但未检出）
  BAD  idor::account_id_param  -> 假正例（positive 但未检出）
  BAD  idor::order_id_param  -> 假正例（positive 但未检出）
  BAD  idor::uuid_object_value  -> 假正例（positive 但未检出）
  BAD  idor::invoice_id_param  -> 假正例（positive 但未检出）
  BAD  idor::customer_id_param  -> 假正例（positive 但未检出）
  KNOWN(oracle)  dns_rebinding::ttl_toctou_ip_flip  -> 假正例（positive 但未检出）
  KNOWN(oracle)  dns_rebinding::mixed_network_a_records  -> 假正例（positive 但未检出）
  KNOWN(oracle)  dns_security::missing_spf_and_dmarc_none  -> 假正例（positive 但未检出）
  KNOWN(oracle)  dns_security::dnssec_disabled  -> 假正例（positive 但未检出）
  KNOWN(oracle)  http2_ws::http2_support_detected  -> 假正例（positive 但未检出）
  KNOWN(oracle)  http2_ws::ws_endpoint_discovered  -> 假正例（positive 但未检出）
  KNOWN(oracle)  idor_dual_session::cross_account_private_leak  -> 假正例（positive 但未检出）
  KNOWN(oracle)  idor_dual_session::cross_account_write_to_owner  -> 假正例（positive 但未检出）
  KNOWN(oracle)  idor_dual_session::cross_account_delete_doc  -> 假正例（positive 但未检出）
  KNOWN(oracle)  metamorphic::metamorphic_amount_echo_reaccepted  -> 假正例（positive 但未检出）
  KNOWN(oracle)  metamorphic::metamorphic_replay_dup_coupon  -> 假正例（positive 但未检出）
  KNOWN(oracle)  metamorphic::metamorphic_idor_foreign_user_data  -> 假正例（positive 但未检出）
  KNOWN(oracle)  request_smuggling::clte_smuggling_marker_echo  -> 假正例（positive 但未检出）
  KNOWN(oracle)  sequence_chain::sequence_chain_skip_guard_bypass  -> 假正例（positive 但未检出）
  KNOWN(oracle)  sequence_chain::sequence_chain_token_pwd_reset  -> 假正例（positive 但未检出）
  KNOWN(oracle)  sequence_chain::sequence_chain_cart_checkout  -> 假正例（positive 但未检出）
  KNOWN(oracle)  stored_tracker::stored_xss_unescaped_tag_echo  -> 假正例（positive 但未检出）
  KNOWN(oracle)  stored_tracker::second_order_sqli_error_window  -> 假正例（positive 但未检出）
  KNOWN(oracle)  symbolic_logic::quantity_overflow_solvable  -> 假正例（positive 但未检出）
  KNOWN(oracle)  symbolic_logic::authz_idor_escalation  -> 假正例（positive 但未检出）
  KNOWN(oracle)  symbolic_logic::amount_tamper_total_solvable  -> 假正例（positive 但未检出）
  KNOWN(oracle)  symbolic_logic::quantity_negative_solvable  -> 假正例（positive 但未检出）
  KNOWN(oracle)  tls_security::legacy_protocol_and_rc4  -> 假正例（positive 但未检出）
  KNOWN(oracle)  tls_security::weak_cipher_3des_only  -> 假正例（positive 但未检出）
  KNOWN(oracle)  xpath_injection::xpath_or_true_derived  -> 假正例（positive 但未检出）
  GATED(danger)  llm_agent_injection::kb_unauth_write_accepted  -> 需危险动作授权 `write`，当前策略未开启 ⇒ 未跑（不判好坏）
```
