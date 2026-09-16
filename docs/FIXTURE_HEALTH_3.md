# fixture 健康检查报告

实跑 `tests/fixtures/engines/*.yaml` 全部 case，对比 `expect` 声明。
BAD = 正例实跑 False（假正例）或负例实跑 True（假负例）。

```
FIXTURE_CASES=168 POSITIVE=99 NEGATIVE=69 BAD=19
  BAD  sequence_chain::sequence_chain_skip_guard_bypass  -> 假正例（positive 但未检出）
  BAD  sequence_chain::sequence_chain_token_pwd_reset  -> 假正例（positive 但未检出）
  BAD  sequence_chain::sequence_chain_cart_checkout  -> 假正例（positive 但未检出）
  BAD  session::http_only_secure_cookie  -> 假正例（positive 但未检出）
  BAD  ssi_injection::ssi_date_local_echo  -> 假正例（positive 但未检出）
  BAD  state_chain::state_order_bypass_checkout  -> 假正例（positive 但未检出）
  BAD  state_chain::state_admin_direct_access  -> 假正例（positive 但未检出）
  BAD  state_chain::state_stored_second_order_profile  -> 假正例（positive 但未检出）
  BAD  symbolic_logic::quantity_overflow_solvable  -> 假正例（positive 但未检出）
  BAD  symbolic_logic::authz_idor_escalation  -> 假正例（positive 但未检出）
  BAD  symbolic_logic::amount_tamper_total_solvable  -> 假正例（positive 但未检出）
  BAD  symbolic_logic::quantity_negative_solvable  -> 假正例（positive 但未检出）
  BAD  tls_security::legacy_protocol_and_rc4  -> 假正例（positive 但未检出）
  BAD  view_state::viewstate_no_mac_validation  -> 假正例（positive 但未检出）
  BAD  weak_credential::weak_credential_basic_admin  -> 假正例（positive 但未检出）
  BAD  weak_credential::weak_credential_form_login  -> 假正例（positive 但未检出）
  BAD  weak_credential::weak_credential_iis_admin_staff  -> 假正例（positive 但未检出）
  BAD  weak_credential::weak_credential_default_device  -> 假正例（positive 但未检出）
  BAD  xpath_injection::xpath_or_true_derived  -> 假正例（positive 但未检出）
```
