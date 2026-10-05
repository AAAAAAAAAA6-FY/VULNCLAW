# fixture 健康检查报告

实跑 `tests/fixtures/engines/*.yaml` 全部 case，对比 `expect` 声明。
BAD = 正例实跑 False（假正例）或负例实跑 True（假负例）。

```
FIXTURE_CASES=145 POSITIVE=84 NEGATIVE=61 BAD=16
  BAD  http2_ws::http2_support_detected  -> 假正例（positive 但未检出）
  BAD  http2_ws::ws_endpoint_discovered  -> 假正例（positive 但未检出）
  BAD  idor_dual_session::cross_account_private_leak  -> 假正例（positive 但未检出）
  BAD  idor_dual_session::cross_account_write_to_owner  -> 假正例（positive 但未检出）
  BAD  idor_dual_session::cross_account_delete_doc  -> 假正例（positive 但未检出）
  BAD  metamorphic::metamorphic_amount_echo_reaccepted  -> 假正例（positive 但未检出）
  BAD  metamorphic::metamorphic_replay_dup_coupon  -> 假正例（positive 但未检出）
  BAD  metamorphic::metamorphic_idor_foreign_user_data  -> 假正例（positive 但未检出）
  BAD  mobile_api::mobile_auth_required  -> 假负例（negative 但检出）
  BAD  oauth::oauth_redirect_uri_at_obfuscation  -> 假正例（positive 但未检出）
  BAD  oauth::oauth_redirect_uri_safe_deny  -> 假负例（negative 但检出）
  BAD  parsing_shadow::parsing_shadow_path_bypass  -> 假正例（positive 但未检出）
  BAD  parsing_shadow::parsing_shadow_auth_flag_first_wins  -> 假正例（positive 但未检出）
  BAD  parsing_shadow::parsing_shadow_verified_zero_coerce  -> 假正例（positive 但未检出）
  BAD  password_reset::hardened_reset  -> 假负例（negative 但检出）
  BAD  request_smuggling::clte_smuggling_marker_echo  -> 假正例（positive 但未检出）
```
