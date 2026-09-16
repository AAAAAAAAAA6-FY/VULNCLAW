# fixture 健康检查报告

实跑 `tests/fixtures/engines/*.yaml` 全部 case，对比 `expect` 声明。
BAD = 正例实跑 False（假正例）或负例实跑 True（假负例）。

```
FIXTURE_CASES=12 POSITIVE=8 NEGATIVE=4 BAD=0 ORACLE_COVERED=8
  KNOWN(oracle)  http2_ws::http2_support_detected  -> 假正例（positive 但未检出）
  KNOWN(oracle)  http2_ws::ws_endpoint_discovered  -> 假正例（positive 但未检出）
  KNOWN(oracle)  idor_dual_session::cross_account_private_leak  -> 假正例（positive 但未检出）
  KNOWN(oracle)  idor_dual_session::cross_account_write_to_owner  -> 假正例（positive 但未检出）
  KNOWN(oracle)  idor_dual_session::cross_account_delete_doc  -> 假正例（positive 但未检出）
  KNOWN(oracle)  metamorphic::metamorphic_amount_echo_reaccepted  -> 假正例（positive 但未检出）
  KNOWN(oracle)  metamorphic::metamorphic_replay_dup_coupon  -> 假正例（positive 但未检出）
  KNOWN(oracle)  metamorphic::metamorphic_idor_foreign_user_data  -> 假正例（positive 但未检出）
```
