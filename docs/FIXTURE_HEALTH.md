# fixture 健康检查报告

实跑 `tests/fixtures/engines/*.yaml` 全部 case，对比 `expect` 声明。
BAD = 正例实跑 False（假正例）或负例实跑 True（假负例）。

```
FIXTURE_CASES=5 POSITIVE=2 NEGATIVE=3 BAD=0 ORACLE_COVERED=2
  KNOWN(oracle)  stored_tracker::stored_xss_unescaped_tag_echo  -> 假正例（positive 但未检出）
  KNOWN(oracle)  stored_tracker::second_order_sqli_error_window  -> 假正例（positive 但未检出）
```
