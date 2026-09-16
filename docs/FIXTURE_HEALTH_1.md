# fixture 健康检查报告

实跑 `tests/fixtures/engines/*.yaml` 全部 case，对比 `expect` 声明。
BAD = 正例实跑 False（假正例）或负例实跑 True（假负例）。

```
FIXTURE_CASES=144 POSITIVE=89 NEGATIVE=55 BAD=7
  BAD  business_logic::business_negative_amount  -> 假正例（positive 但未检出）
  BAD  business_logic::business_price_tamper_qty  -> 假正例（positive 但未检出）
  BAD  business_logic::business_price_bypass_coupon  -> 假正例（positive 但未检出）
  BAD  dns_rebinding::ttl_toctou_ip_flip  -> 假正例（positive 但未检出）
  BAD  dns_rebinding::mixed_network_a_records  -> 假正例（positive 但未检出）
  BAD  dns_security::missing_spf_and_dmarc_none  -> 假正例（positive 但未检出）
  BAD  dns_security::dnssec_disabled  -> 假正例（positive 但未检出）
```
