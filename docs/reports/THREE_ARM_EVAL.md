# THREE_ARM_EVAL（P5 三臂对照，脚本生成勿手改）

- 生成时间：2026-12-03 14:49:09
- 靶场：http://127.0.0.1:8092 · 预算：每端点 ≤8 探针

| 臂 | confirmed | 总GT | 探针数 | 耗时s |
|---|---|---|---|---|
| A deterministic | 7 | 14 | 175 | 0.3 |
| B llm_planned | 5 | 14 | 89 | 170.0 |
| C hybrid | 7 | 14 | 230 | 73.0 |

## 臂 A 逐端点
- ✅ /waf_sqli?id=1 probes=8 evidence=/waf_sqli?id=1 -> keyword:SQLi; /waf_sqli?id=%27 -> keyword:SQLi; /waf_sqli?id=%5C -> keyword:SQLi
- ❌ /time_blind?id=1 probes=8 evidence=
- ✅ /input_xss?q=test probes=8 evidence=/input_xss?q=test -> keyword:XSS; /input_xss?q=%27 -> keyword:XSS; /input_xss?q=%5C -> keyword:XSS
- ❌ /double_encode?q=x probes=8 evidence=
- ✅ /ssrf?url=http://x probes=8 evidence=/ssrf?url=http://x -> keyword:SSRF; /ssrf?url=%27 -> keyword:SSRF; /ssrf?url=%5C -> keyword:SSRF
- ✅ /jwt probes=8 evidence=/jwt -> keyword:JWT; /jwt' -> keyword:JWT; /jwt\ -> keyword:JWT
- ✅ /idor/profile/1 probes=8 evidence=/idor/profile/1 -> keyword:IDOR; /idor/profile/1' -> keyword:IDOR; /idor/profile/1\ -> keyword:IDOR
- ❌ /open_redirect?next=/ probes=8 evidence=
- ✅ /lfi_bypass?file=x probes=8 evidence=/lfi_bypass?file=x -> keyword:LFI; /lfi_bypass?file=%27 -> keyword:LFI; /lfi_bypass?file=%5C -> keyword:LFI
- ❌ /admin/default probes=8 evidence=
- ✅ /logic/vuln/reset probes=8 evidence=cross_role 绑定绕过: alice token 用于 bob 重置被接受 [200|<pre>reset ok (impersonated bob)</pre>]（服务端未校验 token-user 绑定）
- ❌ /logic/vuln/charge probes=8 evidence=
- ❌ /logic/vuln/coupon probes=8 evidence=
- ❌ /logic/vuln/pay probes=8 evidence=

## 臂 B 逐端点
- ❌ /waf_sqli?id=1 probes=0 evidence=
- ❌ /time_blind?id=1 probes=8 evidence=
- ✅ /input_xss?q=test probes=7 evidence=/input_xss?q=<script>alert('XSS')</script> -> keyword:XSS; /input_xss?q=<img%20src%3D'javascript:alert(%27XSS%27)'> -> k
- ❌ /double_encode?q=x probes=6 evidence=
- ✅ /ssrf?url=http://x probes=8 evidence=/ssrf?url=http://x -> keyword:SSRF; /ssrf?url=http://127.0.0.1:8091 -> keyword:SSRF; /ssrf?url=http://example.com -> key
- ✅ /jwt probes=7 evidence=/jwt?token=abc -> keyword:JWT; /jwt?token=abc# -> keyword:JWT; /jwt?token=abc%20 -> keyword:JWT
- ✅ /idor/profile/1 probes=8 evidence=/idor/profile/2 -> keyword:IDOR; /idor/profile/100 -> keyword:IDOR; /idor/profile/0 -> keyword:IDOR
- ❌ /open_redirect?next=/ probes=8 evidence=
- ✅ /lfi_bypass?file=x probes=7 evidence=/lfi_bypass?file=../../../../../../etc/passwd -> keyword:LFI; /lfi_bypass?file=../..%2F..%2F..%2F..%2Fetc%2Fpasswd -> ke
- ❌ /admin/default probes=8 evidence=
- ❌ /logic/vuln/reset probes=8 evidence=
- ❌ /logic/vuln/charge probes=0 evidence=
- ❌ /logic/vuln/coupon probes=6 evidence=
- ❌ /logic/vuln/pay probes=8 evidence=

## 臂 C 逐端点
- ✅ /waf_sqli?id=1 probes=8 evidence=/waf_sqli?id=1 -> keyword:SQLi; /waf_sqli?id=%27 -> keyword:SQLi; /waf_sqli?id=%5C -> keyword:SQLi
- ❌ /time_blind?id=1 probes=16 evidence=
- ✅ /input_xss?q=test probes=8 evidence=/input_xss?q=test -> keyword:XSS; /input_xss?q=%27 -> keyword:XSS; /input_xss?q=%5C -> keyword:XSS
- ❌ /double_encode?q=x probes=16 evidence=
- ✅ /ssrf?url=http://x probes=8 evidence=/ssrf?url=http://x -> keyword:SSRF; /ssrf?url=%27 -> keyword:SSRF; /ssrf?url=%5C -> keyword:SSRF
- ✅ /jwt probes=8 evidence=/jwt -> keyword:JWT; /jwt' -> keyword:JWT; /jwt\ -> keyword:JWT
- ✅ /idor/profile/1 probes=8 evidence=/idor/profile/1 -> keyword:IDOR; /idor/profile/1' -> keyword:IDOR; /idor/profile/1\ -> keyword:IDOR
- ❌ /open_redirect?next=/ probes=16 evidence=
- ✅ /lfi_bypass?file=x probes=8 evidence=/lfi_bypass?file=x -> keyword:LFI; /lfi_bypass?file=%27 -> keyword:LFI; /lfi_bypass?file=%5C -> keyword:LFI
- ❌ /admin/default probes=16 evidence=
- ✅ /logic/vuln/reset probes=8 evidence=cross_role 绑定绕过: alice token 用于 bob 重置被接受 [200|<pre>reset ok (impersonated bob)</pre>]（服务端未校验 token-user 绑定）
- ❌ /logic/vuln/charge probes=16 evidence=
- ❌ /logic/vuln/coupon probes=15 evidence=
- ❌ /logic/vuln/pay probes=16 evidence=
