# PREDICATE_COVERAGE — 判据原子覆盖报告

> ⚠️ **本文件由 `scripts/predicate_coverage.py` 生成，勿手改。**
> 重新生成：`python scripts/predicate_coverage.py --engines http_engines,input_business_engines`

- 生成时间：2026-11-02 13:00:48
- 数据源口径：只 trace `--engines` 指定引擎模块**源文件**里的执行行；驱动 = 目标类在 `tests/fixtures/engines/` 下 fixture 的全部 case（class 声明匹配），经 `scripts/benchmark.py` 的 mock/seam 离线驱动。**非全量 benchmark**（全量约 250s；本口径只跑目标引擎 fixture）。危险闸门 case 按原样离线跑（mock 世界无真实动作）。
- 判据原子定义：判定函数中的 ast.Compare（整条比较一原子，含 parent_op and/or 语义）；ast.BoolOp 的非常量、非 Compare、非嵌套 BoolOp 操作数（裸名/调用真值）；if/while 测试位裸表达式（truth）。
- 计数模式：direction（测试行分支走向；单行复合条件短路侧不可分——and 操作数 T 精确/F 上界，or 操作数 F 精确/T 上界）、differential（多行 BoolOp 相邻操作数行命中差分）、EVAL_ONLY（测试位之外、行事件推不出真值，只记执行次数，**不计入 BLIND**）。
- BLIND：T 或 F 为 0（恒真 / 恒假 / 从未执行）。报告是**观测工具**，不接 CI，不做门禁判定。

## 覆盖的引擎 / 方法

| 模块 | 引擎类 | 模块级判据函数 |
| --- | --- | --- |
| vulnclaw.engines.http_engines | HostHeaderEngine, CachePoisonEngine | is_shared_cacheable |
| vulnclaw.engines.input_business_engines | BusinessLogicEngine | — |

- 参与驱动的 fixture：business_logic.yaml, cache_poison.yaml, host_header.yaml
- case 数：跑过 37/37
- 未纳入 fixture：open_redirect.yaml: class=OpenRedirectEngine 不在目标类清单；race_condition.yaml: class=RaceConditionEngine 不在目标类清单；security_headers.yaml: class=SecurityHeadersEngine 不在目标类清单

## 原子统计

| 指标 | 值 |
| --- | --- |
| 原子总数 | 331 |
| 双向覆盖（T>0 且 F>0） | 73 |
| BLIND（T=0 或 F=0） | 186 |
| — 其中从未执行（NEVER_RUN） | 41 |
| — 其中仅 True（F=0） | 69 |
| — 其中仅 False（T=0） | 76 |
| EVAL_ONLY（行事件不可观测，不计入 BLIND） | 72 |

## 逐原子计数

| 模块 | 方法 | 原子 | 行 | T | F | 模式 | 状态 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| http_engines | is_shared_cacheable | `num` | 72 | 6 | 0 | direction | BLIND(T-only) |
| http_engines | is_shared_cacheable | `int(num) > 0` | 72 | 6 | 0 | direction | BLIND(T-only) |
| http_engines | is_shared_cacheable | `ch.isdigit()` | 68 | 24 | 0 | direction | BLIND(T-only) |
| http_engines | is_shared_cacheable | `eq < 0` | 64 | 0 | 6 | direction | BLIND(F-only) |
| http_engines | is_shared_cacheable | `idx < 0` | 60 | 6 | 6 | direction | OK |
| http_engines | is_shared_cacheable | `'public' in cc` | 56 | 6 | 6 | direction | OK |
| http_engines | is_shared_cacheable | `deny in cc` | 54 | 34 | 48 | direction | OK |
| http_engines | is_shared_cacheable | `not cc` | 51 | 11 | 46 | direction | OK |
| http_engines | is_shared_cacheable | `cache_control` | 50 | 0 | 0 | eval | EVAL_ONLY(执行≥57次) |
| http_engines | HostHeaderEngine.scan | `key not in seen` | 631 | 8 | 0 | direction | BLIND(T-only) |
| http_engines | HostHeaderEngine.scan | `result` | 624 | 3 | 37 | direction | OK |
| http_engines | HostHeaderEngine.scan | `reset_result` | 612 | 1 | 7 | direction | OK |
| http_engines | HostHeaderEngine.scan | `cache_result` | 606 | 1 | 7 | direction | OK |
| http_engines | HostHeaderEngine.scan | `reflection_result` | 600 | 1 | 7 | direction | OK |
| http_engines | HostHeaderEngine._test_single_host | `location` | 684 | 0 | 38 | direction | BLIND(F-only) |
| http_engines | HostHeaderEngine._test_single_host | `malicious_host in location` | 684 | 0 | 38 | direction | BLIND(F-only) |
| http_engines | HostHeaderEngine._test_single_host | `self._is_host_reflected(text, malicious_host)` | 672 | 0 | 40 | direction | BLIND(F-only) |
| http_engines | HostHeaderEngine._test_single_host | `self._looks_like_upstream_error_page(status, text)` | 666 | 0 | 40 | direction | BLIND(F-only) |
| http_engines | HostHeaderEngine._test_single_host | `waf_type` | 662 | 0 | 40 | direction | BLIND(F-only) |
| http_engines | HostHeaderEngine._test_single_host | `isinstance(resp, tuple)` | 652 | 40 | 0 | direction | BLIND(T-only) |
| http_engines | HostHeaderEngine._test_single_host | `len(resp) > 2` | 655 | 0 | 0 | eval | EVAL_ONLY(执行≥40次) |
| http_engines | HostHeaderEngine._test_host_reflection | `self._is_host_reflected(text, test_host)` | 756 | 0 | 15 | direction | BLIND(F-only) |
| http_engines | HostHeaderEngine._test_host_reflection | `self._looks_like_upstream_error_page(status, text)` | 752 | 0 | 15 | direction | BLIND(F-only) |
| http_engines | HostHeaderEngine._test_host_reflection | `isinstance(resp, tuple)` | 745 | 15 | 0 | direction | BLIND(T-only) |
| http_engines | HostHeaderEngine._looks_like_upstream_error_page | `'cloudflare' in body` | 862 | 0 | 0 | eval | EVAL_ONLY(执行≥0次) |
| http_engines | HostHeaderEngine._looks_like_upstream_error_page | `code >= 400` | 862 | 0 | 0 | eval | EVAL_ONLY(执行≥0次) |
| http_engines | HostHeaderEngine._looks_like_upstream_error_page | `any((m in body for m in edge_markers))` | 860 | 0 | 0 | direction | NEVER_RUN |
| http_engines | HostHeaderEngine._looks_like_upstream_error_page | `m in body` | 860 | 0 | 0 | direction | NEVER_RUN |
| http_engines | HostHeaderEngine._looks_like_upstream_error_page | `text` | 853 | 0 | 0 | eval | EVAL_ONLY(执行≥0次) |
| http_engines | HostHeaderEngine._looks_like_upstream_error_page | `code >= 500` | 851 | 0 | 0 | direction | NEVER_RUN |
| http_engines | HostHeaderEngine._looks_like_upstream_error_page | `origin.source in (_EDGE, _GENERIC_ERROR)` | 839 | 0 | 0 | eval | EVAL_ONLY(执行≥295次) |
| http_engines | HostHeaderEngine._is_host_reflected | `encoded_host in text` | 874 | 0 | 52 | direction | BLIND(F-only) |
| http_engines | HostHeaderEngine._is_host_reflected | `host in text` | 870 | 3 | 52 | direction | OK |
| http_engines | HostHeaderEngine._test_cache_poisoning | `self._is_shared_cacheable(cache_control1)` | 922 | 0 | 8 | direction | BLIND(F-only) |
| http_engines | HostHeaderEngine._test_cache_poisoning | `headers2_resp.get('Cache-Control', '')` | 913 | 0 | 0 | eval | EVAL_ONLY(执行≥8次) |
| http_engines | HostHeaderEngine._test_cache_poisoning | `headers1_resp.get('Cache-Control', '')` | 912 | 0 | 0 | eval | EVAL_ONLY(执行≥8次) |
| http_engines | HostHeaderEngine._test_cache_poisoning | `isinstance(resp2, tuple)` | 907 | 8 | 0 | direction | BLIND(T-only) |
| http_engines | HostHeaderEngine._test_cache_poisoning | `len(resp2) > 2` | 908 | 0 | 0 | eval | EVAL_ONLY(执行≥8次) |
| http_engines | HostHeaderEngine._test_cache_poisoning | `isinstance(resp1, tuple)` | 898 | 8 | 0 | direction | BLIND(T-only) |
| http_engines | HostHeaderEngine._test_cache_poisoning | `len(resp1) > 2` | 899 | 0 | 0 | eval | EVAL_ONLY(执行≥8次) |
| http_engines | HostHeaderEngine._test_password_reset_bypass | `test_host in url` | 975 | 0 | 1 | direction | BLIND(F-only) |
| http_engines | HostHeaderEngine._test_password_reset_bypass | `status == 200` | 970 | 37 | 6 | direction | OK |
| http_engines | HostHeaderEngine._test_password_reset_bypass | `isinstance(resp, tuple)` | 963 | 43 | 0 | direction | BLIND(T-only) |
| http_engines | HostHeaderEngine._probe_virtual_hosts | `baseline_text` | 1044 | 0 | 2 | direction | BLIND(F-only) |
| http_engines | HostHeaderEngine._probe_virtual_hosts | `text.strip() == baseline_text.strip()` | 1044 | 0 | 2 | direction | BLIND(F-only) |
| http_engines | HostHeaderEngine._probe_virtual_hosts | `'404' not in text` | 1042 | 2 | 0 | direction | BLIND(T-only) |
| http_engines | HostHeaderEngine._probe_virtual_hosts | `'Not Found' not in text` | 1042 | 2 | 0 | direction | BLIND(T-only) |
| http_engines | HostHeaderEngine._probe_virtual_hosts | `len(text) > 100` | 1041 | 2 | 238 | direction | OK |
| http_engines | HostHeaderEngine._probe_virtual_hosts | `status == 200` | 1041 | 2 | 238 | direction | OK |
| http_engines | HostHeaderEngine._probe_virtual_hosts | `self._looks_like_upstream_error_page(status, text)` | 1038 | 0 | 240 | direction | BLIND(F-only) |
| http_engines | HostHeaderEngine._probe_virtual_hosts | `isinstance(resp, tuple)` | 1031 | 240 | 0 | direction | BLIND(T-only) |
| http_engines | HostHeaderEngine._probe_virtual_hosts | `not vhost.endswith('.' + base_host)` | 1018 | 0 | 0 | eval | EVAL_ONLY(执行≥240次) |
| http_engines | HostHeaderEngine._probe_virtual_hosts | `isinstance(base_resp, tuple)` | 1010 | 8 | 0 | direction | BLIND(T-only) |
| http_engines | HostHeaderEngine._probe_virtual_hosts | `await base_resp.text()` | 1013 | 0 | 0 | eval | EVAL_ONLY(执行≥0次) |
| http_engines | HostHeaderEngine._probe_virtual_hosts | `base_resp[1]` | 1011 | 0 | 0 | eval | EVAL_ONLY(执行≥8次) |
| http_engines | CachePoisonEngine.scan | `key not in seen` | 1788 | 9 | 0 | direction | BLIND(T-only) |
| http_engines | CachePoisonEngine.scan | `findings` | 1777 | 0 | 0 | direction | NEVER_RUN |
| http_engines | CachePoisonEngine.scan | `_origin.source in ('edge', 'generic_error')` | 1776 | 0 | 10 | direction | BLIND(F-only) |
| http_engines | CachePoisonEngine.scan | `_origin is not None` | 1776 | 0 | 10 | direction | BLIND(F-only) |
| http_engines | CachePoisonEngine.scan | `result` | 1731 | 0 | 60 | direction | BLIND(F-only) |
| http_engines | CachePoisonEngine.scan | `result` | 1722 | 2 | 104 | direction | OK |
| http_engines | CachePoisonEngine.scan | `cache_hdr_info` | 1714 | 4 | 6 | direction | OK |
| http_engines | CachePoisonEngine.scan | `isinstance(normal_resp, tuple)` | 1703 | 10 | 0 | direction | BLIND(T-only) |
| http_engines | CachePoisonEngine._analyze_cache_headers | `vary` | 1857 | 0 | 7 | direction | BLIND(F-only) |
| http_engines | CachePoisonEngine._analyze_cache_headers | `'host' in vary.lower()` | 1857 | 0 | 7 | direction | BLIND(F-only) |
| http_engines | CachePoisonEngine._analyze_cache_headers | `is_shared_cacheable(cache_control)` | 1848 | 0 | 8 | direction | BLIND(F-only) |
| http_engines | CachePoisonEngine._analyze_cache_headers | `is_shared_cacheable(cache_control)` | 1839 | 0 | 9 | direction | BLIND(F-only) |
| http_engines | CachePoisonEngine._analyze_cache_headers | `'public' in cache_control_lower` | 1839 | 0 | 9 | direction | BLIND(F-only) |
| http_engines | CachePoisonEngine._analyze_cache_headers | `cache_control` | 1834 | 0 | 0 | eval | EVAL_ONLY(执行≥9次) |
| http_engines | CachePoisonEngine._analyze_cache_headers | `not cache_control` | 1825 | 0 | 10 | direction | BLIND(F-only) |
| http_engines | CachePoisonEngine._analyze_cache_headers | `not pragma` | 1825 | 0 | 10 | direction | BLIND(F-only) |
| http_engines | CachePoisonEngine._test_header_injection | `cacheable` | 1926 | 0 | 1 | direction | BLIND(F-only) |
| http_engines | CachePoisonEngine._test_header_injection | `bool(resp_headers1.get('Expires'))` | 1923 | 0 | 0 | eval | EVAL_ONLY(执行≥2次) |
| http_engines | CachePoisonEngine._test_header_injection | `cache_control` | 1924 | 0 | 0 | eval | EVAL_ONLY(执行≥1次) |
| http_engines | CachePoisonEngine._test_header_injection | `'private' not in cache_control` | 1924 | 0 | 0 | eval | EVAL_ONLY(执行≥1次) |
| http_engines | CachePoisonEngine._test_header_injection | `'no-store' not in cache_control` | 1924 | 0 | 0 | eval | EVAL_ONLY(执行≥1次) |
| http_engines | CachePoisonEngine._test_header_injection | `resp_headers1.get('Cache-Control')` | 1922 | 0 | 0 | eval | EVAL_ONLY(执行≥1次) |
| http_engines | CachePoisonEngine._test_header_injection | `abs(len(text1) - len(normal_text)) > 100` | 1921 | 1 | 38 | direction | OK |
| http_engines | CachePoisonEngine._test_header_injection | `status1 != normal_status` | 1921 | 1 | 38 | direction | OK |
| http_engines | CachePoisonEngine._test_header_injection | `header_value in str(resp_headers2.values())` | 1909 | 0 | 40 | direction | BLIND(F-only) |
| http_engines | CachePoisonEngine._test_header_injection | `header_value in text2` | 1909 | 0 | 40 | direction | BLIND(F-only) |
| http_engines | CachePoisonEngine._test_header_injection | `isinstance(resp2, tuple)` | 1901 | 40 | 0 | direction | BLIND(T-only) |
| http_engines | CachePoisonEngine._test_header_injection | `not cacheable1` | 1896 | 126 | 40 | direction | OK |
| http_engines | CachePoisonEngine._test_header_injection | `bool(resp_headers1.get('Expires'))` | 1891 | 0 | 0 | eval | EVAL_ONLY(执行≥332次) |
| http_engines | CachePoisonEngine._test_header_injection | `cache_control1` | 1892 | 0 | 0 | eval | EVAL_ONLY(执行≥166次) |
| http_engines | CachePoisonEngine._test_header_injection | `'private' not in cache_control1` | 1892 | 0 | 0 | eval | EVAL_ONLY(执行≥166次) |
| http_engines | CachePoisonEngine._test_header_injection | `'no-store' not in cache_control1` | 1892 | 0 | 0 | eval | EVAL_ONLY(执行≥166次) |
| http_engines | CachePoisonEngine._test_header_injection | `resp_headers1.get('Cache-Control')` | 1890 | 0 | 0 | eval | EVAL_ONLY(执行≥166次) |
| http_engines | CachePoisonEngine._test_header_injection | `isinstance(resp1, tuple)` | 1882 | 166 | 0 | direction | BLIND(T-only) |
| http_engines | CachePoisonEngine._test_cache_deception | `'{' in text` | 1966 | 1 | 30 | direction | OK |
| http_engines | CachePoisonEngine._test_cache_deception | `'<html' in text.lower()` | 1966 | 1 | 30 | direction | OK |
| http_engines | CachePoisonEngine._test_cache_deception | `len(text) > 100` | 1966 | 1 | 30 | direction | OK |
| http_engines | CachePoisonEngine._test_cache_deception | `'json' in content_type.lower()` | 1965 | 31 | 60 | direction | OK |
| http_engines | CachePoisonEngine._test_cache_deception | `'html' in content_type.lower()` | 1965 | 31 | 60 | direction | OK |
| http_engines | CachePoisonEngine._test_cache_deception | `status == 200` | 1965 | 31 | 60 | direction | OK |
| http_engines | CachePoisonEngine._test_cache_deception | `isinstance(resp, tuple)` | 1957 | 91 | 0 | direction | BLIND(T-only) |
| http_engines | CachePoisonEngine._test_cache_key_pollution | `is_shared_cacheable(cache_control)` | 2040 | 0 | 40 | direction | BLIND(F-only) |
| http_engines | CachePoisonEngine._test_cache_key_pollution | `'evil' in param_name` | 2042 | 1 | 8 | direction | OK |
| http_engines | CachePoisonEngine._test_cache_key_pollution | `param_value in str(resp_headers)` | 2042 | 1 | 8 | direction | OK |
| http_engines | CachePoisonEngine._test_cache_key_pollution | `param_value not in baseline_text` | 2041 | 0 | 9 | direction | BLIND(F-only) |
| http_engines | CachePoisonEngine._test_cache_key_pollution | `param_value in text` | 2041 | 0 | 9 | direction | BLIND(F-only) |
| http_engines | CachePoisonEngine._test_cache_key_pollution | `param_value not in baseline_text` | 2025 | 1 | 39 | direction | OK |
| http_engines | CachePoisonEngine._test_cache_key_pollution | `param_value in text` | 2025 | 1 | 39 | direction | OK |
| http_engines | CachePoisonEngine._test_cache_key_pollution | `isinstance(resp, tuple)` | 2018 | 40 | 0 | direction | BLIND(T-only) |
| http_engines | CachePoisonEngine._test_cache_key_pollution | `'?' in url` | 2012 | 0 | 40 | direction | BLIND(F-only) |
| http_engines | CachePoisonEngine._test_cache_key_pollution | `isinstance(base_resp, tuple)` | 2003 | 10 | 0 | direction | BLIND(T-only) |
| http_engines | CachePoisonEngine._test_cache_key_pollution | `base_resp[1]` | 2004 | 0 | 0 | eval | EVAL_ONLY(执行≥10次) |
| input_business_engines | BusinessLogicEngine.__init__ | `os.getenv('ENABLE_BUSINESS_AI_ANALYSIS', 'true').lower() == 'true'` | 131 | 0 | 0 | eval | EVAL_ONLY(执行≥0次) |
| input_business_engines | BusinessLogicEngine.check | `findings` | 195 | 10 | 3 | direction | OK |
| input_business_engines | BusinessLogicEngine.check | `result` | 191 | 2 | 11 | direction | OK |
| input_business_engines | BusinessLogicEngine.check | `any((p in param_lower for p in PAYMENT_QTY_PARAMS))` | 184 | 4 | 9 | direction | OK |
| input_business_engines | BusinessLogicEngine.check | `result` | 186 | 2 | 2 | direction | OK |
| input_business_engines | BusinessLogicEngine.check | `p in param_lower` | 184 | 4 | 9 | direction | OK |
| input_business_engines | BusinessLogicEngine.check | `any((p in param_lower for p in BATCH_PARAMS))` | 179 | 1 | 12 | direction | OK |
| input_business_engines | BusinessLogicEngine.check | `result` | 181 | 1 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine.check | `p in param_lower` | 179 | 1 | 12 | direction | OK |
| input_business_engines | BusinessLogicEngine.check | `any((p in param_lower for p in COUPON_PARAMS))` | 174 | 1 | 12 | direction | OK |
| input_business_engines | BusinessLogicEngine.check | `result` | 176 | 1 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine.check | `p in param_lower` | 174 | 1 | 12 | direction | OK |
| input_business_engines | BusinessLogicEngine.check | `any((p in param_lower for p in ORDER_PARAMS))` | 169 | 1 | 12 | direction | OK |
| input_business_engines | BusinessLogicEngine.check | `result` | 171 | 1 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine.check | `p in param_lower` | 169 | 1 | 12 | direction | OK |
| input_business_engines | BusinessLogicEngine.check | `any((p in param_lower for p in STATUS_PARAMS))` | 164 | 2 | 11 | direction | OK |
| input_business_engines | BusinessLogicEngine.check | `result` | 166 | 1 | 1 | direction | OK |
| input_business_engines | BusinessLogicEngine.check | `p in param_lower` | 164 | 2 | 11 | direction | OK |
| input_business_engines | BusinessLogicEngine.check | `any((p in param_lower for p in ROLE_PARAMS))` | 159 | 2 | 11 | direction | OK |
| input_business_engines | BusinessLogicEngine.check | `result` | 161 | 2 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine.check | `p in param_lower` | 159 | 2 | 11 | direction | OK |
| input_business_engines | BusinessLogicEngine.check | `any((p in param_lower for p in PAYMENT_AMOUNT_PARAMS))` | 154 | 3 | 10 | direction | OK |
| input_business_engines | BusinessLogicEngine.check | `result` | 156 | 2 | 1 | direction | OK |
| input_business_engines | BusinessLogicEngine.check | `p in param_lower` | 154 | 3 | 10 | direction | OK |
| input_business_engines | BusinessLogicEngine.check | `not await self._is_business_param(url, param)` | 147 | 0 | 14 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine.scan | `self._get_ai_enabled(kwargs)` | 262 | 0 | 7 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine.scan | `ai_results` | 264 | 0 | 7 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine.scan | `explorer_results` | 258 | 2 | 5 | direction | OK |
| input_business_engines | BusinessLogicEngine.scan | `any((kw in target.lower() for kw in RACE_KEYWORDS))` | 244 | 3 | 4 | direction | OK |
| input_business_engines | BusinessLogicEngine.scan | `kw in target.lower()` | 244 | 3 | 4 | direction | OK |
| input_business_engines | BusinessLogicEngine.scan | `qs` | 216 | 2 | 5 | direction | OK |
| input_business_engines | BusinessLogicEngine.scan | `result` | 229 | 0 | 2 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._scan_client_side_amount | `str(obj2.get(key, '')).strip() != payload` | 331 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._scan_client_side_amount | `not isinstance(obj2, dict)` | 329 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._scan_client_side_amount | `not txt2` | 323 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._scan_client_side_amount | `st2 != 200` | 323 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._scan_client_side_amount | `payload == original` | 315 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._scan_client_side_amount | `not original` | 312 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._scan_client_side_amount | `not re.fullmatch('-?\\d+(?:\\.\\d+)?', original)` | 312 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._scan_client_side_amount | `isinstance(val, (dict, list))` | 309 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._scan_client_side_amount | `_lk not in PAYMENT_QTY_PARAMS` | 307 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._scan_client_side_amount | `_lk not in PAYMENT_AMOUNT_PARAMS` | 307 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._scan_client_side_amount | `not isinstance(obj, dict)` | 302 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._scan_client_side_amount | `not text` | 296 | 3 | 2 | direction | OK |
| input_business_engines | BusinessLogicEngine._scan_client_side_amount | `status <= 0` | 296 | 3 | 2 | direction | OK |
| input_business_engines | BusinessLogicEngine._check_payment_amount | `any((kw in text.lower() for kw in amount_keywords))` | 375 | 2 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._check_payment_amount | `re.search('\\d+\\.?\\d*', text)` | 379 | 0 | 2 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._check_payment_amount | `diff_ratio > 0.15` | 377 | 2 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._check_payment_amount | `kw in text.lower()` | 375 | 2 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._check_payment_amount | `len(text) > 100` | 373 | 2 | 17 | direction | OK |
| input_business_engines | BusinessLogicEngine._check_payment_amount | `status == 200` | 373 | 2 | 17 | direction | OK |
| input_business_engines | BusinessLogicEngine._check_payment_amount | `not original_value` | 355 | 0 | 3 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._check_role_bypass | `'"admin": true' in text` | 421 | 0 | 1 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._check_role_bypass | `'"is_admin": true' in text` | 421 | 0 | 1 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._check_role_bypass | `admin_score >= 2` | 412 | 1 | 1 | direction | OK |
| input_business_engines | BusinessLogicEngine._check_role_bypass | `ind in text.lower()` | 411 | 0 | 0 | eval | EVAL_ONLY(执行≥18次) |
| input_business_engines | BusinessLogicEngine._check_role_bypass | `status == 200` | 410 | 2 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._check_role_bypass | `not original_value` | 393 | 0 | 2 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._check_role_bypass | `original_value.lower() in ('admin', 'root', 'superadmin')` | 393 | 0 | 2 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._check_status_manipulation | `any((kw in text.lower() for kw in ['success', 'updated', 'saved']))` | 449 | 9 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._check_status_manipulation | `_ib_edge` | 470 | 0 | 1 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._check_status_manipulation | `_ib_origin.source in ('edge', 'generic_error')` | 460 | 0 | 0 | eval | EVAL_ONLY(执行≥1次) |
| input_business_engines | BusinessLogicEngine._check_status_manipulation | `isinstance(resp, tuple)` | 456 | 0 | 0 | eval | EVAL_ONLY(执行≥1次) |
| input_business_engines | BusinessLogicEngine._check_status_manipulation | `len(resp) >= 3` | 456 | 0 | 0 | eval | EVAL_ONLY(执行≥1次) |
| input_business_engines | BusinessLogicEngine._check_status_manipulation | `_ib_normal_text` | 453 | 1 | 1 | direction | OK |
| input_business_engines | BusinessLogicEngine._check_status_manipulation | `payload.lower() in _ib_normal_text.lower()` | 453 | 1 | 1 | direction | OK |
| input_business_engines | BusinessLogicEngine._check_status_manipulation | `payload in _ib_normal_text` | 453 | 1 | 1 | direction | OK |
| input_business_engines | BusinessLogicEngine._check_status_manipulation | `self._get_normal_text(normal_resp)` | 452 | 0 | 0 | eval | EVAL_ONLY(执行≥2次) |
| input_business_engines | BusinessLogicEngine._check_status_manipulation | `payload.lower() in text.lower()` | 450 | 2 | 7 | direction | OK |
| input_business_engines | BusinessLogicEngine._check_status_manipulation | `payload in text` | 450 | 2 | 7 | direction | OK |
| input_business_engines | BusinessLogicEngine._check_status_manipulation | `kw in text.lower()` | 449 | 9 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._check_status_manipulation | `status == 200` | 448 | 9 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._check_status_manipulation | `not original_value` | 435 | 0 | 2 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._check_order_enumeration | `any((kw in text.lower() for kw in order_keywords))` | 518 | 1 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._check_order_enumeration | `len(text) > len(normal_text) * 0.5` | 519 | 0 | 1 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._check_order_enumeration | `text != normal_text` | 519 | 0 | 1 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._check_order_enumeration | `kw in text.lower()` | 518 | 1 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._check_order_enumeration | `len(text) > 50` | 516 | 1 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._check_order_enumeration | `status == 200` | 516 | 1 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._check_order_enumeration | `original_value in mutations` | 508 | 0 | 1 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._check_order_enumeration | `re.match('^[A-Za-z0-9+/=]+$', original_value)` | 503 | 0 | 1 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._check_order_enumeration | `len(original_value) >= 16` | 503 | 0 | 1 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._check_order_enumeration | `re.match('^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', original_value, re.I)` | 500 | 0 | 1 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._check_order_enumeration | `original_value.isdigit()` | 493 | 1 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._check_order_enumeration | `num > offset` | 496 | 6 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._check_order_enumeration | `not original_value` | 487 | 0 | 1 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._check_coupon_abuse | `any((kw in text.lower() for kw in ['applied', 'valid', 'success', 'discount']))` | 546 | 1 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._check_coupon_abuse | `re.search('\\d+\\.?\\d*', text)` | 548 | 0 | 1 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._check_coupon_abuse | `kw in text.lower()` | 546 | 1 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._check_coupon_abuse | `status == 200` | 545 | 1 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._check_coupon_abuse | `not original_value` | 533 | 0 | 1 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._check_batch_operation | `any((kw in text.lower() for kw in ['deleted', 'updated', 'success', 'processed']))` | 575 | 1 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._check_batch_operation | `len(text) > 50` | 576 | 0 | 1 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._check_batch_operation | `kw in text.lower()` | 575 | 1 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._check_batch_operation | `status == 200` | 574 | 1 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._check_batch_operation | `not original_value` | 562 | 0 | 1 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._check_qty_overflow | `'error' not in text.lower()` | 600 | 0 | 2 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._check_qty_overflow | `len(text) > 100` | 599 | 2 | 8 | direction | OK |
| input_business_engines | BusinessLogicEngine._check_qty_overflow | `status == 200` | 599 | 2 | 8 | direction | OK |
| input_business_engines | BusinessLogicEngine._check_qty_overflow | `not original_value` | 590 | 0 | 4 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._check_param_pollution | `'pollution_test' in text` | 625 | 0 | 13 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._check_param_pollution | `status == 200` | 625 | 0 | 13 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._check_param_pollution | `param not in qs` | 616 | 0 | 13 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._scan_flow_bypass | `any((kw in text.lower() for kw in sensitive))` | 698 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._scan_flow_bypass | `kw in text.lower()` | 698 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._scan_flow_bypass | `any((kw in text.lower() for kw in exclude_keywords))` | 694 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._scan_flow_bypass | `kw in text.lower()` | 694 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._scan_flow_bypass | `spa_detector.get_spa_status()` | 689 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._scan_flow_bypass | `status == 200` | 684 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._scan_flow_bypass | `not has_two_fa` | 675 | 7 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._scan_flow_bypass | `resp` | 669 | 0 | 56 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._scan_flow_bypass | `resp.status == 200` | 669 | 0 | 56 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._scan_flow_bypass | `any((kw in text.lower() for kw in success_keywords))` | 649 | 4 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._scan_flow_bypass | `'sign in' not in text.lower()` | 650 | 4 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._scan_flow_bypass | `'login' not in text.lower()` | 650 | 4 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._scan_flow_bypass | `kw in text.lower()` | 649 | 4 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._scan_flow_bypass | `status == 200` | 647 | 4 | 38 | direction | OK |
| input_business_engines | BusinessLogicEngine._scan_race_conditions | `success >= 2` | 837 | 1 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._scan_race_conditions | `not isinstance(r, Exception)` | 836 | 0 | 0 | eval | EVAL_ONLY(执行≥12次) |
| input_business_engines | BusinessLogicEngine._scan_race_conditions | `'success' in self._parse_response(r)[1].lower()` | 836 | 0 | 0 | eval | EVAL_ONLY(执行≥12次) |
| input_business_engines | BusinessLogicEngine._scan_race_conditions | `'redeem' in target.lower()` | 832 | 1 | 2 | direction | OK |
| input_business_engines | BusinessLogicEngine._scan_race_conditions | `'coupon' in target.lower()` | 832 | 1 | 2 | direction | OK |
| input_business_engines | BusinessLogicEngine._scan_race_conditions | `not _has_stock_semantics` | 828 | 0 | 0 | eval | EVAL_ONLY(执行≥0次) |
| input_business_engines | BusinessLogicEngine._scan_race_conditions | `_has_stock_semantics` | 809 | 1 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._scan_race_conditions | `_oversold` | 809 | 1 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._scan_race_conditions | `_has_stock_semantics` | 806 | 0 | 0 | eval | EVAL_ONLY(执行≥2次) |
| input_business_engines | BusinessLogicEngine._scan_race_conditions | `success > max(_stock_values)` | 807 | 0 | 0 | eval | EVAL_ONLY(执行≥1次) |
| input_business_engines | BusinessLogicEngine._scan_race_conditions | `min(_stock_values) < 0` | 807 | 0 | 0 | eval | EVAL_ONLY(执行≥1次) |
| input_business_engines | BusinessLogicEngine._scan_race_conditions | `not any((k in _low for k in _stock_keywords))` | 792 | 0 | 10 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._scan_race_conditions | `k in _low` | 792 | 0 | 10 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._scan_race_conditions | `not isinstance(_txt, str)` | 789 | 0 | 10 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._scan_race_conditions | `isinstance(_r, Exception)` | 783 | 0 | 10 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._scan_race_conditions | `success >= 2` | 777 | 1 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._scan_race_conditions | `_edge_blocked` | 771 | 0 | 1 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._scan_race_conditions | `_origin.source in (_EDGE, _GENERIC_ERROR)` | 768 | 0 | 10 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._scan_race_conditions | `isinstance(_r, Exception)` | 761 | 0 | 10 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._scan_race_conditions | `not isinstance(r, Exception)` | 726 | 0 | 0 | eval | EVAL_ONLY(执行≥12次) |
| input_business_engines | BusinessLogicEngine._scan_race_conditions | `self._parse_response(r)[0] == 200` | 726 | 0 | 0 | eval | EVAL_ONLY(执行≥12次) |
| input_business_engines | BusinessLogicEngine._scan_race_conditions | `self._extract_product_id(target)` | 722 | 0 | 0 | eval | EVAL_ONLY(执行≥1次) |
| input_business_engines | BusinessLogicEngine._scan_race_conditions | `'purchase' in target.lower()` | 721 | 1 | 2 | direction | OK |
| input_business_engines | BusinessLogicEngine._scan_race_conditions | `'order' in target.lower()` | 721 | 1 | 2 | direction | OK |
| input_business_engines | BusinessLogicEngine._scan_cloud_vulns | `'Key' in list_text` | 890 | 1 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._scan_cloud_vulns | `'ListBucketResult' in list_text` | 890 | 1 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._scan_cloud_vulns | `'security-credentials' in text` | 864 | 7 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._scan_cloud_vulns | `'instance-id' in text` | 864 | 7 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._scan_cloud_vulns | `'ami-id' in text` | 864 | 7 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._scan_cloud_vulns | `len(text) > 50` | 863 | 7 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._scan_cloud_vulns | `status == 200` | 863 | 7 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._scan_cloud_vulns | `'?' in target` | 859 | 0 | 0 | eval | EVAL_ONLY(执行≥7次) |
| input_business_engines | BusinessLogicEngine._scan_cloud_vulns | `param in ssrf_params` | 856 | 1 | 1 | direction | OK |
| input_business_engines | BusinessLogicEngine._scan_state_machine | `'success' in text.lower()` | 921 | 5 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._scan_state_machine | `state in text.lower()` | 921 | 5 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._scan_state_machine | `status == 200` | 921 | 5 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._scan_state_machine | `state == original_value.lower()` | 915 | 0 | 5 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._scan_state_machine | `param in STATUS_PARAMS` | 912 | 1 | 1 | direction | OK |
| input_business_engines | BusinessLogicEngine._param_explorer | `discovered` | 958 | 2 | 5 | direction | OK |
| input_business_engines | BusinessLogicEngine._param_explorer | `not p.startswith('_')` | 957 | 0 | 0 | eval | EVAL_ONLY(执行≥11次) |
| input_business_engines | BusinessLogicEngine._param_explorer | `len(p) > 1` | 957 | 0 | 0 | eval | EVAL_ONLY(执行≥11次) |
| input_business_engines | BusinessLogicEngine._param_explorer | `js_url.startswith('http')` | 948 | 0 | 0 | eval | EVAL_ONLY(执行≥0次) |
| input_business_engines | BusinessLogicEngine._is_business_param | `any((kw in url.lower() for kw in BUSINESS_KEYWORDS))` | 981 | 1 | 1 | direction | OK |
| input_business_engines | BusinessLogicEngine._is_business_param | `kw in url.lower()` | 981 | 1 | 1 | direction | OK |
| input_business_engines | BusinessLogicEngine._is_business_param | `param_lower in all_business` | 979 | 12 | 2 | direction | OK |
| input_business_engines | BusinessLogicEngine._get_param_value | `qs[param]` | 990 | 14 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._get_param_value | `param in qs` | 990 | 14 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._get_param_value | `not qs` | 988 | 0 | 14 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._get_param_value | `parsed_query` | 988 | 0 | 14 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._parse_response | `isinstance(resp, tuple)` | 995 | 150 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._parse_response | `resp[1]` | 996 | 0 | 0 | eval | EVAL_ONLY(执行≥150次) |
| input_business_engines | BusinessLogicEngine._get_normal_text | `isinstance(normal_resp, tuple)` | 1001 | 8 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._get_normal_text | `len(normal_resp) > 1` | 1002 | 0 | 0 | eval | EVAL_ONLY(执行≥8次) |
| input_business_engines | BusinessLogicEngine._get_response_text | `isinstance(resp, tuple)` | 1007 | 15 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._get_response_text | `len(resp) > 1` | 1008 | 0 | 0 | eval | EVAL_ONLY(执行≥15次) |
| input_business_engines | BusinessLogicEngine._extract_product_id | `qs[p]` | 1016 | 0 | 4 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._extract_product_id | `p in qs` | 1016 | 0 | 4 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._get_ai_enabled | `'enable_ai' in kwargs` | 1026 | 0 | 7 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._get_ai_enabled | `kwargs is not None` | 1026 | 0 | 7 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._collect_api_sequence | `resp.get('headers')` | 1092 | 0 | 0 | eval | EVAL_ONLY(执行≥0次) |
| input_business_engines | BusinessLogicEngine._collect_api_sequence | `{}` | 1092 | 0 | 0 | eval | EVAL_ONLY(执行≥0次) |
| input_business_engines | BusinessLogicEngine._collect_api_sequence | `parse_qs(urlparse(str(url)).query)` | 1084 | 0 | 0 | eval | EVAL_ONLY(执行≥0次) |
| input_business_engines | BusinessLogicEngine._collect_api_sequence | `{}` | 1084 | 0 | 0 | eval | EVAL_ONLY(执行≥0次) |
| input_business_engines | BusinessLogicEngine._collect_api_sequence | `not isinstance(resp, dict)` | 1081 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._collect_api_sequence | `getattr(context, 'responses', {})` | 1079 | 0 | 0 | eval | EVAL_ONLY(执行≥7次) |
| input_business_engines | BusinessLogicEngine._collect_api_sequence | `{}` | 1079 | 0 | 0 | eval | EVAL_ONLY(执行≥7次) |
| input_business_engines | BusinessLogicEngine._collect_api_sequence | `not isinstance(links, set)` | 1073 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._collect_api_sequence | `getattr(context, 'url_graph', {})` | 1071 | 0 | 0 | eval | EVAL_ONLY(执行≥7次) |
| input_business_engines | BusinessLogicEngine._collect_api_sequence | `{}` | 1071 | 0 | 0 | eval | EVAL_ONLY(执行≥7次) |
| input_business_engines | BusinessLogicEngine._collect_api_sequence | `getattr(context, 'interesting_endpoints', set())` | 1067 | 0 | 0 | eval | EVAL_ONLY(执行≥7次) |
| input_business_engines | BusinessLogicEngine._collect_api_sequence | `set()` | 1067 | 0 | 0 | eval | EVAL_ONLY(执行≥7次) |
| input_business_engines | BusinessLogicEngine._collect_api_sequence | `isinstance(api, str)` | 1059 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._collect_api_sequence | `isinstance(api, dict)` | 1061 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._collect_api_sequence | `getattr(context, 'discovered_apis', [])` | 1058 | 0 | 0 | eval | EVAL_ONLY(执行≥7次) |
| input_business_engines | BusinessLogicEngine._collect_api_sequence | `[]` | 1058 | 0 | 0 | eval | EVAL_ONLY(执行≥7次) |
| input_business_engines | BusinessLogicEngine._collect_api_sequence | `context is None` | 1054 | 0 | 7 | direction | BLIND(F-only) |
| input_business_engines | BusinessLogicEngine._collect_api_sequence | `headers` | 1051 | 0 | 0 | eval | EVAL_ONLY(执行≥0次) |
| input_business_engines | BusinessLogicEngine._collect_api_sequence | `{}` | 1051 | 0 | 0 | eval | EVAL_ONLY(执行≥0次) |
| input_business_engines | BusinessLogicEngine._collect_api_sequence | `text` | 1050 | 0 | 0 | eval | EVAL_ONLY(执行≥0次) |
| input_business_engines | BusinessLogicEngine._collect_api_sequence | `params` | 1049 | 0 | 0 | eval | EVAL_ONLY(执行≥0次) |
| input_business_engines | BusinessLogicEngine._collect_api_sequence | `{}` | 1049 | 0 | 0 | eval | EVAL_ONLY(执行≥0次) |
| input_business_engines | BusinessLogicEngine._collect_api_sequence | `role` | 1048 | 0 | 0 | eval | EVAL_ONLY(执行≥0次) |
| input_business_engines | BusinessLogicEngine._collect_api_sequence | `key in seen` | 1041 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._collect_api_sequence | `not url.startswith(('http://', 'https://'))` | 1038 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._collect_api_sequence | `not url` | 1036 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._collect_api_sequence | `not isinstance(url, str)` | 1036 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._classify_business_stage | `any((kw in lower for kw in keywords))` | 1100 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._classify_business_stage | `kw in lower` | 1100 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._extract_state_fields | `seg.lower() in ('paid', 'completed', 'success', 'pending', 'verified')` | 1117 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._extract_state_fields | `seg.lower() in STATUS_PARAMS` | 1117 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._extract_state_fields | `any((kw in name_lower for kw in STATUS_PARAMS + ['step', 'stage', 'phase']))` | 1111 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._extract_state_fields | `isinstance(values, (list, tuple))` | 1112 | 0 | 0 | eval | EVAL_ONLY(执行≥0次) |
| input_business_engines | BusinessLogicEngine._extract_state_fields | `values` | 1112 | 0 | 0 | eval | EVAL_ONLY(执行≥0次) |
| input_business_engines | BusinessLogicEngine._extract_state_fields | `kw in name_lower` | 1111 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._extract_state_fields | `not name` | 1108 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._extract_state_fields | `params` | 1107 | 0 | 0 | eval | EVAL_ONLY(执行≥0次) |
| input_business_engines | BusinessLogicEngine._extract_state_fields | `{}` | 1107 | 0 | 0 | eval | EVAL_ONLY(执行≥0次) |
| input_business_engines | BusinessLogicEngine._build_flow_graph | `item.get('role')` | 1139 | 0 | 0 | eval | EVAL_ONLY(执行≥0次) |
| input_business_engines | BusinessLogicEngine._ai_analyze_flow | `json_match` | 1224 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._ai_analyze_flow | `isinstance(parsed, dict)` | 1226 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._ai_analyze_flow | `parsed.get('is_anomaly') is True` | 1226 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._ai_analyze_flow | `not steps` | 1160 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._ai_analyze_flow | `flow.get('steps')` | 1159 | 0 | 0 | eval | EVAL_ONLY(执行≥0次) |
| input_business_engines | BusinessLogicEngine._ai_analyze_flow | `[]` | 1159 | 0 | 0 | eval | EVAL_ONLY(执行≥0次) |
| input_business_engines | BusinessLogicEngine._ai_flow_analysis | `not ai_result` | 1253 | 0 | 0 | direction | NEVER_RUN |
| input_business_engines | BusinessLogicEngine._ai_flow_analysis | `not api_seq` | 1244 | 7 | 0 | direction | BLIND(T-only) |
| input_business_engines | BusinessLogicEngine._ai_flow_analysis | `context is None` | 1236 | 7 | 0 | direction | BLIND(T-only) |

### BLIND 原子清单（任务口径格式 `<方法>: <原子> [T=×, F=×]`）

- is_shared_cacheable: num [T=6, F=0]（BLIND(T-only)）
- is_shared_cacheable: int(num) > 0 [T=6, F=0]（BLIND(T-only)）
- is_shared_cacheable: ch.isdigit() [T=24, F=0]（BLIND(T-only)）
- is_shared_cacheable: eq < 0 [T=0, F=6]（BLIND(F-only)）
- HostHeaderEngine.scan: key not in seen [T=8, F=0]（BLIND(T-only)）
- HostHeaderEngine._test_single_host: location [T=0, F=38]（BLIND(F-only)）
- HostHeaderEngine._test_single_host: malicious_host in location [T=0, F=38]（BLIND(F-only)）
- HostHeaderEngine._test_single_host: self._is_host_reflected(text, malicious_host) [T=0, F=40]（BLIND(F-only)）
- HostHeaderEngine._test_single_host: self._looks_like_upstream_error_page(status, text) [T=0, F=40]（BLIND(F-only)）
- HostHeaderEngine._test_single_host: waf_type [T=0, F=40]（BLIND(F-only)）
- HostHeaderEngine._test_single_host: isinstance(resp, tuple) [T=40, F=0]（BLIND(T-only)）
- HostHeaderEngine._test_host_reflection: self._is_host_reflected(text, test_host) [T=0, F=15]（BLIND(F-only)）
- HostHeaderEngine._test_host_reflection: self._looks_like_upstream_error_page(status, text) [T=0, F=15]（BLIND(F-only)）
- HostHeaderEngine._test_host_reflection: isinstance(resp, tuple) [T=15, F=0]（BLIND(T-only)）
- HostHeaderEngine._looks_like_upstream_error_page: any((m in body for m in edge_markers)) [T=0, F=0]（NEVER_RUN）
- HostHeaderEngine._looks_like_upstream_error_page: m in body [T=0, F=0]（NEVER_RUN）
- HostHeaderEngine._looks_like_upstream_error_page: code >= 500 [T=0, F=0]（NEVER_RUN）
- HostHeaderEngine._is_host_reflected: encoded_host in text [T=0, F=52]（BLIND(F-only)）
- HostHeaderEngine._test_cache_poisoning: self._is_shared_cacheable(cache_control1) [T=0, F=8]（BLIND(F-only)）
- HostHeaderEngine._test_cache_poisoning: isinstance(resp2, tuple) [T=8, F=0]（BLIND(T-only)）
- HostHeaderEngine._test_cache_poisoning: isinstance(resp1, tuple) [T=8, F=0]（BLIND(T-only)）
- HostHeaderEngine._test_password_reset_bypass: test_host in url [T=0, F=1]（BLIND(F-only)）
- HostHeaderEngine._test_password_reset_bypass: isinstance(resp, tuple) [T=43, F=0]（BLIND(T-only)）
- HostHeaderEngine._probe_virtual_hosts: baseline_text [T=0, F=2]（BLIND(F-only)）
- HostHeaderEngine._probe_virtual_hosts: text.strip() == baseline_text.strip() [T=0, F=2]（BLIND(F-only)）
- HostHeaderEngine._probe_virtual_hosts: '404' not in text [T=2, F=0]（BLIND(T-only)）
- HostHeaderEngine._probe_virtual_hosts: 'Not Found' not in text [T=2, F=0]（BLIND(T-only)）
- HostHeaderEngine._probe_virtual_hosts: self._looks_like_upstream_error_page(status, text) [T=0, F=240]（BLIND(F-only)）
- HostHeaderEngine._probe_virtual_hosts: isinstance(resp, tuple) [T=240, F=0]（BLIND(T-only)）
- HostHeaderEngine._probe_virtual_hosts: isinstance(base_resp, tuple) [T=8, F=0]（BLIND(T-only)）
- CachePoisonEngine.scan: key not in seen [T=9, F=0]（BLIND(T-only)）
- CachePoisonEngine.scan: findings [T=0, F=0]（NEVER_RUN）
- CachePoisonEngine.scan: _origin.source in ('edge', 'generic_error') [T=0, F=10]（BLIND(F-only)）
- CachePoisonEngine.scan: _origin is not None [T=0, F=10]（BLIND(F-only)）
- CachePoisonEngine.scan: result [T=0, F=60]（BLIND(F-only)）
- CachePoisonEngine.scan: isinstance(normal_resp, tuple) [T=10, F=0]（BLIND(T-only)）
- CachePoisonEngine._analyze_cache_headers: vary [T=0, F=7]（BLIND(F-only)）
- CachePoisonEngine._analyze_cache_headers: 'host' in vary.lower() [T=0, F=7]（BLIND(F-only)）
- CachePoisonEngine._analyze_cache_headers: is_shared_cacheable(cache_control) [T=0, F=8]（BLIND(F-only)）
- CachePoisonEngine._analyze_cache_headers: is_shared_cacheable(cache_control) [T=0, F=9]（BLIND(F-only)）
- CachePoisonEngine._analyze_cache_headers: 'public' in cache_control_lower [T=0, F=9]（BLIND(F-only)）
- CachePoisonEngine._analyze_cache_headers: not cache_control [T=0, F=10]（BLIND(F-only)）
- CachePoisonEngine._analyze_cache_headers: not pragma [T=0, F=10]（BLIND(F-only)）
- CachePoisonEngine._test_header_injection: cacheable [T=0, F=1]（BLIND(F-only)）
- CachePoisonEngine._test_header_injection: header_value in str(resp_headers2.values()) [T=0, F=40]（BLIND(F-only)）
- CachePoisonEngine._test_header_injection: header_value in text2 [T=0, F=40]（BLIND(F-only)）
- CachePoisonEngine._test_header_injection: isinstance(resp2, tuple) [T=40, F=0]（BLIND(T-only)）
- CachePoisonEngine._test_header_injection: isinstance(resp1, tuple) [T=166, F=0]（BLIND(T-only)）
- CachePoisonEngine._test_cache_deception: isinstance(resp, tuple) [T=91, F=0]（BLIND(T-only)）
- CachePoisonEngine._test_cache_key_pollution: is_shared_cacheable(cache_control) [T=0, F=40]（BLIND(F-only)）
- CachePoisonEngine._test_cache_key_pollution: param_value not in baseline_text [T=0, F=9]（BLIND(F-only)）
- CachePoisonEngine._test_cache_key_pollution: param_value in text [T=0, F=9]（BLIND(F-only)）
- CachePoisonEngine._test_cache_key_pollution: isinstance(resp, tuple) [T=40, F=0]（BLIND(T-only)）
- CachePoisonEngine._test_cache_key_pollution: '?' in url [T=0, F=40]（BLIND(F-only)）
- CachePoisonEngine._test_cache_key_pollution: isinstance(base_resp, tuple) [T=10, F=0]（BLIND(T-only)）
- BusinessLogicEngine.check: result [T=1, F=0]（BLIND(T-only)）
- BusinessLogicEngine.check: result [T=1, F=0]（BLIND(T-only)）
- BusinessLogicEngine.check: result [T=1, F=0]（BLIND(T-only)）
- BusinessLogicEngine.check: result [T=2, F=0]（BLIND(T-only)）
- BusinessLogicEngine.check: not await self._is_business_param(url, param) [T=0, F=14]（BLIND(F-only)）
- BusinessLogicEngine.scan: self._get_ai_enabled(kwargs) [T=0, F=7]（BLIND(F-only)）
- BusinessLogicEngine.scan: ai_results [T=0, F=7]（BLIND(F-only)）
- BusinessLogicEngine.scan: result [T=0, F=2]（BLIND(F-only)）
- BusinessLogicEngine._scan_client_side_amount: str(obj2.get(key, '')).strip() != payload [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._scan_client_side_amount: not isinstance(obj2, dict) [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._scan_client_side_amount: not txt2 [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._scan_client_side_amount: st2 != 200 [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._scan_client_side_amount: payload == original [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._scan_client_side_amount: not original [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._scan_client_side_amount: not re.fullmatch('-?\\d+(?:\\.\\d+)?', original) [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._scan_client_side_amount: isinstance(val, (dict, list)) [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._scan_client_side_amount: _lk not in PAYMENT_QTY_PARAMS [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._scan_client_side_amount: _lk not in PAYMENT_AMOUNT_PARAMS [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._scan_client_side_amount: not isinstance(obj, dict) [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._check_payment_amount: any((kw in text.lower() for kw in amount_keywords)) [T=2, F=0]（BLIND(T-only)）
- BusinessLogicEngine._check_payment_amount: re.search('\\d+\\.?\\d*', text) [T=0, F=2]（BLIND(F-only)）
- BusinessLogicEngine._check_payment_amount: diff_ratio > 0.15 [T=2, F=0]（BLIND(T-only)）
- BusinessLogicEngine._check_payment_amount: kw in text.lower() [T=2, F=0]（BLIND(T-only)）
- BusinessLogicEngine._check_payment_amount: not original_value [T=0, F=3]（BLIND(F-only)）
- BusinessLogicEngine._check_role_bypass: '"admin": true' in text [T=0, F=1]（BLIND(F-only)）
- BusinessLogicEngine._check_role_bypass: '"is_admin": true' in text [T=0, F=1]（BLIND(F-only)）
- BusinessLogicEngine._check_role_bypass: status == 200 [T=2, F=0]（BLIND(T-only)）
- BusinessLogicEngine._check_role_bypass: not original_value [T=0, F=2]（BLIND(F-only)）
- BusinessLogicEngine._check_role_bypass: original_value.lower() in ('admin', 'root', 'superadmin') [T=0, F=2]（BLIND(F-only)）
- BusinessLogicEngine._check_status_manipulation: any((kw in text.lower() for kw in ['success', 'updated', 'saved'])) [T=9, F=0]（BLIND(T-only)）
- BusinessLogicEngine._check_status_manipulation: _ib_edge [T=0, F=1]（BLIND(F-only)）
- BusinessLogicEngine._check_status_manipulation: kw in text.lower() [T=9, F=0]（BLIND(T-only)）
- BusinessLogicEngine._check_status_manipulation: status == 200 [T=9, F=0]（BLIND(T-only)）
- BusinessLogicEngine._check_status_manipulation: not original_value [T=0, F=2]（BLIND(F-only)）
- BusinessLogicEngine._check_order_enumeration: any((kw in text.lower() for kw in order_keywords)) [T=1, F=0]（BLIND(T-only)）
- BusinessLogicEngine._check_order_enumeration: len(text) > len(normal_text) * 0.5 [T=0, F=1]（BLIND(F-only)）
- BusinessLogicEngine._check_order_enumeration: text != normal_text [T=0, F=1]（BLIND(F-only)）
- BusinessLogicEngine._check_order_enumeration: kw in text.lower() [T=1, F=0]（BLIND(T-only)）
- BusinessLogicEngine._check_order_enumeration: len(text) > 50 [T=1, F=0]（BLIND(T-only)）
- BusinessLogicEngine._check_order_enumeration: status == 200 [T=1, F=0]（BLIND(T-only)）
- BusinessLogicEngine._check_order_enumeration: original_value in mutations [T=0, F=1]（BLIND(F-only)）
- BusinessLogicEngine._check_order_enumeration: re.match('^[A-Za-z0-9+/=]+$', original_value) [T=0, F=1]（BLIND(F-only)）
- BusinessLogicEngine._check_order_enumeration: len(original_value) >= 16 [T=0, F=1]（BLIND(F-only)）
- BusinessLogicEngine._check_order_enumeration: re.match('^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', original_value, re.I) [T=0, F=1]（BLIND(F-only)）
- BusinessLogicEngine._check_order_enumeration: original_value.isdigit() [T=1, F=0]（BLIND(T-only)）
- BusinessLogicEngine._check_order_enumeration: num > offset [T=6, F=0]（BLIND(T-only)）
- BusinessLogicEngine._check_order_enumeration: not original_value [T=0, F=1]（BLIND(F-only)）
- BusinessLogicEngine._check_coupon_abuse: any((kw in text.lower() for kw in ['applied', 'valid', 'success', 'discount'])) [T=1, F=0]（BLIND(T-only)）
- BusinessLogicEngine._check_coupon_abuse: re.search('\\d+\\.?\\d*', text) [T=0, F=1]（BLIND(F-only)）
- BusinessLogicEngine._check_coupon_abuse: kw in text.lower() [T=1, F=0]（BLIND(T-only)）
- BusinessLogicEngine._check_coupon_abuse: status == 200 [T=1, F=0]（BLIND(T-only)）
- BusinessLogicEngine._check_coupon_abuse: not original_value [T=0, F=1]（BLIND(F-only)）
- BusinessLogicEngine._check_batch_operation: any((kw in text.lower() for kw in ['deleted', 'updated', 'success', 'processed'])) [T=1, F=0]（BLIND(T-only)）
- BusinessLogicEngine._check_batch_operation: len(text) > 50 [T=0, F=1]（BLIND(F-only)）
- BusinessLogicEngine._check_batch_operation: kw in text.lower() [T=1, F=0]（BLIND(T-only)）
- BusinessLogicEngine._check_batch_operation: status == 200 [T=1, F=0]（BLIND(T-only)）
- BusinessLogicEngine._check_batch_operation: not original_value [T=0, F=1]（BLIND(F-only)）
- BusinessLogicEngine._check_qty_overflow: 'error' not in text.lower() [T=0, F=2]（BLIND(F-only)）
- BusinessLogicEngine._check_qty_overflow: not original_value [T=0, F=4]（BLIND(F-only)）
- BusinessLogicEngine._check_param_pollution: 'pollution_test' in text [T=0, F=13]（BLIND(F-only)）
- BusinessLogicEngine._check_param_pollution: status == 200 [T=0, F=13]（BLIND(F-only)）
- BusinessLogicEngine._check_param_pollution: param not in qs [T=0, F=13]（BLIND(F-only)）
- BusinessLogicEngine._scan_flow_bypass: any((kw in text.lower() for kw in sensitive)) [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._scan_flow_bypass: kw in text.lower() [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._scan_flow_bypass: any((kw in text.lower() for kw in exclude_keywords)) [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._scan_flow_bypass: kw in text.lower() [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._scan_flow_bypass: spa_detector.get_spa_status() [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._scan_flow_bypass: status == 200 [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._scan_flow_bypass: not has_two_fa [T=7, F=0]（BLIND(T-only)）
- BusinessLogicEngine._scan_flow_bypass: resp [T=0, F=56]（BLIND(F-only)）
- BusinessLogicEngine._scan_flow_bypass: resp.status == 200 [T=0, F=56]（BLIND(F-only)）
- BusinessLogicEngine._scan_flow_bypass: any((kw in text.lower() for kw in success_keywords)) [T=4, F=0]（BLIND(T-only)）
- BusinessLogicEngine._scan_flow_bypass: 'sign in' not in text.lower() [T=4, F=0]（BLIND(T-only)）
- BusinessLogicEngine._scan_flow_bypass: 'login' not in text.lower() [T=4, F=0]（BLIND(T-only)）
- BusinessLogicEngine._scan_flow_bypass: kw in text.lower() [T=4, F=0]（BLIND(T-only)）
- BusinessLogicEngine._scan_race_conditions: success >= 2 [T=1, F=0]（BLIND(T-only)）
- BusinessLogicEngine._scan_race_conditions: _has_stock_semantics [T=1, F=0]（BLIND(T-only)）
- BusinessLogicEngine._scan_race_conditions: _oversold [T=1, F=0]（BLIND(T-only)）
- BusinessLogicEngine._scan_race_conditions: not any((k in _low for k in _stock_keywords)) [T=0, F=10]（BLIND(F-only)）
- BusinessLogicEngine._scan_race_conditions: k in _low [T=0, F=10]（BLIND(F-only)）
- BusinessLogicEngine._scan_race_conditions: not isinstance(_txt, str) [T=0, F=10]（BLIND(F-only)）
- BusinessLogicEngine._scan_race_conditions: isinstance(_r, Exception) [T=0, F=10]（BLIND(F-only)）
- BusinessLogicEngine._scan_race_conditions: success >= 2 [T=1, F=0]（BLIND(T-only)）
- BusinessLogicEngine._scan_race_conditions: _edge_blocked [T=0, F=1]（BLIND(F-only)）
- BusinessLogicEngine._scan_race_conditions: _origin.source in (_EDGE, _GENERIC_ERROR) [T=0, F=10]（BLIND(F-only)）
- BusinessLogicEngine._scan_race_conditions: isinstance(_r, Exception) [T=0, F=10]（BLIND(F-only)）
- BusinessLogicEngine._scan_cloud_vulns: 'Key' in list_text [T=1, F=0]（BLIND(T-only)）
- BusinessLogicEngine._scan_cloud_vulns: 'ListBucketResult' in list_text [T=1, F=0]（BLIND(T-only)）
- BusinessLogicEngine._scan_cloud_vulns: 'security-credentials' in text [T=7, F=0]（BLIND(T-only)）
- BusinessLogicEngine._scan_cloud_vulns: 'instance-id' in text [T=7, F=0]（BLIND(T-only)）
- BusinessLogicEngine._scan_cloud_vulns: 'ami-id' in text [T=7, F=0]（BLIND(T-only)）
- BusinessLogicEngine._scan_cloud_vulns: len(text) > 50 [T=7, F=0]（BLIND(T-only)）
- BusinessLogicEngine._scan_cloud_vulns: status == 200 [T=7, F=0]（BLIND(T-only)）
- BusinessLogicEngine._scan_state_machine: 'success' in text.lower() [T=5, F=0]（BLIND(T-only)）
- BusinessLogicEngine._scan_state_machine: state in text.lower() [T=5, F=0]（BLIND(T-only)）
- BusinessLogicEngine._scan_state_machine: status == 200 [T=5, F=0]（BLIND(T-only)）
- BusinessLogicEngine._scan_state_machine: state == original_value.lower() [T=0, F=5]（BLIND(F-only)）
- BusinessLogicEngine._get_param_value: qs[param] [T=14, F=0]（BLIND(T-only)）
- BusinessLogicEngine._get_param_value: param in qs [T=14, F=0]（BLIND(T-only)）
- BusinessLogicEngine._get_param_value: not qs [T=0, F=14]（BLIND(F-only)）
- BusinessLogicEngine._get_param_value: parsed_query [T=0, F=14]（BLIND(F-only)）
- BusinessLogicEngine._parse_response: isinstance(resp, tuple) [T=150, F=0]（BLIND(T-only)）
- BusinessLogicEngine._get_normal_text: isinstance(normal_resp, tuple) [T=8, F=0]（BLIND(T-only)）
- BusinessLogicEngine._get_response_text: isinstance(resp, tuple) [T=15, F=0]（BLIND(T-only)）
- BusinessLogicEngine._extract_product_id: qs[p] [T=0, F=4]（BLIND(F-only)）
- BusinessLogicEngine._extract_product_id: p in qs [T=0, F=4]（BLIND(F-only)）
- BusinessLogicEngine._get_ai_enabled: 'enable_ai' in kwargs [T=0, F=7]（BLIND(F-only)）
- BusinessLogicEngine._get_ai_enabled: kwargs is not None [T=0, F=7]（BLIND(F-only)）
- BusinessLogicEngine._collect_api_sequence: not isinstance(resp, dict) [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._collect_api_sequence: not isinstance(links, set) [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._collect_api_sequence: isinstance(api, str) [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._collect_api_sequence: isinstance(api, dict) [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._collect_api_sequence: context is None [T=0, F=7]（BLIND(F-only)）
- BusinessLogicEngine._collect_api_sequence: key in seen [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._collect_api_sequence: not url.startswith(('http://', 'https://')) [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._collect_api_sequence: not url [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._collect_api_sequence: not isinstance(url, str) [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._classify_business_stage: any((kw in lower for kw in keywords)) [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._classify_business_stage: kw in lower [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._extract_state_fields: seg.lower() in ('paid', 'completed', 'success', 'pending', 'verified') [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._extract_state_fields: seg.lower() in STATUS_PARAMS [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._extract_state_fields: any((kw in name_lower for kw in STATUS_PARAMS + ['step', 'stage', 'phase'])) [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._extract_state_fields: kw in name_lower [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._extract_state_fields: not name [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._ai_analyze_flow: json_match [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._ai_analyze_flow: isinstance(parsed, dict) [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._ai_analyze_flow: parsed.get('is_anomaly') is True [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._ai_analyze_flow: not steps [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._ai_flow_analysis: not ai_result [T=0, F=0]（NEVER_RUN）
- BusinessLogicEngine._ai_flow_analysis: not api_seq [T=7, F=0]（BLIND(T-only)）
- BusinessLogicEngine._ai_flow_analysis: context is None [T=7, F=0]（BLIND(T-only)）

## 关键原子解读（基于本次真实计数）

- 竞态订单判据 `success >= 2`（:837）：**BLIND**（T=1, F=0，BLIND(T-only)）——现有 fixture 语料从未把该原子驱动到观测的某一侧。这正是 2026-11-02 H 级审计判「Critical 假阳性」的佐证之一：benchmark 只证了 finding 出没出，证不了判据两侧都被正反数据检验过。
- 竞态订单判据 `success >= 2`（:777）：**BLIND**（T=1, F=0，BLIND(T-only)）——现有 fixture 语料从未把该原子驱动到观测的某一侧。这正是 2026-11-02 H 级审计判「Critical 假阳性」的佐证之一：benchmark 只证了 finding 出没出，证不了判据两侧都被正反数据检验过。

## 已知含义（审计语境）

1. 2026-11-02 H 级审计：`input_business_engines.py` 竞态判定原判据 `if success >= 2:` 单独判 Critical「库存超卖」属**假阳性**——「并发 10 次成功 ≥2」只证明端点允许并发，不证明超卖。修正版加三层门：①边缘页排除（classify_origin = edge/generic_error → 跳过）；②库存语义（响应需含 stock/库存/quantity 等可解析数值）；③超卖判定（`_has_stock_semantics and _oversold`，_oversold = 库存<0 或 success>max(库存)）才报 Critical，否则 log_debug 降级。
2. 本报告证的是「语料是否把每个判据原子驱动过 True/False 两侧」，**不证判据语义正确**——两层正交：原子全双向覆盖的判据仍可能语义错；BLIND 原子多说明 benchmark 的「结果对」建立在未检验的布尔条件上。
3. HostHeaderEngine / CachePoisonEngine 因 fixture 已有正反例，多数原子应双向有值；BLIND 者如实列出 = fixture 语料未覆盖该判据某一侧。

---
*由 scripts/predicate_coverage.py 生成于 2026-11-02 13:00:48；观测工具，不接 CI。*