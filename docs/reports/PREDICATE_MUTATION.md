# PREDICATE_MUTATION — 判据级变异分析

> **生成方式（如实说明）**：本文件的**测量数据**（总览、分组、变异明细、判据归因口径、
> 分批执行、KILLED 落地证据）由 `scripts/predicate_mutation.py` 的 `render_report()` 产出；
> 但「新旧口径对照」「宽集合抽样复核」「存活项可解释性分档」「LIKELY_GAP 再分档」
> 这四节是**一次性分析结论**，由 `_runtime_cache/tmp/` 下的临时脚本注入，脚本不随仓库
> 分发 ⇒ **这几节无法用一条命令重新生成**，改动它们需要重跑对应的 tmp 脚本。
> 手改这些结论可以，但必须同时给出证据来源，否则它们和「手写的传说」没有区别。

- 生成时间：2026-11-02T22:30:19.109133+00:00
- 执行命令：`http_engines.py  /  input_business_engines.py  /  web_xss_engines.py  /  auxiliary_engines.py（条款③新口径，按目标分批执行）`
- KILLED 的判据（T4 条款③）：退出码 1 **且** `--tb=line` 抽出的失败点落在 `tests/` 里（目标断言被打红）。失败点落在 `src/` 记 `KILLED_UNRELATED`（只是把被测代码炸了），解析不出失败点记 `KILLED_UNATTRIBUTED`（保守不认）。
- 每次 `--run` 先在**未变异**源码上跑一遍 kill 测试：基线红则整批记 `BASELINE_RED`，因为一条本来就红的测试命令证明不了任何判据被守住。
- 收集/导入失败、0 测试、超时均单列，不计 killed。
- 等价变异（EQUIVALENT）在候选阶段就判定并单列，不执行测试；它们从来不是有效测量，不能计入存活率分母。
- 其余 SURVIVED 仍需结合分组与差分反例人工审计 —— 「这个测试文件杀不死」不等于「整个测试套件不覆盖」。

## 总览

| 状态 | 数量 |
| --- | ---: |
| EQUIVALENT | 70 |
| KILLED | 2 |
| SURVIVED | 99 |

## 分组（规则族 / 算子 / severity）

| 规则族 | 算子 | severity | 状态 | 数量 |
| --- | --- | --- | --- | ---: |
| business_logic | boundary_strict | Critical | SURVIVED | 7 |
| business_logic | escape_literal_membership | Critical | EQUIVALENT | 39 |
| business_logic | escape_literal_membership | Critical | SURVIVED | 16 |
| business_logic | existence_to_all | Critical | SURVIVED | 24 |
| cache | escape_literal_membership | High | EQUIVALENT | 7 |
| cache | escape_literal_membership | High | SURVIVED | 2 |
| cache | remove_baseline | High | SURVIVED | 2 |
| general | boundary_strict | Medium | SURVIVED | 7 |
| general | escape_literal_membership | Medium | EQUIVALENT | 15 |
| general | escape_literal_membership | Medium | SURVIVED | 12 |
| general | existence_to_all | Medium | SURVIVED | 3 |
| host_and_request_boundary | boundary_strict | High | SURVIVED | 3 |
| host_and_request_boundary | escape_literal_membership | High | EQUIVALENT | 3 |
| host_and_request_boundary | escape_literal_membership | High | SURVIVED | 7 |
| host_and_request_boundary | existence_to_all | High | SURVIVED | 1 |
| host_and_request_boundary | remove_baseline | High | SURVIVED | 1 |
| injection | boundary_strict | High | KILLED | 1 |
| injection | boundary_strict | High | SURVIVED | 2 |
| injection | escape_literal_membership | High | EQUIVALENT | 6 |
| injection | escape_literal_membership | High | SURVIVED | 10 |
| injection | existence_to_all | High | KILLED | 1 |
| injection | existence_to_all | High | SURVIVED | 2 |

## 变异明细

| ID | 位置 | 方法 | 算子 | 原始判据 | 状态 | 退出码 | 失败点 |
| --- | --- | --- | --- | --- | --- | ---: | --- |
| M0001 | `src/vulnclaw/engines/http_engines.py:41:11` | is_shared_cacheable | escape_literal_membership | `deny in cc` | EQUIVALENT | None | `—` |
| M0002 | `src/vulnclaw/engines/http_engines.py:43:7` | is_shared_cacheable | escape_literal_membership | `'public' in cc` | EQUIVALENT | None | `—` |
| M0003 | `src/vulnclaw/engines/http_engines.py:128:203` | scan | escape_literal_membership | `f.get('severity') in ['Critical', 'High']` | SURVIVED | 0 | `—` |
| M0004 | `src/vulnclaw/engines/http_engines.py:149:19` | _check_security_header | existence_to_all | `any((exp in header_value.lower() for exp in config.get('expected', [])))` | SURVIVED | 0 | `—` |
| M0005 | `src/vulnclaw/engines/http_engines.py:149:24` | _check_security_header | escape_literal_membership | `exp in header_value.lower()` | SURVIVED | 0 | `—` |
| M0006 | `src/vulnclaw/engines/http_engines.py:174:11` | _check_csp | escape_literal_membership | `'unsafe-inline' in header_lower` | EQUIVALENT | None | `—` |
| M0007 | `src/vulnclaw/engines/http_engines.py:176:11` | _check_csp | escape_literal_membership | `'unsafe-eval' in header_lower` | EQUIVALENT | None | `—` |
| M0008 | `src/vulnclaw/engines/http_engines.py:178:46` | _check_csp | escape_literal_membership | `"default-src 'self' *" in header_lower` | SURVIVED | 0 | `—` |
| M0009 | `src/vulnclaw/engines/http_engines.py:184:11` | _check_xfo | escape_literal_membership | `'deny' in header_lower` | EQUIVALENT | None | `—` |
| M0010 | `src/vulnclaw/engines/http_engines.py:186:13` | _check_xfo | escape_literal_membership | `'sameorigin' in header_lower` | EQUIVALENT | None | `—` |
| M0011 | `src/vulnclaw/engines/http_engines.py:211:15` | _parse_set_cookie | escape_literal_membership | `'=' in cookie` | EQUIVALENT | None | `—` |
| M0012 | `src/vulnclaw/engines/http_engines.py:235:11` | _get_recommendation | boundary_strict | `score >= 90` | SURVIVED | 0 | `—` |
| M0013 | `src/vulnclaw/engines/http_engines.py:237:13` | _get_recommendation | boundary_strict | `score >= 70` | SURVIVED | 0 | `—` |
| M0014 | `src/vulnclaw/engines/http_engines.py:238:50` | _get_recommendation | escape_literal_membership | `f.get('severity') in ['Critical', 'High']` | SURVIVED | 0 | `—` |
| M0015 | `src/vulnclaw/engines/http_engines.py:315:28` | _test_single_host | escape_literal_membership | `malicious_host in location` | SURVIVED | 0 | `—` |
| M0016 | `src/vulnclaw/engines/http_engines.py:390:19` | _looks_like_upstream_error_page | escape_literal_membership | `origin.source in (_EDGE, _GENERIC_ERROR)` | SURVIVED | 0 | `—` |
| M0017 | `src/vulnclaw/engines/http_engines.py:400:15` | _looks_like_upstream_error_page | boundary_strict | `code >= 500` | SURVIVED | 0 | `—` |
| M0018 | `src/vulnclaw/engines/http_engines.py:404:15` | _looks_like_upstream_error_page | existence_to_all | `any((m in body for m in edge_markers))` | SURVIVED | 0 | `—` |
| M0019 | `src/vulnclaw/engines/http_engines.py:404:20` | _looks_like_upstream_error_page | escape_literal_membership | `m in body` | EQUIVALENT | None | `—` |
| M0020 | `src/vulnclaw/engines/http_engines.py:406:35` | _looks_like_upstream_error_page | escape_literal_membership | `'cloudflare' in body` | EQUIVALENT | None | `—` |
| M0021 | `src/vulnclaw/engines/http_engines.py:414:11` | _is_host_reflected | escape_literal_membership | `host in text` | SURVIVED | 0 | `—` |
| M0022 | `src/vulnclaw/engines/http_engines.py:417:11` | _is_host_reflected | escape_literal_membership | `encoded_host in text` | SURVIVED | 0 | `—` |
| M0023 | `src/vulnclaw/engines/http_engines.py:464:27` | _test_password_reset_bypass | escape_literal_membership | `test_host in url` | SURVIVED | 0 | `—` |
| M0024 | `src/vulnclaw/engines/http_engines.py:498:45` | _probe_virtual_hosts | remove_baseline | `text.strip() == baseline_text.strip()` | SURVIVED | 0 | `—` |
| M0025 | `src/vulnclaw/engines/http_engines.py:556:19` | check | escape_literal_membership | `status in self.REDIRECT_STATUS_CODES` | SURVIVED | 0 | `—` |
| M0026 | `src/vulnclaw/engines/http_engines.py:565:15` | _is_redirect_param | escape_literal_membership | `p in param_lower` | SURVIVED | 0 | `—` |
| M0027 | `src/vulnclaw/engines/http_engines.py:583:15` | _is_malicious_redirect | escape_literal_membership | `payload_domain in location_lower` | SURVIVED | 0 | `—` |
| M0028 | `src/vulnclaw/engines/http_engines.py:585:15` | _is_malicious_redirect | escape_literal_membership | `payload_domain.replace('.', '%2e') in location_lower` | SURVIVED | 0 | `—` |
| M0029 | `src/vulnclaw/engines/http_engines.py:587:11` | _is_malicious_redirect | escape_literal_membership | `payload_lower in location_lower` | SURVIVED | 0 | `—` |
| M0030 | `src/vulnclaw/engines/http_engines.py:589:11` | _is_malicious_redirect | escape_literal_membership | `'javascript:' in location_lower` | EQUIVALENT | None | `—` |
| M0031 | `src/vulnclaw/engines/http_engines.py:632:46` | _walk | escape_literal_membership | `k.lower() in keys` | SURVIVED | 0 | `—` |
| M0032 | `src/vulnclaw/engines/http_engines.py:666:58` | _extract_js_redirect | escape_literal_membership | `'javascript:' in url` | EQUIVALENT | None | `—` |
| M0033 | `src/vulnclaw/engines/http_engines.py:732:15` | _is_race_target | escape_literal_membership | `keyword in url_lower` | SURVIVED | 0 | `—` |
| M0034 | `src/vulnclaw/engines/http_engines.py:796:15` | test_race_condition | boundary_strict | `success_count >= threshold` | SURVIVED | 0 | `—` |
| M0035 | `src/vulnclaw/engines/http_engines.py:798:88` | test_race_condition | boundary_strict | `success_count >= concurrency * 0.5` | SURVIVED | 0 | `—` |
| M0036 | `src/vulnclaw/engines/http_engines.py:808:15` | _is_success | escape_literal_membership | `indicator.lower() in text_lower` | SURVIVED | 0 | `—` |
| M0037 | `src/vulnclaw/engines/http_engines.py:815:15` | _is_race_error | escape_literal_membership | `indicator.lower() in text_lower` | SURVIVED | 0 | `—` |
| M0038 | `src/vulnclaw/engines/http_engines.py:864:35` | scan | escape_literal_membership | `_origin.source in ('edge', 'generic_error')` | SURVIVED | 0 | `—` |
| M0039 | `src/vulnclaw/engines/http_engines.py:912:20` | _analyze_cache_headers | escape_literal_membership | `'host' in vary.lower()` | EQUIVALENT | None | `—` |
| M0040 | `src/vulnclaw/engines/http_engines.py:938:40` | _test_header_injection | escape_literal_membership | `header_value in str(resp_headers2.values())` | SURVIVED | 0 | `—` |
| M0041 | `src/vulnclaw/engines/http_engines.py:965:72` | _test_cache_deception | escape_literal_membership | `'json' in content_type.lower()` | EQUIVALENT | None | `—` |
| M0042 | `src/vulnclaw/engines/http_engines.py:966:71` | _test_cache_deception | escape_literal_membership | `'{' in text` | EQUIVALENT | None | `—` |
| M0043 | `src/vulnclaw/engines/http_engines.py:988:19` | _test_cache_key_pollution | escape_literal_membership | `'?' in url` | EQUIVALENT | None | `—` |
| M0044 | `src/vulnclaw/engines/http_engines.py:998:43` | _test_cache_key_pollution | remove_baseline | `param_value not in baseline_text` | SURVIVED | 0 | `—` |
| M0045 | `src/vulnclaw/engines/http_engines.py:1002:47` | _test_cache_key_pollution | remove_baseline | `param_value not in baseline_text` | SURVIVED | 0 | `—` |
| M0046 | `src/vulnclaw/engines/http_engines.py:1002:121` | _test_cache_key_pollution | escape_literal_membership | `'evil' in param_name` | EQUIVALENT | None | `—` |
| M0001 | `src/vulnclaw/engines/input_business_engines.py:71:11` | _build_cloud_metadata | escape_literal_membership | `'metadata.google.internal' in u` | EQUIVALENT | None | `—` |
| M0002 | `src/vulnclaw/engines/input_business_engines.py:73:13` | _build_cloud_metadata | escape_literal_membership | `'100.100.100.200' in u` | EQUIVALENT | None | `—` |
| M0003 | `src/vulnclaw/engines/input_business_engines.py:75:13` | _build_cloud_metadata | escape_literal_membership | `'openstack' in u` | EQUIVALENT | None | `—` |
| M0004 | `src/vulnclaw/engines/input_business_engines.py:77:43` | _build_cloud_metadata | escape_literal_membership | `'169.254.169.254' in u` | EQUIVALENT | None | `—` |
| M0005 | `src/vulnclaw/engines/input_business_engines.py:79:37` | _build_cloud_metadata | escape_literal_membership | `'169.254.169.254' in u` | EQUIVALENT | None | `—` |
| M0006 | `src/vulnclaw/engines/input_business_engines.py:81:13` | _build_cloud_metadata | escape_literal_membership | `'169.254.169.254' in u` | EQUIVALENT | None | `—` |
| M0007 | `src/vulnclaw/engines/input_business_engines.py:154:11` | check | existence_to_all | `any((p in param_lower for p in PAYMENT_AMOUNT_PARAMS))` | SURVIVED | 0 | `—` |
| M0008 | `src/vulnclaw/engines/input_business_engines.py:154:15` | check | escape_literal_membership | `p in param_lower` | EQUIVALENT | None | `—` |
| M0009 | `src/vulnclaw/engines/input_business_engines.py:159:11` | check | existence_to_all | `any((p in param_lower for p in ROLE_PARAMS))` | SURVIVED | 0 | `—` |
| M0010 | `src/vulnclaw/engines/input_business_engines.py:159:15` | check | escape_literal_membership | `p in param_lower` | EQUIVALENT | None | `—` |
| M0011 | `src/vulnclaw/engines/input_business_engines.py:164:11` | check | existence_to_all | `any((p in param_lower for p in STATUS_PARAMS))` | SURVIVED | 0 | `—` |
| M0012 | `src/vulnclaw/engines/input_business_engines.py:164:15` | check | escape_literal_membership | `p in param_lower` | EQUIVALENT | None | `—` |
| M0013 | `src/vulnclaw/engines/input_business_engines.py:169:11` | check | existence_to_all | `any((p in param_lower for p in ORDER_PARAMS))` | SURVIVED | 0 | `—` |
| M0014 | `src/vulnclaw/engines/input_business_engines.py:169:15` | check | escape_literal_membership | `p in param_lower` | EQUIVALENT | None | `—` |
| M0015 | `src/vulnclaw/engines/input_business_engines.py:174:11` | check | existence_to_all | `any((p in param_lower for p in COUPON_PARAMS))` | SURVIVED | 0 | `—` |
| M0016 | `src/vulnclaw/engines/input_business_engines.py:174:15` | check | escape_literal_membership | `p in param_lower` | EQUIVALENT | None | `—` |
| M0017 | `src/vulnclaw/engines/input_business_engines.py:179:11` | check | existence_to_all | `any((p in param_lower for p in BATCH_PARAMS))` | SURVIVED | 0 | `—` |
| M0018 | `src/vulnclaw/engines/input_business_engines.py:179:15` | check | escape_literal_membership | `p in param_lower` | EQUIVALENT | None | `—` |
| M0019 | `src/vulnclaw/engines/input_business_engines.py:184:11` | check | existence_to_all | `any((p in param_lower for p in PAYMENT_QTY_PARAMS))` | SURVIVED | 0 | `—` |
| M0020 | `src/vulnclaw/engines/input_business_engines.py:184:15` | check | escape_literal_membership | `p in param_lower` | EQUIVALENT | None | `—` |
| M0021 | `src/vulnclaw/engines/input_business_engines.py:244:11` | scan | existence_to_all | `any((kw in target.lower() for kw in RACE_KEYWORDS))` | SURVIVED | 0 | `—` |
| M0022 | `src/vulnclaw/engines/input_business_engines.py:244:15` | scan | escape_literal_membership | `kw in target.lower()` | EQUIVALENT | None | `—` |
| M0023 | `src/vulnclaw/engines/input_business_engines.py:375:23` | _check_payment_amount | existence_to_all | `any((kw in text.lower() for kw in amount_keywords))` | SURVIVED | 0 | `—` |
| M0024 | `src/vulnclaw/engines/input_business_engines.py:375:27` | _check_payment_amount | escape_literal_membership | `kw in text.lower()` | EQUIVALENT | None | `—` |
| M0025 | `src/vulnclaw/engines/input_business_engines.py:393:33` | _check_role_bypass | escape_literal_membership | `original_value.lower() in ('admin', 'root', 'superadmin')` | SURVIVED | 0 | `—` |
| M0026 | `src/vulnclaw/engines/input_business_engines.py:411:71` | _check_role_bypass | escape_literal_membership | `ind in text.lower()` | EQUIVALENT | None | `—` |
| M0027 | `src/vulnclaw/engines/input_business_engines.py:412:23` | _check_role_bypass | boundary_strict | `admin_score >= 2` | SURVIVED | 0 | `—` |
| M0028 | `src/vulnclaw/engines/input_business_engines.py:421:53` | _check_role_bypass | escape_literal_membership | `'"admin": true' in text` | SURVIVED | 0 | `—` |
| M0029 | `src/vulnclaw/engines/input_business_engines.py:449:23` | _check_status_manipulation | existence_to_all | `any((kw in text.lower() for kw in ['success', 'updated', 'saved']))` | SURVIVED | 0 | `—` |
| M0030 | `src/vulnclaw/engines/input_business_engines.py:449:27` | _check_status_manipulation | escape_literal_membership | `kw in text.lower()` | EQUIVALENT | None | `—` |
| M0031 | `src/vulnclaw/engines/input_business_engines.py:450:46` | _check_status_manipulation | escape_literal_membership | `payload.lower() in text.lower()` | SURVIVED | 0 | `—` |
| M0032 | `src/vulnclaw/engines/input_business_engines.py:453:82` | _check_status_manipulation | escape_literal_membership | `payload.lower() in _ib_normal_text.lower()` | SURVIVED | 0 | `—` |
| M0033 | `src/vulnclaw/engines/input_business_engines.py:456:81` | _check_status_manipulation | boundary_strict | `len(resp) >= 3` | SURVIVED | 0 | `—` |
| M0034 | `src/vulnclaw/engines/input_business_engines.py:460:43` | _check_status_manipulation | escape_literal_membership | `_ib_origin.source in ('edge', 'generic_error')` | SURVIVED | 0 | `—` |
| M0035 | `src/vulnclaw/engines/input_business_engines.py:507:62` | _check_order_enumeration | boundary_strict | `len(original_value) >= 16` | SURVIVED | 0 | `—` |
| M0036 | `src/vulnclaw/engines/input_business_engines.py:512:11` | _check_order_enumeration | escape_literal_membership | `original_value in mutations` | SURVIVED | 0 | `—` |
| M0037 | `src/vulnclaw/engines/input_business_engines.py:522:23` | _check_order_enumeration | existence_to_all | `any((kw in text.lower() for kw in order_keywords))` | SURVIVED | 0 | `—` |
| M0038 | `src/vulnclaw/engines/input_business_engines.py:522:27` | _check_order_enumeration | escape_literal_membership | `kw in text.lower()` | EQUIVALENT | None | `—` |
| M0039 | `src/vulnclaw/engines/input_business_engines.py:550:23` | _check_coupon_abuse | existence_to_all | `any((kw in text.lower() for kw in ['applied', 'valid', 'success', 'discount']))` | SURVIVED | 0 | `—` |
| M0040 | `src/vulnclaw/engines/input_business_engines.py:550:27` | _check_coupon_abuse | escape_literal_membership | `kw in text.lower()` | EQUIVALENT | None | `—` |
| M0041 | `src/vulnclaw/engines/input_business_engines.py:579:23` | _check_batch_operation | existence_to_all | `any((kw in text.lower() for kw in ['deleted', 'updated', 'success', 'processed']))` | SURVIVED | 0 | `—` |
| M0042 | `src/vulnclaw/engines/input_business_engines.py:579:27` | _check_batch_operation | escape_literal_membership | `kw in text.lower()` | EQUIVALENT | None | `—` |
| M0043 | `src/vulnclaw/engines/input_business_engines.py:629:33` | _check_param_pollution | escape_literal_membership | `'pollution_test' in text` | EQUIVALENT | None | `—` |
| M0044 | `src/vulnclaw/engines/input_business_engines.py:653:23` | _scan_flow_bypass | existence_to_all | `any((kw in text.lower() for kw in success_keywords))` | SURVIVED | 0 | `—` |
| M0045 | `src/vulnclaw/engines/input_business_engines.py:653:27` | _scan_flow_bypass | escape_literal_membership | `kw in text.lower()` | EQUIVALENT | None | `—` |
| M0046 | `src/vulnclaw/engines/input_business_engines.py:698:23` | _scan_flow_bypass | existence_to_all | `any((kw in text.lower() for kw in exclude_keywords))` | SURVIVED | 0 | `—` |
| M0047 | `src/vulnclaw/engines/input_business_engines.py:698:27` | _scan_flow_bypass | escape_literal_membership | `kw in text.lower()` | EQUIVALENT | None | `—` |
| M0048 | `src/vulnclaw/engines/input_business_engines.py:702:23` | _scan_flow_bypass | existence_to_all | `any((kw in text.lower() for kw in sensitive))` | SURVIVED | 0 | `—` |
| M0049 | `src/vulnclaw/engines/input_business_engines.py:702:27` | _scan_flow_bypass | escape_literal_membership | `kw in text.lower()` | EQUIVALENT | None | `—` |
| M0050 | `src/vulnclaw/engines/input_business_engines.py:725:40` | _scan_race_conditions | escape_literal_membership | `'purchase' in target.lower()` | EQUIVALENT | None | `—` |
| M0051 | `src/vulnclaw/engines/input_business_engines.py:772:19` | _scan_race_conditions | escape_literal_membership | `_origin.source in (_EDGE, _GENERIC_ERROR)` | SURVIVED | 0 | `—` |
| M0052 | `src/vulnclaw/engines/input_business_engines.py:781:15` | _scan_race_conditions | boundary_strict | `success >= 2` | SURVIVED | 0 | `—` |
| M0053 | `src/vulnclaw/engines/input_business_engines.py:796:27` | _scan_race_conditions | existence_to_all | `any((k in _low for k in _stock_keywords))` | SURVIVED | 0 | `—` |
| M0054 | `src/vulnclaw/engines/input_business_engines.py:796:31` | _scan_race_conditions | escape_literal_membership | `k in _low` | EQUIVALENT | None | `—` |
| M0055 | `src/vulnclaw/engines/input_business_engines.py:836:41` | _scan_race_conditions | escape_literal_membership | `'redeem' in target.lower()` | EQUIVALENT | None | `—` |
| M0056 | `src/vulnclaw/engines/input_business_engines.py:840:83` | _scan_race_conditions | escape_literal_membership | `'success' in self._parse_response(r)[1].lower()` | EQUIVALENT | None | `—` |
| M0057 | `src/vulnclaw/engines/input_business_engines.py:841:15` | _scan_race_conditions | boundary_strict | `success >= 2` | SURVIVED | 0 | `—` |
| M0058 | `src/vulnclaw/engines/input_business_engines.py:861:31` | _scan_race_conditions | existence_to_all | `any((classify_origin(_st, _txt, None).source in (_EDGE, _GENERIC_ERROR) for _st, _txt in _parsed))` | SURVIVED | 0 | `—` |
| M0059 | `src/vulnclaw/engines/input_business_engines.py:862:20` | _scan_race_conditions | escape_literal_membership | `classify_origin(_st, _txt, None).source in (_EDGE, _GENERIC_ERROR)` | SURVIVED | 0 | `—` |
| M0060 | `src/vulnclaw/engines/input_business_engines.py:878:24` | _scan_race_conditions | existence_to_all | `any((k in _txt.lower() for k in _coupon_kw))` | SURVIVED | 0 | `—` |
| M0061 | `src/vulnclaw/engines/input_business_engines.py:878:28` | _scan_race_conditions | escape_literal_membership | `k in _txt.lower()` | EQUIVALENT | None | `—` |
| M0062 | `src/vulnclaw/engines/input_business_engines.py:884:30` | _scan_race_conditions | existence_to_all | `any((isinstance(_txt, str) and any((k in _txt.lower() for k in _reject_kw)) for _, _txt in _parsed))` | SURVIVED | 0 | `—` |
| M0063 | `src/vulnclaw/engines/input_business_engines.py:886:24` | _scan_race_conditions | existence_to_all | `any((k in _txt.lower() for k in _reject_kw))` | SURVIVED | 0 | `—` |
| M0064 | `src/vulnclaw/engines/input_business_engines.py:886:28` | _scan_race_conditions | escape_literal_membership | `k in _txt.lower()` | EQUIVALENT | None | `—` |
| M0065 | `src/vulnclaw/engines/input_business_engines.py:920:15` | _scan_cloud_vulns | escape_literal_membership | `param in ssrf_params` | SURVIVED | 0 | `—` |
| M0066 | `src/vulnclaw/engines/input_business_engines.py:923:69` | _scan_cloud_vulns | escape_literal_membership | `'?' in target` | EQUIVALENT | None | `—` |
| M0067 | `src/vulnclaw/engines/input_business_engines.py:928:55` | _scan_cloud_vulns | escape_literal_membership | `'instance-id' in text` | EQUIVALENT | None | `—` |
| M0068 | `src/vulnclaw/engines/input_business_engines.py:928:80` | _scan_cloud_vulns | escape_literal_membership | `'security-credentials' in text` | EQUIVALENT | None | `—` |
| M0069 | `src/vulnclaw/engines/input_business_engines.py:954:58` | _scan_cloud_vulns | escape_literal_membership | `'Key' in list_text` | EQUIVALENT | None | `—` |
| M0070 | `src/vulnclaw/engines/input_business_engines.py:976:15` | _scan_state_machine | escape_literal_membership | `param in STATUS_PARAMS` | SURVIVED | 0 | `—` |
| M0071 | `src/vulnclaw/engines/input_business_engines.py:985:71` | _scan_state_machine | escape_literal_membership | `'success' in text.lower()` | EQUIVALENT | None | `—` |
| M0072 | `src/vulnclaw/engines/input_business_engines.py:1043:11` | _is_business_param | escape_literal_membership | `param_lower in all_business` | SURVIVED | 0 | `—` |
| M0073 | `src/vulnclaw/engines/input_business_engines.py:1045:11` | _is_business_param | existence_to_all | `any((kw in url.lower() for kw in BUSINESS_KEYWORDS))` | SURVIVED | 0 | `—` |
| M0074 | `src/vulnclaw/engines/input_business_engines.py:1045:15` | _is_business_param | escape_literal_membership | `kw in url.lower()` | EQUIVALENT | None | `—` |
| M0075 | `src/vulnclaw/engines/input_business_engines.py:1090:34` | _get_ai_enabled | escape_literal_membership | `'enable_ai' in kwargs` | EQUIVALENT | None | `—` |
| M0076 | `src/vulnclaw/engines/input_business_engines.py:1105:15` | _add | escape_literal_membership | `key in seen` | SURVIVED | 0 | `—` |
| M0077 | `src/vulnclaw/engines/input_business_engines.py:1164:15` | _classify_business_stage | existence_to_all | `any((kw in lower for kw in keywords))` | SURVIVED | 0 | `—` |
| M0078 | `src/vulnclaw/engines/input_business_engines.py:1164:19` | _classify_business_stage | escape_literal_membership | `kw in lower` | EQUIVALENT | None | `—` |
| M0079 | `src/vulnclaw/engines/input_business_engines.py:1175:15` | _extract_state_fields | existence_to_all | `any((kw in name_lower for kw in STATUS_PARAMS + ['step', 'stage', 'phase']))` | SURVIVED | 0 | `—` |
| M0080 | `src/vulnclaw/engines/input_business_engines.py:1175:19` | _extract_state_fields | escape_literal_membership | `kw in name_lower` | EQUIVALENT | None | `—` |
| M0081 | `src/vulnclaw/engines/input_business_engines.py:1181:51` | _extract_state_fields | escape_literal_membership | `seg.lower() in ('paid', 'completed', 'success', 'pending', 'verified')` | SURVIVED | 0 | `—` |
| M0001 | `src/vulnclaw/engines/web_xss_engines.py:150:47` | check | boundary_strict | `len(resp) >= 2` | SURVIVED | 0 | `—` |
| M0002 | `src/vulnclaw/engines/web_xss_engines.py:239:20` | _prioritize_payloads_for_context | existence_to_all | `any((h in p for h in hints))` | SURVIVED | 0 | `—` |
| M0003 | `src/vulnclaw/engines/web_xss_engines.py:239:24` | _prioritize_payloads_for_context | escape_literal_membership | `h in p` | SURVIVED | 0 | `—` |
| M0004 | `src/vulnclaw/engines/web_xss_engines.py:412:15` | _verify_xss_browser | escape_literal_membership | `core in detail` | SURVIVED | 0 | `—` |
| M0005 | `src/vulnclaw/engines/web_xss_engines.py:434:39` | _is_param_reflected | escape_literal_membership | `test_payload.replace('_', '%5F') in text` | SURVIVED | 0 | `—` |
| M0006 | `src/vulnclaw/engines/web_xss_engines.py:434:83` | _is_param_reflected | escape_literal_membership | `test_payload.replace('_', '&#95;') in text` | SURVIVED | 0 | `—` |
| M0007 | `src/vulnclaw/engines/web_xss_engines.py:438:47` | _is_param_reflected | boundary_strict | `len(resp) >= 3` | SURVIVED | 0 | `—` |
| M0008 | `src/vulnclaw/engines/web_xss_engines.py:442:27` | _is_param_reflected | escape_literal_membership | `_wx_origin.source in ('edge', 'generic_error')` | SURVIVED | 0 | `—` |
| M0009 | `src/vulnclaw/engines/web_xss_engines.py:479:27` | _locate_reflection_context | boundary_strict | `lt >= 0` | KILLED | 1 | `tests/test_xss_context.py:26` |
| M0010 | `src/vulnclaw/engines/web_xss_engines.py:481:19` | _locate_reflection_context | escape_literal_membership | `'=' in between` | EQUIVALENT | None | `—` |
| M0011 | `src/vulnclaw/engines/web_xss_engines.py:511:25` | _is_xss_reflected | escape_literal_membership | `head in text` | SURVIVED | 0 | `—` |
| M0012 | `src/vulnclaw/engines/web_xss_engines.py:518:19` | _is_xss_reflected | existence_to_all | `any((v and v in text for v in core_variants))` | KILLED | 1 | `tests/test_xss_context.py:56` |
| M0013 | `src/vulnclaw/engines/web_xss_engines.py:518:29` | _is_xss_reflected | escape_literal_membership | `v in text` | SURVIVED | 0 | `—` |
| M0014 | `src/vulnclaw/engines/web_xss_engines.py:521:51` | _is_xss_reflected | escape_literal_membership | `word + '=' in text_lower` | SURVIVED | 0 | `—` |
| M0015 | `src/vulnclaw/engines/web_xss_engines.py:532:43` | _is_xss_reflected | escape_literal_membership | `';' in payload` | EQUIVALENT | None | `—` |
| M0016 | `src/vulnclaw/engines/web_xss_engines.py:532:61` | _is_xss_reflected | escape_literal_membership | `'//' in payload` | EQUIVALENT | None | `—` |
| M0017 | `src/vulnclaw/engines/web_xss_engines.py:541:15` | _extract_reflected_evidence | escape_literal_membership | `part in text` | EQUIVALENT | None | `—` |
| M0018 | `src/vulnclaw/engines/web_xss_engines.py:549:15` | _extract_reflected_evidence | escape_literal_membership | `encoded in text` | SURVIVED | 0 | `—` |
| M0019 | `src/vulnclaw/engines/web_xss_engines.py:571:15` | _has_js_execution | existence_to_all | `any((re.search(pattern, text, re.I) for pattern in js_patterns))` | SURVIVED | 0 | `—` |
| M0020 | `src/vulnclaw/engines/web_xss_engines.py:576:15` | _extract_js_evidence | escape_literal_membership | `p in text.lower()` | EQUIVALENT | None | `—` |
| M0021 | `src/vulnclaw/engines/web_xss_engines.py:608:27` | _maybe_dom_xss | escape_literal_membership | `_key in _seen` | SURVIVED | 0 | `—` |
| M0022 | `src/vulnclaw/engines/web_xss_engines.py:739:15` | detect_dom_xss | escape_literal_membership | `func in js_code` | EQUIVALENT | None | `—` |
| M0001 | `src/vulnclaw/engines/auxiliary_engines.py:99:11` | is_honeypot | boundary_strict | `len(text) >= _afn('anti_scan_honeypot_big_page', 512000)` | SURVIVED | 0 | `—` |
| M0002 | `src/vulnclaw/engines/auxiliary_engines.py:101:19` | is_honeypot | escape_literal_membership | `h in headers` | EQUIVALENT | None | `—` |
| M0003 | `src/vulnclaw/engines/auxiliary_engines.py:129:15` | is_honeypot | escape_literal_membership | `h in headers` | EQUIVALENT | None | `—` |
| M0004 | `src/vulnclaw/engines/auxiliary_engines.py:136:15` | is_honeypot | escape_literal_membership | `kw in text_lower` | EQUIVALENT | None | `—` |
| M0005 | `src/vulnclaw/engines/auxiliary_engines.py:158:33` | is_fake_404 | boundary_strict | `n >= int(_peak * 0.8)` | SURVIVED | 0 | `—` |
| M0006 | `src/vulnclaw/engines/auxiliary_engines.py:164:11` | is_fake_404 | boundary_strict | `n >= _resolve_anti('anti_scan_honeypot_big_page', 512000, 'min_text')` | SURVIVED | 0 | `—` |
| M0007 | `src/vulnclaw/engines/auxiliary_engines.py:169:11` | is_fake_404 | existence_to_all | `any((ind in text.lower() for ind in content_indicators))` | SURVIVED | 0 | `—` |
| M0008 | `src/vulnclaw/engines/auxiliary_engines.py:169:15` | is_fake_404 | escape_literal_membership | `ind in text.lower()` | EQUIVALENT | None | `—` |
| M0009 | `src/vulnclaw/engines/auxiliary_engines.py:181:15` | is_rate_limited | escape_literal_membership | `h in headers` | EQUIVALENT | None | `—` |
| M0010 | `src/vulnclaw/engines/auxiliary_engines.py:195:33` | is_rate_limited | boundary_strict | `len(text or '') >= int(_peak * 0.8)` | SURVIVED | 0 | `—` |
| M0011 | `src/vulnclaw/engines/auxiliary_engines.py:203:11` | is_rate_limited | boundary_strict | `len(text or '') >= _resolve_anti('anti_scan_honeypot_big_page', 512000, 'min_text')` | SURVIVED | 0 | `—` |
| M0012 | `src/vulnclaw/engines/auxiliary_engines.py:212:15` | is_rate_limited | escape_literal_membership | `ind in text_lower` | EQUIVALENT | None | `—` |
| M0013 | `src/vulnclaw/engines/auxiliary_engines.py:220:11` | is_ip_blocked | escape_literal_membership | `status in [403, 401]` | SURVIVED | 0 | `—` |
| M0014 | `src/vulnclaw/engines/auxiliary_engines.py:222:15` | is_ip_blocked | existence_to_all | `any((ind in text.lower() for ind in block_indicators))` | SURVIVED | 0 | `—` |
| M0015 | `src/vulnclaw/engines/auxiliary_engines.py:222:19` | is_ip_blocked | escape_literal_membership | `ind in text.lower()` | EQUIVALENT | None | `—` |
| M0016 | `src/vulnclaw/engines/auxiliary_engines.py:417:41` | _analyze_ws_endpoint | escape_literal_membership | `'websocket' in upgrade` | EQUIVALENT | None | `—` |
| M0017 | `src/vulnclaw/engines/auxiliary_engines.py:473:62` | _analyze_ws_endpoint | escape_literal_membership | `payload in str(msg.data or '')` | SURVIVED | 0 | `—` |
| M0018 | `src/vulnclaw/engines/auxiliary_engines.py:529:15` | scan | escape_literal_membership | `marker in text` | SURVIVED | 0 | `—` |
| M0019 | `src/vulnclaw/engines/auxiliary_engines.py:532:100` | scan | boundary_strict | `len(resp) >= 3` | SURVIVED | 0 | `—` |
| M0020 | `src/vulnclaw/engines/auxiliary_engines.py:553:23` | scan | escape_literal_membership | `marker in f_text` | SURVIVED | 0 | `—` |
| M0021 | `src/vulnclaw/engines/auxiliary_engines.py:555:116` | scan | boundary_strict | `len(follow) >= 3` | SURVIVED | 0 | `—` |
| M0022 | `src/vulnclaw/engines/auxiliary_engines.py:570:43` | scan | escape_literal_membership | `'timeout' in f_text.lower()` | EQUIVALENT | None | `—` |

## 判据归因口径（条款③，2026-11-03 起生效）

「rc == 1」不是 KILLED 的证据：采集失败、import 炸、别的测试崩，退出码同样是 1。
本轮把归因补成机制，四态语义：

| 状态 | 条件 | 是否计入 kill |
| --- | --- | --- |
| KILLED | 失败点落在 `tests/`（`--tb=line` 解析出的 path 以 `tests/` 开头） | 是 |
| KILLED_UNRELATED | 有失败点但全落 `src/`（只是把被测代码炸了，测试没观察语义） | 否 |
| KILLED_UNATTRIBUTED | rc=1 但解析不出任何失败点（输出被截断/格式异常） | 否 |
| BASELINE_RED | 未变异源码上跑同一批 kill 测试就已失败 ⇒ 该基线不能作证据 | 整批不计 |

另有 `attribution` 字段区分 `differential`（基线绿 + 变异红 = 真差分）与 `baseline_assumed`（`--no-baseline` 主动跳过基线校验）。

## 分批执行（每目标配一个最相关的 kill 测试）

| 目标文件 | kill 测试 | 耗时 | 基线 | 统计 | 候选数 |
| --- | --- | ---: | --- | --- | ---: |
| `http_engines.py` | `tests/test_engines_core.py` | 623.5s | OK:green | EQUIVALENT 16 / SURVIVED 30 | 46 |
| `input_business_engines.py` | `tests/test_ssrf_metadata_endpoints.py` | 138.7s | OK:green | EQUIVALENT 39 / SURVIVED 42 | 81 |
| `web_xss_engines.py` | `tests/test_xss_context.py` | 51.2s | OK:green | EQUIVALENT 6 / KILLED 2 / SURVIVED 14 | 22 |
| `auxiliary_engines.py` | `tests/test_engines_offline_oracle.py` | 59.6s | OK:green | EQUIVALENT 9 / SURVIVED 13 | 22 |

> ⚠️ 分批口径的关键限制：**每个目标只配了一个测试文件**。
> 因此 SURVIVED 的含义是「**这个测试文件**杀不死该变异」，
> 不等于「整个测试套件都不覆盖」。

## 新旧口径对照（为什么这份数据与旧报告数字不同）

| 项 | 旧报告（rc-only） | 本轮（条款③） |
| --- | ---: | ---: |
| 候选总数 | 171 | 171 |
| KILLED | 2 | 2 |
| KILLED_UNRELATED | 未设该态 | 0 |
| KILLED_UNATTRIBUTED | 未设该态 | 0 |
| BASELINE_RED | 未设该态 | 0 |
| EQUIVALENT | 70 | 70 |
| SURVIVED | 99 | 99 |

> ✅ **两代口径在这份语料上结论一致**：旧口径的 2 个 KILLED 在新口径下仍然是 KILLED，
> 且没有出现 KILLED_UNRELATED / KILLED_UNATTRIBUTED ——
> 说明此前那 2 个「人工回溯确认」的判断没错，但**当时只是运气好**：
> 机制上并不设防，任何无关原因红都会被记成 KILLED。

## KILLED 的落地证据（失败点必落在 tests/）

| ID | 位置 | 算子 | 失败点 |
| --- | --- | --- | --- |
| M0009 | `web_xss_engines.py:479` | boundary_strict | `tests/test_xss_context.py:26` |
| M0012 | `web_xss_engines.py:518` | existence_to_all | `tests/test_xss_context.py:56` |

## 等价变异判定口径（2026-11-03 修正）

`html.escape` 只改动 `& < > " '` 五个字符。当 `left in right` 的 `left` 是
**纯字面量**（`ast.Constant` 字符串，或 `for x in ('no-store', ...)` / 类属性
字面量元组绑定出的 Name）且**不含这五个字符**时，`html.escape(left) == left`，
该变异在语义上什么都没改 —— 跑它只会得到假的 SURVIVED，必须单列为 EQUIVALENT。

本轮按此口径共判出 **70** 个等价变异，其中 35 个是首版口径漏判（循环变量 / 推导式目标绑定）导致的假存活。


## 宽集合抽样复核（SURVIVED 是否只是「口径窄」）

对高危 SURVIVED 按 `(规则族, 算子)` 分层抽样，用 8 个测试文件重跑：
`tests/test_engines_core.py`、`tests/test_engine_adversarial.py`、
`tests/test_execution_witness.py`、`tests/test_xss_context.py`、
`tests/test_ssrf_metadata_endpoints.py`、`tests/test_engines_offline_oracle.py`、
`tests/test_business_logic_engine.py`、`tests/test_dom_xss_static_signal.py`。

- 样本数 **12**；宽集合下被杀死 **0**；仍存活 **12**。
- 结论：抽样范围内没有「换个测试文件就能杀死」的项 ⇒ SURVIVED 不是分批口径造成的假象。
- 但抽样未翻转**不等于**测试足够：它只说明这些具体判据的语义改动没有被现有断言观察到。是否算缺口需逐条读判据语义后判定。


## 存活项可解释性分档（escape_literal_membership 专项）

对仍存活的 `escape_literal_membership` 变异按「左操作数取值域能否静态证明」分档。

> **`PROVEN_EQUIV` 只是这次分析里的临时分桶名，不是项目级验收信号。**
> 它由 `_runtime_cache/tmp/pm_escape_audit.py` 计算，`scripts/` 与 `tests/` 全仓
> **零命中** —— 也就是说没有任何守卫在检查它。写在这里的「必须为 0」是**当时这次
> 审计的自检项**：它若不为 0，说明 `_literal_bindings` 又漏了一批绑定，那批 SURVIVED
> 是假的。要把它变成真验收信号，得把它搬进 `tests/test_predicate_mutation.py` 并配
> 一个能被打红的负向对照；在那之前不要引用它当门禁。

| 档位 | 数量 | 含义 |
| --- | ---: | --- |
| PROVEN_EQUIV | 0 | 结构上可证等价（本次分析中为 0 = 等价判定已收敛） |
| UNPROVABLE | 27 | 取值域静态不可见（`origin.source`、`status` 等） |
| LIKELY_GAP | 20 | 左操作数可能携带 `& < > " '` ⇒ 需人工读调用点 |

### LIKELY_GAP 再分一档：左操作数是不是函数形参

「名字像 payload / host / param」只是启发式。真正的判据是**取值域由谁决定**：
若左操作数（或它的根）是外层函数的形参，取值域由调用方决定，
静态工具无论怎么写都证明不了 —— 这类项应叫「静态不可证」而不是「疑似缺口」。

| 档位 | 数量 | 含义 |
| --- | ---: | --- |
| PARAM_DERIVED | 3 | 根名字就是形参 ⇒ 取值域在调用方，静态不可证 |
| LOCAL_OR_EXTERNAL | 15 | 由形参派生出的局部量，或来源需读上下文 |
| UNRESOLVED | 2 | 左操作数是**字面量**，含敏感字符 ⇒ 非等价，属真缺口候选 |

LIKELY_GAP 明细（需人工读上下文确认）：

| ID | 位置 | severity | 左操作数 |
| --- | --- | --- | --- |
| M0008 | `http_engines.py:178` | Medium | `"default-src 'self' *"` |
| M0015 | `http_engines.py:315` | High | `malicious_host` |
| M0021 | `http_engines.py:414` | High | `host` |
| M0022 | `http_engines.py:417` | High | `encoded_host` |
| M0023 | `http_engines.py:464` | High | `test_host` |
| M0027 | `http_engines.py:583` | Medium | `payload_domain` |
| M0028 | `http_engines.py:585` | Medium | `payload_domain.replace('.', '%2e')` |
| M0029 | `http_engines.py:587` | Medium | `payload_lower` |
| M0040 | `http_engines.py:938` | High | `header_value` |
| M0025 | `input_business_engines.py:393` | Critical | `original_value.lower()` |
| M0028 | `input_business_engines.py:421` | Critical | `'"admin": true'` |
| M0031 | `input_business_engines.py:450` | Critical | `payload.lower()` |
| M0032 | `input_business_engines.py:453` | Critical | `payload.lower()` |
| M0036 | `input_business_engines.py:512` | Critical | `original_value` |
| M0065 | `input_business_engines.py:920` | Critical | `param` |
| M0070 | `input_business_engines.py:976` | Critical | `param` |
| M0072 | `input_business_engines.py:1043` | Critical | `param_lower` |
| M0005 | `web_xss_engines.py:434` | High | `test_payload.replace('_', '%5F')` |
| M0006 | `web_xss_engines.py:434` | High | `test_payload.replace('_', '&#95;')` |
| M0017 | `auxiliary_engines.py:473` | Medium | `payload` |

> ⚠️ **这份 LIKELY_GAP 是启发式清单，不是已确认的缺口数。**
> 分档依据只是「左操作数的名字像不像可能携带 `& < > " '`」（`payload` / `host` / `param` / `marker` 之类）。逐条读过上下文后可以看到，
> 这些左操作数几乎全是**函数形参**或由形参直接派生出的局部量（`malicious_host`、`host`、`header_value`、`param`、`payload` ...），
> 取值域由**调用方**决定，静态工具无论怎么写都证明不了。
> 因此这里的正确读法是「工具无法自证，需人读调用点」——**不能**当成「20 个测试缺口」。

### KILLED 的判据强度（条款③：新口径已重跑，结论一致）

**机制现状（2026-11-03 已补）**：`_run_one` 不再只看退出码，而是把 `--tb=line` 抽出的
失败点分成两类 ——

- 失败点落在 `tests/`（`parse_failure_sites()` 的 `in_tests=True`）⇒ 记 `KILLED`；
- 失败点落在 `src/` ⇒ 记 `KILLED_UNRELATED`（只是把被测代码炸了，不是判据被守住）；
- 解析不出失败点 ⇒ 记 `KILLED_UNATTRIBUTED`（保守处理：宁可少算，不把噪声当证据）；
- 每次 `--run` 先在**未变异**源码上跑一遍 kill 测试（`_baseline_ok()`）；基线红则整批
  记 `BASELINE_RED` —— 一条本来就红的测试命令证明不了任何判据被守住。
  `--no-baseline` 可显式跳过（只在已确认基线绿时用于省时间）。

负向对照（`_runtime_cache/tmp/negctl_t4_clause3.py`，拆真源码 + sha256 恢复）三条全红：
`kill_attribution_tests_only`（把归因判据恒真）→ 守卫红；`baseline_gate_removed`
（拆掉基线闸门）→ 守卫红；`failure_site_parse_disabled`（拆掉解析）→ 守卫红。
`RESTORE_SHA_MATCH=True`。

**新口径重跑（2026-11-03 05:49–05:53）**：`_runtime_cache/tmp/pm_recaliber.py` 四批串行、
每批 `--timeout 90`，开工前核对四目标 sha16（`ace37eb3` / `d255eec0` / `37a38242` /
`e57fc751`，不符即 ABORT），收尾 `POST_INTEGRITY` 四目标全 `ok`、`POST_DRIFT=0`、
每批 `BASELINE=OK green`。结果：

| 项 | 数值 |
| --- | ---: |
| 候选总数 | 171 |
| 真实执行（等价变异不执行） | 101 |
| `KILLED` | 2 |
| `KILLED_UNRELATED` | **0** |
| `KILLED_UNATTRIBUTED` | **0** |
| `BASELINE_RED` | **0** |

2 个 KILLED 的失败点（由 `parse_failure_sites()` 自动抽出，不是人工回溯）：

| 变异 | 失败点（自动归因） |
|---|---|
| `src/vulnclaw/engines/web_xss_engines.py:479` `boundary_strict`（`lt >= 0` → `lt > 0`） | `tests/test_xss_context.py:26 AssertionError: assert 'body' == 'attr'` |
| `src/vulnclaw/engines/web_xss_engines.py:518` `existence_to_all`（`any(...)` → `all(...)`） | `tests/test_xss_context.py:56 AssertionError: assert False is True` |

⇒ 与旧口径逐条一致：此前那 2 条「人工回溯确认」的判断没错，但**当时机制不设防** ——
任何无关原因红（采集失败 / import 炸 / 别的测试崩）都会被记成 KILLED。
新口径下 0 个 `KILLED_UNRELATED` / 0 个 `KILLED_UNATTRIBUTED` 才使这 2 个数可信。

> ⚠️ 现报告顶部「总览 / 分组 / 变异明细」三节仍由 `render_report()` 从四批 json 现生成
> （= 新口径数据），上面「新旧口径对照」表也已按新数据填；只有本节保留旧口径的历史语境。
## 审计边界

- 未运行：`--list` 只证明候选可提取，不证明变异被测试杀死。
- KILLED 归因：失败点必须落在 `tests/`；落在 `src/` 的 `KILLED_UNRELATED` 只说明被测代码被炸了，不能算判据被守住；解析不出失败点的 `KILLED_UNATTRIBUTED` 同样不计入 KILLED 分母。
- 基线：`--run` 默认先在未变异源码上跑一遍 kill 测试；基线红时整批结果是 `BASELINE_RED`，不是「变异杀死了测试」。
- 等价变异：例如同义比较改写、不可达边界，不能为提高总分而强行判 KILLED。
- 测试选择必须覆盖目标引擎；运行报告记录命令，不接受全量绿灯替代目标 kill。
- 所有源文件在每个变异后恢复原字节；报告不修改 fixture 或测试预期。
