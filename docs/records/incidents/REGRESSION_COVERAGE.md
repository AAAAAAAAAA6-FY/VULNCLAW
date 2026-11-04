# 事故 → 防回归资产覆盖账本（REGRESSION_COVERAGE）

> 生成方式：机械扫描（档案路径直接引用 / 日期+slug 特征词窗口 / 超低频标识符关联）+ 逐篇人工核对关键篇目（关键 20 篇全部复核）。
> 判定口径：
> - **COVERED**：档案描述的问题有对应测试/fixture/守卫（资产路径真实存在，判定依据见行尾）。
> - **PARTIAL**：部分场景有防回归资产，或仅有超低频标识符关联（关联≠专测，如实降级）。
> - **BLOCKED: 原因**：档案自述无法在本地验证（如 OOB）。当前 0 篇——全仓扫描确认无档案自述不可验证。
> - **UNPROCESSED**：尚未建防回归资产（不代表修复未合入——多篇修复已合入但无沉淀专测）。
>
> **维护纪律**：新事故档案合入时，必须在本表追加一行并如实登记状态；
> 守卫 `tests/test_incident_regression_coverage.py` 检查：账本行数 ≥ 档案数、
> 状态列合法、COVERED 行的资产路径抽查真实存在、负向对照（删行假账本必须红）。
>
> 统计：22 COVERED / 43 PARTIAL / 63 UNPROCESSED / 0 BLOCKED，共 128 篇

| 事故档案 | 防回归资产（路径列表，无则 —） | 状态 | 判定依据 |
| --- | --- | --- | --- |
| [2026-09-08-spa-baseline-session-mismatch](2026-09-08-spa-baseline-session-mismatch.md) | — | UNPROCESSED | none |
| [2026-09-08-spa-shell-keyword-false-positives](2026-09-08-spa-shell-keyword-false-positives.md) | tests/test_anti_scan_detector.py、tests/test_target_anti_scan_baseline.py | PARTIAL | strong |
| [2026-09-11-declared-not-wired](2026-09-11-declared-not-wired.md) | tests/test_capability_chains_unwired_whitelist.py、tests/test_tool_wiring_regressions.py | PARTIAL | strong |
| [2026-09-12-proxy-none-sentinel](2026-09-12-proxy-none-sentinel.md) | — | UNPROCESSED | none |
| [2026-09-12-vulnspec-external-fp](2026-09-12-vulnspec-external-fp.md) | — | UNPROCESSED | none |
| [2026-09-15-stream-reader-short-read](2026-09-15-stream-reader-short-read.md) | — | UNPROCESSED | none |
| [2026-09-16-header-name-case-sensitive](2026-09-16-header-name-case-sensitive.md) | — | UNPROCESSED | none |
| [2026-09-16-hpp-missing-severity](2026-09-16-hpp-missing-severity.md) | — | UNPROCESSED | none |
| [2026-09-16-param-finding-missing-engine](2026-09-16-param-finding-missing-engine.md) | — | UNPROCESSED | none |
| [2026-09-16-settings-ghost-fields](2026-09-16-settings-ghost-fields.md) | tests/test_core_imports.py、tests/test_target_capacity_probe.py、tests/test_tool_wiring_regressions.py | PARTIAL | strong |
| [2026-09-16-ssi-weekday-regex-gap](2026-09-16-ssi-weekday-regex-gap.md) | — | UNPROCESSED | none |
| [2026-09-16-tls-engine-methods-misplaced](2026-09-16-tls-engine-methods-misplaced.md) | — | UNPROCESSED | none |
| [2026-09-17-agent-roles-missing](2026-09-17-agent-roles-missing.md) | tests/test_p3_gaps.py、tests/test_stage_tools.py | PARTIAL | strong |
| [2026-09-17-ai-skip-engines-not-applied](2026-09-17-ai-skip-engines-not-applied.md) | tests/test_ai_plan_and_dom.py | PARTIAL | strong |
| [2026-09-17-biz-oracle-circular-import](2026-09-17-biz-oracle-circular-import.md) | tests/test_biz_oracle.py、tests/test_engines_offline_oracle.py、tests/test_identity_pairs.py | PARTIAL | strong |
| [2026-09-17-burp-intruder-version-misdiagnosis](2026-09-17-burp-intruder-version-misdiagnosis.md) | — | UNPROCESSED | none |
| [2026-09-17-danger-param-gate-gap](2026-09-17-danger-param-gate-gap.md) | — | UNPROCESSED | none |
| [2026-09-17-postmessage-zero-coverage](2026-09-17-postmessage-zero-coverage.md) | — | UNPROCESSED | none |
| [2026-09-17-review-exporter-never-ran](2026-09-17-review-exporter-never-ran.md) | tests/test_core_imports.py、tests/test_handoff_replay.py、tests/test_review_manifest_wiring.py | PARTIAL | strong |
| [2026-09-17-sqlmap-context-never-passed](2026-09-17-sqlmap-context-never-passed.md) | — | UNPROCESSED | none |
| [2026-09-17-tomnomnom-branch-deleted](2026-09-17-tomnomnom-branch-deleted.md) | — | UNPROCESSED | none |
| [2026-09-17-tool-flag-semantics-mismatch](2026-09-17-tool-flag-semantics-mismatch.md) | tests/test_fscan_integration.py | COVERED | 守卫测试 docstring 直接引用档案路径 |
| [2026-09-18-archive-tools-silent-empty](2026-09-18-archive-tools-silent-empty.md) | tests/test_recon_gau_timeout.py | COVERED | 守卫测试 docstring 直接引用档案路径 |
| [2026-09-18-capability-chain-dead-code](2026-09-18-capability-chain-dead-code.md) | — | UNPROCESSED | none |
| [2026-09-18-danger-mode-docker-isolation](2026-09-18-danger-mode-docker-isolation.md) | tests/test_core_imports.py、tests/test_tool_wiring_regressions.py | PARTIAL | strong |
| [2026-09-18-duplicate-key-and-all-lint-fixes](2026-09-18-duplicate-key-and-all-lint-fixes.md) | tests/test_integration_smoke.py、tests/test_oob_interactsh_offline.py、tests/test_tool_wiring_regressions.py | PARTIAL | strong |
| [2026-09-18-oracle-exception-swallowed](2026-09-18-oracle-exception-swallowed.md) | tests/test_sequence_engines.py | PARTIAL | strong |
| [2026-09-18-project-root-wrong-level](2026-09-18-project-root-wrong-level.md) | — | UNPROCESSED | none |
| [2026-09-18-ruff-fix-removed-patch-target](2026-09-18-ruff-fix-removed-patch-target.md) | — | UNPROCESSED | none |
| [2026-09-18-trivy-version-no-binary](2026-09-18-trivy-version-no-binary.md) | — | UNPROCESSED | none |
| [2026-09-18-verify-call-failure-counted-as-no](2026-09-18-verify-call-failure-counted-as-no.md) | tests/test_batch2_health_feedback_guards.py | COVERED | 守卫 docstring 引用档案全名（弃权/反对票区分护栏） |
| [2026-09-18-vulnspec-posix-class](2026-09-18-vulnspec-posix-class.md) | tests/test_vulnspec.py | COVERED | test_posix_classes_are_translated_for_python_re（docstring 注明 2026-09-18 回归） |
| [2026-09-19-bundle-semaphore-global-limit](2026-09-19-bundle-semaphore-global-limit.md) | tests/test_core_imports.py | PARTIAL | date+slug |
| [2026-09-19-exception-attribution-provider](2026-09-19-exception-attribution-provider.md) | — | UNPROCESSED | none |
| [2026-09-19-external-crawler-same-egress](2026-09-19-external-crawler-same-egress.md) | — | UNPROCESSED | none |
| [2026-09-19-ffuf-unthrottled](2026-09-19-ffuf-unthrottled.md) | tests/test_ffuf_rate_flag.py | COVERED | direct-ref |
| [2026-09-19-global-scan-batch-swallowed](2026-09-19-global-scan-batch-swallowed.md) | tests/test_defect_a_mark_done_timing.py | COVERED | direct-ref |
| [2026-09-19-llm-provider-content-filter](2026-09-19-llm-provider-content-filter.md) | — | UNPROCESSED | none |
| [2026-09-19-n2-5xx-retry-sqli-miss](2026-09-19-n2-5xx-retry-sqli-miss.md) | tests/test_injection_budget.py | PARTIAL | strong |
| [2026-09-19-nuclei-missing-template-dir](2026-09-19-nuclei-missing-template-dir.md) | — | UNPROCESSED | none |
| [2026-09-19-nuclei-timeout-drop-partial](2026-09-19-nuclei-timeout-drop-partial.md) | — | UNPROCESSED | none |
| [2026-09-19-orphan-tool-processes](2026-09-19-orphan-tool-processes.md) | tests/test_recon_tools_fixes.py、tests/test_tool_wiring_regressions.py | PARTIAL | strong |
| [2026-09-19-scope-allowlist-normalization](2026-09-19-scope-allowlist-normalization.md) | — | UNPROCESSED | none |
| [2026-09-19-unclosed-client-session](2026-09-19-unclosed-client-session.md) | tests/test_core_imports.py | PARTIAL | strong |
| [2026-09-20-arjun-timeout-breaker](2026-09-20-arjun-timeout-breaker.md) | — | UNPROCESSED | none |
| [2026-09-20-bare-session-bypass-burp](2026-09-20-bare-session-bypass-burp.md) | tests/test_core_imports.py | PARTIAL | strong |
| [2026-09-20-burp-history-single-consumer-offset](2026-09-20-burp-history-single-consumer-offset.md) | — | UNPROCESSED | none |
| [2026-09-20-burp-issue-ingestion-gap](2026-09-20-burp-issue-ingestion-gap.md) | — | UNPROCESSED | none |
| [2026-09-20-burp-scope-redline](2026-09-20-burp-scope-redline.md) | — | UNPROCESSED | none |
| [2026-09-20-coverage-ledger-global-scan-gap](2026-09-20-coverage-ledger-global-scan-gap.md) | — | UNPROCESSED | none |
| [2026-09-20-crlf-double-encoding](2026-09-20-crlf-double-encoding.md) | tests/test_core_imports.py | COVERED | test_crlf_payload_not_double_encoded（CRLF 载荷先 unquote 再注入） |
| [2026-09-20-deep-recon-budget-truncation](2026-09-20-deep-recon-budget-truncation.md) | — | UNPROCESSED | none |
| [2026-09-20-external-tool-scope-convergence](2026-09-20-external-tool-scope-convergence.md) | — | UNPROCESSED | none |
| [2026-09-20-finding-url-payload-contamination](2026-09-20-finding-url-payload-contamination.md) | tests/test_oob_interactsh_offline.py | PARTIAL | date+slug |
| [2026-09-20-heartbeat-and-buffered-log-hang](2026-09-20-heartbeat-and-buffered-log-hang.md) | tests/test_core_imports.py | PARTIAL | strong |
| [2026-09-20-ldap-short-indicator-false-positive](2026-09-20-ldap-short-indicator-false-positive.md) | — | UNPROCESSED | none |
| [2026-09-20-msf-unavailable-disguised](2026-09-20-msf-unavailable-disguised.md) | tests/test_env_selfcheck.py | PARTIAL | strong |
| [2026-09-20-nuclei-template-not-recursive](2026-09-20-nuclei-template-not-recursive.md) | — | UNPROCESSED | none |
| [2026-09-20-oob-pending-not-verified](2026-09-20-oob-pending-not-verified.md) | tests/test_verification_gateway.py | PARTIAL | oob pending 状态语义守卫（evidence/finding schema + verification gateway） |
| [2026-09-20-protocol-parse-error-retry](2026-09-20-protocol-parse-error-retry.md) | — | UNPROCESSED | none |
| [2026-09-20-repro-url-missing-payload](2026-09-20-repro-url-missing-payload.md) | — | UNPROCESSED | none |
| [2026-09-21-attack-budget-truncation](2026-09-21-attack-budget-truncation.md) | tests/test_sp21_deadline_grace.py、tests/test_target_capacity_probe.py | PARTIAL | strong |
| [2026-09-21-baseline-ttl-stale](2026-09-21-baseline-ttl-stale.md) | — | UNPROCESSED | none |
| [2026-09-21-burp-endpoint-pool-overwrite](2026-09-21-burp-endpoint-pool-overwrite.md) | — | UNPROCESSED | none |
| [2026-09-21-capture-group-findall-tuple](2026-09-21-capture-group-findall-tuple.md) | — | UNPROCESSED | none |
| [2026-09-21-cookie-only-no-role-registered](2026-09-21-cookie-only-no-role-registered.md) | tests/test_biz_oracle.py、tests/test_identity_ladder.py、tests/test_identity_pairs.py | PARTIAL | strong |
| [2026-09-21-cross-site-identity-pairing](2026-09-21-cross-site-identity-pairing.md) | tests/test_biz_oracle.py、tests/test_identity_ladder.py、tests/test_identity_pairs.py | PARTIAL | strong |
| [2026-09-21-engine-task-timeout-hardcoded](2026-09-21-engine-task-timeout-hardcoded.md) | — | UNPROCESSED | none |
| [2026-09-21-info-leak-spa-catch-all](2026-09-21-info-leak-spa-catch-all.md) | tests/test_catch_all_coverage.py、tests/test_core_imports.py | PARTIAL | strong |
| [2026-09-21-inner-outer-timeout-contradiction](2026-09-21-inner-outer-timeout-contradiction.md) | tests/test_budget_wiring.py、tests/test_profile_and_recon_budget.py | PARTIAL | strong |
| [2026-09-21-nuclei-deep-recon-throughput](2026-09-21-nuclei-deep-recon-throughput.md) | — | UNPROCESSED | none |
| [2026-09-21-oauth-false-positives](2026-09-21-oauth-false-positives.md) | tests/test_catch_all_coverage.py、tests/test_oauth_redirect_bypass.py | PARTIAL | strong |
| [2026-09-21-oob-provider-order](2026-09-21-oob-provider-order.md) | — | UNPROCESSED | none |
| [2026-09-21-probe-token-scanner-fingerprint](2026-09-21-probe-token-scanner-fingerprint.md) | — | UNPROCESSED | none |
| [2026-09-21-tools-glob-startup-regression](2026-09-21-tools-glob-startup-regression.md) | — | UNPROCESSED | none |
| [2026-09-22-archive-roll-capacity](2026-09-22-archive-roll-capacity.md) | — | UNPROCESSED | none |
| [2026-09-22-auth-material-archived](2026-09-22-auth-material-archived.md) | — | UNPROCESSED | none |
| [2026-09-22-nuclei-content-fold](2026-09-22-nuclei-content-fold.md) | tests/test_engines_core.py | PARTIAL | strong |
| [2026-09-22-param-pool-cross-target-contamination](2026-09-22-param-pool-cross-target-contamination.md) | tests/test_param_mining_taskgen.py、tests/test_param_pool_backfill.py、tests/test_unit_recon.py | PARTIAL | strong |
| [2026-09-22-streamverify-touched-keys](2026-09-22-streamverify-touched-keys.md) | tests/test_stream_verify_recheck_bound.py | PARTIAL | strong |
| [2026-09-24-cookie-reload-source](2026-09-24-cookie-reload-source.md) | tests/test_session_manager.py | PARTIAL | strong |
| [2026-09-24-veteran-digest-waste](2026-09-24-veteran-digest-waste.md) | — | UNPROCESSED | none |
| [2026-09-25-browser-fingerprint-thin-headers](2026-09-25-browser-fingerprint-thin-headers.md) | — | UNPROCESSED | none |
| [2026-09-27-ai-verify-truncation](2026-09-27-ai-verify-truncation.md) | — | UNPROCESSED | none |
| [2026-09-27-hardcoded-caps-env-ized](2026-09-27-hardcoded-caps-env-ized.md) | tests/test_core_imports.py | PARTIAL | strong |
| [2026-09-27-model-provider-routing](2026-09-27-model-provider-routing.md) | tests/test_sp23_tier_router.py | PARTIAL | date+slug |
| [2026-09-27-nuclei-run-timeout-20000](2026-09-27-nuclei-run-timeout-20000.md) | — | UNPROCESSED | none |
| [2026-09-29-nuclei-interactsh-hang](2026-09-29-nuclei-interactsh-hang.md) | tests/test_env_selfcheck.py、tests/test_tool_wiring_regressions.py | COVERED | interactsh 挂起 fail-closed 守卫 |
| [2026-09-29-oob-webhook-url-false-negative](2026-09-29-oob-webhook-url-false-negative.md) | tests/test_verification_gateway.py、tests/test_oob_channel.py | COVERED | OOB webhook 拼接守卫 + webhook 关闭守卫（test_oob_channel.py:112） |
| [2026-09-30-async-get-timeout-status-zero](2026-09-30-async-get-timeout-status-zero.md) | tests/test_e33_pure_http_crawler.py、tests/test_detection_line1.py | COVERED | 时间盲注 2s 门限守卫（test_detection_line1.py 检出断言） |
| [2026-09-30-backup-file-unreachable-condition](2026-09-30-backup-file-unreachable-condition.md) | — | UNPROCESSED | none |
| [2026-09-30-cookie-store-encryption](2026-09-30-cookie-store-encryption.md) | — | UNPROCESSED | none |
| [2026-09-30-host-header-dead-branches](2026-09-30-host-header-dead-branches.md) | — | UNPROCESSED | none |
| [2026-09-30-js-sandbox-mkstemp-outside-try](2026-09-30-js-sandbox-mkstemp-outside-try.md) | tests/test_js_triage.py | PARTIAL | strong |
| [2026-09-30-jwt-missing-evidence](2026-09-30-jwt-missing-evidence.md) | — | UNPROCESSED | none |
| [2026-09-30-session-id-timestamp-dead-branch](2026-09-30-session-id-timestamp-dead-branch.md) | — | UNPROCESSED | none |
| [2026-09-30-settings-comment-vs-default](2026-09-30-settings-comment-vs-default.md) | tests/conftest.py | PARTIAL | strong |
| [2026-09-30-target-fail-breaker-host-key](2026-09-30-target-fail-breaker-host-key.md) | — | UNPROCESSED | none |
| [2026-10-05-engine-set-three-calibers](2026-10-05-engine-set-three-calibers.md) | tests/test_engine_priority_registry.py、tests/test_generated_reports_guard.py、tests/test_output_persist_guards.py | PARTIAL | strong |
| [2026-10-05-report-archive-consumers-blind](2026-10-05-report-archive-consumers-blind.md) | tests/test_generated_reports_guard.py、tests/test_output_persist_guards.py | PARTIAL | strong |
| [2026-10-05-rootcause-audit-silent-zero](2026-10-05-rootcause-audit-silent-zero.md) | tests/test_output_persist_guards.py | PARTIAL | strong |
| [2026-10-05-tier-routing-never-worked](2026-10-05-tier-routing-never-worked.md) | tests/test_core_imports.py、tests/test_cost_router.py、tests/test_sp23_tier_router.py | PARTIAL | strong |
| [2026-10-07-allowed-scope-treated-as-authorization](2026-10-07-allowed-scope-treated-as-authorization.md) | tests/test_ad_enum_guard.py、tests/test_plan_d.py | COVERED | 授权边界守卫（ad_enum / plan_d） |
| [2026-10-07-batch3-verified-awaiting-decision](2026-10-07-batch3-verified-awaiting-decision.md) | tests/test_budget_wiring.py、tests/test_core_imports.py、tests/test_profile_and_recon_budget.py | PARTIAL | strong |
| [2026-10-07-guards-text-matching-two-failure-modes](2026-10-07-guards-text-matching-two-failure-modes.md) | tests/test_defect_i_payload_none_cap.py | COVERED | payload=None 上限守卫（test_defect_i_payload_none_cap.py） |
| [2026-10-07-multi-vendor-redundancy-is-fake](2026-10-07-multi-vendor-redundancy-is-fake.md) | tests/test_batch1_disclosure_guards.py、tests/test_sp23_tier_router.py、tests/test_sprint1.py | PARTIAL | strong |
| [2026-10-07-recon-floor-inner-timeout-coupling](2026-10-07-recon-floor-inner-timeout-coupling.md) | tests/test_profile_and_recon_budget.py | COVERED | date+slug |
| [2026-10-07-regression-evidence-recycled](2026-10-07-regression-evidence-recycled.md) | tests/test_regression_evidence_guard.py | COVERED | 回归证据回收守卫（专用守卫测试） |
| [2026-10-07-t4-2-archive-candidate-unwired](2026-10-07-t4-2-archive-candidate-unwired.md) | tests/test_scope_guard.py、tests/test_t4_archive_mark_leak.py | PARTIAL | strong |
| [2026-10-07-workbuddy-handoff](2026-10-07-workbuddy-handoff.md) | tests/conftest.py、tests/test_batch2_health_feedback_guards.py、tests/test_env_selfcheck.py | PARTIAL | strong |
| [2026-10-08-nondeterminism-confirmed](2026-10-08-nondeterminism-confirmed.md) | tests/test_tool_wiring_regressions.py | PARTIAL | strong |
| [2026-10-11-nondeterminism-bisect](2026-10-11-nondeterminism-bisect.md) | — | UNPROCESSED | none |
| [2026-10-20-stream-verify-recheck-loop](2026-10-20-stream-verify-recheck-loop.md) | tests/test_ai_degradation_gate.py | COVERED | 流式验证重查死循环守卫（AI 降级门控） |
| [2026-10-31-nuclei-protocol-dirs-collapse-rps](2026-10-31-nuclei-protocol-dirs-collapse-rps.md) | — | UNPROCESSED | none |
| [2026-10-31-nuclei-rate-limit-starves-scan](2026-10-31-nuclei-rate-limit-starves-scan.md) | — | UNPROCESSED | none |
| [2026-11-01-archive-null-report-member](2026-11-01-archive-null-report-member.md) | scripts/detect_regression.py | COVERED | 归档成员缺失守卫（守卫脚本直接引用档案） |
| [2026-11-01-host-header-engine-cdn-error-page-false-positive](2026-11-01-host-header-engine-cdn-error-page-false-positive.md) | tests/test_engine_adversarial.py | COVERED | host_header FP 场景守卫（docstring 注明 2026-11-01 真实站点 FP） |
| [2026-11-01-nuclei-coverage-collapse-looks-like-success](2026-11-01-nuclei-coverage-collapse-looks-like-success.md) | — | UNPROCESSED | 修复已合入但无沉淀专测 |
| [2026-11-01-nuclei-cves-subdir-dominates-runtime](2026-11-01-nuclei-cves-subdir-dominates-runtime.md) | — | UNPROCESSED | 修复已合入但无沉淀专测 |
| [2026-11-01-nuclei-max-host-error-aborts-scan](2026-11-01-nuclei-max-host-error-aborts-scan.md) | — | UNPROCESSED | 修复已合入但无沉淀专测 |
| [2026-11-02-model-provider-routing-name-prefix](2026-11-02-model-provider-routing-name-prefix.md) | — | UNPROCESSED | 修复已合入但无沉淀专测 |
| [2026-11-02-reasoning-model-max-tokens-empty-content](2026-11-02-reasoning-model-max-tokens-empty-content.md) | — | UNPROCESSED | 修复已合入但无沉淀专测（当次验证为端到端+既有测试） |
| [2026-11-02-response-origin-shared-fact-layer](2026-11-02-response-origin-shared-fact-layer.md) | tests/test_app_model.py、tests/test_app_model_wiring.py、tests/test_engine_adversarial.py | PARTIAL | strong |
| [2026-11-03-predicate-mutation-unparse-polluted-source-tree](2026-11-03-predicate-mutation-unparse-polluted-source-tree.md) | tests/test_predicate_mutation.py | COVERED | direct-ref：测试文件 5 类用例直接锁本次事故的每条修复（`test_apply_mutation_preserves_comments_docstring_and_line_count` 锁「注释/docstring/行数不变」、`test_backup_lets_a_crashed_run_be_recovered` 锁「SIGKILL 后可 `--restore` 救回」、`test_run_one_restores_source_even_when_pytest_raises` 锁「进程内 finally 恢复」、`test_escape_on_plain_literal_is_marked_equivalent` 锁「等价变异单列」、`test_run_skips_equivalent_mutations_and_keeps_them_in_report` 锁「等价变异不跑测试但留在报告里」） |
| [2026-11-03-mutation-report-batch-overwrite](2026-11-03-mutation-report-batch-overwrite.md) | tests/test_predicate_mutation.py | COVERED | direct-ref：`test_no_report_keeps_the_official_report_untouched`（该不写时不写）+ `test_report_is_written_when_no_report_flag_is_absent`（该写时照写，防上一条假绿）+ `negctl_no_report.py` 实弹负向对照（拆保护必红，sha256 字节级恢复） |
| [2026-11-03-pytest-hang-generator-in-process](2026-11-03-pytest-hang-generator-in-process.md) | tests/test_generated_reports_guard.py、tests/test_hang_risk_guard.py | COVERED | direct-ref：`TestGeneratorIsolationHasTeeth` 三条用例分别锁「超时真 fire」（`test_timeout_actually_fires_on_a_slow_generator`）、「非零退出必须浮现」（`test_nonzero_exit_surfaces_instead_of_silently_skipping`）、「不得在进程内调 main」（`test_run_generator_does_not_call_main_in_process`，AST 判定）；同批两类同型风险由 `tests/test_hang_risk_guard.py` 8 条用例锁（含 6 条负向对照 + 实弹 negctl）；另有 `pyproject.toml` 的 `timeout=180/timeout_method=thread` + dev extras `pytest-timeout>=2.4.0`。 |
| [2026-11-03-negative-control-live-run-left-mutation-residue](2026-11-03-negative-control-live-run-left-mutation-residue.md) | tests/test_negative_controls.py | COVERED | direct-ref：`TestVerdictClassification` 5 条钉住「只有 rc==1 算红」（`test_usage_and_collection_errors_are_not_red` 覆盖 4→USAGE_ERROR / 5→NO_TESTS / 2→INTERRUPTED / 3→INTERNAL_ERROR）；`TestResidueScannerHasTeeth` 6 条钉住 tokenize 判据（字符串里的标记不算残留、本文件自己必须干净）；`TestLiveRunLeavesNoResidue` 在全仓范围兜底「跑完不许剩标记」 |
| [2026-11-04-shadow-ledger-append-not-atomic-on-windows](2026-11-04-shadow-ledger-append-not-atomic-on-windows.md) | tests/test_shadow_predicate.py、tests/test_negative_controls.py | COVERED | direct-ref：`TestConcurrentAppendIsLossless` 三条（线程不丢行 / 进程不丢行 / AST 结构断言两道锁都在）+ `TestAttributeNeverRaisesOnGarbage` 6 条 + 负向对照注册表 3 条实弹变异 |
