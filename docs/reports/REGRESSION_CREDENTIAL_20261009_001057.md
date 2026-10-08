# 回归验收凭证 20261009_001057

- **结论**：❌ 76F+12E
- **标签**：第1批 A+B(High): mark_task_done时机 + 去重键口径统一
- **提交**：`518a866c`（有未提交改动(src/tests/scripts)）
- **时间**：2026-10-09 00:10:58

## 计数

| 项 | 值 |
|---|---|
| tests | 3821 |
| failures | 76 |
| errors | 12 |
| skipped | 26 |

## 凭证（可事后复核）

- **junitxml 原件**：`_runtime_cache\verify\regression_batch1ab.xml`（1,045,314 字节，**不入 git**，位于 `_runtime_cache` **子目录**——归档只扫根目录散落文件，子目录不在范围内）
- **sha256**：`1ffdd98b663226ceabe1d302db13491b13ebcab6bf6030c747270cff8c64a950`

复核方式：

```bash
sha256sum regression_batch1ab.xml   # 应等于上面的 sha256
```

- **生成命令**：

```bash
python scripts/regression_credential.py --out _runtime_cache\verify\regression_batch1ab.xml
```

## 失败项清单

1. `tests.test_core_imports.TestSessionManagerExitCleanup::test_wrapper_always_closes_even_when_scan_raises`
2. `tests.test_core_imports.TestSessionManagerExitCleanup::test_wrapper_closes_manager_on_success`
3. `tests.test_layout_guard::test_root_is_clean`
4. `tests.test_sast_clone_workspace_scan::test_clone_workspace_is_gitignored`
5. `tests.test_sast_clone_workspace_scan::test_semgrep_detects_vuln_in_clone_workspace`
6. `tests.test_sast_clone_workspace_scan::test_semgrep_detects_vuln_in_clone_workspace`
7. `tests.test_sast_clone_workspace_scan::test_semgrep_normalized_fields_are_populated`
8. `tests.test_sast_clone_workspace_scan::test_zero_files_scanned_does_not_log_success`
9. `tests.test_sast_clone_workspace_scan::test_real_scan_logs_success_with_file_count`
10. `tests.test_scope_enforcement::test_subdomain_of_authorized_target_is_allowed`
11. `tests.test_scope_guard.TestHttpArchive::test_sensitive_headers_never_written_in_clear`
12. `tests.test_scope_guard.TestHttpArchive::test_bodies_truncated_to_limit`
13. `tests.test_scope_guard.TestHttpArchive::test_archive_write_failure_is_silent`
14. `tests.test_scope_guard.TestHttpArchive::test_clean_200_skipped_by_default`
15. `tests.test_scope_guard.TestHttpArchive::test_clean_200_archived_in_full_mode`
16. `tests.test_scope_guard.TestHttpArchive::test_marker_forces_archive_of_next_request_once`
17. `tests.test_scope_guard.TestHttpArchive::test_network_failure_is_archived`
18. `tests.test_session_manager.TestBackgroundReload::test_same_mtime_skipped`
19. `tests.test_session_manager.TestBackgroundReload::test_reload_updated`
20. `tests.test_session_manager.TestBackgroundReload::test_corrupted_uses_backup`
21. `tests.test_sp17_callgraph_cross::test_import_index_unresolvable_skipped`
22. `tests.test_sp18_flywheel::test_flywheel_skips_when_not_enough_new_samples`
23. `tests.test_sp18_flywheel::test_flywheel_empty_feed_dir_no_error`
24. `tests.test_sp18_flywheel::test_flywheel_matches_bandit_train_judgement`
25. `tests.test_sp18_flywheel::test_flywheel_aggregates_multiple_feed_files`
26. `tests.test_sp20_redis_backend.TestDegradedWAL::test_wal_disabled_writes_nothing`
27. `tests.test_sp23_tier_router::test_empty_tier_subset_falls_back_to_full_pool`
28. `tests.test_sp23_tier_router::test_unknown_tier_falls_back`
29. `tests.test_sp23_tier_router::test_get_tier_client_module_helper`
30. `tests.test_sp23_tier_router::test_prescreen_off_switch_uses_original_path`
31. `tests.test_sp23_tier_router::test_prescreen_uses_cheap_tier_when_enabled`
32. `tests.test_sp23_tier_router::test_prescreen_tier_failure_falls_back_to_orch`
33. `tests.test_sprint1.TestBreakerConfig::test_defaults_unchanged_when_undeclared`
34. `tests.test_sprint2.TestRepoManagerSecurityBoundaries::test_local_dir_copies_not_links`
35. `tests.test_sprint2.TestSemgrepAdapter::test_normalize_semgrep_results`
36. `tests.test_sprint2.TestSemgrepAdapter::test_map_confidence`
37. `tests.test_sprint2.TestAIAuditor::test_parse_audit_response_true_positive`
38. `tests.test_sprint2.TestAIAuditor::test_parse_audit_response_false_positive`
39. `tests.test_sprint2.TestAIAuditor::test_parse_audit_response_invalid_json`
40. `tests.test_sprint2.TestDependencyScanner::test_detect_dependency_files_python`
41. `tests.test_sprint2.TestDependencyScanner::test_detect_dependency_files_empty`
42. `tests.test_sprint2.TestDependencyScanner::test_normalize_pip_audit`
43. `tests.test_sprint2.TestScanCodeArg::test_code_arg_default_false`
44. `tests.test_sprint4.TestRedisContext::test_fallback_mode`
45. `tests.test_sprint4.TestRedisContext::test_interface_compatibility`
46. `tests.test_sqlite_resume::test_resume_info_fresh_no_checkpoint`
47. `tests.test_sqlite_resume::test_resume_info_should_resume`
48. `tests.test_sqlite_resume::test_breakpoint_recovery_simulation`
49. `tests.test_static_audit.TestCollectCandidates::test_changed_only_files`
50. `tests.test_static_audit.TestCollectCandidates::test_blob_hash_stable`
51. `tests.test_static_audit.TestBudgetAndCache::test_budget_truncation_drops_low_priority`
52. `tests.test_static_audit.TestBudgetAndCache::test_cache_skip_reduces_audit_set`
53. `tests.test_static_audit.TestInvocationAndNormalize::test_mocked_invoke_produces_findings`
54. `tests.test_static_audit.TestInvocationAndNormalize::test_deepsec_exit_failure_records_failed`
55. `tests.test_static_audit.TestRunDegraded::test_env_missing_degrades_gracefully`
56. `tests.test_static_audit.TestRunDegraded::test_dry_run_no_invocation`
57. `tests.test_subprocess_cleanup.TestSqlmapWrapperCleanup::test_cleanup_is_idempotent`
58. `tests.test_subprocess_cleanup.TestSqlmapWrapperCleanup::test_no_temp_dir_leak_without_cli_call`
59. `tests.test_subprocess_cleanup.TestAdapterCleanupDoesNotMaskRealError::test_semgrep_finally_unlink_is_guarded`
60. `tests.test_subprocess_cleanup.TestAdapterCleanupDoesNotMaskRealError::test_timeout_path_kills_process`
61. `tests.test_subprocess_cleanup.TestCancelPathKillsSubprocess::test_sqlmap_check_waf`
62. `tests.test_subprocess_cleanup.TestCancelPathKillsSubprocess::test_dependency_scanner`
63. `tests.test_subprocess_cleanup.TestTimeoutPathKillsSubprocess::test_sqlmap_check_waf_timeout`
64. `tests.test_supply_chain.TestVerifyTools::test_scan_present_skips_missing_and_tiny`
65. `tests.test_t4_archive_mark_leak.TestNoLeakWhenArchiveOff::test_clean_200_not_archived_after_offline_mark`
66. `tests.test_t4_archive_mark_leak.TestStillWorksWhenArchiveOn::test_marker_forces_next_request_once`
67. `tests.test_t4_archive_mark_leak.TestStillWorksWhenArchiveOn::test_full_mode_still_archives_clean_200`
68. `tests.test_tool_governance::test_resolve_capability_builtin_fallback_when_all_down`
69. `tests.test_tool_governance::test_usage_audit_jsonl`
70. `tests.test_tool_health.TestPlanToolInstall::test_stale_tiny_file_still_missing`
71. `tests.test_tool_health.TestEnsure::test_missing_auto_off_skips_download`
72. `tests.test_tool_health.TestEnsure::test_missing_auto_on_github_down_skips`
73. `tests.test_tool_health.TestEnsure::test_missing_auto_on_github_ok_downloads`
74. `tests.test_tool_health.TestEnsure::test_download_exception_swallowed`
75. `tests.test_tool_health.TestDownloadFlowIntegration::test_happy_path_checksum_unavailable_soft`
76. `tests.test_tool_health.TestDownloadFlowIntegration::test_checksum_mismatch_rejects_install`
77. `tests.test_tool_health.TestMirrorPrecheck::test_github_down_mirror_up_proceeds`
78. `tests.test_tool_health.TestMirrorPrecheck::test_github_and_mirror_down_skips`
79. `tests.test_tool_wiring_regressions::test_gospider_resolvable_via_registry_not_which`
80. `tests.test_tool_wiring_regressions::test_run_nikto_parses_vulnerabilities_and_filters_fail`
81. `tests.test_tool_wiring_regressions::test_sandbox_status_reports_effective_backend`
82. `tests.test_tool_wiring_regressions::test_tool_denylist_makes_tool_unavailable`
83. `tests.test_tool_wiring_regressions::test_run_tool_respects_compliance_mode`
84. `tests.test_tool_wiring_regressions::test_run_tool_read_level_tools_unaffected_by_compliance`
85. `tests.test_unit_recon.TestEndpointDedup::test_duplicate_url_mined_once`
86. `tests.test_unit_recon.TestEndpointDedup::test_static_suffix_skipped`
87. `tests.test_veteran_lane_e2e::test_execute_card_differential`
88. `tests.test_veteran_lane_e2e::test_mine_params_stop_loss`

> 逐条判定：单独跑是否绿（绿 ⇒ 测试间污染）／是否与本次改动相关。

---

## ⚠️ 为什么要有这份文件

2026-10-07 事故：`_runtime_cache` **根目录**的散落文件（含 `regression_*.xml`）
在冷却 `RUNTIME_JUNK_MAX_AGE_H`（默认 2h）后被 `core/utils.py` 的过程文件归档
收进 `_runtime_cache/misc_archive.zip` 并**删除源文件**；该 zip 在 `.gitignore` 内
⇒ 任何「零失败」声明事后都无法复核。

实证：`_runtime_cache/misc_archive.zip` 内实测含 4 个被收走的 junitxml
（`regression_20261007.xml` / `regression_final_20261007.xml` /
`regression_confirm_20261007.xml` / `regression_wb_20261007.xml`）。

**约定**：验收凭证摘要入 git（本文档即），junitxml 原件只写 `_runtime_cache` 的**子目录**。
