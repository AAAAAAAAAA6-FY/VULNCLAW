# 测试覆盖盘点与 gap 报告（I.3）

> 由 `scripts/test_coverage_audit.py` 生成，**只盘点不自动补测**。
> 统计口径：测试函数 = `tests/test_*.py` 中以 `test_` 开头的函数；
> 引擎覆盖 = **引擎注册名或引擎类名出现在测试的代码位置**（标识符 / 字符串
> 字面量 / 函数名 / import 模块路径 / 形参名 …）。⚠️ 2026-10-12 修正：此前
> 口径是「名字出现在测试文件的**原始文本**里」⇒ **一行注释就能制造
> 「未被提及：0」**（审计 G-01）。现在**注释与 docstring 一律不计入**。
> 注意：这里统计静态引擎定义；继承名称、模块常量名称或动态注册可能不在 静态表中。运行时实例化/启用数量以扫描报告的 `engine_inventory` 为准。
> ⚠️ 本指标仍是**存在性**口径（「提到过」≠「断言有效」），它只负责回答
> 「有没有测试碰过这个引擎」。真正「断言是否有效」看 DEPTH 列与
> `_selfcheck()` 的阳性对照。

- 判据自检（阳性对照，always-on）：**SELF_CHECK=OK**（6 场景：S1 真实例化命中 / S2 注释不命中 / S2b 字面量命中 / S3 docstring 不充当 import 证据 / S4 assert-True 假深测不进 DEPTH + 真断言进 DEPTH）。自检失败时本报告**拒绝生成**（exit 2），绝不带着坏判据输出全绿。
- 测试文件：**652** 个
- 测试函数：**8962** 个
- 引擎总数：**104** ｜ 有测试提及（AST 口径）：**104** ｜ **未被提及：0**
- 深度覆盖（DEPTH）：**87** 个引擎在名含 `_deep_` 的**测试函数**里被**真的引用**（`ast.Call`/`ast.Attribute`，不是文本出现），且同一函数体内存在 `_deep_positive(...)` 调用**或**对 `evidence`+`payload` 的**真实断言**。⚠️ 2026-10-12 修正：此前口径是「类名出现在 `ast.unparse` 反解文本里」——而 `unparse` 会把**函数名本身**一起反解进去 ⇒ 把测试改名成`test_deep_XXXEngine_smoke` 再写一句 `assert True` 就能骗过（审计 G-03）。2026-10-05 修正仍生效：只认 `test*` 函数（helper 不算深度测试）。（fixture 侧口径不变：正例带非空 `evidence_contains`+`reproduction`）
- 深度缺口（严格口径）：**17** 个引擎缺 deep 行为级测试（名单见「深度缺口引擎名单」表；Top 候选见 BACKLOG_LEDGER P0-4）

## 关键模块覆盖

| 模块 | 是否有测试提及 | 证据 |
|---|---|---|
| `danger_guard` | 是 | test_baseline_comparison.py |
| `verification_gateway` | 是 | test_p3_batch2.py |
| `oob_channel` | 是 | test_adaptive_wiring.py |
| `smart_queue` | 是 | test_budget_atomic_reserve.py |
| `rate_limiter` | 是 | test_key_modules_behavior.py |
| `tool_governance` | 是 | test_capability_wiring_p13.py |
| `report_generator` | 是 | test_advisory_separation.py |
| `dedupe` | 是 | test_ad_enum_guard.py |
| `finding_lifecycle` | 是 | test_finding_lifecycle.py |
| `exploit_verify` | 是 | test_adaptive_wiring.py |
| `cost_router` | 是 | test_cost_router.py |
| `provider_failover` | 是 | test_budget_wiring.py |
| `target_capacity_probe` | 是 | test_budget_core_grace_guard.py |
| `adaptive_concurrency` | 是 | test_key_modules_behavior.py |
| `audit_receipt` | 是 | test_authz_doc.py |

> ⚠️ 上表的判据（2026-10-12 起）=
> ① 该模块名出现在某个 `tests/test_*.py` 的 **`ast.Import`/`ast.ImportFrom`**
>    节点里（必须指向 vulnclaw 包内的真模块）；**且**
> ② 同一文件里至少有一个 `test_` 函数含断言（`ast.Assert` 或 `pytest.raises`）。
> 旧判据是 `m in blob`（模块名出现在测试全文）⇒ **docstring 里提一句就变绿**：
> `exploit_verify`（本仓唯一真发攻击载荷的模块）此前正是被
> `tests/test_core_imports.py:587` 的 docstring 判成「有覆盖」（审计 G-02，实测坐实）。
> ⚠️ 本表**仍不能**证明「断言真的校验了该模块」—— 它只证明「真的 import 过且有断言」。

## 测试分布（按文件）

| 文件 | 测试函数数 |
|---|---|
| test_tool_first_engine.py | 159 |
| test_engines_core.py | 119 |
| test_core_imports.py | 117 |
| test_tool_wiring_regressions.py | 83 |
| test_mcp_server.py | 82 |
| test_re_static_guard.py | 81 |
| test_eval_prf.py | 67 |
| test_ad_enum_guard.py | 61 |
| test_platform_security.py | 61 |
| test_p3_batch2.py | 60 |
| test_bizlogic_fixture_proof.py | 58 |
| test_hypothesis_ledger.py | 58 |
| test_sprint2.py | 57 |
| test_sp20_redis_backend.py | 53 |
| test_unit_recon.py | 52 |
| test_finding_schema.py | 51 |
| test_verification_gateway.py | 51 |
| test_phishing_domain.py | 50 |
| test_engine_adversarial.py | 49 |
| test_false_positive_amplifier_guards.py | 49 |
| test_engine_plan.py | 48 |
| test_authz_doc.py | 45 |
| test_sp16_bandit.py | 45 |
| test_optimization_c1_c2_c3.py | 42 |
| test_timeout_censored_stats.py | 41 |
| test_chain_proof.py | 40 |
| test_check_only_global_fallback.py | 39 |
| test_identity_ladder.py | 39 |
| test_profile_and_recon_budget.py | 39 |
| test_adjudication.py | 38 |
| test_response_clustering.py | 38 |
| test_shadow_predicate.py | 38 |
| test_scope_guard.py | 36 |
| test_sp19_sqlmap_parse.py | 36 |
| test_sp20_master.py | 36 |
| test_plugin_market.py | 35 |
| test_re_disasm.py | 35 |
| test_env_selfcheck.py | 34 |
| test_policy_ledger.py | 34 |
| test_capability_triggers.py | 33 |
| test_cost_model.py | 33 |
| test_deep_dive_contract.py | 33 |
| test_tool_health.py | 33 |
| test_ad_enum_new_paths.py | 31 |
| test_interop.py | 31 |
| test_sprint1.py | 31 |
| test_chain_planning_guards.py | 30 |
| test_ai_unavailable_verify_degrade.py | 29 |
| test_idor_four_leg.py | 29 |
| test_mcp_agent_tools.py | 29 |
| test_s1_deep_react.py | 29 |
| test_target_capacity_probe.py | 29 |
| test_chain_no_dead_branch.py | 28 |
| test_dedupe_core.py | 28 |
| test_engines_offline_oracle.py | 28 |
| test_evidence_rules.py | 28 |
| test_mobile_static_depth.py | 28 |
| test_negative_controls.py | 28 |
| test_new_capability_engines_guard.py | 28 |
| test_oob_channel.py | 28 |
| test_output_persist_guards.py | 28 |
| test_param_context.py | 28 |
| test_predicate_mutation.py | 28 |
| test_release_gate_guard.py | 28 |
| test_disclosure_retention.py | 27 |
| test_execution_controls_aiohttp.py | 27 |
| test_llm_top10_coverage.py | 27 |
| test_response_origin.py | 27 |
| test_scheduler_audit.py | 27 |
| test_sp29_verify_signal_ldap.py | 27 |
| test_sprint4.py | 27 |
| test_symbolic_core.py | 27 |
| test_baseline_comparison.py | 26 |
| test_evidence_scale.py | 26 |
| test_shadow_attribution_report.py | 26 |
| test_b5_convergence_gate.py | 25 |
| test_engine_reachability.py | 25 |
| test_feedback_ledger.py | 25 |
| test_length_diff_is_not_evidence.py | 25 |
| test_llm_cache.py | 25 |
| test_mobile_static_guard.py | 25 |
| test_param_mining_taskgen.py | 25 |
| test_queue_determinism.py | 25 |
| test_vulnspec.py | 25 |
| test_benchmark_eval.py | 24 |
| test_budget_exhausted_early_stop.py | 24 |
| test_chain_orchestrator.py | 24 |
| test_execution_controls.py | 24 |
| test_hypothesis_ledger_store.py | 24 |
| test_llm_finding_ranker.py | 24 |
| test_wellknown_path_probe.py | 24 |
| test_ai_degradation_gate.py | 23 |
| test_cross_subdomain_engine_guard.py | 23 |
| test_handoff_replay.py | 23 |
| test_lessons_bridge.py | 23 |
| test_plan_e.py | 23 |
| test_request_feed.py | 23 |
| test_tamper_operators.py | 23 |
| test_correlate.py | 22 |
| test_fscan_integration.py | 22 |
| test_instructions.py | 22 |
| test_p3_longterm.py | 22 |
| test_sensitive_file_severity.py | 22 |
| test_target_lab.py | 22 |
| test_budget_wiring.py | 21 |
| test_chain_planner.py | 21 |
| test_community_nuclei.py | 21 |
| test_false_positive_guards.py | 21 |
| test_identity_pairs.py | 21 |
| test_oob_interactsh_offline.py | 21 |
| test_report_exec_summary.py | 21 |
| test_sprint3.py | 21 |
| test_sqli_tool_first.py | 21 |
| test_tool_hit_index.py | 21 |
| test_upload_probe.py | 21 |
| test_action_contract_eight_fields.py | 20 |
| test_asset_surface.py | 20 |
| test_capability_composition.py | 20 |
| test_cli_flags_compat.py | 20 |
| test_distributed_security.py | 20 |
| test_eval_prf_honesty.py | 20 |
| test_experiment_protocol_guards.py | 20 |
| test_oob_persistent.py | 20 |
| test_purge_bridge_contract.py | 20 |
| test_remote_agents.py | 20 |
| test_tool_usage_target_capture.py | 20 |
| test_xss_context.py | 20 |
| test_component_osv_ingest.py | 19 |
| test_deepsec_exploit_chain_guard.py | 19 |
| test_e33_pure_http_crawler.py | 19 |
| test_echo_vs_vuln_gates.py | 19 |
| test_external_agent_bridge.py | 19 |
| test_phase_breakdown.py | 19 |
| test_sarif_attack_graph.py | 19 |
| test_sqli_deadline_budget.py | 19 |
| test_symbolic_objectives.py | 19 |
| test_advisory_separation.py | 18 |
| test_bundle_budget_invariants.py | 18 |
| test_dag_fault_injection.py | 18 |
| test_defect_a_mark_done_timing.py | 18 |
| test_helm_chart.py | 18 |
| test_narrate.py | 18 |
| test_oob_interactsh.py | 18 |
| test_phpinfo_reflection_amplifier_guard.py | 18 |
| test_risk_propagation.py | 18 |
| test_supply_chain.py | 18 |
| test_symbolic_executor.py | 18 |
| test_tool_output_guard.py | 18 |
| test_version_regression_matrix.py | 18 |
| test_waf_family_bail.py | 18 |
| test_wellknown_candidate_fairness.py | 18 |
| test_claim_verdict_ledger.py | 17 |
| test_cold_start_target_class_layer.py | 17 |
| test_data_plane_bypass_contracts.py | 17 |
| test_dependency_manifest.py | 17 |
| test_diff_evidence_gate.py | 17 |
| test_engine_priority_registry.py | 17 |
| test_forensics_collector.py | 17 |
| test_incremental_scan.py | 17 |
| test_markdown_injection.py | 17 |
| test_report_severity_consistency.py | 17 |
| test_scheduling_autonomy.py | 17 |
| test_session_manager.py | 17 |
| test_set_cookie_parse_guard.py | 17 |
| test_stored_track_regression.py | 17 |
| test_subprocess_cleanup.py | 17 |
| test_upload_status_guard.py | 17 |
| test_vulnspec_four_specs.py | 17 |
| test_xss_reflection_strict.py | 17 |
| test_ai_plan_and_dom.py | 16 |
| test_attack_graph.py | 16 |
| test_auth_session_pool.py | 16 |
| test_business_invariants.py | 16 |
| test_coverage_gap_disclosure_guard.py | 16 |
| test_generated_reports_guard.py | 16 |
| test_http_bucket_feedback.py | 16 |
| test_iac_compose_rules.py | 16 |
| test_live_intake.py | 16 |
| test_pathseg_param_mining.py | 16 |
| test_phase_timeboxed.py | 16 |
| test_replay_record.py | 16 |
| test_sp23_tier_router.py | 16 |
| test_ssrf_rebinding_pin.py | 16 |
| test_statechain_fixture_proof.py | 16 |
| test_timeblind_openredirect_oracle.py | 16 |
| test_asset_profile_incremental.py | 15 |
| test_batch1_disclosure_guards.py | 15 |
| test_budget_core_grace_guard.py | 15 |
| test_chain_proof_newfam.py | 15 |
| test_danger_guard.py | 15 |
| test_hypothesis_competition.py | 15 |
| test_jwt_weak_secret.py | 15 |
| test_metamorphic_engines.py | 15 |
| test_oob_multiprotocol.py | 15 |
| test_pro_iac_crosscheck.py | 15 |
| test_recon_tools_fixes.py | 15 |
| test_report_html_surface.py | 15 |
| test_sequence_engines.py | 15 |
| test_sqlite_resume.py | 15 |
| test_static_audit.py | 15 |
| test_taskgen_manifest_mapping.py | 15 |
| test_tool_integration_gaps.py | 15 |
| test_verify_unconfirmed_landing.py | 15 |
| test_biz_oracle.py | 14 |
| test_cloud_exposure_hardening.py | 14 |
| test_credential_bridge.py | 14 |
| test_cvss.py | 14 |
| test_dataset_metrics.py | 14 |
| test_differential_anchor_injection.py | 14 |
| test_injection_budget.py | 14 |
| test_ledger_reconcile.py | 14 |
| test_metamorphic_findings.py | 14 |
| test_p3_gaps.py | 14 |
| test_sandbox_runner.py | 14 |
| test_ssrf_oracle_honesty.py | 14 |
| test_tool_governance.py | 14 |
| test_batch_proc.py | 13 |
| test_cache_deception_guard.py | 13 |
| test_chain_info_echo_signal.py | 13 |
| test_corpus_vulhub_eval.py | 13 |
| test_cve_ingest.py | 13 |
| test_defect_c_e_guard.py | 13 |
| test_distill_data.py | 13 |
| test_evidence_pack.py | 13 |
| test_evidence_schema_consistency.py | 13 |
| test_ffuf_cache.py | 13 |
| test_fofa_client.py | 13 |
| test_interop_api.py | 13 |
| test_llm_degrade_eight.py | 13 |
| test_negative_endpoint_filter.py | 13 |
| test_no_new_lab_hardcode.py | 13 |
| test_post_exploit_playbook.py | 13 |
| test_profile_scope.py | 13 |
| test_rate_limiter_bound_guard.py | 13 |
| test_scan_main.py | 13 |
| test_scan_runner_phases.py | 13 |
| test_sp17_callgraph_cross.py | 13 |
| test_ssrf_metadata_endpoints.py | 13 |
| test_stored_tracker.py | 13 |
| test_taskgen_crawl_bundle_cap.py | 13 |
| test_tool_triage.py | 13 |
| test_transport_sentinel_guard.py | 13 |
| test_turbo_profile.py | 13 |
| test_unit_rate_limiter.py | 13 |
| test_verify_loop_fixes.py | 13 |
| test_credential_session_pool.py | 12 |
| test_deser_reflection_guard.py | 12 |
| test_export_cdp_identity.py | 12 |
| test_extract_api_endpoints.py | 12 |
| test_finding_lifecycle.py | 12 |
| test_global_engine_priority.py | 12 |
| test_iac_adapter_coverage.py | 12 |
| test_js_component_verify_landing.py | 12 |
| test_layout_guard.py | 12 |
| test_oob_evidence.py | 12 |
| test_phase_binding.py | 12 |
| test_r20_capability_gap.py | 12 |
| test_scope_enforcement.py | 12 |
| test_siem_export.py | 12 |
| test_sp17_report.py | 12 |
| test_sp20_worker.py | 12 |
| test_sp24_agent_race.py | 12 |
| test_sqli_boolean_probe_guard.py | 12 |
| test_stats.py | 12 |
| test_symbolic_engine.py | 12 |
| test_timing_and_css_selfproof.py | 12 |
| test_tool_path_resolution.py | 12 |
| test_tools_menu_ai_check.py | 12 |
| test_anti_scan_detector.py | 11 |
| test_batch2_health_feedback_guards.py | 11 |
| test_budget_floor_guard.py | 11 |
| test_candidate_family_wiring.py | 11 |
| test_chain_verifier_plan.py | 11 |
| test_cli_ledger_verify.py | 11 |
| test_deployment_static.py | 11 |
| test_detection_line1.py | 11 |
| test_engine_deep_behavior.py | 11 |
| test_ffuf_rate_flag.py | 11 |
| test_finding_type_alignment.py | 11 |
| test_idor_multirole_e2e.py | 11 |
| test_lib_slug_coverage.py | 11 |
| test_noparam_dispatch.py | 11 |
| test_param_pool_backfill.py | 11 |
| test_phase_timings_nondag.py | 11 |
| test_review_triage.py | 11 |
| test_seclists_wiring.py | 11 |
| test_session_watchdog.py | 11 |
| test_sp16_graph.py | 11 |
| test_tls_verify_switch.py | 11 |
| test_verify_confirm_writeback.py | 11 |
| test_verify_degrade_order_guard.py | 11 |
| test_verify_local_rule_not_confirm.py | 11 |
| test_agent_node_cancel_flush.py | 10 |
| test_alerting.py | 10 |
| test_attack_surface.py | 10 |
| test_chain_paths.py | 10 |
| test_defect_d_subdomain_task_log.py | 10 |
| test_egress_ssrf_guard.py | 10 |
| test_endpoint_form_normalization.py | 10 |
| test_experiment_power_lock.py | 10 |
| test_ffuf_cache_key.py | 10 |
| test_form_post_engine.py | 10 |
| test_llm_quota_429.py | 10 |
| test_mutation_fuzzing.py | 10 |
| test_net_line.py | 10 |
| test_oracle_anchor_decoupling.py | 10 |
| test_oracle_two_stage.py | 10 |
| test_plan_d.py | 10 |
| test_react_dive_candidates.py | 10 |
| test_regression_evidence_guard.py | 10 |
| test_report_asset_cards.py | 10 |
| test_report_dual_ledger.py | 10 |
| test_rule_bazaar.py | 10 |
| test_self_inflicted_breaker_guard.py | 10 |
| test_sp21_deadline_grace.py | 10 |
| test_stage_tools.py | 10 |
| test_static_audit_git_failure.py | 10 |
| test_task_queue.py | 10 |
| test_timeout_authority.py | 10 |
| test_unit_bundle_parse.py | 10 |
| test_usage_ledger.py | 10 |
| test_adaptive_actions.py | 9 |
| test_ai_probe_wiring.py | 9 |
| test_anti_scan_consumer_guards.py | 9 |
| test_asset_monitor.py | 9 |
| test_asset_profile.py | 9 |
| test_auth_scan.py | 9 |
| test_bandit_flywheel.py | 9 |
| test_benchmark_oracle_adapter_guard.py | 9 |
| test_business_invariant_confidence.py | 9 |
| test_business_ir_core.py | 9 |
| test_cancellation_cleanup.py | 9 |
| test_candidate_determinism.py | 9 |
| test_capability_impact_wiring.py | 9 |
| test_capability_wiring_p13.py | 9 |
| test_coverage_ledger.py | 9 |
| test_crawled_item_absolutize.py | 9 |
| test_danger_compliance_ceiling.py | 9 |
| test_dedupe_adjudicator.py | 9 |
| test_defect_b_dedup_key_guard.py | 9 |
| test_dependency_manifest_endpoints.py | 9 |
| test_distributed_coordinator.py | 9 |
| test_el_deadline_determinism.py | 9 |
| test_engine_deadline_determinism_g.py | 9 |
| test_engine_priority_registration.py | 9 |
| test_filename_safety.py | 9 |
| test_fixture_gated_classification.py | 9 |
| test_hypothesis_wiring.py | 9 |
| test_idor_matrix.py | 9 |
| test_io_cli.py | 9 |
| test_key_modules_behavior.py | 9 |
| test_loopback_scope_report.py | 9 |
| test_memory_hygiene.py | 9 |
| test_noparam_body_hint_guard.py | 9 |
| test_oob_selfhost.py | 9 |
| test_playbook.py | 9 |
| test_probe_decode_guard.py | 9 |
| test_protocol_fuzz_gated.py | 9 |
| test_rate_limiter_concurrency.py | 9 |
| test_recon_relative_links_guard.py | 9 |
| test_residual_reasons.py | 9 |
| test_stage_e_clustering.py | 9 |
| test_swallow_visible_signal_guard.py | 9 |
| test_t4_archive_mark_leak.py | 9 |
| test_three_arm_eval.py | 9 |
| test_token_budget_race.py | 9 |
| test_vector_post_bodies.py | 9 |
| test_waf_sentinel.py | 9 |
| test_watchdog_deadlock_guard.py | 9 |
| test_z24_oob_evidence.py | 9 |
| test_app_model.py | 8 |
| test_auth_session_leak.py | 8 |
| test_bandit_determinism.py | 8 |
| test_business_ir_flow.py | 8 |
| test_business_logic_engine.py | 8 |
| test_business_logic_probe.py | 8 |
| test_candidate_families.py | 8 |
| test_confirmation_funnel.py | 8 |
| test_core_registry.py | 8 |
| test_cost_router.py | 8 |
| test_coverage_fallback.py | 8 |
| test_cve_repro_e2e.py | 8 |
| test_d11_orphan_spy.py | 8 |
| test_defect_g_dynamic_mark_guard.py | 8 |
| test_defect_i_payload_none_cap.py | 8 |
| test_dns_rebinding.py | 8 |
| test_engine_emitter_guard.py | 8 |
| test_experiment_loop_e2e.py | 8 |
| test_hang_risk_guard.py | 8 |
| test_holdout_adapters.py | 8 |
| test_identity_baseline.py | 8 |
| test_idor_matrix_wiring.py | 8 |
| test_info_leak_self_path.py | 8 |
| test_instruction_auth.py | 8 |
| test_integration_smoke.py | 8 |
| test_invariant_diff.py | 8 |
| test_js_anti_bot.py | 8 |
| test_js_library_cve_haystack.py | 8 |
| test_memory_feedback.py | 8 |
| test_mobile_bola_differential.py | 8 |
| test_native_tools.py | 8 |
| test_pending_review_lifecycle.py | 8 |
| test_queue_admission_freeze.py | 8 |
| test_rank_wiring_guard.py | 8 |
| test_recon_wall_share.py | 8 |
| test_render_crawler.py | 8 |
| test_replay_historical_findings_guard.py | 8 |
| test_retry_classification.py | 8 |
| test_sarif_evidence_properties.py | 8 |
| test_schema_fuzz_stateful.py | 8 |
| test_severity_hygiene.py | 8 |
| test_smart_queue_boost_reset.py | 8 |
| test_solc_source_lint.py | 8 |
| test_sp17_impersonate_pool.py | 8 |
| test_ssrf_indicator_guard.py | 8 |
| test_ssti_deadline_budget.py | 8 |
| test_taskgen_empty_engine_scores.py | 8 |
| test_txt_report_integrity.py | 8 |
| test_wiring_bridges.py | 8 |
| test_adaptive_wiring.py | 7 |
| test_autofix.py | 7 |
| test_capability_ownership.py | 7 |
| test_container_engine_exposure.py | 7 |
| test_crawler_retry_guard.py | 7 |
| test_encoding_guard.py | 7 |
| test_engine_deadline_determinism_i.py | 7 |
| test_evidence_ref.py | 7 |
| test_experiment_loop_guards.py | 7 |
| test_fast_profile_coverage.py | 7 |
| test_field_resolution_unification.py | 7 |
| test_gt_reconcile.py | 7 |
| test_http_dedup_replay.py | 7 |
| test_hypothesis_idor_closed_loop.py | 7 |
| test_js_library_cve_dedup.py | 7 |
| test_kb_poison_runtime.py | 7 |
| test_ledger_event_consumers.py | 7 |
| test_no_duplicate_engine_channels.py | 7 |
| test_nuclei_cve_template_loading_guard.py | 7 |
| test_oob_dedup_granularity.py | 7 |
| test_param_semantics.py | 7 |
| test_phpinfo_crossstack_guard.py | 7 |
| test_playbook_ir.py | 7 |
| test_probe_lines.py | 7 |
| test_purge_preflight_applicability.py | 7 |
| test_recon_gather_cancel_reporting.py | 7 |
| test_recon_timeout_wiring.py | 7 |
| test_repo_manager_security.py | 7 |
| test_resource_lifecycle.py | 7 |
| test_review_manifest_wiring.py | 7 |
| test_s2045_content_type.py | 7 |
| test_sast_clone_workspace_scan.py | 7 |
| test_sp16_impersonate.py | 7 |
| test_sp18_archive.py | 7 |
| test_sp19_poc_verify.py | 7 |
| test_ssrf_payload_coverage.py | 7 |
| test_stdin_interactive_guard.py | 7 |
| test_target_self_probe.py | 7 |
| test_three_arm_stats.py | 7 |
| test_tool_outcome_three_state.py | 7 |
| test_upload_receipt_propagation_guard.py | 7 |
| test_waf_state_reset.py | 7 |
| test_adjudication_wiring.py | 6 |
| test_app_model_wiring.py | 6 |
| test_archive_budget.py | 6 |
| test_budget_atomic_reserve.py | 6 |
| test_capability_chains_unwired_whitelist.py | 6 |
| test_code_audit_exit_code.py | 6 |
| test_cookie_xor_probe.py | 6 |
| test_ctf_scoring.py | 6 |
| test_deadfix_p23.py | 6 |
| test_dom_xss_static_signal.py | 6 |
| test_e32_diff_cli.py | 6 |
| test_endpoint_param_chain.py | 6 |
| test_eval_infra_p210.py | 6 |
| test_evidence_source_contract.py | 6 |
| test_execution_depth_marking.py | 6 |
| test_experiment_actions.py | 6 |
| test_fastjson_post_body.py | 6 |
| test_fixture_health_gates.py | 6 |
| test_fixture_mock_seam.py | 6 |
| test_global_finding_enqueued.py | 6 |
| test_gt_check_script.py | 6 |
| test_gt_ci_guard.py | 6 |
| test_httpbin_live.py | 6 |
| test_hypothesis_consumption.py | 6 |
| test_hypothesis_promote.py | 6 |
| test_idor_four_leg_wiring.py | 6 |
| test_js_triage.py | 6 |
| test_lab_base_guard.py | 6 |
| test_local_filter_evidence_kinds.py | 6 |
| test_lockfile_promise_is_honest.py | 6 |
| test_onchain_adapter.py | 6 |
| test_oob_url_probe.py | 6 |
| test_poc_generator.py | 6 |
| test_predicate_coverage.py | 6 |
| test_rate_limit_scan_gate.py | 6 |
| test_react_tool_loop.py | 6 |
| test_report_noise_breakdown.py | 6 |
| test_safe_negatives_no_fp.py | 6 |
| test_safe_request_kwargs_collision.py | 6 |
| test_severity_verdict_split_guard.py | 6 |
| test_shared_session_lease_guard.py | 6 |
| test_single_side_unauthorized.py | 6 |
| test_sp17_export.py | 6 |
| test_state_chain.py | 6 |
| test_tool_first_mixin.py | 6 |
| test_upload_engine_endpoint_pool.py | 6 |
| test_verify_cross_config_guard.py | 6 |
| test_verify_double_count_fix.py | 6 |
| test_waf_origin_discovery.py | 6 |
| test_agent_audit_trail.py | 5 |
| test_auth_crawl_e2e.py | 5 |
| test_bounty_export.py | 5 |
| test_budget_wiring_p02.py | 5 |
| test_capability_chains_dispatchable.py | 5 |
| test_chain_exec_expand.py | 5 |
| test_cors_engine_budget.py | 5 |
| test_dedup_channel_guard.py | 5 |
| test_denylist_eval.py | 5 |
| test_engine_allowlist_empty_guard.py | 5 |
| test_engine_reachability_single_source.py | 5 |
| test_evidence_completeness.py | 5 |
| test_execution_witness.py | 5 |
| test_experiment_protocol_isolation.py | 5 |
| test_gt_matrix_plan.py | 5 |
| test_header_case_guard.py | 5 |
| test_human_in_the_loop.py | 5 |
| test_identity_value_resolution.py | 5 |
| test_idor_verify_signal_branch.py | 5 |
| test_js_library_cve_concurrency.py | 5 |
| test_lfi_log_poisoning.py | 5 |
| test_loopback_budget_exempt.py | 5 |
| test_mock_when_grammar.py | 5 |
| test_origin_wiring_guard.py | 5 |
| test_parsing_shadow.py | 5 |
| test_php_type_juggling.py | 5 |
| test_prompt_registry_guard.py | 5 |
| test_react_trigger.py | 5 |
| test_recon_p0_group_liveness.py | 5 |
| test_report_format_consistency.py | 5 |
| test_single_side_idor.py | 5 |
| test_skill_payload_bridge.py | 5 |
| test_sp15_param_mining_e2e.py | 5 |
| test_sp18_flywheel.py | 5 |
| test_sp18_orch_observability.py | 5 |
| test_sp26_report_diff.py | 5 |
| test_spa_render_e2e.py | 5 |
| test_spring_actuator_engine.py | 5 |
| test_sqli_truncation.py | 5 |
| test_stream_verify_recheck_bound.py | 5 |
| test_symbolic_pipeline.py | 5 |
| test_tool_cancel_and_repro_keys_guard.py | 5 |
| test_upload_hidden_fields.py | 5 |
| test_verdict_grading.py | 5 |
| test_verify_double_count.py | 5 |
| test_verify_phase_no_skip.py | 5 |
| test_veteran_lane_e2e.py | 5 |
| test_vphr_perturbation.py | 5 |
| test_xss_reflection_fail_closed.py | 5 |
| test_baseline_change_guard.py | 4 |
| test_batch_verify_insufficient_guard.py | 4 |
| test_benchmark_offline_guard.py | 4 |
| test_bundle_tool_first_gap.py | 4 |
| test_dag_retry.py | 4 |
| test_default_credential_baseline.py | 4 |
| test_degradation_state.py | 4 |
| test_endpoint_discovery_dedup.py | 4 |
| test_engine_schema.py | 4 |
| test_engine_tool_coverage.py | 4 |
| test_fastjson_log4shell.py | 4 |
| test_ffuf_silent_output_guard.py | 4 |
| test_form_post_wiring_guard.py | 4 |
| test_go_buildinfo_seam.py | 4 |
| test_idor_four_leg_positive_fixture.py | 4 |
| test_incident_regression_coverage.py | 4 |
| test_kb_poison_experiment.py | 4 |
| test_lab_exemption.py | 4 |
| test_license_declaration_is_consistent.py | 4 |
| test_no_chinese_comments_guard.py | 4 |
| test_no_phantom_response_equivalence.py | 4 |
| test_openapi_contract.py | 4 |
| test_ownership_freshness.py | 4 |
| test_param_hint_dispatch.py | 4 |
| test_playbook_domains.py | 4 |
| test_priv_esc_planner.py | 4 |
| test_queue_starvation.py | 4 |
| test_quota_telemetry.py | 4 |
| test_re_static_partial_failure.py | 4 |
| test_recon_liveness_gate.py | 4 |
| test_run_tool_three_state_behavior.py | 4 |
| test_session_hex_structure.py | 4 |
| test_settings_dead_contract.py | 4 |
| test_source_code_leak_tool_first.py | 4 |
| test_sp19_rce_confirm.py | 4 |
| test_stream_verify_window.py | 4 |
| test_target_anti_scan_baseline.py | 4 |
| test_xss_origin_gate.py | 4 |
| test_authz_positive_env.py | 3 |
| test_browser_agent_browsers_path.py | 3 |
| test_capability_audit.py | 3 |
| test_catch_all_coverage.py | 3 |
| test_ci_workflow.py | 3 |
| test_cmdi_wildcard_probe.py | 3 |
| test_confirm_scoring.py | 3 |
| test_crawler_fetch_failure_guard.py | 3 |
| test_dead_export_guard.py | 3 |
| test_deep_chimera.py | 3 |
| test_deser_cookie_probe.py | 3 |
| test_endpoint_param_chain_real_taskgen.py | 3 |
| test_engine_count_snapshot_guard.py | 3 |
| test_engine_deadline_determinism_h.py | 3 |
| test_experiment_loop_real_data.py | 3 |
| test_graphql_endpoint_audit.py | 3 |
| test_info_leak_rootpage.py | 3 |
| test_js_crypto_restore.py | 3 |
| test_js_endpoint_consumption.py | 3 |
| test_lessons.py | 3 |
| test_oauth_redirect_bypass.py | 3 |
| test_param_bundle_protected.py | 3 |
| test_pricing_is_defensible.py | 3 |
| test_protocol_fuzz_baseline.py | 3 |
| test_recon_gau_timeout.py | 3 |
| test_safe_request_sentinel_contract.py | 3 |
| test_scan_exit_hang.py | 3 |
| test_slug_p25_tail.py | 3 |
| test_sqli_auth_bypass.py | 3 |
| test_ssrf_guard_selfproof.py | 3 |
| test_time_based_recheck.py | 3 |
| test_wellknown_probe_loss.py | 3 |
| test_autofix_bom.py | 2 |
| test_cloud_metrics_overlap.py | 2 |
| test_css_exfiltration.py | 2 |
| test_deser_cookie_vector.py | 2 |
| test_engine_confidence_field.py | 2 |
| test_engine_inventory.py | 2 |
| test_gt_mapping_real_names.py | 2 |
| test_holdout_identity_gate.py | 2 |
| test_interop_burp.py | 2 |
| test_manual_review_report.py | 2 |
| test_mcp_manifest_freshness.py | 2 |
| test_noqa_ble001_has_reason.py | 2 |
| test_nosql_joint_gate.py | 2 |
| test_policy_doc_guards.py | 2 |
| test_react_dive_overall_budget.py | 2 |
| test_sp21_export_real.py | 2 |
| test_tempdir_repair.py | 2 |
| test_template_file_granularity.py | 2 |
| test_utils_obfuscate.py | 2 |
| test_waf_budget_adapter.py | 2 |
| test_cli_dispatch_guard.py | 1 |
| test_engine_fixtures.py | 1 |
| test_mark_fp_e2e.py | 1 |

## 深度缺口引擎名单（严格口径：17 个引擎缺 deep 行为级测试）

> DEPTH 总数只回答「有多少」，本表回答「缺哪些」（audit-test ①-1：此前该维度
> 只报数字不出名单 ⇒ 缺口不可执行）。判据与 DEPTH 同源：引擎类名未被名含
> `_deep_` 的测试**真实调用+真实断言**命中，且注册名不在 fixture 深度正例集
> ⇒ 入表。优先补测候选 = `DEEP_GAP_TOP_CANDIDATES`（BACKLOG_LEDGER P0-4）。

| 引擎名 | 文件 | 类 | Top候选 |
|---|---|---|---|
| `ad_enum` | ad_enum_engine.py | ADEnumEngine |  |
| `schema_fuzz` | api_security_engines.py | SchemaFuzzEngine |  |
| `authz_idor` | auth_credential_engines.py | AuthzIDOREngine |  |
| `business_probe` | business_logic_engine.py | BusinessLogicEngine |  |
| `cross_subdomain` | cross_subdomain_engines.py | CrossSubdomainEngine |  |
| `dependency_manifest` | dependency_manifest_engine.py | DependencyManifestEngine |  |
| `form_post_probe` | form_post_engines.py | FormPostEngine |  |
| `form_stored_xss` | form_post_engines.py | FormStoredXSSEngine |  |
| `iac_misconfig` | iac_misconfig_engine.py | IacMisconfigEngine |  |
| `mobile_static` | mobile_static_engine.py | MobileStaticEngine |  |
| `ot_probe` | ot_probe_engine.py | OTProbeEngine |  |
| `phishing_domain` | phishing_domain_engine.py | PhishingDomainEngine |  |
| `protocol_fuzz` | protocol_fuzz_engine.py | ProtocolFuzzEngine |  |
| `re_static` | re_static_engine.py | REStaticEngine |  |
| `redis_unauth` | redis_probe_engine.py | RedisUnauthEngine |  |
| `second_order_injection` | second_order_injection_engines.py | SecondOrderInjectionEngine |  |
| `stored_param_chain` | stored_param_chain_engines.py | StoredParamChainEngine |  |

## 引擎测试 gap（0 个从未被测试提及）

| 引擎名 | 文件 | 类 |
|---|---|---|

## 补齐计划（与 G.1 联动，不重复造轮子）

1. **引擎类 gap 优先用 G.1 的 fixture + benchmark 补**：`scripts/benchmark.py` 已支持注入式 mock，给一个引擎加正反例只需在 `tests/fixtures/engines/` 加一个 YAML，无需真实靶场，也无需写 pytest 样板。
2. **关键模块 gap 补单元测试**：上表标「否」的模块优先补（尤其 `danger_guard`、`verification_gateway`、`audit_receipt` 属安全与合规敏感路径）。
3. **不盲目堆测例**：先补「能证明正确性」的最小集合，再随 bug 回归逐步增厚。
