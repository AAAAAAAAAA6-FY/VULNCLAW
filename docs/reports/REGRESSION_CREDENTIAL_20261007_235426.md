# 回归验收凭证 20261007_235426

- **结论**：❌ 6F+4E
- **标签**：T4-1 修复前基线(commit dc5581a6 代码)
- **提交**：`eee59905`（有未提交改动(src/tests/scripts)）
- **时间**：2026-10-07 23:54:26

## 计数

| 项 | 值 |
|---|---|
| tests | 3777 |
| failures | 6 |
| errors | 4 |
| skipped | 25 |

## 凭证（可事后复核）

- **junitxml 原件**：`_runtime_cache\verify\t4_baseline.xml`（529,870 字节，**不入 git**，位于 `_runtime_cache` **子目录**——归档只扫根目录散落文件，子目录不在范围内）
- **sha256**：`de02f65ee10c9de706a7be17f4f4759e4f4a06a98c405b8d8830b496191b0fa6`

复核方式：

```bash
sha256sum t4_baseline.xml   # 应等于上面的 sha256
```

- **生成命令**：

```bash
python scripts/regression_credential.py --from-existing _runtime_cache/verify/t4_baseline.xml
```

## 失败项清单

1. `tests.test_core_imports.TestSessionManagerExitCleanup::test_wrapper_always_closes_even_when_scan_raises`
2. `tests.test_core_imports.TestSessionManagerExitCleanup::test_wrapper_closes_manager_on_success`
3. `tests.test_layout_guard::test_no_runtime_cache_or_pycache_in_src`
4. `tests.test_sast_clone_workspace_scan::test_clone_workspace_is_gitignored`
5. `tests.test_sast_clone_workspace_scan::test_semgrep_detects_vuln_in_clone_workspace`
6. `tests.test_sast_clone_workspace_scan::test_semgrep_normalized_fields_are_populated`
7. `tests.test_sast_clone_workspace_scan::test_zero_files_scanned_does_not_log_success`
8. `tests.test_sast_clone_workspace_scan::test_real_scan_logs_success_with_file_count`
9. `tests.test_tool_path_resolution::test_no_duplicated_venv_lookup_block`
10. `tests.test_tool_wiring_regressions::test_direct_subprocess_calls_do_not_grow`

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
