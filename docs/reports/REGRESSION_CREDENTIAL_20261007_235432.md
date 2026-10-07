# 回归验收凭证 20261007_235432

- **结论**：✅ 全绿
- **标签**：T4-1 修复后(commit 73be41ba + 基线修正 eee59905)
- **提交**：`eee59905`（有未提交改动(src/tests/scripts)）
- **时间**：2026-10-07 23:54:33

## 计数

| 项 | 值 |
|---|---|
| tests | 3786 |
| failures | 0 |
| errors | 0 |
| skipped | 25 |

## 凭证（可事后复核）

- **junitxml 原件**：`_runtime_cache\verify\t4_after.xml`（456,273 字节，**不入 git**，位于 `_runtime_cache` **子目录**——归档只扫根目录散落文件，子目录不在范围内）
- **sha256**：`d490bcb5aa6b01b787727ba78017c58eb8d28294919ec9a2d5eb1a60fa40e0ed`

复核方式：

```bash
sha256sum t4_after.xml   # 应等于上面的 sha256
```

- **生成命令**：

```bash
python scripts/regression_credential.py --from-existing _runtime_cache/verify/t4_after.xml
```

## 失败项清单

无。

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
