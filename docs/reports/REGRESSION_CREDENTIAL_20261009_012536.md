# 回归验收凭证 20261009_012536

- **结论**：✅ 全绿
- **标签**：第1批A+B冻结验收: 3820/0F/0E; HEAD=dda96eb6; src/tests/scripts 指纹跑前跑后一致(8b8248a1) 自证冻结
- **提交**：`dda96eb6`（有未提交改动(src/tests/scripts)）
- **时间**：2026-10-09 01:25:36

## 计数

| 项 | 值 |
|---|---|
| tests | 3820 |
| failures | 0 |
| errors | 0 |
| skipped | 25 |

## 凭证（可事后复核）

- **junitxml 原件**：`_runtime_cache\verify\ds_batch1_verify2.xml`（461,235 字节，**不入 git**，位于 `_runtime_cache` **子目录**——归档只扫根目录散落文件，子目录不在范围内）
- **sha256**：`cbc5ba4ca19d0dbde2135e38ff596fb1c385667cb09862a7363c0855bcbb5ba9`

复核方式：

```bash
sha256sum ds_batch1_verify2.xml   # 应等于上面的 sha256
```

- **生成命令**：

```bash
python scripts/regression_credential.py --from-existing _runtime_cache/verify/ds_batch1_verify2.xml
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
