# 回归验收凭证 20261011_002843

- **结论**：✅ 全绿
- **标签**：P0修复 R1/R2/R3 收口 + FOFA 真接线（HEAD 40494f92）
- **提交**：`40494f92`（干净）
- **时间**：2026-10-11 00:28:43

## 计数

| 项 | 值 |
|---|---|
| tests | 4404 |
| failures | 0 |
| errors | 0 |
| skipped | 25 |

## 凭证（可事后复核）

- **junitxml 原件**：`_runtime_cache\verify\_r3_full.xml`（535,362 字节，**不入 git**，位于 `_runtime_cache` **子目录**——归档只扫根目录散落文件，子目录不在范围内）
- **sha256**：`dd1f1d8b4290d541e25d9c4f6697f8e3052f8207ec1c045fba0882ca3b570582`

复核方式：

```bash
sha256sum _r3_full.xml   # 应等于上面的 sha256
```

- **生成命令**：

```bash
python scripts/regression_credential.py --from-existing _runtime_cache\verify\_r3_full.xml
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
