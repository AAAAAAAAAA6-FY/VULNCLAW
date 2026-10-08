# 回归验收凭证 20261009_074303

- **结论**：✅ 全绿
- **标签**：样本型引擎生产者接线（artifact_scan 端到端）
- **提交**：`f16317c9`（有未提交改动(src/tests/scripts)）
- **时间**：2026-10-09 07:43:04

## 计数

| 项 | 值 |
|---|---|
| tests | 3982 |
| failures | 0 |
| errors | 0 |
| skipped | 25 |

## 凭证（可事后复核）

- **junitxml 原件**：`_runtime_cache\verify\regression_artifact_producer.xml`（481,856 字节，**不入 git**，位于 `_runtime_cache` **子目录**——归档只扫根目录散落文件，子目录不在范围内）
- **sha256**：`659d5d09f924ddec3c6b12c52fb7a271084b511fee7e1c08cf22d856437ffac7`

复核方式：

```bash
sha256sum regression_artifact_producer.xml   # 应等于上面的 sha256
```

- **生成命令**：

```bash
python scripts/regression_credential.py --out _runtime_cache\verify\regression_artifact_producer.xml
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
