# 回归验收凭证 20261009_003947

- **结论**：❌ 1F+0E
- **标签**：第1批 A+B 第二次全量(3820/1F)：与凭证那次同代码，88→1 再次印证非确定性；唯一真实失败=test_root_is_clean(viz未登记)
- **提交**：`518a866c`（有未提交改动(src/tests/scripts)）
- **时间**：2026-10-09 00:39:48

## 计数

| 项 | 值 |
|---|---|
| tests | 3820 |
| failures | 1 |
| errors | 0 |
| skipped | 25 |

## 凭证（可事后复核）

- **junitxml 原件**：`_runtime_cache\verify\_batch_rerun.xml`（462,144 字节，**不入 git**，位于 `_runtime_cache` **子目录**——归档只扫根目录散落文件，子目录不在范围内）
- **sha256**：`9d349b1109f54622b1c5b22ef5b9d67121ea47d1843ebaf43e09dcb70b66b1d9`

复核方式：

```bash
sha256sum _batch_rerun.xml   # 应等于上面的 sha256
```

- **生成命令**：

```bash
python scripts/regression_credential.py --from-existing _runtime_cache/verify/_batch_rerun.xml
```

## 失败项清单

1. `tests.test_layout_guard::test_root_is_clean`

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
