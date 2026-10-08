# 回归验收凭证 20261009_063118

- **结论**：✅ 全绿
- **标签**：三引擎交付（RE/移动端/内网AD）+ 调度接线 + 既有 P0（目标级引擎产出被吞）修复 | HEAD d5d13d44
- **提交**：`d5d13d44`（干净）
- **时间**：2026-10-09 06:31:18

## 计数

| 项 | 值 |
|---|---|
| tests | 3963 |
| failures | 0 |
| errors | 0 |
| skipped | 25 |

## 凭证（可事后复核）

- **junitxml 原件**：`_runtime_cache\verify\regression_engines_ad_20261009.xml`（479,356 字节，**不入 git**，位于 `_runtime_cache` **子目录**——归档只扫根目录散落文件，子目录不在范围内）
- **sha256**：`04c7240f09fb6102b9fb92a3da41bbd789a1fd83291f1e5babcbeac8547f66f2`

复核方式：

```bash
sha256sum regression_engines_ad_20261009.xml   # 应等于上面的 sha256
```

- **生成命令**：

```bash
python scripts/regression_credential.py --out _runtime_cache\verify\regression_engines_ad_20261009.xml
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
