# 回归验收凭证 20261009_060441

- **结论**：❌ 1F+0E
- **标签**：移动端 static + 内网 AD 双引擎交付（守卫 57 项 / 变异 10+10 KILLED / 接线修复）
- **提交**：`83b5d05d`（有未提交改动(src/tests/scripts)）
- **时间**：2026-10-09 06:04:41

## 计数

| 项 | 值 |
|---|---|
| tests | 3948 |
| failures | 1 |
| errors | 0 |
| skipped | 25 |

## 凭证（可事后复核）

- **junitxml 原件**：`_runtime_cache\verify\regression_mobile_ad_20261009.xml`（478,551 字节，**不入 git**，位于 `_runtime_cache` **子目录**——归档只扫根目录散落文件，子目录不在范围内）
- **sha256**：`87b927f8e3b6ed46d1ef6fe3e62e00f95b3b28dc12d5d026686c133abbf5bbca`

复核方式：

```bash
sha256sum regression_mobile_ad_20261009.xml   # 应等于上面的 sha256
```

- **生成命令**：

```bash
python scripts/regression_credential.py --out _runtime_cache\verify\regression_mobile_ad_20261009.xml
```

## 失败项清单

1. `tests.test_engines_core.TestEngineSchedulingReachability::test_every_registered_engine_is_statically_scheduled`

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
