# 回归验收凭证 —— 总索引

> 本文件是 `docs/reports/REGRESSION_CREDENTIAL_*.md` 的**唯一入口**。
> 数据全部由 `scripts` 从各凭证原件抽取，**不手抄**。
> 重新生成：`python _runtime_cache/verify/_gen_cred_index.py`

- 凭证总数：**15**（成功 10 / 失败 5）
- 覆盖区间：20261007_235426 → 20261011_002843
- 测试规模增长：3777 → 4404

## 一、时间线总表

| # | 凭证 | HEAD | tests | F | E | skip | 结论 |
|---|---|---|---|---|---|---|---|
| 1 | [`REGRESSION_CREDENTIAL_20261007_235426.md`](../reports/REGRESSION_CREDENTIAL_20261007_235426.md) | `eee59905` | 3777 | 6 | 4 | 25 | ❌ 6F+4E |
| 2 | [`REGRESSION_CREDENTIAL_20261007_235432.md`](../reports/REGRESSION_CREDENTIAL_20261007_235432.md) | `eee59905` | 3786 | 0 | 0 | 25 | ✅ 全绿 |
| 3 | [`REGRESSION_CREDENTIAL_20261008_024905.md`](../reports/REGRESSION_CREDENTIAL_20261008_024905.md) | `6e19ccc2` | 3797 | 72 | 10 | 26 | ❌ 72F+10E |
| 4 | [`REGRESSION_CREDENTIAL_20261008_123831.md`](../reports/REGRESSION_CREDENTIAL_20261008_123831.md) | `6e19ccc2` | 3796 | 0 | 0 | 25 | ✅ 全绿 |
| 5 | [`REGRESSION_CREDENTIAL_20261009_001057.md`](../reports/REGRESSION_CREDENTIAL_20261009_001057.md) | `518a866c` | 3821 | 76 | 12 | 26 | ❌ 76F+12E |
| 6 | [`REGRESSION_CREDENTIAL_20261009_003947.md`](../reports/REGRESSION_CREDENTIAL_20261009_003947.md) | `518a866c` | 3820 | 1 | 0 | 25 | ❌ 1F+0E |
| 7 | [`REGRESSION_CREDENTIAL_20261009_012536.md`](../reports/REGRESSION_CREDENTIAL_20261009_012536.md) | `dda96eb6` | 3820 | 0 | 0 | 25 | ✅ 全绿 |
| 8 | [`REGRESSION_CREDENTIAL_20261009_043753.md`](../reports/REGRESSION_CREDENTIAL_20261009_043753.md) | `f422f192` | 3869 | 0 | 0 | 25 | ✅ 全绿 |
| 9 | [`REGRESSION_CREDENTIAL_20261009_060441.md`](../reports/REGRESSION_CREDENTIAL_20261009_060441.md) | `83b5d05d` | 3948 | 1 | 0 | 25 | ❌ 1F+0E |
| 10 | [`REGRESSION_CREDENTIAL_20261009_063118.md`](../reports/REGRESSION_CREDENTIAL_20261009_063118.md) | `d5d13d44` | 3963 | 0 | 0 | 25 | ✅ 全绿 |
| 11 | [`REGRESSION_CREDENTIAL_20261009_074303.md`](../reports/REGRESSION_CREDENTIAL_20261009_074303.md) | `f16317c9` | 3982 | 0 | 0 | 25 | ✅ 全绿 |
| 12 | [`REGRESSION_CREDENTIAL_20261009_080908.md`](../reports/REGRESSION_CREDENTIAL_20261009_080908.md) | `5f979ba0` | 3986 | 0 | 0 | 25 | ✅ 全绿 |
| 13 | [`REGRESSION_CREDENTIAL_20261009_124425.md`](../reports/REGRESSION_CREDENTIAL_20261009_124425.md) | `8baafff1` | 3995 | 0 | 0 | 25 | ✅ 全绿 |
| 14 | [`REGRESSION_CREDENTIAL_20261009_224811.md`](../reports/REGRESSION_CREDENTIAL_20261009_224811.md) | `c5d3c14a` | 4018 | 0 | 0 | 25 | ✅ 全绿 |
| 15 | [`REGRESSION_CREDENTIAL_20261011_002843.md`](../reports/REGRESSION_CREDENTIAL_20261011_002843.md) | `40494f92` | 4404 | 0 | 0 | 25 | ✅ 全绿 |

## 二、逐份明细（含 sha256，可事后复核）

### 20261007_235426 — ❌ 6F+4E

- 文件：[`REGRESSION_CREDENTIAL_20261007_235426.md`](../reports/REGRESSION_CREDENTIAL_20261007_235426.md)（2,637 B）
- HEAD：`eee59905`
- 计数：tests=3777 failures=6 errors=4 skipped=25
- junitxml sha256：`de02f65ee10c9de706a7be17f4f4759e4f4a06a98c405b8d8830b496191b0fa6`
- 标签：T4-1 修复前基线(commit dc5581a6 代码)

### 20261007_235432 — ✅ 全绿

- 文件：[`REGRESSION_CREDENTIAL_20261007_235432.md`](../reports/REGRESSION_CREDENTIAL_20261007_235432.md)（1,672 B）
- HEAD：`eee59905`
- 计数：tests=3786 failures=0 errors=0 skipped=25
- junitxml sha256：`d490bcb5aa6b01b787727ba78017c58eb8d28294919ec9a2d5eb1a60fa40e0ed`
- 标签：T4-1 修复后(commit 73be41ba + 基线修正 eee59905)

### 20261008_024905 — ❌ 72F+10E

- 文件：[`REGRESSION_CREDENTIAL_20261008_024905.md`](../reports/REGRESSION_CREDENTIAL_20261008_024905.md)（8,668 B）
- HEAD：`6e19ccc2`
- 计数：tests=3797 failures=72 errors=10 skipped=26
- junitxml sha256：`dddfd868ea29095835d88f0d21cef0e4ce28107cbf402a0a95a1fcd6b29b10ec`
- 标签：批次1-3收口(P1-4完成+豁免清单+T4-2定案)

### 20261008_123831 — ✅ 全绿

- 文件：[`REGRESSION_CREDENTIAL_20261008_123831.md`](../reports/REGRESSION_CREDENTIAL_20261008_123831.md)（1,732 B）
- HEAD：`6e19ccc2`
- 计数：tests=3796 failures=0 errors=0 skipped=25
- junitxml sha256：`1bd2d51ae88b2e0ca357a1903bf06861793ab86e9afba2fe6a2f1854672fbb1b`
- 标签：批次1-3收口（第二次全量：3796/0F/0E；与第一次同集合但82F形成非确定性对照）

### 20261009_001057 — ❌ 76F+12E

- 文件：[`REGRESSION_CREDENTIAL_20261009_001057.md`](../reports/REGRESSION_CREDENTIAL_20261009_001057.md)（9,205 B）
- HEAD：`518a866c`
- 计数：tests=3821 failures=76 errors=12 skipped=26
- junitxml sha256：`1ffdd98b663226ceabe1d302db13491b13ebcab6bf6030c747270cff8c64a950`
- 标签：第1批 A+B(High): mark_task_done时机 + 去重键口径统一

### 20261009_003947 — ❌ 1F+0E

- 文件：[`REGRESSION_CREDENTIAL_20261009_003947.md`](../reports/REGRESSION_CREDENTIAL_20261009_003947.md)（1,922 B）
- HEAD：`518a866c`
- 计数：tests=3820 failures=1 errors=0 skipped=25
- junitxml sha256：`9d349b1109f54622b1c5b22ef5b9d67121ea47d1843ebaf43e09dcb70b66b1d9`
- 标签：第1批 A+B 第二次全量(3820/1F)：与凭证那次同代码，88→1 再次印证非确定性；唯一真实失败=test_root_is_clean(viz未登记)

### 20261009_012536 — ✅ 全绿

- 文件：[`REGRESSION_CREDENTIAL_20261009_012536.md`](../reports/REGRESSION_CREDENTIAL_20261009_012536.md)（1,760 B）
- HEAD：`dda96eb6`
- 计数：tests=3820 failures=0 errors=0 skipped=25
- junitxml sha256：`cbc5ba4ca19d0dbde2135e38ff596fb1c385667cb09862a7363c0855bcbb5ba9`
- 标签：第1批A+B冻结验收: 3820/0F/0E; HEAD=dda96eb6; src/tests/scripts 指纹跑前跑后一致(8b8248a1) 自证冻结

### 20261009_043753 — ✅ 全绿

- 文件：[`REGRESSION_CREDENTIAL_20261009_043753.md`](../reports/REGRESSION_CREDENTIAL_20261009_043753.md)（1,715 B）
- HEAD：`f422f192`
- 计数：tests=3869 failures=0 errors=0 skipped=25
- junitxml sha256：`fb2f53181ab6818ca1a35723934c204f2f276eafbfc026a973623e00400db0e0`
- 标签：f422f192 吞异常可见性修复（4处+1处MED）全量验收 —— 冻结自证成立(FP/HEAD unchanged)

### 20261009_060441 — ❌ 1F+0E

- 文件：[`REGRESSION_CREDENTIAL_20261009_060441.md`](../reports/REGRESSION_CREDENTIAL_20261009_060441.md)（1,979 B）
- HEAD：`83b5d05d`
- 计数：tests=3948 failures=1 errors=0 skipped=25
- junitxml sha256：`87b927f8e3b6ed46d1ef6fe3e62e00f95b3b28dc12d5d026686c133abbf5bbca`
- 标签：移动端 static + 内网 AD 双引擎交付（守卫 57 项 / 变异 10+10 KILLED / 接线修复）

### 20261009_063118 — ✅ 全绿

- 文件：[`REGRESSION_CREDENTIAL_20261009_063118.md`](../reports/REGRESSION_CREDENTIAL_20261009_063118.md)（1,765 B）
- HEAD：`d5d13d44`
- 计数：tests=3963 failures=0 errors=0 skipped=25
- junitxml sha256：`04c7240f09fb6102b9fb92a3da41bbd789a1fd83291f1e5babcbeac8547f66f2`
- 标签：三引擎交付（RE/移动端/内网AD）+ 调度接线 + 既有 P0（目标级引擎产出被吞）修复 | HEAD d5d13d44

### 20261009_074303 — ✅ 全绿

- 文件：[`REGRESSION_CREDENTIAL_20261009_074303.md`](../reports/REGRESSION_CREDENTIAL_20261009_074303.md)（1,726 B）
- HEAD：`f16317c9`
- 计数：tests=3982 failures=0 errors=0 skipped=25
- junitxml sha256：`659d5d09f924ddec3c6b12c52fb7a271084b511fee7e1c08cf22d856437ffac7`
- 标签：样本型引擎生产者接线（artifact_scan 端到端）

### 20261009_080908 — ✅ 全绿

- 文件：[`REGRESSION_CREDENTIAL_20261009_080908.md`](../reports/REGRESSION_CREDENTIAL_20261009_080908.md)（1,740 B）
- HEAD：`5f979ba0`
- 计数：tests=3986 failures=0 errors=0 skipped=25
- junitxml sha256：`dbd24455679d58a327e2693f3f06491085b5f949f8e44c0785c1ce662c876d1e`
- 标签：phase 绑定完整性常驻守卫（每个 self.X() 都必须可解析）

### 20261009_124425 — ✅ 全绿

- 文件：[`REGRESSION_CREDENTIAL_20261009_124425.md`](../reports/REGRESSION_CREDENTIAL_20261009_124425.md)（1,722 B）
- HEAD：`8baafff1`
- 计数：tests=3995 failures=0 errors=0 skipped=25
- junitxml sha256：`38f1ff0fedb60810f9388e3ba4a6841824085302962fd6ec6bf597b4f1ec40d3`
- 标签：docs/reports 生成物新鲜度守卫（缺陷 J）+ fixture_branch_audit --out 回正

### 20261009_224811 — ✅ 全绿

- 文件：[`REGRESSION_CREDENTIAL_20261009_224811.md`](../reports/REGRESSION_CREDENTIAL_20261009_224811.md)（1,712 B）
- HEAD：`c5d3c14a`
- 计数：tests=4018 failures=0 errors=0 skipped=25
- junitxml sha256：`565b7d974eae6d1518db4a98cb51fda5114cb68dbeaf036f524145a3ebfbe107`
- 标签：LIEF/YARA-X OSS 接入 + 机器状态快照政策（c5d3c14a）全量回归干净复跑

### 20261011_002843 — ✅ 全绿

- 文件：[`REGRESSION_CREDENTIAL_20261011_002843.md`](../reports/REGRESSION_CREDENTIAL_20261011_002843.md)（1,646 B）
- HEAD：`40494f92`
- 计数：tests=4404 failures=0 errors=0 skipped=25
- junitxml sha256：`dd1f1d8b4290d541e25d9c4f6697f8e3052f8207ec1c045fba0882ca3b570582`
- 标签：P0修复 R1/R2/R3 收口 + FOFA 真接线（HEAD 40494f92）

## 三、⚠️ 失败态凭证的**价值**（不要删）

失败态凭证不是垃圾 —— 它们是**测试套件非确定性**的历史证据：

| 对照 | 同代码两次跑 | 结果 |
|---|---|---|
| 2026-10-08 | `6e19ccc2` | **72F+10E** → 紧接着 **0F+0E** |
| 2026-10-09 | `518a866c` | **76F+12E** → 紧接着 **1F+0E** |

详见 `docs/records/incidents/2026-10-08-nondeterminism-confirmed.md`。
⇒ **结论**：单独一份「0F」凭证不足以证明代码没问题；
「同一 commit 反复跑出不同结果」本身就是缺陷。这也是本索引存在的理由。

## 四、凭证格式约定

由 `scripts/regression_credential.py` 生成，必须包含：

1. `| tests |` / `| failures |` / `| errors |` 计数
2. junitxml 的 `sha256`（否则无法判断 xml 是否被换过）
3. 对应 HEAD 提交号

守卫：`tests/test_regression_evidence_guard.py`（要求至少一份入 git 且格式完整）。
