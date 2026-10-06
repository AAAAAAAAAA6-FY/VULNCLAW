# 归档撑爆磁盘事故（2026-10-06 P0）

> **现象**：C 盘从 0 GB 涨到 **121.3 GB**，磁盘写满；
> pytest 连临时文件都写不了 ⇒ 变异验证跑不出有效结果。
> **受影响文件**：`_runtime_cache/persistence/archive.zip`（单份）。

---

## 一、根因：**不是"阈值缺失"，是调用方漏传参数**

派工判断是「`keep_persistence` 限制的是保留几份，不是每份多大 ⇒ 无上限增长」。
**实测推翻**：`RUNTIME_ROLL_MAX_MB=256` 的轮转机制**一直存在且配置正确**
（`utils.py::_roll_if_oversize`，2026-09-22 加的），阈值、轮转、保留数、INFO 日志都在。

真根因是**一行漏传**：

```python
# utils.py::_zip_into
_roll_if_oversize(target)        # ← files 缺省 = ()
```

而 `_roll_if_oversize` 的判据是：

```python
_add = sum(os.path.getsize(p) for p in files)   # files 为空 ⇒ _add = 0
if (_cur + _add) <= _max_mb * 1048576:
    return                                       # 不轮转
```

⇒ 判据退化成「**现有归档体积 + 0 > 256MB**」
⇒ 只看追加**之前**的体积；追加**之后**没有任何再检查
⇒ 单轮就能从 0 涨到 121 GB，**全程无任何告警**。

⇒ 🔑 **阈值存在 ≠ 阈值生效**。这是今天"声明≠接线"家族的又一实例，
只是这次声明与实现都在同一个文件里、看起来"很完整"。

---

## 二、本轮修出4 个缺陷（其中 1 个是我自己引入的）

### ① P0 根因：`_zip_into` 漏传 `files`

```python
_roll_if_oversize(target, files)   # 修正
```

### ② 缺「追加后」兜底核对

只在追加前预判不够（判据依赖 files 列表，异常路径仍可能超出）。
新增 `_enforce_archive_budget(target)`：追加后核对实际体积，超限即轮转。

### ③ 🔴 轮转/超限告警是 `logger.info` ⇒ 默认不可见

这是"静默撑爆"的**直接原因**：整个事故里「归档在长大/在轮转」只打过 INFO。
用户看到的是「C 盘突然满了」，而不是「归档超限了」。
**INFO 默认不可见 = 等于没有告警。** ⇒ 两处升为 `logger.warning`。

### ④ 🔴🔴 归档失败 `except: pass` ⇒ 计数说已归档、数据其实丢了

实测症状（在我加完 ①② 之后）：

```
persistence_merged = 3      ← 计数说归档了 3 个
persistence/ 只剩 f3.db      ← 源文件被删了 3 个
zip 一个都没生成             ← 但归档失败！
日志：0 条 WARNING            ← 完全静默
```

`out[key] += 1` 在写入前就 +1，异常被 `pass` 吞掉 ⇒
**报告说"已归档"，实际过程数据丢失且无任何痕迹。**
⇒ 改为 `except Exception as exc: logger.warning(...)`（保留"不阻断扫描"语义）。

---

## 三、⭐ 一个**我自己引入**的缺陷（守卫抓出来的）

修 ② 时我加了 `_prune_rolls_by_budget`，初版是「轮转包超预算 ⇒ 删除」。
行为守卫立刻报红：

```
压缩后仍有归档超过预算（8 字节）：['persistence\\archive.<ts>.zip=128']
```

追下去发现更严重的后果链：

```
预算 8 KB + 单轮归档 57 KB
⇒ 刚写好的 archive.zip 被轮转成包
⇒ 该包又超预算 ⇒ 被删除            ← 我引入的
⇒ 主文件已被 os.remove            ← 原逻辑
⇒ 这批数据彻底消失，而计数仍显示 persistence_merged: 3（源文件也已删）
```

⇒ 改法：**超预算只告警，不删除**。

> 🔑 **原则：不丢数据 > 不超预算。**
> 磁盘超限是"资源紧张"（可通过清理别处缓解）；
> 数据丢失是"不可恢复"。两者冲突时选后者不可承受的那个。
> 这条已写进代码注释与守卫口径。

**对应地，行为守卫也改了口径**：只断言**主归档文件**不超预算，
**不**断言轮转包（轮转包必然与超限内容同量级）。

---

## 四、守卫（`tests/test_archive_budget.py`，5 项）

| 类型 | 守卫 | 锁什么 |
|---|---|---|
| 结构 | `test_zip_into_passes_files_to_rotation_check` | **P0 根因**：必须传 `files` |
| 结构 | `test_archive_budget_is_enforced_after_append` | 追加后必须有兜底核对 |
| 结构 | `test_archive_oversize_logs_warning_not_info` | 告警必须 WARNING、且不能只打 INFO |
| 行为 | `test_archive_main_file_never_exceeds_budget_end_to_end` | 真造数据跑一遍，主归档不超预算（含正向断言：必须真的产出 zip） |
| 行为 | `test_oversize_is_reported_as_warning_not_silent` | 轮转必须以 WARNING 可见，且带字节数 |

### 写这个守卫时踩的四个坑（全部实测）

| 坑 | 现象 | 修法 |
|---|---|---|
| **猜字段名** | `settings.runtime_cache_dir` → AttributeError | 真实机制是**模块级函数** `utils._runtime_cache_dir()`（按 `__file__` 上溯四级） |
| **1970 时间戳** | `os.utime(p,(0,0))` ⇒ `ValueError: ZIP does not support timestamps before 1980` ⇒ 被 `except: pass` 吞 ⇒ **"一个文件都没归档、计数全 0"** | 用 2020-01-01：既算冷又符合 ZIP 格式 |
| **fixture 走错路径** | 用 `logs/*.log` 做 fixture ⇒ 走 `_append_lines`（文本追加，**不进 zip**）⇒ 触发不到预算检查 | 必须用 `persistence/`（事故里涨到 121 GB 的也正是它） |
| **实例 vs 模块** | `from ... import settings` 拿的是**实例**，写成 `st.settings.xxx` → AttributeError | 直接用 `st.xxx` |

> 🔑 第 2 条最隐蔽：**"计数全 0 + 无报错"** 看起来像"没触发"，
> 实际是"异常被吞了"。与今天 SAST 那次「`return []` 比抛异常更危险」同型。

---

## 五、变异验证

新增 5 条（脚本已扩到 **31 条 × 5 守卫文件**，单轮约 25 分钟，**必须后台跑**）：

```
M27_archive_roll_drops_files_arg          漏传 files（P0 根因回归）
M28_archive_oversize_back_to_info         告警退回 INFO
M29_prune_rolls_deletes_oversize          轮转包超预算即删（丢数据）
M30_drop_post_append_budget_check         去掉追加后核对
M31_archive_failure_back_to_silent        归档失败退回静默
```

⚠️ 本轮首跑**被磁盘写满中断**（pytest 连临时文件都写不了），
修完后需重跑确认 31/31。

---

## 六、方法论：这一轮再次印证的三条

1. 🔑 **"阈值存在"不等于"阈值生效"**。`RUNTIME_ROLL_MAX_MB=256`
   一直配着、日志一直在打、机制看起来完整 —— 但调用方漏传一个参数，
   整套就形同虚设。**判据要看数据流，不看配置项。**

2. 🔑 **INFO 级日志在"事故叙事"里等于不存在**。
   用户经历的是「磁盘突然满了」，不是「归档超限了（INFO）」。
   ⇒ **凡是"资源正在被消耗"的信号，一律 WARNING 起。**

3. 🔑 **守卫会抓出修复者自己的错**。本轮 P0 修复引入的
   "超预算即删"差点造成**数据丢失**（比原缺陷更危险），
   是行为守卫当场报红才拦住。
   ⇒ 这是"先写守卫再宣称修好"的价值，不是走形式。