# 事故：报告归档里 1 份 `null` 成员打断整条报告兜底链（2026-11-01）

## 症状

两个看似无关的测试同时红：

1. `tests/test_denylist_eval.py:59 test_config_hash_differs_by_denylist`
   → `AssertionError: ('', '')`（`--no-scan --config-hash` 一行输出都没有）
2. `tests/test_field_resolution_unification.py:93 test_metrics_ecr_matches_adjudication_on_archive`
   → `AttributeError: 'NoneType' object has no attribute 'get'`

## 定位

`detect_regression.py --no-scan --config-hash` 手跑，日志给出完整链路：

```
[regression] ⚠️ 归档兜底失败：'NoneType' object has no attribute 'get'
[regression] 未找到报告 JSON（...\_runtime_cache\reports，归档亦无）
exit code 1
```

根因在归档内容本身：`_runtime_cache/reports/reports_archive.zip` 共 **460** 个成员，
其中**恰好 1 份文件的内容是 JSON `null`**：

```
report_http___127_0_0_1_8791_20261030_154445_14924100300.json   →   null
```

`scripts/detect_regression.py:172` 拿到 `_d = json.loads(...)` 之后直接

```python
got = str(_d.get("target") or "").rstrip("/").lower()
```

`json.loads("null")` 返回 `None`（**不抛异常**，所以上游的 `except` 根本接不住），
`None.get` 直接 `AttributeError`，把整条「扫目录 → 扫归档」兜底链打断 ⇒ 一个 null
成员让 460 个成员里剩下 459 个全部读不到。同一个 bug 独立命中
`scripts/judgment_metrics.py:65` `out.extend(list(d.get("vulnerabilities") or []))`。

## 修复

两处各加一道类型守卫，紧跟在 `json.loads` 之后：

```python
if not isinstance(_d, dict):
    continue        # 归档成员可能是 null / 数组 / 标量，跳过而不是中断整轮
```

- `scripts/detect_regression.py`（变量名 `_d`）
- `scripts/judgment_metrics.py`（变量名 `d`）

## 验证

- `detect_regression.py --no-scan --config-hash` → EXIT=0，`配置指纹(config-hash): 2a960cd9e8c43bd9`
- 同命令加 `--engine-denylist nuclei` → `154f4b02144092e0`（两值不同，`test_config_hash_differs_by_denylist` 语义满足）
- `pytest tests/test_field_resolution_unification.py tests/test_denylist_eval.py -q` → 全绿

## 教训

- **`json.loads("null")` 是合法 JSON**，不抛异常。所有「读一批 JSON 文件」的循环，
  把 `except JSONDecodeError` 当成唯一防线是错的；必须补 `isinstance(x, dict)`。
- **一份坏数据能瘫痪整条链**：这里的失败形态不是「少一条」，而是「全都没有」。
  兜底逻辑遍历多个来源时，单成员异常必须 `continue`，不能上抛。
- 归档是运行时产物（`_runtime_cache/`，已 gitignore），**不能靠「清理一下就好」**；
  容错要写进代码，否则下一次归档再进一份 null 又会复现。
- 两个症状（无输出 / NoneType）看起来无关，实际同源。定位时先跑单条命令看日志，
  比逐个读测试代码快。

## 后续（未做）

1. 归档写入侧加校验：`report_generator` 落盘前确认 payload 是 dict 且含 `target`，
   把 null 成员挡在源头。
2. 给「归档兜底」加计数日志（`扫描 N 个成员，跳过 M 个非 dict`），让静默跳过可观测。
