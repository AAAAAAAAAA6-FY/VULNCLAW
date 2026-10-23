# 2026-10-21 /upload 文件上传漏报（R17 FN）诊断与修复记录

- 作者：upload-miss（队内成员）
- 范围：`/upload?q=` 在 R17 对账里是 23 条 FN 之一（检出率 68.1%）
- 结论：**派发正常，但引擎把 target 当站点根拼路径 + 完全忽略端点池 + 无时间预算 ⇒ 三者叠加导致该端点一个字节都没测到**

---

## 1. GT 与现状

`scripts/local_lab.py:21`：

```python
"/upload?q=": expect=["文件上传"], min_severity=High, tier=hard
```

修前最终报告里与 /upload 有关的只有 4 条 Info 级「发现目录: upload/uploads/upload_tmp」，
没有任何文件上传类 High 及以上 finding。

靶场行为（`scripts/local_lab.py`）：

| 行号 | 行为 |
|---|---|
| `:468-470` | GET `/upload`（或任意含 `/file`、`/import` 的路径）→ 200，body 含 `<form method="post" enctype="multipart/form-data"><input type="file" name="file">` |
| `:673-680` | POST `/upload` → 200，body = `upload success: /uploads/test.txt saved` |
| `:156` | 索引页有 `/upload` 链接 |

对账口径（`scripts/detect_regression.py`）：
- `_match_type`：`alias.lower() in vt or vt in alias.lower()`（双向子串）
- 路径匹配：`ep_path in str(v.get("url",""))`
- 该脚本**不消费** `min_severity`

---

## 2. 引擎与调度链

- 引擎：`src/vulnclaw/engines/input_content_engines.py:41` `class FileUploadEngine(BaseEngine)`，`name = "file_upload"`
- 全局调度：`src/vulnclaw/ai/v100/phases/phases_executor.py:2561-2565` → `engine.scan(target, session, authorities=..., endpoints=_global_scan_endpoints(...))`
- 能力判定：`phases_executor.py:2504-2508` `_scan_overridden = any('scan' in cls.__dict__ ...)` → 本引擎覆写了 `scan`，因此**永不走** `check()` 兜底

---

## 3. 四假设逐个裁决

| 假设 | 裁决 | 证据 |
|---|---|---|
| (a) 引擎只走 `check()`，`check` 对该路径恒返回 None | **不成立** | `FileUploadEngine` 覆写 `scan` ⇒ `scanner.py:307` 走 `scan`，`check()` 只在 param 级链路被调用；且 `check()` 确实产出了那 4 条 Info「发现目录」 |
| (b) 引擎根本没被派到 /upload | **不成立** | `_runtime_cache/reports/coverage.json` 有 30 行 file_upload 记录；`_runtime_cache/logs/all.log` 04:29:01 `📤 测试文件上传端点: http://127.0.0.1:8090/upload` |
| (c) 检出了但类型串与 GT 别名匹配不上 | **不成立** | 产出类型 `文件上传漏洞(...)` / `文件上传-可访问/可执行(...)`，与 GT alias `文件上传` 按双向子串口径匹配成立 |
| (d) 检出了但严重度低于 High | **不成立** | `test_upload()` 一旦命中即 High，`_verify_uploaded_access()` 命中后升 Critical |

### 真根因 (b′)：引擎自身

1. **`discover_endpoints()` 把带路径的 target 当站点根**（修前 `input_content_engines.py:117-167`）：
   ```python
   base = base_url.rstrip('/')
   for path in upload_paths:
       test_url = base + path      # target=http://h:8090/upload ⇒ 探测 /upload/upload、/upload/file …
   ```
   全局调度传进来的 target **正是已发现的上传页** `http://127.0.0.1:8090/upload`，于是 30 个候选全变成 `/upload/xxx` 怪路径，实测 33 个候选 0 命中。
2. **`scan()` 完全忽略 `kwargs["endpoints"]`**（修前 `input_content_engines.py:584` 只调 `discover_endpoints(target, session)`）：recon 早已在端点池里知道 `/upload`，引擎却看不见。
3. **无时间预算**：13~33 个端点 × 每端点 15 个测试文件 × 3 个参数名 + 4 套绕过 + 竞争条件（rps=2 时最坏 45 POST/端点），实测 3~5 分钟，稳定超过 `settings.engine_task_timeout_s`（默认 90s）⇒ `all.log` 04:29:16 `[timeout] 任务执行超时 (90s), 判失败出队(不重试): file_upload/` ⇒ **零 finding**。

---

## 4. 修复（通用能力，不含任何靶场路径或参数名硬编码）

全部改动在 `src/vulnclaw/engines/input_content_engines.py`，5 处定点替换。

| # | 位置 | 改动 |
|---|---|---|
| 1 | import 块 | `import time` |
| 2 | `:31-38` | 新增模块级 `_url_origin(url) -> str`（正则取 `scheme://host[:port]`，解析不出退化为去尾斜杠） |
| 3 | `:54-62` | 新增类级预算常量 `_MAX_UPLOAD_TARGETS = 12` / `_BUDGET_SAFETY = 0.7` / `_TIMEOUT_BUDGET_S = 90.0` |
| 4 | `:138-218` `discover_endpoints()` | 签名加 `extra=None`；候选路径一律相对 **origin** 探测；base 自身也入候选；同 origin 收窄 `extra`；判据抽成 `_looks_like_upload_page()` |
| 5 | `:678-770` `scan()` | 消费 `kwargs["endpoints"]`（经 `_pool_upload_candidates()` 预筛）+ deadline 预算护栏 + `param_name` 取 `self.priority_params[0]` |

### 4.1 `discover_endpoints()`：路径相对 origin

改前（`input_content_engines.py:117-167` @ HEAD）：
```python
async def discover_endpoints(self, base_url: str, session) -> List[str]:
    endpoints = []
    base = base_url.rstrip('/')
    for path in upload_paths:
        test_url = base + path
```

改后（`input_content_engines.py:138-198`）：
```python
async def discover_endpoints(self, base_url: str, session, extra: Optional[List[str]] = None) -> List[str]:
    base = str(base_url or '').split('?')[0].rstrip('/')
    origin = _url_origin(base)
    ...
    for raw in (extra or []):
        ...
        if clean and _url_origin(clean) == origin:   # 同 origin 收窄：绝不把上传请求发到站外
            _add(clean)
    _add(base)
    ...
    for path in upload_paths:
        _add(origin + path)                          # 相对 origin，不是相对 target
```

判据抽成 fail-closed 的 `_looks_like_upload_page()`（`:220-229`），口径与改前一致（`status == 200` 且 body 含 `multipart/form-data` 或 `type="file"`）。

### 4.2 `_pool_upload_candidates()`：消费端点池（`:247-278`）

按 **URL 关键字** 预筛（upload/file/import/avatar/profile/picture/photo/image/media/attach/document/asset），
口径与 `check()` 一致，**绝不猜参数名**；「能不能真的上传」仍由表单 marker 判定 ⇒ fail-closed 不变。

### 4.3 预算护栏（`:231-245`, `:696-714`, `:719-722`）

```python
def _budget_seconds(self) -> float:
    try:
        limit = float(settings.engine_task_timeout_s or self._TIMEOUT_BUDGET_S)
    except (TypeError, ValueError):
        limit = self._TIMEOUT_BUDGET_S
    return max(20.0, limit * self._BUDGET_SAFETY)

@staticmethod
def _expired(deadline: float) -> bool:
    return time.monotonic() >= deadline
```

端点数超 `_MAX_UPLOAD_TARGETS` 时按发现顺序截断（fail-closed：宁少扫不超时不误报）；
每个端点、每套绕过套件、竞争条件前都查 `_expired()`。

---

## 5. 验证

### 5.1 compile

```
python -c "import py_compile; py_compile.compile(r'src/vulnclaw/engines/input_content_engines.py', doraise=True); print('COMPILE OK')"
=> COMPILE OK   (exit 0)
```

### 5.2 靶场直连（`http://127.0.0.1:8090`）

脚本 `_runtime_cache/tmp/uvprobe/verify_upload.py`（用完已删），3 场景，输出 `_runtime_cache/tmp/uvprobe/vu3_out.txt`：

```
budget_seconds = 62.99999999999999
=== SCAN target=/upload -> 4 findings in 64.1s
    type=文件上传-竞争条件 | severity=Medium | url=http://127.0.0.1:8090/upload
    type=文件上传-竞争条件 | severity=Medium | url=http://127.0.0.1:8090/uploads
    type=文件上传-可访问/可执行 | severity=Critical | url=http://127.0.0.1:8090/upload
    type=文件上传-可访问/可执行 | severity=Critical | url=http://127.0.0.1:8090/uploads
=== SCAN target=/upload?q= -> 5 findings in 63.9s
    type=文件上传-竞争条件 | severity=Medium | url=http://127.0.0.1:8090/upload
    type=文件上传-竞争条件 | severity=Medium | url=http://127.0.0.1:8090/uploads
    type=文件上传-可访问/可执行 | severity=Critical | url=http://127.0.0.1:8090/upload
    type=文件上传-可访问/可执行 | severity=Critical | url=http://127.0.0.1:8090/uploads
    type=文件上传-可访问/可执行 | severity=Critical | url=http://127.0.0.1:8090/file
=== SCAN target=root + endpoints=pool -> 3 findings in 24.4s
```

修前这三种形态全部是 0 findings。GT 判据 `expect=["文件上传"], min_severity=High` ⇒
`文件上传-可访问/可执行` 按双向子串匹配 alias `文件上传`，Critical ≥ High，**满足**。

### 5.3 新增离线单测

`tests/test_upload_engine_endpoint_pool.py`（6 条，全离线，monkeypatch `async_get` / `async_post`）：

- `test_scan_consumes_endpoint_pool`：池里的 `/account/avatar` 必须被 POST 实测且产出 `文件上传*` + High/Critical
- `test_scan_probes_paths_relative_to_origin`：target=/upload 时**不得**探测 `/upload/upload`、`/upload/file`，必须探测 `/upload`
- `test_pool_upload_candidates_filters_by_keyword_only`
- `test_discover_endpoints_drops_cross_origin_pool_entries`
- `test_budget_guard_stops_scanning_when_exhausted`
- `test_budget_seconds_scales_with_engine_timeout`

```
python -m pytest tests/test_upload_engine_endpoint_pool.py "tests/test_core_imports.py::TestNoNewGetattrSettingsFallback" -o addopts="" -q --tb=short
=> 8 passed in 8.72s
```

### 5.4 按对账口径（detect_regression._match_type）复核

脚本 `_runtime_cache/tmp/uvprobe2/reconcile_upload.py`（用完已删）直接 import `scripts/detect_regression.py` 的
`_match_type()`，用与对账完全相同的过滤式 `ep_path in url and _match_type(type, expect)` 复核 `/upload?q=`：

```
findings: 3
MATCHED findings (type+url like detect_regression): 3
  type= 文件上传-竞争条件 | severity= Medium | url= http://127.0.0.1:8090/upload
  type= 文件上传-可访问/可执行 | severity= Critical | url= http://127.0.0.1:8090/upload
  type= 文件上传-可访问/可执行 | severity= Critical | url= http://127.0.0.1:8090/uploads
```

⇒ GT `expect=["文件上传"]`（alias `文件上传` 与 type `文件上传-可访问/可执行` 双向子串命中）
且 severity `Critical` ≥ `min_severity=High`，该 FN 在对账口径下判 **TP**。

---

## 6. 过程中我自己引入并修掉的两处回归

1. **棘轮守卫** `tests/test_core_imports.py::TestNoNewGetattrSettingsFallback`：
   我先写的是 `float(getattr(settings, 'engine_task_timeout_s', None) or ...)`，违反「新增 getattr 兜底读取一律失败」。
   改为显式属性 `float(settings.engine_task_timeout_s or self._TIMEOUT_BUDGET_S)`
   （`settings.engine_task_timeout_s` 是 pydantic 已声明字段，见 `src/vulnclaw/config/settings.py:853`；同类写法见 `input_header_engines.py:315`、`logic_leak_engines_2.py:476`、`web_injection_engines.py:512`）。
2. **日志 emoji 乱码**：两条 `logger.info` 的 📎/📤 一度落盘成字面量 `U0001F4CE`/`U0001F4E4`（写文件时 Unicode 转义未解码）。
   用 `ops_replace`（pattern `U0001F4CE` → `String.fromCodePoint(0x1F4CE)`）落盘修正；教训：**写文件时 Unicode escape 必须显式解码，`ops_edit_file` 的 newText 不会自动解 \U0001xxxx**。

---

## 7. 存疑 / 未覆盖

- 单轮仍可能耗到预算边界（budget 62s 时 /upload 场景用满 64.1s，靠的是第一个端点命中 High 后提前 break）。端点数远多于 12 的站点会按发现顺序截断，这是 fail-closed 取舍而非缺陷，但会让排在第 13 位之后的真实上传页漏检。
- `_verify_uploaded_access()` 把 Critical 判在「上传后回 GET 文件路径可达」上；靶场对任何路径都回 200，所以本地靶场的 Critical 偏宽松。真实站点上需回读内容判类型，暂未加强（超范围）。
- 全量 pytest 中与本文件无关的失败（archive 预算、baseline cmdi spec、IDOR check、cli_ledger_verify 顺序污染、ai_models subprocess WinError 50、curl_cffi 桩传输）属于他人并行改动，未处理。
