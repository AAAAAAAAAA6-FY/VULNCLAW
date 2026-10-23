# 2026-10-21 CORS 引擎 90s 超时导致 /cors 漏报 —— 诊断与修复

## 一句话根因

`CORSEngine.scan()` 对每个端点**串行**发 7 个出网请求（配置判定 1 + Origin 反射 5 + 预检 1），
而 `core/utils.py` 的全局限速对每个请求强制 `settings.rps`（默认 2）间隔 ⇒ 墙钟 ≈ N×7/rps；
端点池实测约 1s/端点（理论最坏 7 请求 ÷ 2rps = 3.5s/端点）⇒ 端点池 ~80 起贴住 90s、≥91 时
必然被外层 `asyncio.wait_for(engine_task_timeout_s)` 掐掉，
而外层超时的语义是 **`complete_task(success=False)` + `return None`（该任务产出全丢）**，
于是端点池里的 `/cors` 及其 "CORS 通配符配置"(Medium) 整轮漏报（R17 的 23 条 FN 之一）。

## 精确证据

| 事实 | file:line |
|---|---|
| 引擎实现 | `src/vulnclaw/engines/input_header_engines.py:25`（`class CORSEngine(BaseEngine)`），`name="cors"` @ :26 |
| 修复前串行双层 for（外层每端点） | 原 `scan()` :270-343，`for ep in endpoints:` @ :281 |
| 内层串行 5 次 Origin | `test_origin_reflection` :154-218，`test_origins = self.ATTACKER_ORIGINS[:5]` @ :161，`for origin in test_origins:` @ :166 |
| 单端点请求数 | 1（`test_cors_config` :97）+ 5（反射）+ 1（`test_preflight` :220）= **7 次串行** |
| 每请求必经的全局限速 | `src/vulnclaw/core/utils.py:2720` `await _global_rate_limit.acquire()`；`_RateLimiter` @ utils.py:965-1006，HTTP_BUCKET="http_target" @ :974；`acquire` 持锁并严格 1/qps 间隔 sleep @ `src/vulnclaw/ai/v100/rate_limiter.py:87` |
| rps 口径 | `src/vulnclaw/config/settings.py:57` `rps=2.0`，:58 `timeout=30`，:853 `engine_task_timeout_s=90`，:1856 `scan_concurrency=7`，:582 `global_check_max_endpoints=50` |
| 外层超时点 | `src/vulnclaw/ai/v100/phases/phases_executor.py:1196` `_task_cap=float(settings.engine_task_timeout_s or 90)` → :1210 `timeout=max(10.0,min(_task_cap,budget))` → :1235 `await asyncio.wait_for(_lifecycle(), timeout=timeout)` → :1246-1255 `except asyncio.TimeoutError` 打 `"[timeout] 任务执行超时 (…s), 判失败出队(不重试)"` + `complete_task(success=False)` + `return None` |
| R17 日志两行 | 「🔐 开始 CORS 配置检测: http://127.0.0.1:8090/cors」／「[WARNING] [timeout] 任务执行超时 (90s), 判失败出队(不重试): cors/」 |
| 调用方已灌绝对 deadline（修复前 CORSEngine 未读） | `phases_executor.py:3096-3131`，`kwargs["deadline"]=time.monotonic()+max(1.0,_engine_budget-3.0)` @ :3105 |
| 真值 | `scripts/local_lab.py:25` `"/cors": {"expect":["CORS"],"min_severity":"Medium"}`；handler @ :294-305 |
| 同款病灶的既有修法 | `src/vulnclaw/engines/logic_leak_engines_2.py:451-466` `_scan_concurrency`（:455-460 注释记载 jslib 2026-10-21 事故原文）、:468-479 `_scan_budget_s`、:481+ `scan` |

### 改前实测基线（靶场 `http://127.0.0.1:8090` 活着，curl 200 + ACAO: *）

- N=20 → **22.5s** / findings=1
- N=80 → **81.2s** / findings=1（已贴 90s 线；线性约 1s/端点）
- N≥91 → 必然被外层 90s 掐掉，整份结果丢弃 ⇒ /cors 漏报

## 修复（只改一个文件）

`src/vulnclaw/engines/input_header_engines.py`，revision
`193db32ee90873b443df0f019d481f736b7384a9256228d0e158c005bcff1ba4`（1151 行）→
`d738f5e217362ac55a4e51cb15a93df8ebebfe3e210e2cf1d85d1eac3876f367`（1313 行 / 60644 bytes），
两次 `ops_edit_file` 定点 CAS，未重写文件。

### 新增结构

| 行号 | 内容 |
|---|---|
| :16 | `import time`（头部 import 区新增一项） |
| :271-294 | 事故与修复口径注释块 |
| :295-302 | `_scan_concurrency()`：`max(1,min(8,int(settings.scan_concurrency or 7)))`，**不新增配置项**（避免 `tests/test_core_imports.py` 死配置守卫） |
| :304-319 | `_scan_budget_s(deadline=None)`：有绝对 deadline ⇒ `deadline-time.monotonic()-1.0`；否则 `engine_task_timeout_s*0.7`；末尾 `max(1.0,budget)` |
| :321-327 | `_scan_rps()`：`max(0.1,float(settings.rps or 2.0))`，**仅用于容量估算**，真实限流仍在 `utils._global_rate_limit` |
| :329-334 | `_looks_like_cors_path(url)`：`re.search(r"(cors|cross[-_]?origin|access[-_]?control)", url, IGNORECASE)` |
| :336-361 | `_scan_phase(coros,timeout_s,label)`：`ensure_future` + `asyncio.wait(timeout)`；超时把 pending 全部 `cancel()` 再 `gather(return_exceptions=True)` 回收；外层 `CancelledError` 时全 cancel+gather 后 **re-raise**；pending 非空 ⇒ `logger.warning`「⚠️ CORS {label} 软预算 {t}s 用尽，{n}/{m} 个请求未完成（保留已收集结果，不再整体丢弃）」；返回未完成数 |
| :363-505 | 新 `scan()`（原 :270-343 整块替换，+155 行） |

### 改前 / 改后关键片段

**改前**（`_runtime_cache/tmp/_old_scan_block.txt` 存档的真实原文）：

```python
for ep in endpoints:                       # 外层串行，N 个端点
    logger.info(f"🔐 开始 CORS 配置检测: {ep}")
    config = await self.test_cors_config(ep, session)          # 请求 #1
    ... findings.append({...})
    reflection_results = await self.test_origin_reflection(ep, session)  # 请求 #2..#6（内部再串行 for 5 个 Origin）
    findings.extend(reflection_results)
    preflight = await self.test_preflight(ep, session)          # 请求 #7
    ...
logger.info(f"✅ CORS 扫描完成，发现 {len(findings)} 个问题")
return findings
```

**改后**（`src/vulnclaw/engines/input_header_engines.py:371-406`）：

```python
endpoints = kwargs.get("endpoints") or [target]
deadline  = kwargs.get("deadline")                      # :372 读调用方灌进来的绝对 deadline
...
budget   = float(self._scan_budget_s(deadline))        # :386
rps      = float(self._scan_rps())                     # :387
capacity = max(1, int(budget * rps * 0.85))            # :388 请求容量
deep_reserve   = min(8, max(1, sum(1 for _u in candidates if self._looks_like_cors_path(_u))))
probe_capacity = max(1, capacity - 6 * deep_reserve)   # :391-392 给深挖留额度
if len(candidates) > probe_capacity:                    # :393-399 确定性截断 + warning 明示
    ...
probe_order = sorted(candidates, key=lambda _u: 0 if self._looks_like_cors_path(_u) else 1)  # :402
sem = asyncio.Semaphore(int(self._scan_concurrency()))                                        # :406
```

### 四条修复口径

1. **内层有界并发**：`asyncio.Semaphore(_scan_concurrency())`，每个出网请求仍逐个经过
   `utils._global_rate_limit`（未绕过治理网、未改 rps 口径）。
2. **软预算 + 部分结果**：优先用调用方灌进来的绝对 `deadline`；预算耗尽只 `cancel` 未完成子任务 +
   `warning` + **返回已收集结果**，绝不整体丢弃，也绝不 `return []`。
3. **两层请求模型**：全量端点只花 **1** 个请求做配置判定（wildcard / credentials —— 正是 `/cors`
   的期望命中项）；只对「已确认带 CORS 头」或「路径疑似 CORS」的端点做反射 + 预检深挖（6 请求）。
4. **有界截断 + fail-closed**：端点数与深挖端点数按「预算 × rps」容量确定性截断，任何截断都
   `logger.warning` 明示「CORS 覆盖不完整，非静默截断」，绝不静默。

保持不变：finding 的 `type` / `severity` / `evidence` / `recommendation` 文案一字未动，
「同端点内 config → 反射 → 预检」的产出顺序语义不变（:501-502 按 `candidates` 原序回填）。

### 未动的旋钮（按任务约束）

- **`engine_task_timeout_s` 未调大**（会拖慢所有引擎并掩盖问题）。
- **`phases_executor.py` 未改**：任务书前文说「只有你改它」，后文禁改清单又列出 ⇒ 从严按禁改清单处理，
  修复全部落在引擎内部，对外层零侵入。
- 未新增任何 `settings` 配置项；未新增 `subprocess`；未绕过 `run_tool`。

## 验证（原文命令 + 真实输出）

### 1. 编译

```
> python -c "import py_compile; py_compile.compile(r'src/vulnclaw/engines/input_header_engines.py', doraise=True)"
COMPILE_OK  exit=0
```

### 2. 靶场实测（`http://127.0.0.1:8090` 活着，curl 返回 200）

探针 `_runtime_cache/tmp/cors_probe.py`（必须 `python -P`：`_runtime_cache/tmp/_queue.py` 会遮挡 stdlib）。

```
> python -P _runtime_cache/tmp/cors_probe.py 80 --cap 95
config: engine_task_timeout_s=90 rps=2.0 scan_concurrency=7 timeout=30 N=80 cap=95.0
RESULT OK elapsed=41.5s findings=1
   - http://127.0.0.1:8090/cors | CORS 通配符配置 | Medium

> python -P _runtime_cache/tmp/cors_probe.py 200 --cap 95
config: engine_task_timeout_s=90 rps=2.0 scan_concurrency=7 timeout=30 N=200 cap=95.0
RESULT OK elapsed=52.1s findings=1
   - http://127.0.0.1:8090/cors | CORS 通配符配置 | Medium
（日志 111 行，config_probe_count=101；唯一 warning 原文：
  「⚠️ CORS 软预算 63s（2.0 rps）最多承载 107 个请求，端点 101 个优先、99 个未扫（CORS 覆盖不完整，非静默截断）」）
```

对照：改前 N=80 就要 81.2s，N=200 必撞 90s ⇒ 现均在预算内非空返回。

收尾复测（清理临时文件后重跑，实测原文）：

```
> curl -s -m 5 -o NUL -w "%{http_code}" http://127.0.0.1:8090/cors
200
> python -P _runtime_cache/tmp/cors_final_check.py
ENDPOINTS=80 ELAPSED=41.2s FINDINGS=1
  - http://127.0.0.1:8090/cors | CORS 通配符配置 | Medium
```

（探针直接 `asyncio.wait_for(engine.scan(...), timeout=90)`，即复刻外层 `phases_executor.py:1235` 的形态；
80 端点、真实靶场、真实全局限速下 41.2s 返回且命中 `/cors` 的期望项「CORS 通配符配置」(Medium) ⇒ 与
`scripts/local_lab.py:25` 的真值 `expect=["CORS"], min_severity=Medium` 对齐。）

### 3. yaml fixture 回归（12 case 全绿）

```
> python scripts/fixture_health_check.py --only cors --quiet
EXIT=0
FIXTURE_CASES=12 POSITIVE=11 NEGATIVE=1 BAD=0 ORACLE_COVERED=0 GATED=0
REPORT=C:\Users\39624\Desktop\pentest_platform\docs\reports\FIXTURE_HEALTH.md
```

> 注：`tests/test_engine_fixtures.py` 只吃 `*.json` fixture（:84 `_FIXTURE_FILES=glob("*.json")`），
> 而 cors 是 `*.yaml`，故 `-k cors` 会「21 deselected」—— 属预期，不是回归失败。
> 另：该脚本会改写 `docs/reports/FIXTURE_HEALTH.md`（脚本产物，本就处于 M 状态）。

### 4. 新增永久守卫 `tests/test_cors_engine_budget.py`（150 行 / 5 用例，全离线）

```
> python -m pytest tests/test_cors_engine_budget.py -o addopts="" -q --tb=short -rfE
.....                                                                    [100%]
5 passed in 6.93s
EXIT=0
```

（收尾时复跑一次，输出 `5 passed in 6.93s`；上面的 `6.37s` 是首次运行值，测试点与结论一致。）

| 用例 | 锁死的性质 |
|---|---|
| `test_scan_many_endpoints_finishes_inside_outer_task_timeout` | 40 端点 × 0.2s，外层 `wait_for(6.0)`；旧串行实现需 56s 必超时 |
| `test_budget_exhaustion_returns_partial_not_empty` | 预算 2.0s 用尽 ⇒ 返回**非空**且 <30 条，绝不 0 条 |
| `test_suspected_cors_path_still_gets_config_finding` | `/cors` 必须拿到「CORS 通配符配置」 |
| `test_findings_order_follows_endpoint_order` | 并发乱序完成不改变输出顺序 |
| `test_outer_cancellation_does_not_leak_pending_tasks` | 外层取消不遗留未收尾任务 |

### 5. 关联回归

```
> python -m pytest tests/test_cors_engine_budget.py tests/test_engine_fixtures.py \
    tests/test_core_imports.py tests/test_tool_wiring_regressions.py \
    -o addopts="" -q --tb=short -rfE --continue-on-collection-errors
1 failed, 210 passed in 111.74s (0:01:51)
FAILED tests/test_tool_wiring_regressions.py::test_tempfile_never_falls_back_to_repo_root
  ModuleNotFoundError: No module named 'vulnclaw'
EXIT=1
```

> 清理：本次用到的临时探针（`_runtime_cache/tmp/cors_probe.py`、`cors_final_check.py`、`cors200.log`、
> `fx_cors.log`、`_old_scan_block.txt`、`_sum_b4.txt`、`brief_cors-timeout.md`）已全部删除。

唯一失败项与本次改动无关：该用例用子进程 `python -c "import tempfile;import vulnclaw.config.settings;…"`
起解释器，未带 `PYTHONPATH=src`，在当前环境直接 `ModuleNotFoundError`。属既有环境问题
（`tests/conftest.py` 只把 `src` 注入 pytest 进程的 `sys.path`，不影响该子进程）。

## 存疑与未做到

1. **`phases_executor.py` 未改**：任务书前文与后文对同一文件的可写性互相矛盾，从严处理。
   本次修复不需要改它即可闭环（引擎内部自管软预算并复用已有的 `kwargs["deadline"]`），
   但「超时 ⇒ 该任务产出全丢」这条**全局语义**仍在（其它引擎若再撞 90s 同样会全丢），
   是否改成「超时也回填已收集结果」属于外层架构决策，超出本次范围，建议单独立项。
2. **N=200 时仍有 99 个端点未扫**（fail-closed warning 已明示）。这是 rps=2 硬限速下的物理上界，
   要提高覆盖率只能提高 `settings.rps`（全局旋钮）或让端点池按引擎能力分片，均非本次范围。
3. **`_scan_phase` :343 的 `done` 变量未使用**（无害，仅为可读性）。
4. **深挖容量 `deep_cap = max(0, min(deep_reserve, (capacity-len(candidates))//6))`** 在极端小
   预算下可能为 0，此时疑似端点只做 1 次配置判定（仍能覆盖 `/cors` 的期望命中项），不会漏报但少深挖项。
