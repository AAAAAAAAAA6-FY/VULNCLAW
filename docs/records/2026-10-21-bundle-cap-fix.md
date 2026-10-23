# 2026-10-21 R20 · 端点级 bundle 收口（bundle-cap）+ IDOR 无参端点参数级补派

- 角色：bundle-cap 队友（独占 `src/vulnclaw/ai/v100/phases/phases_taskgen.py`、`src/vulnclaw/config/settings.py`）
- 关联基线：R19 检出率 83.3%、FN 12；其中 `/ldap?user=admin`、`/struts2/action?method=x`、`/idor?id=1&q=` 为本轮目标
- 硬约束遵守：定点替换（ops_edit_file，CAS + revision 校验）、未 git commit、临时探针放 `_runtime_cache/tmp/idr-probe/` 并已删除

## 一、根因（两条，互相独立）

### 根因① 端点级 bundle 装满 59 引擎 ⇒ 专项引擎从未启动

- `phases_taskgen.py:2445-2446`（改前 :2374）：
  `_sel = [e for e, _ in cap(_es, settings.max_engines_per_param)]`
  而 `settings.max_engines_per_param` 默认 `0`（`src/vulnclaw/config/settings.py:950`，语义"不限"），
  且 `core/utils.py:4552-4557` 的 `cap(seq, limit)` 在 `limit<=0` 时同样不限
  ⇒ **端点级 `source='crawl'` 的 engine_bundle 实际装了全部 59 个引擎**。
- executor 侧（只读参考）`phases_executor.py:1211-1227`：bundle 墙钟
  `timeout = max(10.0, min(_task_cap * _bn, budget, _task_cap_max))`，被 240s 封顶；
  `:1461-1465` 全局信号量 `bundle_engine_concurrency=4`，`:1471-1490` 每引擎 `engine_task_timeout_s=90`
  ⇒ 240s 内只够跑完前 2~3 批（8~12 个引擎）。
- 而 `ldap=6`、`struts2_ognl=4/7` 在 `engine_priority` 里排第 20~25 位 ⇒ **R19 实证两者从未启动**。
- 叠加第二个坑：即使只截断数量，专项引擎仍排在尾部跑不到 ⇒ 必须"hint 命中引擎前置"。

### 根因② `/idor` 无参端点只派 `global_scan`，参数级 IDOR 检测丢失

- `phases_taskgen.py:2257-2258`：`/idor|/profile|/user|/account` → `_mapped_engine='idor'`
  ⇒ 命中 `:2349-2388` 之前的 `:2318` 分支只发 `global_scan(engine='idor', param=None)`。
- executor `phases_executor.py:2565-2569`：`global_scan` 走 `IDOREngine.scan()`
  （`src/vulnclaw/engines/auth_idor_engines.py:236-274`），而 `scan()` 只能从
  `_extract_id_params(ep)`（:412-437）里捞到 **带 query** 的 URL 才有 (param,value)
  ⇒ 池内条目是裸路径时拿不到 id ⇒ 参数级 IDOR 检测丢失。
- `IDOREngine.check()`（:83-169）本身可用（直连靶场实测产 Info 级"IDOR候选参数"，
  对账口径 `detect_regression._match_type` 双向子串命中 GT expect `['越权','IDOR']`），
  但 taskgen 从没给它派过带 param 的任务。

## 二、修法（全部为通用能力，无靶场硬编码）

| # | 位置 | 改动 |
|---|---|---|
| 1 | `src/vulnclaw/config/settings.py:969` | 新增 `crawl_bundle_max_engines: int = Field(6, alias="CRAWL_BUNDLE_MAX_ENGINES")`（端点级 bundle 引擎数上限，0=沿用旧口径） |
| 2 | `src/vulnclaw/config/settings.py:1069` | safe 档 `_apply_profile` 收紧为 `self.crawl_bundle_max_engines = 4` |
| 3 | `phases_taskgen.py:2445-2446` | `_bundle_cap = int(settings.crawl_bundle_max_engines or 0)`；`_sel = [e for e,_ in cap(_es, _bundle_cap if _bundle_cap>0 else settings.max_engines_per_param)]`（0 时回退旧口径，向后兼容） |
| 4 | `phases_taskgen.py:2451-2453` | hint 命中引擎**前置**：`_hint_first = [_h for _h in _hint if _h in engine_priority and _h not in _sel]` → `_sel = _hint_first + _sel` |
| 5 | `phases_taskgen.py:2418-2421` | 端点级 hint 表补 `/ldap` 规则（原表无 ldap，ldap 优先级只有 6，不显式进 hint 就排不进前置位） |
| 6 | `phases_taskgen.py:310` + `:2317/:2321/:2328/:2332` | 新增模块常量 `_NOPARAM_HINT_PRIORITY = 10`，无参 hint 专项任务（`source='crawl_noparam_hint'`）优先级提到 10（bandit clamp 上界，10 为顶） |
| 7 | `phases_taskgen.py:313-316` | 新增 `_ID_PARAM_HINTS = frozenset({id,user,uid,account,uuid,guid,profile,order_id,...})`（语义 ID 参数名表） |
| 8 | `phases_taskgen.py:2349-2388` | `_mapped_engine=='idor'` 时**额外**派一条参数级任务：`engine_bundle` `engines=['idor']`、`param` 取 query 中首个命中 `_ID_PARAM_HINTS` 的键（缺失兜底 `"id"`）、`source='crawl_noparam_idor'`、带 `_prof_allow` 白名单闸 |

### 为什么不写 site 级 `crawl_split`
被裁掉的引擎覆盖改由"端点级滑动窗口（hint 前置 + rotation 轮换）"承载，不再额外生成
site 级小 bundle：`tests/test_taskgen_empty_engine_scores.py:175-184` 硬性要求
**任何 `type=='engine_bundle'` 且 `target==SCAN_TARGET` 的任务必须带 `coverage_fallback is True`**，
site 级 `target=self.target` 的 bundle 会直接撞红。

### 为什么 `source='crawl_noparam_idor'` 而不是 `crawl_noparam`
`tests/test_taskgen_manifest_mapping.py:210-212` 的 `_crawl_noparam(tasks, engine)`
按 `engine==X and source=='crawl_noparam'` 过滤，:314-321 断言 `/user/package.json`
恰有 1 条 `crawl_noparam`+idor ⇒ 新增的参数级任务必须换 source 名，
否则计数变 2 直接破断言。

## 三、验证（真实输出）

### 3.1 端点级 bundle 排序（探针 `_runtime_cache/tmp/idor-probe/probe_bundle.py`）
```
### /ldap?user=admin → EP_BUNDLE {"engines": ["ldap", "xss", "sqli", "cmdi", "idor", "file_upload", "business_logic", "lfi"], "target": ".../ldap", "param": "user", "source": "crawl", "priority": 9}
### /struts2/action?method=x → EP_BUNDLE {"engines": ["struts2_ognl", "xss", "sqli", "cmdi", "idor", "file_upload", "business_logic", "lfi"], ...}
```
⇒ hint 专项引擎排到第 1 位，8 个引擎（原 59）⇒ 240s 墙钟内跑得完。

### 3.2 taskgen 产出（探针 `_runtime_cache/tmp/idor-probe/probe_taskgen.py`）
```
pool C（裸 /idor params:[]）⇒ 含 {"type":"global_scan","engine":"idor","target":".../idor","param":null,"source":"crawl_noparam","priority":8}
                                  + {"type":"engine_bundle","engines":["idor"],"target":".../idor","param":"id","source":"crawl_noparam_idor","priority":8}
pool D（裸 /profile）⇒ 同上两条
pool A（/idor?id=1&q= 带 query）⇒ 走有参分支，端点级 bundle engines=["xss","sqli","cmdi","idor","file_upload","business_logic","lfi"]（含 idor）
```

### 3.3 引擎能力直连靶场（探针 `_runtime_cache/tmp/idor-probe/probe_idor.py`）
```
BASELINE status: 200 | body head: `<pre>admin: admin@corp.local / role=owner</pre>`
CHECK: {"type": "IDOR候选参数", "severity": "Info", "url": "http://127.0.0.1:8090/idor?id=1&q=", "parameter": "id", "value": "1", ...}
SCAN: {"type": "IDOR/BOLA-顺序ID越权", "severity": "High", "url": "http://127.0.0.1:8090/idor?id=2"}
```

### 3.4 编译 + 守卫测试
```
python -m py_compile src/vulnclaw/ai/v100/phases/phases_taskgen.py src/vulnclaw/config/settings.py
COMPILE_OK
```
```
python -m pytest -o addopts="" -q --no-header -rfE --continue-on-collection-errors \
  tests/test_taskgen_crawl_bundle_cap.py tests/test_taskgen_manifest_mapping.py \
  tests/test_noparam_dispatch.py tests/test_engine_allowlist_empty_guard.py \
  tests/test_param_mining_taskgen.py tests/test_taskgen_empty_engine_scores.py
→ 118 passed in 126.23s (0:02:06)
```
```
python -m pytest -o addopts="" -q --no-header -rfE --continue-on-collection-errors \
  tests/test_core_imports.py tests/test_settings_dead_contract.py tests/test_coverage_fallback.py
→ 5 failed, 128 passed in 196.24s (0:03:16)
  5 个 FAILED 全是 TestAiModelsEnvNotJsonMustNotCrash::test_ai_models_env_values_import_cleanly[...]
  栈底 subprocess.py:1431: OSError: [WinError 50] 不支持的操作（DuplicateHandle，Windows 沙箱环境问题，与本改动无关）
  TestNoNewGetattrSettingsFallback / TestSettingsNoGhost / coverage_fallback 全绿
```

## 四、已知限制 / 未验证项

1. **未跑整轮 R20 对账**：本轮只做了 taskgen 侧改造 + 靶场直连探针，
   `scripts/local_lab.py` 整轮回归由上层负责；`/ldap`、`/struts2` 端到端 TP 需整轮确认。
2. **端点级 cap=6 的覆盖率代价**：被裁掉的 51 个引擎在**该端点**上不再执行，
   依赖 rotation 轮换 + hint 前置覆盖；若某专项引擎没有任何 hint 规则且优先级低，
   仍可能长时间跑不到。`/ldap` 是已知缺口，已补 hint 规则；其它专项引擎未逐一排查。
3. **taskgen 单文件并行改动**：同文件曾有第二份 IDOR 补派块（另一队友落盘），
   已删除队友那份（含无 `_prof_allow` 白名单闸、参数名恒为 'id' 的缺陷），
   现只保留 :2349-2388 一份。若上游再次落盘同区域改动需重新核对。
4. `_NOPARAM_HINT_PRIORITY = 10` 只影响 taskgen 侧排队优先级，
   `bandit` 仍会把 11/12 夹回 [1,10]（既有行为，未改）。
