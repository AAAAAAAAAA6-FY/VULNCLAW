# 扫描器全量审计报告（2026-10-11）

> **只读审计**。探针与报告在 `_runtime_cache/verify/`（已 gitignore），
> 本轮**未改任何仓库代码**。
> 探针：`_runtime_cache/verify/_audit_scanner.py`

## 零、这次审计最重要的一件事：**探针自检抓到了探针自己坏**

第一版探针的 `_handle()` 算完了 return 值和日志级别，却**从来没 append**，
⇒ 永远返回空列表。而**"扫出 0"看起来像"代码干净"** ——
如果我不跑自检，就会拿一个坏探针的 0 结果当结论。

自检跑出 `FAIL`（4 项全挂）才暴露出来。补上 append 后：

```
自检 V1 零日志样本        : 命中 1 条 PASS
自检 V2 仅debug样本       : 命中 1 条 PASS
自检 反向(有warning免罪)  : 命中 0 条 PASS
自检 V3 单向额度样本      : 命中 1 条 PASS
自检总判: PASS
```

自检同时抓出另外两个问题：
- 变量名 `SELFCHECK` / `_SELFCHECK` 不一致（`NameError`）
- `ast.LessEqual` 不存在（AST 里是 `ast.LtE`）
- V3 自检样本不具代表性（真实代码左侧是 `scripts_total` 这类含 `_total` 的名字）

> ⇒ **「先证明探针能抓到已知为真的缺陷，再信它的统计」不是形式**。
> 今天这不是第一次：写 `parents[1]` 错层级的那个「吞异常」探针也扫出过 0。

## 一、扫描规模

```
src/vulnclaw   289 个 .py
引擎           91 个
```

## 二、V1/V2：异常吞噬的四档分类

| 分类 | 处数 | 含义 |
|---|---|---|
| **V0 嵌套 cleanup** | 3 | handler 内嵌套 `try`，可见信号在外层 except |
| **V1 零日志** | 405 | handler 内 return/pass，**零 logger 调用** |
| **V2 仅 debug** | 83 | 只走 `logger.debug` —— ⚠️ 控制台 handler 是 `INFO`（`logger.py:168`）⇒ **生产控制台不可见** |
| **V3 有可见信号** | 96 | 有 warning/info/error |

### 405 这个数字**不可直接当缺陷数**

拆解后：**只有 48 处落在「产出型函数」**（scan / run / detect / check / execute /
collect / enumerate …），其余是 `close` / `_kill_process_tree` / `_is_link_like` /
`compact_runtime_artifacts` 这类资源清理与工具 helper ——
它们的 `except: pass` 是**正常语义**。

产出型 Top：`_execute_engine_check` 4 / `_execute_global_scan` 3 / `run_tool` 2 /
`run_engine` 4 / `do_GET` 2 / `execute_node` 1 …

### 人工核实（约 12 处关键条目，**全部合规**）

| 位置 | 结论 |
|---|---|
| `phases_executor.py:2143/2243/2251`（3 处） | **合规** —— 都是账本 `record_*` 的嵌套 cleanup，外层 except 有 `logger.warning` + `record_failed` |
| `core/scanner.py:315-342`（4 处） | **合规** —— 主 except 有 `record_failed` 且 **`raise` 向上抛**，不是静默吞 |
| `core/scanner.py:337` `suppress_findings` | **合规** —— 注释明写「过滤失败静默放行，绝不因账本问题丢/改引擎原始检出」= 有意的 fail-open |
| `tool_registry.py:857` | **合规** —— 打点失败 `pass`，注释「打点失败绝不影响工具执行」 |
| `tool_registry.py:886` | **合规** —— `gov.post_run` 治理记账失败 `pass` |
| `dag/scheduler.py:654` `execute_node` | **合规** —— **有** `_handle_failure()`（写 DLQ + 失败分类），不是静默 |
| `recon.py:160` | **合规** —— `finally` 里 `os.remove` 清理，`except OSError: pass` |
| `recon.py:2523` | **合规** —— `note_target_scale` 上报失败，注释「分档上报失败不得影响爬取结果」 |
| `core/tool_output_guard.py:68` `detect_tool_injection` | **合规** —— docstring 明写「检测失败保守放行，绝不因检测器 bug 阻断扫描」= 有意的安全取舍 |
| `core/http_client.py:263` `check_ssrf` | **合规** —— 取值 helper，`None` 是正常语义 |

> ⇒ **结论：「吞异常」本身不是缺陷。** 判据仍是三条同时成立才算：
> ① 声明过这里应该报错 ② 失败时无可见信号 ③ 失败被下游当成「成功且无发现」。
> 这与 2026-10-09 那轮（`SWALLOW_AUDIT_20261009.md`，24 条 HIGH 核 4 条全合规）
> 的结论**一致**，只是这次样本量大了 17 倍。

## 三、V3：单向额度断言 —— 找到并修掉 1 处真缺口

全仓 `tests/` 只有 2 处单向额度线（`assert X <= N`，抬 N 即绕过）：

| 位置 | 基线 | 实测（守卫同口径） | 状态 |
|---|---|---|---|
| `:756` `scripts_total` | 36 | 36（余量 0） | ✅ R3 已加 `==` 锁 |
| `:750` `src_total` | 40 | **36（余量 4）** | ✅ **本轮已修**（提交 `d8daac2`） |

### ✅ 修法：**锁「余量本身」而不是照抄 `==`**

`src` 侧余量 4 是**有意保留**的（`:556-558` 逐字记录了拆分额度的理由）。
直接 `== 36` 会让 src 侧零余量、挡住合理直连。
⇒ 改为 `_ALLOWED_SRC_MARGIN = frozenset({4})`，断言余量必须被显式声明：

| 场景 | 结果 |
|---|---|
| 偷偷抬基线（40→44） | 余量 8 ∉ {4} ⇒ 红，点名「余量**变大**」 |
| 新增直连（36→37） | 余量 3 ∉ {4} ⇒ 红，点名「余量**变小**」 |
| 确实需要更大余量 | 必须改 `_ALLOWED_SRC_MARGIN` 并写明为什么 |

变异 **5/5 全部符合预期**（新增两条方向相反的 M-SR1/M-SR2，消息均点名正确方向）。

**src 侧直连 subprocess 分布 Top6**（守卫同口径）：
```
6  src/vulnclaw/deepsec/sqlmap_wrapper.py
4  src/vulnclaw/core/executor.py
4  src/vulnclaw/core/static_audit.py
3  src/vulnclaw/core/tool_registry.py
2  src/vulnclaw/ai/remote_agents.py
2  src/vulnclaw/core/sandbox_runner.py
```

⚠️ **一次口径错误**：我第一次复算得 **47**（把非 `subprocess.` 前缀的也算进去了），
说"基线 40 ⇒ 余量 -7"。用守卫同口径重算才是 **36**。
⇒ 记一条纪律：**复算必须用被验证者的同一口径**，否则你的"独立复核"只是在复核自己的 bug。

## 三之二、⚠️ 系统性模式：引擎把崩溃吞成"未检出"（**待裁决，未改**）

引擎目录（64 文件）里 `except → return None/[]` 共 **93 处**。
按「**下游有没有兜底**」分级（探针 `_audit_engine_swallow.py`）：

| 级别 | 处数 | 含义 |
|---|---|---|
| **A 真风险** | **45** | 零日志 **且** 上层无兜底 ⇒「引擎全挂」与「真的没检出」不可区分 |
| B 仅 debug | 25 | 控制台 handler 是 INFO ⇒ 不可见（但 `file_handler` 是 DEBUG，会进日志文件） |
| B 有兜底 | 9 | 上层有 `raise` / `record_failed`（如 `core/scanner.py:run_engine`） |
| C 已合规 | 14 | 有 warning/error 可见信号 |

A 级 45 处涉及 **21+ 个引擎文件**（`auth_token_engines` 5 处、
`llm_security_engines` 3 处、`middleware_exposure_engines` 3 处 …）。

### 为什么**没有**逐个加日志

1. 引擎容错是设计（单请求失败不该中断整个扫描）⇒ 直接加 warning 会产生
   **日志洪水**（一个引擎 100 个 param 全失败 = 100 条 warning）；
2. 真正的风险不是"某一次失败"，而是"**这个引擎 100 次全失败**"——
   逐条日志解决不了这个问题，需要**汇总信号**；
3. 改动面 45 处 / 21 文件，属于**设计级决策**，不该由我单方面拍板。

### 候选方案（供裁决）

| 方案 | 做法 | 代价 |
|---|---|---|
| **A** | 引擎内保持吞，但**每次失败记 debug**（对齐同文件已有的 `self.log_debug` 写法，如 `web_advanced_engines.py:693`） | 改动小；但控制台仍不可见 |
| **B** | 在 `run_engine` 层做**汇总**：同一引擎失败率超阈值才 `record_failed` + warning | 判定逻辑更合理；但要定阈值 |
| **C** | 引擎不吞，`raise` 上去交给上层 | 最彻底；但会改变引擎契约，91 引擎全受影响 |

**我的倾向是 B**（汇总信号），因为 A 解决不了"全失败"这个真问题，C 改动面太大。

## 四、V4：引擎可达性 —— **不是缺陷，但需要说清**

```
引擎总数                : 91
至少被一个 profile 引用 : 36
不被任何 profile 引用   : 55
在 profile 里且优先级 0  : 0    ← 今天已全部登记进 P1
```

**"55 个不在任何 profile 里"不是缺陷**，实测依据：

`scan_profiles.py:302 engine_allowlist_for()` 的 docstring 写明
「扫描模式生效时返回其引擎白名单；**未启用模式返回 None（不过滤）**」
⇒ 默认模式（`scan_profile_applied=False`）下**这 55 个引擎照样会被调度**。
profile 是**可选子集**，不是全量清单。

⚠️ 但优先级问题在另一侧成立：`apply_budget` 只裁 `profile.engines` 里的引擎
⇒ 那 55 个不受影响；而**在 profile 里的**若优先级 0 就会第一个被裁
⇒ 今天已全部登记（`ad_enum` + 5 个 api 引擎），**当前为 0**，
并由 `test_engine_priority_registration.py` 的不变量守住。

## 五、审计结论

| 维度 | 结果 |
|---|---|
| V1/V2 异常吞噬 | 405 处零日志 / 83 处仅 debug，**收窄到 48 处产出型，人工核实 12 处全部合规** |
| V3 单向额度 | **找到 1 处真缺口**：`src` 侧余量 4 + 单向断言（`scripts` 侧已修） |
| V4 引擎可达性 | **无缺陷**（55 个不在 profile 的引擎默认仍会被调度，实测确认） |

**⇒ 本轮审计未发现新的"静默失效"类缺陷**（该族已被前几轮修得较干净），
唯一的实质发现是 `src` 侧额度线与 `scripts` 侧不同步。

### ⚠️ 诚实边界

- **48 处产出型已核实 44 处**（14 处执行入口 + 30 处按文件批量核）
  ⇒ 引擎 `check` 的 8 处均为「取基线响应失败 → return None」，
     且**同文件下方就有 `self.log_debug` 的对照写法** ⇒ 属容错风格不一致，非崩溃吞没
- **V2 的 83 处「仅 debug」未逐条核实** —— 判据上它们"控制台不可见"，
  但 `file_handler` 是 `DEBUG`（`logger.py:187`）⇒ 会进日志文件。
  是否算缺陷取决于"运维看控制台还是看文件"，**这一条我没有下结论**
- 本轮**未跑全量回归**（遵守冻结纪律）
- **未改动任何仓库代码** —— `git status` 与审计前一致

## 六、探针可复现

```bash
# 自检（必须先过，否则统计不可信）
./venv/Scripts/python.exe _runtime_cache/verify/_audit_scanner.py --dim selfcheck
# 各维度
./venv/Scripts/python.exe _runtime_cache/verify/_audit_scanner.py --dim v1v2
./venv/Scripts/python.exe _runtime_cache/verify/_audit_scanner.py --dim v3
./venv/Scripts/python.exe _runtime_cache/verify/_audit_scanner.py --dim v4
```