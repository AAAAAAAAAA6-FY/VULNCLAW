# 本轮验收报告（2026-10-25）

> 范围：接棒后 20 个提交、15 个新守卫（合计 128 passed）。
> 验收原则：**不采信声称，只认独立复算**。每条结论都带可重跑命令。
> 基线 R31（2026-10-25 12:45）= TP72 / FN0 / **100%** / FP0
> 干预 R32（13:08，KB 投毒 + 版本扰动**真重扫**）= TP53 / FN19 / **73.6%** / FP0

## 0. 追加轮（2026-10-25 21:57 → 2026-10-26 00:40，commit `36f29d8`）

**30 项从 15 → 26 闭合**（新增 11 项：P1-2 / P1-4-A / P1-4-C / P1-5 / P1-10 / P2-3 / P2-4 / P2-9 / P3-2 / P3-3 / P3-4）。
本轮新增守卫合计 **369 passed / 15 个套件**；全量回归 **6833 passed**（4 个失败全部归属清楚并修掉，见 §4）。

完整逐项状态表见 `docs/design/SYNTHESIS_EIGHT_TASKS.md` §3.2。

### 本轮用实测推翻的三条既有结论

1. **M2「nuclei 零产出 vs 没跑完」= 没跑完**（ARM1c 实测）。根因是 120s 封顶过紧
   （遥测 204 条 `Timeout after 120s`），不是靶场无产出。4371 模板 / 4614 连接 /
   **3 分钟跑完** / 命中 2 个真阳性（`/.env`，curl 独立复核 200+38B vs 对照 404）
   ⇒ "关掉 nuclei 检出率不变"被证伪；599s 足够，不必放宽到 3600s。
2. **P2-9「去随机性」前提错误**。`smart_queue.py` 自身 `random|shuffle|seed` 零命中；
   真凶是可选挂件 `bandit.py:156` 的**全局** `random.betavariate`（无独立实例、无 seed）
   ⇒ 本项做的是**留痕**（候选集指纹顺序无关 + 策略快照 + random state 指纹），
   **未改 tie-break**（符合设计文档"需先有 demonstrated impact"）。
3. **P2-7「customized:false 与已改文件矛盾」本机不成立**。归一后 sha256 一致
   （`111bcf3a…`，CRLF 是差异源）⇒ 没有伪造 MISMATCH；`update.js` 在 dsh 宿主安装
   目录（只读解析 `COPY_NAMES`，rm-tree 名单 `[bin,docs,lib,presets,skills]`，
   本机 `local_patches=[]` 无回滚证据）⇒ 补丁适用性校验未实现（非本仓库写域）。

### 两条诚实的「不做」

- **P3-1 target_class 层：数据不足，明确不编造。** 实测独立 target 仅 1~6 个/档
  （`metrics/all.jsonl` 48 快照里 35 个是同一个 8090 的伪重复）⇒ 标
  `status="insufficient"` 并写明为什么没有这一层。capability 层照常给（每档带 n/source/method）。
- **P1-4-C 靶场无正例。** 8090 无鉴权（12 个登录/注册路径全 404、伪造
  `Authorization`/`Cookie` 响应完全不变、`POST /idor?id=1` 无条件返回 `ok`）
  ⇒ 只有腿①成立 ⇒ 恒走候选。这是**正确的 fail-closed**，但意味着四腿判定
  只在合成夹具上被正例验证过，真实目标上**尚未**。

## 一、30 项任务的最终状态

| 状态 | 数 | 项 |
|---|---|---|
| 已闭合 | **15** | P0-1 P0-2 P0-3 P0-4 P0-5 P0-6 P1-1 P1-3 P1-6 P1-7 P1-8 P1-9 P2-1 P2-2 P2-5 P2-6 P2-8 |
| 部分 | 3 | P1-2（超时值收口）、P1-5（lab 外置：开关已做、测试参数化未做）、P2-9（单机串行化，未动）|
| 未做 | 12 | P1-4 P3-1~P3-5 等 |

注：P2-6 完成的是**可见性 + 守卫**（把「16 个能力声明、15 个未接线」钉成可回归事实），
真接线本身未做 —— 需先决定接哪个、跑道归谁。

## 二、8 个问题的实测答案

### Q1 剩余任务

- 30 项里闭合 15 项；8 问的设计文档 11 份全部落盘 + 本轮新增 3 份实测报告。
- **代码层面的实施从 1 项增到 15 项**（此前只有 P0-1 ledger 是已落地的）。

### Q2 一换靶场就掉

- 实测：去掉 21 条 lab 命名候选 ⇒ 检出率 **100% → 81.9%**（R34 vs R35，差 **18.1 点**）。
- 真重扫口径（R32）再次印证：抽掉版本/CVE 知识 ⇒ 掉 **26.4 点**。
- ⇒ **靶场先验知识合计贡献约 26~37 个百分点**。

### Q3 检出率是不是靠 CVE/漏洞库

**真重扫硬证据（R31 vs R32）：**

| | 基线 R31 | 投毒+扰动 R32 |
|---|---|---|
| 检出率 | 100.0% | **73.6%** |
| TP/FN | 72/0 | 53/**19** |
| 组件端点 | 20 | **0** |
| 消失的非组件端点 | — | **0** |

⇒ **72 个端点里 19 个（26.4%）纯靠版本/CVE 知识，53 个（73.6%）靠真实行为探测。**
「扫描器完全没能力」**不成立**；「检出率里相当一部分是查表得来的」**成立**。

### Q4 现实漏洞是库内多还是未记录多

- NVD 412,984 / KEV 1,754（0.43%），KEV 里 2024 后发布仅 31.5%。
- 检测未记录漏洞靠**关系判据**（无固定 payload 签名），落地顺序 A→C→B（两模型独立收敛）。
- **本轮新增的可执行抓手**：evidence_source 字段（kb_lookup / http_probe / tool_output /
  ai_inference 四类）+ --engine-denylist + 影子 KB 投毒 —— 以前只能做离线集合差，
  现在能做**真重扫**的隔离实验。

### Q5 调度器防错 + 平台化超时

- 根因：**没有权威账本**。现已建六边界 task_id 账本，I1~I7 七条恒等式两轮 ALL PASS。
- 超时规则：从拍脑袋固定值 ⇒ **删失感知聚合**（Tobit + KM + 夹逼 + 朴素四层）。
- 2967 条真实样本 / 22 工具。**ffuf 120s ⇒ 建议 564s**（它就是 R23 那个 3.7 小时黑洞）。
- **新发现（代理实测）**：yaml 的 timeout 常常**不是生效值** —— nuclei 实际 120s（非 600）、
  httpx 实际 60s、arjun 实际 180s、interactsh-client 实际 8s ⇒ **只改 yaml 不生效**，
  必须先修调用点。

### Q6 调度器方向 vs REA

- 方向对、缺证据内核。**本轮补上了 Evidence 锚**（evidence_ref 四段：引擎源码 sha256 +
  请求指纹 + 响应指纹 + 观测时刻），R31 报告里 **196/196 条 finding 都带上了锚**。
- ⇒ 「结论可被第三方重放校验」从设计稿变成**可运行的事实**。

### Q7 内部 agent 有没有必要

- 结论不变：**S2 = 确定性调度器 + 有界 agent 提议层 + 确定性门卫 + 独立验证器**。
- 本轮把 S2 的**前置条件**做实了：账本（可对账）、失败三态（不装空）、
  降级状态持久化（coverage.json 的 degradation 段）、回归基线保护（--exclude-degraded）。

### Q8 工具融合 + purge + 满分答案

- **16 个能力声明，15 个未接线**（register_handler 全仓无真实调用点）—— 本轮做成机器可读事实。
- 16 条能力链只有 port_scan 真被调度，且它**绕开**了 capability_dispatch 层自建实现。
- purge：update.js 的 COPY_NAMES 含 "lib" ⇒ 一次手动更新即回滚本地补丁；状态元数据造假。
- **62 → 满分的最短路径**：换口径（≥3 异构靶场 + VPHR + 三档并列披露）
  + 补按 task_id 的四层对账 ledger。本轮已把 ledger 与 VPHR/投毒**做出来了**，
  剩下的主要缺口是「≥3 异构靶场」（本机 Docker/WSL 不可用，环境阻塞）。

## 三、本轮的关键数字（全部可复算）

| 数字 | 值 | 出处 |
|---|---|---|
| 基线检出率 | 100%（TP72/FN0/FP0） | R31 report 20261025_124540 |
| 投毒+扰动后 | 73.6%（TP53/FN19/FP0） | R32 report 20261025_130835 |
| 知识库独占贡献 | **26.4 个百分点**（19 端点） | 真重扫对比 |
| 靶场命名知识贡献 | 18.1 个百分点 | R34 vs R35 |
| 账本恒等式 | I1~I7 两轮 ALL PASS | ledger_reconcile.py |
| finding 带 Evidence 锚 | 196/196 | R31 报告 |
| 能力链未接线 | 15/16 | capability_wiring() |
| 新守卫 | 15 个文件 / 128 passed | 本轮 |

## 四、必须如实声明的边界

1. **单一靶场** 127.0.0.1:8090，全部数字**不可外推**。
2. ~~**单轮无 run-to-run 波动区间**（CAP 文档 U3 指出这是未答项，本轮仍未答）。~~
   → **追加轮已答（3 轮，下界）**：vulns 极差 15 / 波动项 38（17.4%），根因定位到
   bandit 未 seed 全局 random。完整数据见 `docs/reports/RUN_TO_RUN_VARIANCE.md`。
3. **版本扰动只覆盖 4 个静态资源** ⇒ 26.4 点是**保守下界**。
4. **未做 ≥3 异构靶场**（本机 Docker/WSL 不可用）⇒ 「满分答案」的主要缺口未闭合。
5. ~~**P1-4（未知漏洞 C/B）、P3 全组、P2-9 未做** —— 都是几周工程量，不在本轮预算内。~~
   → **追加轮已更新**：P1-4-A 与 P1-4-C 判定器已落地（靶场无正例，见 §0）、
   P2-9 已落地、P3-2/P3-3/P3-4 已落地。仍未做：P1-4-B、P3-5（跨仓）。
6. **全量测试 6434 用例**：test_generated_reports_guard 的一个用例会**永久挂死**
   （Windows IOCP 阻塞，pytest-timeout 的 thread 模式杀不掉），本轮用 --ignore 排除。

### 追加轮：4 个失败的归属与修法（不归因不清就动手）

| 失败 | 归属 | 处置 |
|---|---|---|
| `test_env_selfcheck::test_no_silent_importerror_return` | **仓库既有缺陷**：`tool_registry.py:1028` 裸 `except ImportError: pass`（与 HEAD 逐字节相同，该文件本轮未改） | 补显式 `logger.warning`（守卫自己开的药方）⇒ 43 passed |
| `test_layout_guard::test_root_is_clean` / `test_no_sqlmap_leftover_dirs_in_root` | 全量回归跑 sqlmap 用例**新产生** 106 个 `sqlmap*/tmp*` 残留；另有 46 个 sqlmap 会话文件在 `13c6680` 被误入库 | 清 106 个 + `git rm` 46 个误入库文件 + 登记 `vulnclaw_sandbox` 为工具产物（与 `.archify`/`viz` 同 precedent）⇒ 12 passed |
| `test_native_tools::test_sandbox_exec_allowed` | **宿主环境限制**：本机 PATH 里的 `echo.EXE` 是 DSH 的 msys 二进制，起进程时 `NtCreateDirectoryObject` 被拒（`0xC0000022`）；`sandbox.py` 本轮未改 | 按宿主能力降级为 skip（**只在非 blocked 且错误码匹配时**）⇒ `blocked` 策略路径仍断言，`rm -rf /` 实测仍被拒 |

**4 个失败没有一个是本轮改动引入的**；其中 3 个已修到绿，1 个按环境限制降级为带原因的 skip。

## 五、⚠️ 单轮检出率口径被本轮实测修正

上一轮本文档写的「基线 R31 = TP72 / FN0 / **100%** / FP0」是**单轮读数**，
没有波动区间支撑。追加轮做了复现实验（`docs/reports/RUN_TO_RUN_VARIANCE.md`）：

| 轮 | vulns | pending_review |
|---|---:|---:|
| 1 | 199 | 231 |
| 2 | 192 | 320 |
| 3 | 207 | 252 |

- **vulns 极差 15**（192↔207），发现集**波动 38 项 / 并集 218 = 17.4%**
- 墙钟极差仅 50s（4.2%）⇒ **耗时稳，抖的是检出内容**
- 根因已定位：bandit Thompson 采样（`enabled=true, influence=2`）用**未 seed 的全局
  `random`** ⇒ 同候选每轮优先级不同（实测 20/17 项）⇒ 出队序不同 ⇒ 预算收紧时保留的候选不同

⇒ **新口径：任何检出率数字必须附「N 轮复现 + 稳定项/并集」**。按本轮 3 轮数据，
稳定项 180/218 = 82.6%，剩下 17.4% 换一轮就可能没有。
（轮次 3 是下界；关 bandit 的对照实验正在跑，结论待补。）



---

## 六、外部体检报告复核（2026-10-26 06:36，commit `5d86673`…`a5c47f4`）

用户提供 `C:\迅雷云盘\体检`（基线 `885ab6e`，10 提交前）。**逐条实测复核**后
处置如下（"已过期"的条目不修）：

| 体检条目 | 复核结论 | 处置 |
|---|---|---|
| P0 `re_static_engine.py:488` logging 未导入 | **成立** | ✅ 改用模块已有 logger（原缺陷：except 处理器抛 NameError ⇒ 已收集 finding 全清零） |
| P0 `test_recon_tools_fixes.py:414` `ast.dump` | **成立** | ✅ 改 `_ast`（守卫失败瞬间 NameError 顶替 AssertionError） |
| P0 `smart_queue.py` F821 `Any` | **成立**（行号漂到 510） | ✅ 补 import |
| P1 `run_tool` 不产出 outcome/evidence_source | **成立**（实测 keys 无此二字段） | ⚠️ **结构性，未修**（需改 sandbox_run 返回构造），登记待办 |
| P1 `classify_evidence_source` 23.9ms/次 | **成立** | ✅ 改 `get_governance()` 单例 ⇒ **1.56ms（15.3x）** |
| P1 nuclei 超时分支不落降级 | **成立**（且死代码 `_nuclei_degrade(` 挂在 return 后） | ✅ 补上（空结果时落，与异常分支语义一致） |
| P1 detect_regression 归档兜底不校验 target | **成立**（会拿 18108 对 8090 算检出率） | ✅ 按 target 匹配过滤，匹配不到就抛错 |
| P1 mixin 死代码 594 行 | **成立但方向要改**：实测 16/19 逐字相同、**3 份陈旧**（mixin 缺 Fix-3a/3b）、0 份独有 ⇒ 体检建议的"补继承"会把有界重验退回死循环（试过，回归红） | ✅ **删除两 mixin 文件**，orchestrator.py 为唯一实现 |
| P1 分类守卫 3 份未登记 | 已过期（此前轮次已登记 2 份） | ✅ 补登记本轮新增的 RUN_TO_RUN_VARIANCE.md ⇒ 3 passed |
| P1 lint 门禁 `--no-config` 失效 | **成立** | ✅ 改 `--isolated`；2 处非法 noqa（全角括号）修复；`ruff --fix` 清 106 处；**F821 全仓清零** |
| P1 全量 3 失败 + 2 分钟挂起 | **已过期**（3 个失败已在此前轮次修掉；挂起属 test_generated_reports_guard，仍用 --ignore） | — |
| P1 fixture_health_check oracle_covered 白等 37s | 成立（未修，1h 工程量） | ⚠️ 待办 |
| P2 巨型函数/48 个可变全局/48% 文本守卫/finding 形状漂移 | 成立（结构性债务，数天工程量） | ⚠️ 未动 |
| P2 `127.0.0.1:8090` 173 处 | **已过期**（本轮已降到 41 行/19 文件，且守卫已立） | — |
| P3 git 对象损坏（14 broken links） | 成立 | ⚠️ **不要跑 `git gc`**（会把缺失对象当垃圾清掉） |

**体检报告价值很高**：P0-1 是真实的"静默丢结果"缺陷（一次解析失败清零整引擎产出），
lint 门禁三道防线全失效也是实锤。已修复项合计消掉 1 个 P0 数据丢失缺陷、
1 个错误检出率来源、15.3x 性能热点、594 行死代码、F821 全仓清零。

**未修清单（按 ROI）**：① run_tool 三态接线（结构性，建议下轮做）；
② fixture_health_check 超时保护；③ main_async 拆分（数天）。

## 七、未修清单收口（2026-10-26 13:30，本轮 `be12397`…HEAD）

上一节 §六 的三条"未修"与四条体检原文未动项，本轮全部收口。commit 记录见 git log。

| 条目 | 修法 | 验收 |
|---|---|---|
| ① run_tool 三态接线 | `tool_registry.py` 成功/失败构造点补挂 `outcome` / `evidence_source`（截断前分类） | `872f749`；`test_run_tool_three_state_behavior.py` 4 passed |
| ② fixture_health_check 超时保护 | oracle_covered 跳过 + 每 case `asyncio.wait_for` 墙钟闸 + TimeoutError→`gated` | `be12397`；`test_fixture_health_gates.py` 6 passed |
| ③ main_async 拆分 | **1930 行 → 246 行**，12 个模块级 `_phase_*`，AST 同构逐字迁移 | 子代理交付；`test_scan_runner_phases.py` 36 passed（含 RED×2 轮）；变异测试：删 `absorb_dag_profile` 接线 ⇒ 守卫红 |
| P0 `scan():648` 三段 extend 裸调 | 每段独立 try，单段失败只丢它自己 | `test_re_static_partial_failure.py` 6 passed；RED：改回裸调 ⇒ 4 failed |
| P1 降级事件无消费点 | 对账器计数 `tool_degraded` + 报告出「能力降级」清单（实测账本 26 条：nuclei template_scan x22 / cross_check x4） | `test_ledger_event_consumers.py` 7 passed；RED：删登记 ⇒ 2 failed |
| P1（追加发现）`tool_selected` 未登记 | `KNOWN_EVENTS` + `PROTOCOL_NONE_TASK_EVENTS`（按字段判定，非白名单放行）；I5/I6 从恒 FAIL 转 PASS | 同上；正向+反向（无自述字段仍报警）双测 |
| P0（体检没报，本轮实测挖出）`safe_request` kwarg 撞车 | 入口 pop `no_retry` / `allow_redirects`（`engines/base.py` 4 调用点此前永远 TypeError ⇒ 4 条公共检测路径静默全哑） | `test_safe_request_kwargs_collision.py` 6 passed；RED：删 pop ⇒ 4 failed，报错原文与生产缺陷同串 |
| P2 `_ensure_all_engines_reachable` 死代码 | 调用点改调纯函数（排除集显式传入，消除两份真相） | `test_engine_reachability_single_source.py` 5 passed（含 64 组穷举等价） |
| P2 `_BAD_MARKERS` 中文 Windows | 补 7 条中文失败标记；实测 `text=True` 在 cp936 下解码正确（码点 0x4e0d） | 探针实测：zap `'java' 不是内部或外部命令` → **UNEXECUTABLE**（修前 EXECUTABLE 假阳性） |
| P2 ysoserial `default_args` 重复 `-jar` | 置空（jar 由包装脚本负责）；实测带 `-jar` 只打 usage、不带才真跑 payload | `tools.yaml` + 探针 EXECUTABLE |
| P3 `eeaeline`/`skippee`/`cancellee` 文字损坏 | 改回 `deadline` / `skipped`/`cancelled` | grep 零残留 |
| P3 `mypy` 死配置 | 配置块标注 `STATUS: NOT_ENFORCED`（CI 无调用、venv 无包，实测） | `test_lockfile_promise_is_honest.py` 5 passed |
| P3 `requirements-lock.txt` 承诺落空 | 新增生成器 `scripts/gen_lockfile.py`（192 包，--check 自查）+ pyproject 注释拆「跨机器可复现 vs 本地快照」两层 | 同上；生成物实测 200 行 |
| P3 TEST_GAP 数字过期 | 重跑生成器：383→**409 文件 / 5803 函数** | `test_coverage_audit.py` REPORT=…GAP=0 |
| lint F401×4 / F601×1 / F841（业务侧 2 处死赋值） | `ruff --fix` + 手工；`business_logic_engine` 的 `resp`/`mgr` 死赋值删除 | ruff 统计 148→142（余为已登记债务 T15 与风格类） |

**mock 键治理（子代理，同轮）**：病灶不是体检猜的"responses 键不匹配"，而是
**patch 缝**——`from vulnclaw.core.utils import async_get` 是模块级绑定，
`_run_case` 只换引擎模块那份，`scanner.safe_request` 用 `scanner.py:29` 自己那份
⇒ 两跳链全绕过 mock。修后 dotnet_deserialization **61.6s/GATED=1 → 1.7s/GATED=0**，
88 fixture 连跑 dirty modules=0。守卫 `tests/test_fixture_mock_seam.py` 6 passed
（含运行时缩缝 RED）。已知边界：`async_head` 全仓无人持有 ⇒ 用它的引擎在 mock 下
仍真发网（既有缺口，未扩范围）；`lfi` 23 个 MISS 属既有 mock 键覆盖不足。

**子代理测试口径改动（Lead 复核通过）**：`main_async` 拆分后 6 条既有守卫
"只在 main_async 体内找接线"全红；改为「main_async 可达闭包」定位，断言强度不变。
复核方式：变异测试删除 `absorb_dag_profile` 接线 ⇒
`test_scan_runner_calls_absorb_dag_profile` 立即红 ⇒ 检测力真实存在。
