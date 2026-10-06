# 能力存活普查报告（Capability Liveness Sweep）

> 日期：2026-10-06
> 工具：`scripts/capability_liveness_sweep.py`（确定性检查，零 LLM token）
> 自检：脚本内置**阳性对照**（直接验`nmap` 可用），探针坏掉时以退出码 2 拒绝出结论
> 报告：`docs/reports/CAPABILITY_LIVENESS.md`（脚本生成，勿手改）

---

## 一句话结论

> **L1 配置层 / L2 工具层 / L3 引擎判定层均无真缺陷**
> （15 项能力 0 致命；fixture `BAD=0`，覆盖 85/87 引擎）。
>
> ① **2 项能力当前被配置关闭**（`port_scan` / `subdomain_enum`）
>    —— 配置决策，**工具层健康**，非能力缺陷。
> ② **87 个引擎里 77 个缺能力边界声明** ⇒ **P3 文档债，非缺陷**
>    —— 实测证明 fixture 覆盖**不依赖 docstring** ⇒ 不阻塞审计。
> ③ ⛔ **仍然缺一层**：**工具链端到端**（配置/工具/路径/流水线四层）
>    —— 今天发现的 9 个真缺陷**全部落在这层**，fixture 结构上抓不到。
>    **不要把「fixture 全绿」读成「所有能力都活着」。**
>
> ⚠️ 本轮更正了两个错误前提数字：
> **「45 项能力」→ 实为 15 项**（`capabilities` 段）；
> **「58 个引擎无 fixture 覆盖」→ 实为 2 个**（85/87 有覆盖）。

---

## 一、判据（全部取自项目权威源，不自行发明）

| 层 | 数据源 | 失败含义 |
|---|---|---|
| **L1 配置** | `config/settings.py`（逐项在 `CONFIG_SWITCHES` 显式登记） | 开关为 0 ⇒ 能力被配置关闭 |
| **L2 工具** | `tool_registry.tool_available()`（与 `run_tool` 同口径） | 候选全缺 **且** 无 builtin 兜底 **且** 无 fail-open 证据 ⇒ 致命 |
| **L3 端到端** | **本轮刻意不做**，见 §四 | — |

⚠️ **只登记实测确认的开关**，未登记的显示 `N/A`（不猜）。

---

## 二、结果表（15 项能力）

| 能力 | L1 | L2 | 内置兜底 | 结论 |
|---|---|---|---|---|
| `cross_check` | N/A | ALL_MISSING | none | 🟢 **有 fail-open 证据**（非静默） |
| `dir_brute` | N/A | OK 1/1 | none | 🟢 工具层健康 |
| `endpoint_discovery` | N/A | OK 3/5 | crawler_bfs | 🟢 工具层健康 |
| `fingerprint` | N/A | ALL_MISSING | builtin_fingerprints | 🟡 降级：靠内置指纹 |
| `liveness` | N/A | OK 1/1 | builtin_probe | 🟢 工具层健康 |
| `oob` | N/A | ALL_MISSING | builtin_dnslog | 🟡 降级：靠自建 OOB 通道 |
| `param_discovery` | N/A | OK 1/1 | none | 🟢 工具层健康 |
| **`port_scan`** | **OFF** | OK 3/3 | builtin_socket_scan | 🔴 **配置关闭** |
| `sast` | **ON** | OK 2/3 | none | 🟢 工具层健康（`8babc8a`~`12978f3` 已闭环） |
| `secret_scan` | **ON** | OK 2/2 | none | 🟢 工具层健康 |
| `sqli_deep` | N/A | OK 1/1 | none | 🟢 工具层健康 |
| **`subdomain_enum`** | **OFF** | OK 2/2 | none | 🔴 **配置关闭** |
| `template_scan` | N/A | OK 1/1 | none | 🟢 工具层健康 |
| `web_probe` | N/A | OK 2/2 | none | 🟢 工具层健康 |
| `xss_deep` | N/A | OK 1/1 | builtin_xss_engine | 🟢 工具层健康 |

**汇总：🔴 致命 0 · 🟡 降级 2 · 🔴 配置关闭 2**

---

## 三、逐个核实「看起来像缺陷」的三处（都是**误报**）

这一节是本报告最要紧的部分 —— **普查器报红 ≠ 有缺陷**。

### ① `cross_check`（commix）→ 报「致命」⇒ **核实为误报**

工具全缺（`get_tool_path('commix') = None`、`thirdparty/commix` 不存在）
且 `builtin_fallback = none` ⇒ 首版判「致命」。

**核实**（`modules/vuln_scanner/cross_verify.py`）：

| 行号 | 内容 |
|---|---|
| :14 | 模块 docstring 明写「**fail-open 原则**：工具缺失/ 超时 / 异常一律保留引擎原判定」 |
| :219 | `_one()` **无条件**设 `vuln["cross_tool_checked"] = True`（**成败皆记，供审计**） |
| :229 | 统计双杀/待核并打 INFO 汇总 |

⇒ **不是静默失能，而是有状态记录 + 有汇总日志**。
已登记进 `FAIL_OPEN_PROVEN`，**附行号级证据**。

### ② `fingerprint` / `oob` → 报「降级」⇒ **核实为预期**

- `fingerprint`：`EHole` 缺失，但有 `builtin_fingerprints`（内置指纹库）
- `oob`：`interactsh-client` 缺失，但有 `builtin_dnslog`
  ⇒ **正是 2026-09-29 事故档案里那条结论**：项目**自建** OOB 通道
  （`core/oob_channel.py` + webhook），**不依赖** interactsh。
  **严禁补装 interactsh-client**（补上反而卡死）。

### ③ `port_scan` / `subdomain_enum` → 报「配置关闭」⇒ **已知、故意**

就是 `.env` 里那三项同源残留中还没定的两项（`ENABLE_PORT_SCAN=0`、
`ENABLE_SUBDOMAIN_ENUM=0`）。**工具层是健康的**（`OK 3/3`、`OK 2/2`），
纯粹是配置把它们关了 ⇒ **不是能力缺陷，是配置决策**，
仍挂起等授权靶场对比。

---

## 四、L3（端到端）为什么第一轮**不做**（第二轮已在第六节完成）

派工单要求「L3 拿阳性对照跑一次」。**本轮刻意不做**，理由：

> **自己造样本极易造出「假阳性探针」** ——
> 把「探针坏了」误报成「能力全活」，**那比不测更坏**。

SAST 那次的经验直接支持这条：`p/secrets` 对我的样例报 0 条，
**但 CLI 直连也是 0** ⇒ 是规则集不敏感，**不是能力坏**。
若当时直接判「SAST 检出 0 ⇒ 能力死」，就会误修。

⇒ L3 应复用项目自己的 fixture（`scripts/fixture_health_check.py`，
各自声明了「期望检出」）⇒ **不会造假**。

> **第二轮状态**：已按此执行完毕 —— 实测 fixture 覆盖 **85/87 引擎**、
> `BAD=0`（详见第六节）。同时更正了「58 个无覆盖」这一错误前提，
> 并厘清了 fixture **只能覆盖引擎判定逻辑层**的边界。

---

## 五、文档债（P3）：引擎层缺可机器化的能力描述

> **⛔ 定级更正（2026-10-06 第二轮）**
> 本节此前定为「⭐ 结构性发现」，**定级过高，已降级为 P3 文档债**。
> 依据：本轮 L3 普查实测证明 **fixture 覆盖按引擎走、不依赖 docstring**
> （见第六节）⇒ **缺声明不阻塞任何审计**。
> 且项目内**没有任何明文约定要求引擎必须写 `can_detect`** ——
> 与已撤销的 P1-3/P1-4/P1-5 形态相同（声称"应该这样"的规则找不到明文）。
> **不得据此发起重构。**

普查时顺带查到的**文档债**：

| 指标 | 数值 |
|---|---|
| 引擎总数 | **87** |
| 有完整「能力边界声明」（`can_detect`/`cannot_detect`/`前置条件`）的 | **10** |
| **缺声明的** | **77**（文档债，非缺陷） |
| **在 docstring 里声明所依赖工具名的** | **0** |

⇒ 我第一版判据是「从引擎 docstring 抽工具名」⇒ **全部落空**（0/87），
自检恰好抓到（因为没有任何 L2 被判出来）—— 但那是**巧合**：
若恰好有一个引擎写了工具名，自检就会假绿。
**已把自检改为直接验 `nmap`**，与引擎声明完全解耦。

**真实影响（有限）**：
- 引擎的**真实能力边界只有代码本身知道**，docstring 缺失时
  「它到底该检出什么」只能靠读代码回答；
- 但 **L3 存活审计不需要它**（见第六节：fixture 自带 `expect` 声明）。

⇒ **建议（P3，可延后）**：若将来要做「按引擎逐个核对检出边界」，
再为引擎补机器可读的能力声明（`tool_directory.yaml` 加 `engines:` 段，
或结构化类属性）。**先补那 10 个已声明的格式再考虑推广。**
在那之前，**不要把它当成阻塞项，也不要为它重构**。

---

## 六、⭐ L3 存活普查：fixture 覆盖实测（第二轮新增）

派工建议「用 `fixture_health_check.py` 的 case 当阳性对照」——
**实测成立，但必须先纠正一个前提数字**。

### 6.1 fixture 覆盖远高于预估

| 口径 | 数值 |
|---|---|
| `tests/fixtures/engines/*.yaml` 文件数 | **88** |
| 引擎总数 | **87** |
| **有 fixture 的引擎** | **85** |
| **无 fixture 的引擎** | **2**（`exposure_fingerprint` / `fastjson_deserialization`） |

> **⛔ 更正**：派工单里「58 个引擎没有 fixture 覆盖」的数字**不成立**。
> 实测只有 **2 个**。若按 58 个去排优先级，会把 83 个已覆盖引擎
> 重复审计一遍，浪费全部投入。
>
> ⚠️ 与本轮之前那次「45 项能力」是同一类错误：
> **估算数字未经真源核对就进入派工单**。两次都由对方复核纠正。

### 6.2 🔴 fixture 的覆盖边界（决定它能抓什么、不能抓什么）

`scripts/benchmark.py::_run_case` 的注入机制是
**替换模块的 `async_get` / `async_post` / `async_put` / … 为 mock**：

```python
setattr(engine, "_benchmark_fake", fake)
mod.async_get  = fake
mod.async_post = fake_post
```

⇒ **fixture 覆盖的是「引擎判定逻辑层」**，即拿到响应后能不能正确判定。

| 缺陷层 | fixture 能否抓到 | 实例 |
|---|---|---|
| 引擎判定逻辑（分支/payload/归一化） | ✅ **能** | SSRF 端口段截断、JWT `[:50]` 字典截断 |
| **配置层**（`ENABLE_*` 开关） | ❌ **不能** | `ENABLE_SAST=0` |
| **工具层**（`get_tool_path`） | ❌ **不能** | `get_tool_path` 不查 venv |
| **路径层**（落点被 gitignore） | ❌ **不能** | SAST gitignore P0 |
| **流水线层**（runner 静默） | ❌ **不能** | `code_audit_runner` 吞掉"未执行" |

实测佐证：**工具型引擎一个 yaml fixture 都没有**
（`semgrep` / `codeql` / `dependency` / `nmap` / `port` / `oob` 全无）。

⇒ 🔑 **重要边界**：**今天发现的 9 个真缺陷，全部在 fixture 覆盖不到的层**
（配置/工具/路径/流水线）。fixture 抓不到它们 —— 但**抓得到引擎自身逻辑错**。

### 6.3 L3 实跑结果（权威口径）

```
FIXTURE_CASES=583  POSITIVE=394  NEGATIVE=189  BAD=0  ORACLE_COVERED=25
```
（`scripts/fixture_health_check.py --quiet`，2026-10-06 实跑 5 分钟）

⇒ **引擎判定逻辑层无缺陷**：394 个正例全部检出、189 个负例零误报。

⚠️ 但 `ORACLE_COVERED=25` 值得单独说 ——它是**第三张豁免清单**：

| 豁免清单 | 位置 | 此前是否被验证 |
|---|---|---|
| `TOOL_DENYLIST` | `.env` | ❌（已被当缺口，2026-09-29 事故） |
| `FAIL_OPEN_PROVEN` | 普查脚本 | ✅ 本轮 M17 锁住 |
| **`oracle_covered`** | **11 个 fixture / 46 个 case** | ❌ **本轮才补守卫** |

`oracle_covered: true` 是**纯声明**：写上它，该引擎所有假正例
就计入 KNOWN 而非 BAD，而**没有任何机制确认承接它的测试真的存在**。
⇒ 若 oracle 测试被删/改名，fixture 检查仍报 KNOWN
⇒ **真实覆盖悄悄消失，又一次「✅ 型静默失能」**。

实测核实（**过程中我错判了一次**）：

| fixture | 初次判定 | 真实情况 |
|---|---|---|
| `http2_ws` | ❌ 孤儿豁免 | **有覆盖** —— `test_ws_endpoint_discovered`，只是函数名不带 `http2` 前缀 |
| `stored_tracker` | ❌ 孤儿豁免 | **有覆盖** —— `tests/test_stored_tracker.py`（不在 oracle 文件里） |

⇒ 守卫最终口径：**豁免证据可以落在 `tests/` 下任意文件**，
按「fixture 名 / module 路径 / 类名扁平化」三选一命中。
新增契约 11 三条：文件与断言存在、孤儿检测、豁免占比 < 25%
（实测 46/583 = **7.9%**，健康）。

⇒ 🔑 **本轮自己踩了一次「存在性口径」的**反向**错误**：
先用 `tree.body` 统计 `test_*` 得 **0**，一度判定"豁免无实据"——
真因是那些函数**定义在类里**，必须 `ast.walk` 递归。
⇒ 方向相反但同型：**误以为没覆盖**和**误以为有覆盖**一样有害。

⇒ **两层必须都做，缺一不可**：
| 层 | 手段 | 状态 |
|---|---|---|
| L1 配置 | `capability_liveness_sweep.py` | ✅ 已扫：2 项 OFF |
| L2 工具 | `capability_liveness_sweep.py` | ✅ 已扫：0 致命 |
| **L3 引擎判定** | `fixture_health_check.py` | ✅ **已扫：BAD=0** |
| **L3' 工具链端到端** | **尚缺** | ⛔ **本轮之后仍无覆盖** |

⚠️ **不要把「fixture 全绿」当成「所有能力都活着」**——
它只证明引擎的判定逻辑没坏，证明不了工具链能真的跑起来。

---

## 七、L3' 工具链端到端：接上已有探针 + 补上两道缺口

L3'（工具「真能跑」）**不需要新造探针** ——
`scripts/tool_governance_audit.py --probe` **早就在做这件事**，
且判据设计比我最初的手工方案**更正确**（详见下文「自我纠正」）。
本轮只补它的两道缺口。

### 7.1 我先做了一次**重复造轮子**，必须记下来

派工要求「L3 拿阳性对照跑一次」，我第一反应是写个探针逐个
`--version` 跑 30 个工具。手工跑完 6 个就发现：
`sqlmap` 表面 `tool_available=True`、实则 `No module named sqlmap`。

**但项目已有 `tool_governance_audit.py --probe`**，
且它**独立判出 `sqlmap | UNEXECUTABLE`** —— 与我手工结论一致。
⇒ 我本该先查项目已有手段（AGENTS.md 的纪律），
没查就动手 = 重复劳动 + 可能引入不一致的第二套口径。

### 7.2 我的手工探针还犯了两个错（都靠对齐真实调用路径纠正）

| 工具 | 我的探针结论 | 真实情况 | 纠正方式 |
|---|---|---|---|
| `sqlmapapi` | ❌ `WinError 193`（`.py` 当 exe） | **正常运行**（exit=2 是 usage 提示） | 走 `tool_registry._build_command()`，它会为 `.py` 前置 `sys.executable` |
| `ffuf` | ❌ exit=2 | **正常运行**（`--version` 不是它的 flag） | 项目判据**刻意不看 rc** |

⇒ 🔑 **探针必须走生产代码的同一路径**（`run_tool` → `_build_command`），
   不能自己拼命令行 —— 否则测的是"我的调用方式"，
   不是"项目实际怎么调"。

⇒ 🔑 **判据刻意不看 returncode**，这是项目已有的正确设计：
   `-h` 在多数 CLI 上返回 1/2（用法提示），
   按 rc 判会把**大量能正常跑的工具**误判为不可用
   ⇒ 那比起假阳性更糟（会让人去"补"一个本来好好的工具）。
   本轮已加守卫锁住这条设计（防止未来有人"优化"成按 rc 判）。

### 7.3 两道真缺口（本轮补掉）

| 缺口 | 实测 | 处置 |
|---|---|---|
| `--probe` **未接进 CI** | `grep tool_governance_audit .github/workflows/` = **0 命中** | 加 CI 步骤 `Tool liveness probe gate` |
| `_classify_probe` **零测试覆盖** | docstring 明写「抽成纯函数，**便于守卫直测**」，而 `grep _classify_probe tests/` = **0** | 新增契约 10（5 条）直接测这个纯函数 |

CI 步骤刻意**不因 `PROBE_UNEXECUTABLE` 非空就失败**：
本机 `sqlmap` 就是 UNEXECUTABLE，且 CI 上部分工具本就不装
⇒ 硬失败会让这道门**永红** ⇒ 必被绕过 ⇒ 比没有门更糟
（同 MEMORY 铁律：有意禁用 ≠ 可补齐的缺口）。
**判据退化由 pytest 守卫抓**（`_BAD_MARKERS` 少一个特征就红）。

### 7.4 🔴 又一次「参数名写错不会报错」

我在 CI 里第一版写的是：
```yaml
python scripts/tool_governance_audit.py --probe --report docs/reports/TOOL_GOVERNANCE.md
```
实跑发现**报告文件根本没生成** ——
该脚本**没有 argparse**，只靠 `"--probe" in sys.argv` 判断
⇒ `--report` 被**静默忽略**、退出码 0、CI 步骤看起来在跑实际空转。

⇒ 与今天修的「声明≠接线」同型：**参数名写错不会报错**。
已改用 `| tee docs/reports/TOOL_GOVERNANCE.md`，并加守卫
（契约 10 末条）断言「CI 传的每个参数脚本都认」。

---

## 八、守卫与变异验证

`tests/test_env_selfcheck.py` **新增 11 项**（契约 9~11）：

| 契约 | 守卫 | 锁什么 |
|---|---|---|
| 9 | `test_capability_sweep_fixtures_are_evidence_backed` | `FAIL_OPEN_PROVEN` 每条必须带 `文件:行号` 证据且文件存在 —— **防"随手写个名字让真缺陷消失"** |
| 9 | `test_capability_sweep_self_check_is_robust` | 自检必须**直接验已知可用工具**（nmap），不得与引擎声明耦合 |
| 10 | `test_classify_probe_detects_missing_dependency` | `No module named` 必须判 UNEXECUTABLE（2026-10-05 事故形态） |
| 10 | `test_classify_probe_empty_output_is_unexecutable` | 空输出 = UNEXECUTABLE |
| 10 | `test_classify_probe_ignores_returncode_noise` | **判据不得依赖 rc**（`-h` 返回 1/2 是常态，按 rc 判会误报大量可用工具） |
| 10 | `test_bad_markers_cover_crash_signatures` | `_BAD_MARKERS` 必须覆盖启动失败/缺依赖/崩溃/找不到四类 |
| 10 | `test_probe_is_wired_into_ci` | 工具探针必须接进 CI **且带 `--probe`**（不带等于没接） |
| 10 | `test_tool_governance_audit_has_no_silent_arg_ignoring` | **CI 传的每个参数脚本都得认** —— 参数名写错不会报错（§7.4） |
| 11 | `test_oracle_guard_file_exists_and_has_tests` | 承接 fixture 豁免的 oracle 测试必须存在且有真断言 |
| 11 | `test_oracle_covered_fixtures_have_corresponding_tests` | 孤儿豁免检测（证据可落`tests/` 任意文件） |
| 11 | `test_oracle_waiver_is_bounded` | 豁免占比 < 25%（实测 7.9%）—— 防"一律声明豁免"掏空门禁 |

**变异新增 6 条**（M17~M22）：

| 变异 | 锁什么 |
|---|---|
| M17 | `FAIL_OPEN_PROVEN` 换成「无证据的豁免」 |
| M18 | 自检改回耦合式（`_probe = None`） |
| M19 | `_BAD_MARKERS` 去掉 `no module named`（2026-10-05 事故形态回归） |
| M20 | CI 里去掉 `--probe`（探针形同没接） |
| M21 | CI 里整个删掉探针步骤 |
| M22 | CI 传脚本不认的 `--report`（静默忽略 = 步骤空转） |

⚠️ **变异脚本已扩到 22 条 × 4 个守卫文件，单轮耗时约 20 分钟**，
**必须后台跑** —— 超时中断会留下变异残留，且残留表现为 `SKIP`
（极易被误读成"守卫无效"）。

---

## 九、复现

```bash
./venv/Scripts/python.exe scripts/capability_liveness_sweep.py
./venv/Scripts/python.exe scripts/capability_liveness_sweep.py --md
```
退出码：`0` = 跑完；`2` = **自检失败（探针坏了，结论不可信）**。

---

## 十、当前状态与待派工

### 已完成（两轮合计）

| 层 | 手段 | 结果 |
|---|---|---|
| L1 配置 | `capability_liveness_sweep.py` | 15 项能力，**0 致命**，2 项配置关闭 |
| L2 工具 | 同上 + `tool_governance_audit.py --probe` | 30 个工具，22 可用/ 2 不可用 / 6 DENYLIST |
| **L3 引擎判定** | `fixture_health_check.py`（583 case） | **BAD=0**，覆盖 **85/87** 引擎 |
| **L3' 工具链** | 同上 + 契约 10 守卫 + CI 接线 | 本轮补齐两道缺口 |
| **豁免单治理** | 契约 9 / 11 | 三张清单全部有守卫 |

### 待派工（按优先级）

| # | 项 | 说明 |
|---|---|---|
| 1 | **`.env` 两项配置关闭的决策** | 仍需**授权靶场**做开/关对比（finding 数 / 耗时 / 请求数）。⚠️ 涉及对目标的请求足迹，不可自动决策 |
| 2 | **给 `tool_governance_audit.py` 加 argparse** | 现靠`"--probe" in sys.argv` ⇒ 传错参数静默忽略（§7.4）。守卫已挡住 CI 侧，脚本侧仍可改进 |
| 3 | **`sqlmap` 的 UNEXECUTABLE** | 根因是PATH 里有个内容为 `python -m sqlmap` 的 `.BAT`，指向另一个 Python 环境。与本轮 `get_tool_path` 修复同族，但属PATH 污染，**修它要改用户 PATH ⇒ 需决策** |
| 4 | ~~引擎能力声明补齐（77）~~ | **降级为 P3 文档债**，实测证明不阻塞任何审计。**禁止据此重构** |
| 5 | ~~L3 端到端普查~~ | ✅ 本轮已完成（583 case，BAD=0） |
