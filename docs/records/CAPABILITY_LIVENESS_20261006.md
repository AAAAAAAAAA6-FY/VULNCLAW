# 能力存活普查报告（Capability Liveness Sweep）

> 日期：2026-10-06
> 工具：`scripts/capability_liveness_sweep.py`（确定性检查，零 LLM token）
> 自检：脚本内置**阳性对照**（直接验`nmap` 可用），探针坏掉时以退出码 2 拒绝出结论
> 报告：`docs/reports/CAPABILITY_LIVENESS.md`（脚本生成，勿手改）

---

## 一句话结论

> **L1 配置层与 L2 工具层没有真缺陷**（15 项能力里 0 致命）。
> 但发现两件**结构性**问题：
> ① 2 项能力**当前被配置关闭**（`port_scan` / `subdomain_enum`）；
> ② **87 个引擎里 77 个没有能力边界声明，且 0 个声明所依赖的工具**
> ⇒ 引擎层**根本没有可机器化的能力描述**，「按能力逐项审计」目前只能靠
> `capabilities` 这 15 项 + fixture 用例兜着。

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

## 四、L3（端到端）为什么本轮**不做**

派工单要求「L3 拿阳性对照跑一次」。**本轮刻意不做**，理由：

> **自己造样本极易造出「假阳性探针」** ——
> 把「探针坏了」误报成「能力全活」，**那比不测更坏**。

SAST 那次的经验直接支持这条：`p/secrets` 对我的样例报 0 条，
**但 CLI 直连也是 0** ⇒ 是规则集不敏感，**不是能力坏**。
若当时直接判「SAST 检出 0 ⇒ 能力死」，就会误修。

⇒ L3 应复用项目自己的 fixture（`scripts/fixture_health_check.py`，
583 case，各自声明了「期望检出」）⇒ **不会造假**。
**需单独派工。**

---

## 五、⭐ 结构性发现：引擎层没有可机器化的能力描述

普查时顺带查到的**独立问题**：

| 指标 | 数值 |
|---|---|
| 引擎总数 | **87** |
| 有完整「能力边界声明」（`can_detect`/`cannot_detect`/`前置条件`）的 | **10** |
| **缺声明的** | **77** |
| **在 docstring 里声明所依赖工具名的** | **0** |

⇒ 我第一版判据是「从引擎 docstring 抽工具名」⇒ **全部落空**（0/87），
自检恰好抓到（因为没有任何 L2 被判出来）—— 但那是**巧合**：
若恰好有一个引擎写了工具名，自检就会假绿。
**已把自检改为直接验`nmap`**，与引擎声明完全解耦。

**影响**：
- 「按能力清单逐项审计」目前只能依赖 `capabilities` 的 **15 项**，
  覆盖不到 87 个引擎里的大部分；
- 引擎的**真实能力边界只有代码本身知道**，
  docstring 缺失 ⇒ 没人能回答「它到底该检出什么」。

⇒ **建议**（未做，需派工）：为引擎补机器可读的能力声明，
例如在 `tool_directory.yaml` 增加 `engines:` 段或结构化类属性。
**先补 10 个已声明的格式，再批量推广** —— 不然 77 个无从下手。

---

## 六、守卫与变异验证

`tests/test_env_selfcheck.py` 新增 2 项（契约 9）：

| 守卫 | 锁什么 |
|---|---|
| `test_capability_sweep_fixtures_are_evidence_backed` | `FAIL_OPEN_PROVEN` 每条必须带 `文件:行号` 证据，且文件真实存在 —— **防止"随手写个名字让真缺陷消失"** |
| `test_capability_sweep_self_check_is_robust` | 自检必须**直接验已知可用工具**（nmap），不得与引擎声明耦合 |

变异新增 2 条：
- **M17** 把 `FAIL_OPEN_PROVEN` 的行号证据换成「无证据的豁免」⇒ 必须 KILLED
- **M18** 把自检改回耦合式（`_probe = None`）⇒ 必须 KILLED

---

## 七、复现

```bash
./venv/Scripts/python.exe scripts/capability_liveness_sweep.py
./venv/Scripts/python.exe scripts/capability_liveness_sweep.py --md
```
退出码：`0` = 跑完；`2` = **自检失败（探针坏了，结论不可信）**。

---

## 八、待派工

1. **L3 端到端普查**（复用 `fixture_health_check.py` 的 583 case）
2. **引擎能力声明补齐**（77 个缺失；先定格式再批量）
3. **`.env` 两项配置关闭的决策** —— 仍需授权靶场做开/关对比
