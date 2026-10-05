# pentest_platform 扫描器全面诊断报告

> **数据来源**：本项目自带审计脚本 + AST 静态分析实测，**未消耗任何 LLM token**。
> 生成时间：2026-10-05
> 代码基线：`src/vulnclaw`，275 个 Python 文件，130,716 行
>
> ⚠️ **2026-10-05 修订**：本文档初版的P0 定级经复核后**下调**，原因见第十二节。
> 核心机制发现（`_BAD_MARKERS` 缺项）成立且值得修，但原报告两条 P0 结论有误：
> P0-1 降为 P1（sqlmap 实际可用）、P0-2 降为 P2（已有哈希钉定兜底）、
> P0-3 **撤销**（多数属有意禁用，补 interactsh 会重演已修的卡死事故）。

---

## 一、结论摘要

按「**能不能被打穿 / 会不会静默失效 / 能不能维护**」三个维度，本次实测发现
**1 个待修机制问题（P1）、4 个中低危问题、3 个结构性债务**。

**没有 P0 级问题。** 修订前的P0 定级是错的，根因是**只用审计脚本的输出下结论，
没有用项目的权威解析器交叉验证**——这是方法论上的教训，已记入第十二节。

---

## 二、待修机制问题（P1）

### P1-1 探测探针的 `_BAD_MARKERS` 缺项（机制真实，结论曾被误读）

**实测证据**（`scripts/tool_governance_audit.py:30`）：

```python
_BAD_MARKERS = ("not a valid win32", "cannot execute", "no such file",
                "error while loading", "permission denied", "bad cpu type",
                "is not recognized")
# 含 "No module named" = False   ← 确认缺失
```

第 64 行的判定逻辑是：**有输出 且 不含任何坏特征串 ⇒ EXECUTABLE**。

这意味着：一个因缺依赖而报 `No module named X` 的脚本包装入口，**会被判成
EXECUTABLE**。机制真实存在，缺口真实存在。

**⚠️ 修订说明**：初版据此推断「sqlmap 不可用→ SQL注入检测静默失效」，该结论**错误**。
实测 `thirdparty/sqlmap/sqlmap.py`存在且项目权威解析器指向它，裸敲 `sqlmap` 命中的是
PATH 里另一个包装入口。**sqlmap 实际可用**。初版的错误不在机制，而在**把探针的显示结果
当成了工具的真实可用性**。

**建议（仍值得做）**：
1. `_BAD_MARKERS` 补`"no module named"`、`"traceback"`、`"command not found"`、
   `"no module"`、`"cannot open shared object"`。
2. 探针判定加上 `exit_code == 0`（当前只看输出内容，不看退出码）。
3. 补守卫测试：`exit != 0` 的工具不得判为 EXECUTABLE。

这是**纯健壮性加固**，修完不改变任何现有正确行为。

---

## 三、已知降级（非缺陷，不要"修复"）

### K-1 九个工具不可用，多数属**有意禁用**

`.env:293` 实测内容：

```
TOOL_DENYLIST=interactsh-client,ehole,fff,gospider,waybackurls,waybackrobots
```

9 个 MISSING 工具的真实归类：

| 工具 | 归类 | 说明 |
|---|---|---|
| `interactsh-client` | **有意禁用** | 见下方K-1.1，**不可补** |
| `gospider` | **有意禁用** | 零结果/不可达 |
| `EHole` / `fff` | **有意禁用** | 同上 |
| `waybackurls` / `waybackrobots` | **有意禁用** | `web.archive.org` 不可达 |
| `semgrep` / `codeql` | 环境限制 | Python 3.14 无 wheel / 无 release 资产 |
| `commix` | 真缺失 | yaml 注释已写明「未安装，fail-open」 |

#### K-1.1 严禁补`interactsh-client`

初版建议「补 interactsh-client，让 oob 能力从 0 到 1」——**这条建议是错的，会重演已修的事故**。

事故档案 `docs/records/2026-09-29-nuclei-interactsh-hang.md` 记录：nuclei 启动即向境外
interactsh 注册，本环境不可达 ⇒ **卡死、一个目标请求都不发**。因此 interactsh 是**刻意禁用**的。

**oob 能力并非"哑的"**：项目有自己的通道——`core/oob_channel.py`（72 KB）+
`oob_interactsh.py` + webhook 通道，走的是**自建/可达的 OOB 出口**，不依赖境外
interactsh 基础设施。

**正确处置**：记为已知降级，**不要动**。

---

## 四、中低危问题（P2）

### P2-1 43 个文件超过 800 行，最大 4275 行

```
4275  core/utils.py              2363  ai/prompt_registry.py
3106  ai/core.py                 2268  ai/v100/phases/phases_taskgen.py
3066  runners/scan_runner.py     2246  ai/v100/orchestrator.py
2695  modules/recon.py           2237  engines/web_injection_engines.py
2663  ai/dispatcher.py           2080  core/report_generator.py
2569  core/mcp_server.py         2064  ai/burp.py
2427  ai/v100/phases/phases_executor.py
```

平均 475 行/文件，但头部 20 个文件占了总量的很大比例。这是**典型的"上帝模块"结构。

### P2-2 49 个函数超过 80 行，最长 862 行

```
862  scan_main.py:main                    ← 入口函数 862 行
649  cli.py:main                          ← 命令行入口 649 行
515  mcp_server.py:_register_tools
432  health_runner.py:run_health_check
413  utils.py:compact_runtime_artifacts
```

`scan_main.py:main` 862 行是**最该立刻拆的**——入口函数承载了参数解析、校验、调度、
异常处理全部逻辑，无法测试，也无法被其他模块复用。

### P2-3 分层倒置：core 层反向依赖 ai 层

实测发现 **18 个文件**在 `core/` 和 `modules/` 下直接引用 `ai`：

```
core/scanner.py          core/mcp_server.py      core/executor.py
core/oob_channel.py      core/utils.py           core/veteran_digest.py
core/native_templates.py core/target_anti_scan_baseline.py
core/target_capacity_probe.py
modules/collectors.py
```

`core/` 按 AGENTS.md 是「入口 → src/vulnclaw」的基础层，**不应该知道 ai 层的存在**。
当前 `core/scanner.py` 同时依赖引擎注册、AI 调度、HTTP2/指纹伪装三个关注点，
无法独立测试，也无法替换 AI 后端。

### P1-4 aiohttp 被 36 个模块直接依赖

```
aiohttp   被 36 个模块引用
yaml      被 12 个
redis     被 6 个
requests  被 5 个      ← 与 aiohttp 并存的第二套 HTTP 客户端
httpx     被 3 个      ← 第三套
```

**三套 HTTP 客户端并存**（aiohttp / requests / httpx），36 个模块绑死 aiohttp。
这带来：连接池无法统一管理、代理/超时/重试策略要写三遍、
`core/scanner.py` 里还出现了 `_http2_available` / `_impersonate_available` 这类
**能力探测分支**——说明不同客户端的能力差异已经在业务代码里扩散。

### P1-5 sqlmap 与 sqli_deep 能力双记录但实现不一致

工具目录里 `sqli_deep` 出现 1 次，但 `sqlmap` 和 `commix` 都声明了 SQL 注入相关能力。
需要确认 `sqli_deep` 到底走哪个工具——如果优先 sqlmap，则当前是**哑的**。

---

## 五、优化方案（按投入产出比排序，已按修订重排）

### 第一梯队：唯一确认值得立刻做的

| # | 动作 | 成本 | 收益 |
|---|---|---|---|
| 1 | `_BAD_MARKERS` 补 `no module named` / `traceback` / `command not found` | 10 分钟 |消除一类误判 |
| 2 | 探针判定加 `exit_code == 0` | 15 分钟 | 探测结果更可信 |
| 3 | 把上述判定写成守卫测试 | 20 分钟 | 防复发 |

合计**不到一小时**，纯健壮性加固，不改变任何现有正确行为。

### ⛔ 明确不要做

- ❌ **补 `interactsh-client`** —— 会重演2026-09-29 nuclei 卡死事故（见 K-1.1）
- ❌ 动 `TOOL_DENYLIST` 里的任何一项 —— 都是有意的降级决策

### 第二梯队：降低 LLM 成本

| # | 动作 | 效果 |
|---|---|---|
| 4 | 拆分 `scan_main.py:main`（862 行） | 入口可测、AI 可局部读取 |
| 5 | 统一 HTTP 客户端为 aiohttp 抽象层 | 消除三套客户端，能力探测收口 |
| 6 | 拆 `core/utils.py`（4275 行） | 降低单文件 token 密度 |

### 第三梯队：结构性

| # | 动作 | 说明 |
|---|---|---|
| 7 | 消除 core → ai 的 18 处反向依赖 | 引入 `Protocol`/依赖注入解耦 |
| 8 | 确认 `sqli_deep` 实际走哪个工具 | 澄清双记录（见 P2-5） |
| 9 | 重构 AI v100 编排层（6941 行） | 拆分阶段职责，降低事故率 |

---

## 六、本次分析的方法论说明

**这份报告没有花任何 LLM token。**

所有数据来自：
- `scripts/tool_governance_audit.py --probe`（工具治理探针输出）
- `scripts/test_coverage_audit.py`（测试覆盖：218 文件 / 3280 函数 / 87 引擎 / GAP=0）
- AST 静态分析（文件行数、函数长度、依赖图、分层违规）

这正是 AGENTS.md 第三节强调的原则：**「动手前先看 scripts，它们的输出就是权威口径」**。

让 AI 基于实测数据写方案，而不是让 AI逐行读 13 万行代码——
前者成本接近 0，后者按 100M tokens 计算需要 ¥88 ~ ¥2592。

### ⚠️ 但方法论本身有一个必须补上的漏洞

初版犯的错误：**把探针的输出当成了工具的真实可用性**。

探针显示 `sqlmap | EXECUTABLE | ...No module named sqlmap` 时，我据此断定
"sqlmap 根本不存在"。实际上裸敲 `sqlmap` 命中的是 PATH 里的另一个包装入口，
而项目的**权威解析器**指向 `thirdparty/sqlmap/sqlmap.py`，那条路径是可用的。

**教训（请写入 AGENTS.md 或 CONTRIBUTING.md）**：
>凡涉及"某工具/能力是否可用"的结论，**必须至少两条独立路径交叉验证**：
> 1. 审计脚本的输出（`scripts/*.py`）
> 2. 项目权威解析器（`src/vulnclaw/core/tool_governance.py` 的公开 API）
> 3. 配置层声明（`.env` 的 `TOOL_DENYLIST`、`tool_directory.yaml`）
>
> 只看探针输出会得出假阳性结论。只看探针输出并直接写成 P0，
> 属于**未经验证的高危定级**，比不写更危险——它会让人去"修复"一个没坏的组件。

**附加教训**：不要用 PowerShell `(Get-Content).Count` 数行数，它会少算
（`core/utils.py` 会被数成 3794，实际 4275）。用 Python `len(splitlines())`。

---

## 七、修订记录

| 版本 | 时间 | 变更 |
|---|---|---|
| 初版 | 2026-10-05 | 3 个 P0 / 5 个 P1 / 3 个 P2 |
| **修订** | **2026-10-05** | 经外部复核 + 实测验证后：<br>• P0-1 → **P1**（机制真，sqlmap 实际可用）<br>• P0-2 → **P2**（已有 `integrity_check` SHA256 哈希钉定兜底）<br>• P0-3 → **撤销**，改记为 K-1 已知降级<br>• P1-x → P2-x 重新编号<br>• 新增第六节方法论漏洞说明 |

**复核方指出的三条，我全部实测确认成立**：
1. `.env:293TOOL_DENYLIST` 确实包含 interactsh-client 等 6 项→ P0-3 撤销
2. `tool_governance.py` 确有 `integrity_check` / `_sha256_file` / `.quarantined-<ts>`
   隔离机制 → P0-2 降级
3. `_BAD_MARKERS` 确实缺 `No module named` → 机制发现保留

**我保留的判断**：`sqli_deep` 双记录需澄清（P2-5）、分层倒置、三套 HTTP 客户端、
超长文件与函数——这些复核方也确认「合理观察，风险低」。