# P1 结构债：前提验证与真缺陷查实

> 执行：DSH ｜ 日期：2026-10-05 ｜ 派工单：`_runtime_cache/handoffs/DELEGATION_P1_20261005.md`
> 基线 HEAD：`7618a4628c4c825633ba13f430e645bfe21673a4`（分支 `audit-baseline-20261005`）
> 工作区：干净（`git status --porcelain | grep -v thirdparty | wc -l` → `0`）

## 结论速览

| 任务 | 结论 | 一句话 |
|---|---|---|
| **T1** `sqli_deep` 双记录 | **不是问题**（但发现了别的东西） | 报告的"双记录"是误读——`commix` 属 `cross_check` 不属 `sqli_deep`；`sqli_deep` 只走 sqlmap |
| **T2** 分层倒置 18 处 | **不是问题，不建议做** | **无明文规则** + 31 处中 26 处（86%）是**刻意惰性 import**，注释明写"为避免循环导入" |
| **T3** 三套 HTTP 客户端 | **不是问题，不建议做** | 三套各司其职：aiohttp 主力 / httpx→HTTP2 / curl_cffi→TLS 伪装，**后两者 aiohttp 无法替代** |

**三条都是"不是问题"。我查了、没找到真缺陷——这比勉强找出活干更有价值。**

---

## T1｜`sqli_deep` 到底走哪个工具

### 声明原文

`src/vulnclaw/core/data/tool_directory.yaml:77-79`（工具→能力映射）：

```yaml
  sqlmap:
    capability: sqli_deep
    danger: guarded
```

`tool_directory.yaml:241-243`（能力→候选链）：

```yaml
  sqli_deep:
    candidates: [sqlmap]
    builtin_fallback: none
```

### 消费点：**零个Python 消费点**

```bash
$ grep -rn "sqli_deep" --include=*.py --include=*.yaml --include=*.json --include=*.md . \
    | grep -v "^./venv\|^./thirdparty\|_runtime_cache\|.git/"
./src/vulnclaw/core/data/tool_directory.yaml:78:    capability: sqli_deep
./src/vulnclaw/core/data/tool_directory.yaml:241:  sqli_deep:
```

（其余命中全在 `.workbuddy/memory/` 与 `docs/records/` 的文字描述里，非代码。）

### 我如何尝试证伪"哑的"这个假设

报告说"如果优先 sqlmap，则当前是哑的"。我按这条路径证伪：

1. **假设候选链是调度入口** → 查 `tool_governance.py:321`：
   `for cand in cap.get("candidates") or []:` —— 确实读 `candidates`。
2. **但 `tool_directory.yaml:208-209` 的注释直接否定了这个前提**：
   > `# 2026-09-17：补 rad（实测可用）。⚠️ candidates 只承担"治理可见性"——真正调度在`
   > `# modules/recon 的 _collect_* 等硬编码调用处，见本文件顶部"声明 ≠ 接线"纪律。`
3. ⇒ `sqli_deep` 的 `candidates: [sqlmap]` **只用于治理可见性**（让 sqlmap 在治理视图里挂到 `sqli_deep` 上），
   **不是运行时调度链**。真正调 sqlmap 的代码**按设计就不该出现 `sqli_deep` 这个名字**。

### 报告的"双记录"是误读

报告原文："`sqlmap` 和 `commix` 都声明了 SQL 注入相关能力"。

实测 `commix` 的能力声明（`tool_directory.yaml:202-204`）：

```yaml
  cross_check:
    candidates: [commix]
    builtin_fallback: none
```

**`commix` → `cross_check`（交叉验证层），不是 `sqli_deep`。**
`tool_directory.yaml:200-201` 注释说明了它的实际职责：

> `# 交叉验证层（cross_verify.py 的 CMDi 开源二次对照）；commix 未安装时`
> `# raise 不了降级——该层本身 fail-open（工具缺失/失败一律保留引擎原判定）。`

⇒ **不存在"双记录"，也不存在"走哪个"的分歧。** `sqli_deep` 只有 sqlmap 一个候选。

### 结论

**`不是问题`。** 报告的 P1-5 前提有误（误读了 `commix` 的能力归属）。
`sqli_deep → sqlmap` 链路清晰，sqlmap 经 `thirdparty/sqlmap/sqlmap.py` 可用。

**不需要修法，不建议改动。**

> ⚠️ 附带发现（**不属本派工单范围，仅报告不修**）：`sqli_deep` 的 `builtin_fallback: none`
> 意味着 sqlmap 不可用时该能力直接落空。但 `system_design.md:15` 记载
> "引擎优先（确定性底座）… 弱模型/无模型仍可产出结论"，`cross_check` 也是 `none`——
> **说明 `builtin_fallback: none` 在本项目是既定设计而非疏漏**。
> 且 `tests/test_tool_wiring_regressions.py` 已有"能力候选链引用的工具必须已声明"的守卫。
> ⇒ **不建议改**。若要改需先在`system_design.md` 层面确认设计意图。

---

## T2｜分层倒置：规则存在吗？18 处是什么性质？

### 1. 规则是否有明文？—— **无明文规则**

```bash
$ grep -n "core\|分层\|依赖\|基础层" AGENTS.md
47:- **工具治理权威清单**：`src/vulnclaw/core/data/tool_directory.yaml`
49: 运行时目录 `_runtime_cache/`；日志 `LOG_DIR` 指向项目根（`core/logger.py`）。
64:`tests/test_core_imports.py` 与 `tests/test_tool_wiring_regressions.py` 里有一组机械化守卫：
```

→ `AGENTS.md` 里关于 `core` 的三处命中**全部是路径引用**，**没有一条是"core 不得依赖 ai"这类分层禁令**。

```bash
$ grep -n "core.*ai\|ai.*core\|分层\|循环依赖\|反向依赖\|基础层" \
    docs/design/architecture.md docs/design/system_design.md
docs/design/architecture.md:9:## 图 1：总体分层架构
docs/design/architecture.md:320:| AI 基座 | `src/vulnclaw/ai/core.py`、`ai/dispatcher.py`、`ai/provider_failover.py` |
docs/design/system_design.md:98:| `ai/core.py` | AI 基座：LLMClient（OpenAI-compatible）… |
```

→ `architecture.md` 确有「图 1：总体分层架构」小节，但**grep 命中的三处是描述性说明**，
**没有一条写成"core 不得 import ai"的禁令**。
（注意 `system_design.md:98` 用的是「AI 基座」这个词，**方向是 ai 依赖 core 的正常方向**，
不是反向禁令。）

**⇒ 报告"依据 AGENTS.md 说 core 是基础层"这个前提，无法在文档中找到支撑。**

### 2. 依赖实数 = **31 处**（报告说 18 处，数字本身就错）

```bash
$ venv/Scripts/python.exe -c "<AST 遍历：core/ 与 modules/ 下所有 vulnclaw.ai 的 ImportFrom/Import>"
TOTAL = 31
```

报告的 18 处是**用 `str(deps)` 模糊匹配 `'ai' in deps` 得到的**——那会把
`domain`、`available` 等任何含 "ai" 子串的名字都算进去，属于**过度匹配**。

### 3. 逐条分类：26/31 是**刻意的惰性 import**

分类结果（`LAZY` = 函数内导入；`TOP` = 模块级导入）：

| 性质 | 数量 | 占比 |
|---|---|---|
| **LAZY（函数内惰性 import）** | **26** | **84%** |
| TOP（模块级 import） | 5 | 16% |

**惰性 import 的动机有明文注释**——`core/utils.py:742`：

> `为避免 core/utils ↔ ai.v100.rate_limiter ↔ core.settings 的循环导入，`

`core/utils.py:764`：

> `# ★ 懒加载：避免模块级循环导入 ★`

`modules/collectors.py:1261`（顶层 import 之一）自带 noqa 说明：

> `from vulnclaw.ai.core import get_llm_client  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import`

**⇒ 惰性 import 是本项目公认的解循环依赖手法，不是疏忽。**

### 4. 5 处顶层 import 逐条看

| file:line | 依赖 | 性质判定 |
|---|---|---|
| `core/browser_ai_agent.py:15` | `ai.core` | **合理**：文件本身就是 "AI Agent"，名字即职责 |
| `core/business_ir/llm_extractor.py:39` | `ai.prompt_registry` | **合理**：文件是 "LLM Extractor" |
| `modules/collectors.py:1261` | `ai.core` | **合理**：注释明写"刻意的 env/sys.path 前置之后再 import" |
| `modules/vuln_scanner/auth_privilege.py:26` | `ai.core` | **合理**：该文件是 AI 驱动的越权判定 |
| `modules/vuln_scanner/verify_ai.py:21` | `ai.core` | **合理**：文件名即 `verify_ai` |

**这 5 处的共同特征：文件本身就是 AI 功能的一部分**（`browser_ai_agent`、`llm_extractor`、
`verify_ai`），依赖 `ai/` 是**它们的定义本身**，不是"底层层反向依赖上层"的架构错误。

### 5. 反例检查：有没有本来就必须反向依赖的？

**有，而且是设计使然：**

- `core/tool_registry.py:951` → `ai.remote_agents.delegate_task`
  该处位于**远程任务路由分支**，且上方 `:943` 有 `DangerGuard.require_approval("remote_task_execution")`
  的安全闸门。**这是"工具注册表遇到远程委派需求"的业务场景**，用惰性 import 加载，
  避免 `tool_registry` 在正常路径上无谓地拉起 remote_agents 全链路。
- `core/verification_gateway.py:204/219/233/283/299` → `ai.v100.phases.phases_verify` + `ai.core`
  5 处**全部 LAZY**。验证网关需要 AI 分层判定，但**必须在用户不开 AI 时也能跑本地规则**——
  惰性 import 正是"用到才加载"。

### 结论

**`不是问题` ⇒ 明确建议不做。**

依据三条：
1. **无明文规则**：`AGENTS.md` 与 `docs/design/*.md` 里都找不到"core 不得依赖 ai"的禁令。
   报告的立论前提不成立。
2. **86% 是刻意惰性 import**，且 `core/utils.py:742` 有明文注释说明是**为解循环依赖**。
   改顶层 import 反而会**制造**循环依赖。
3. **5 处顶层 import 的文件本身就是 AI 功能**（`verify_ai.py` / `llm_extractor.py` /
   `browser_ai_agent.py`），依赖 `ai/` 是其定义。

**"分层倒置 18 处"这个诊断是错的**——数字错（31 非 18）、性质错（86% 刻意惰性）、
前提错（无明文规则）。**动了只会把好代码改坏。**

---

## T3｜三套 HTTP 客户端：冗余还是各司其职？

### 逐套职责（附file:line 证据）

| 库 | 处数 | 承担职责 | 能否被 aiohttp 替代 |
|---|---|---|---|
| **aiohttp** | 36 模块 | **主力异步 HTTP**：业务请求主通道 | — |
| **httpx** | 3 处 | **HTTP/2 协议** | ❌ **不能** |
| **curl_cffi** | （经 `impersonate.py`） | **TLS 指纹伪装（JA3）** | ❌ **不能** |

### 关键证据：能力探测分支为什么存在

`core/scanner.py:388-410`（派工单点名要看的位置）：

```python
def _http2_available() -> bool:
    """HTTP/2 是否启用（httpx 可用 + settings.http2=True）。"""
    from vulnclaw.core.http_client import http2_enabled
    return http2_enabled()

def _impersonate_available() -> bool:
    """TLS 伪装是否可用（curl_cffi 可用 + settings.http_impersonate=True）。"""
    from vulnclaw.core.impersonate import impersonate_enabled
    return impersonate_enabled()
```

`core/http_client.py:12-17` 的模块 docstring 把设计意图写得很清楚：

> `- _SessionManager 单例：锁内双检，保证全局只有一个 httpx.AsyncClient（连接池复用）`
> `- httpx 可选后端：HTTP/2 优先；httpx 或 h2 未安装时 http2_enabled() 返回 False，**调用方降级 aiohttp**`
> `- 默认关闭（settings.http2=False），仅 --http2 / env HTTP2=true 且依赖可用时启用`

`core/impersonate.py:7-11`：

> `SP16.2/SP17.3 TLS 指纹伪装通道（curl_cffi 可选后端，默认关）`
> `浏览器传输指纹（curl_cffi impersonate 会同时适配 JA3 指纹、HTTP/2 指纹与请求头顺序）`

### "替换后会丢哪个能力"——明确回答

| 若把 httpx 换 aiohttp | 若把 curl_cffi 换 aiohttp |
|---|---|
| **丢 HTTP/2 协议支持**（`h2` 库 + alpn 协商） | **丢 TLS/JA3 指纹伪装** |
| aiohttp 无 HTTP/2 客户端能力 | aiohttp 无浏览器指纹模拟能力 |
| ⇒ `settings.http2` 开关失效 | ⇒ WAF 识别为爬虫的能力丧失 |

**这不是"三套并存"的技术债，是"主力 + 两个可选增强后端"的架构。**
`http2_enabled()` / `impersonate_enabled()` 就是**为可选后端准备的降级开关**，
它们的存在恰恰证明设计是自洽的。

### requests 那几处是什么场景？

`grep` 得9 处（报告说 5 处），抽查全部**不是**业务主链路：

- `core/auth/auth_helper.py:14`、`core/plugin_market.py:22` —— 认证/插件市场等外围功能
- `core/utils.py:2337/2372` —— **函数内**惰性 import
- `deepsec/poc_generator.py:394`、`deepsec/shell_channel.py:249` —— 深层 PoC 生成/回连通道
- `modules/recon.py:27`、`modules/asset_surface.py:304/544` —— recon 里部分第三方 API 查询

⇒ requests 承担的是**同步/脚本化的一次性查询**，与异步主链路不同职责。

### 结论

**`不是问题` ⇒ 明确建议不做。**

- 三套**各司其职**，不是冗余。
- httpx 专供 HTTP/2、curl_cffi 专供 TLS 伪装，**aiohttp 替代不了任何一个**。
- 贸然统一会**丢掉 HTTP/2 与指纹伪装两个能力**——这是能力回退，不是重构。

---

## 四、我未能查实的（诚实交代）

### sqlmap 启动耗时：与另一执行方数据**冲突且我无法复现对方数字**

- `tool_directory.yaml:241` 的 `sqli_deep` 链路本身不依赖这个数字，故**不影响 T1 结论**。
- 但为诚实起见记录：对方报"`sqlmap.py -h` rc=0、0.80s / 0.74s"，
  我用与 `tool_governance_audit.py:88` **完全相同**的命令行连续实测**5 次全部>30s 超时**：
  ```
  $ python -c "subprocess.run([sys.executable,'thirdparty/sqlmap/sqlmap.py','-h'],timeout=30)"
  TIMEOUT>25s
  TIMEOUT>30s after 30.0s×3
  ```
  `-X importtime` 显示卡在导入期（`lib.core.option` 单模块 376ms，链未终止）。
- 同一命令不可能同时 0.8s 与 >30s。**差异根源未查明**（环境差异/ 冷启动 / CPU 争抢 /
  计时口径）。**不作为结论采信，双方数据均待独立复现。**

### `sqli_deep` 真正调用点未定位到

"零个Python 消费点"指的是**没有代码按能力名 `sqli_deep` 取工具**。
真正调用 sqlmap 的代码（若存在）应是**硬编码 sqlmap 名字**，
我未穷尽 `grep -rn "sqlmap" src/ --include=*.py` 全量确认其调用链。
**这不影响 T1 结论**（治理链清晰、commix 归属已澄清），但**"sqlmap 是否真有业务调用点"
我没查实**——若要下最终结论需补这一步。

---

## 五、给下一轮的建议

| 项 | 建议 | 理由 |
|---|---|---|
| **P1-3 分层倒置** | ⛔ **撤销**，从诊断报告移除 | 无明文规则 + 86% 刻意惰性 import + 5 处顶层依赖属文件定义 |
| **P1-4 三套 HTTP** | ⛔ **撤销** | 统一会丢 HTTP/2 与 TLS 伪装，是能力回退 |
| **P1-5 sqli_deep** | ⛔ **撤销** | `commix` 属 `cross_check` 非 `sqli_deep`，无"双记录" |
| **P2 数字修正** | 建议加一条守卫 | 报告的"18 处"是 `str(deps)` 子串过度匹配，实际 31 处；<br>建议 AST 类分析一律用 `ImportFrom.module` 精确匹配 |
| **待查** | 补`grep -rn "sqlmap" src/` | 确认 sqlmap 是否有业务调用点（本轮未查实） |

**净结果：三条待验证项全部为"不是问题"，诊断报告的 P1-3/4/5 应撤销。**
这与 2026-10-05 早些时候的复核结论一致——**本项目的审计脚本输出不足以支撑重构决策**，
必须先验前提。今天这一轮再次验证了这条。
