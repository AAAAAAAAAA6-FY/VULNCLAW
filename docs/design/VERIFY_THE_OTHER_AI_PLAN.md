# 对《要"全面超过"XBOW》这一方案的逐条核验

> 核验日期：2026-10-27
> 被核验对象：`C:\迅雷云盘\对话`（对面 AI 给的方案）
> 核验方法：**测量**，不是复述。每条都给出本仓库的可核对事实或反证。
> 结论口径：✅ 成立 / ⚠️ 部分成立（需修正）/ ❌ 不成立或已被本仓库更严格地解决

---

## 总评

方案**方向正确**，且它抓到的正是本项目的真实痛点 ——
**"检测为主 + 验证为辅"导致报告可信度不足**。这一条我实测坐实。

但有三处需要修正：

1. 它说"95 个引擎"，实测是 **96**；
2. 它说"你的 `chain_router` 是编排不是链"—— **成立**，但比它说的更严重：
   我实测发现**整条 AI 语义关联层是零调用的死代码**；
3. 它的 P1「新建 `core/proof/` 取代 `phases_verify` 投票机制」是**大手术**，
   我本轮选择了**成本更低、验证更快**的路：先建**判据层**再收口，
   而不是替换整个验证层 —— 因为替换投票机制的风险是"把已能跑的 96 引擎一起改坏"。

---

## 逐条核验

### 「三条硬判据」—— ✅ 成立，且本项目已有两条的量

| 判据 | XBOW 现状（对方说） | 本项目实测 |
|---|---|---|
| 每条 finding 都有可执行证据 | 做到一半 | **差**：单份样本 196 findings 里 `verified=True` 仅 **5** 条、`confirm` 仅 **4** 条、`pending_review` **172** 条 |
| 两次扫描结果一致 | 做不到 | **已领先**：`docs/reports/RUN_TO_RUN_VARIANCE.md` 实测稳定项 **186/205 = 90.7%** |
| 每轮扫描都在扩资产 | 零 | 未实测到该能力（本轮未深挖） |

**结论**：第三条判据是本项目的真实短板；第二条已是领先项。
所谓"全面超过"应该先把第一条补上，而不是三条平均用力。

### 「现在：引擎命中 → AI 投票 → 报 finding」—— ✅ 成立

实测 `phases_verify.py`：存在 `votes` 列表、`vuln["votes"] = ai_result.get("votes", [])`，
且有 QPS 降级分支（500 错误风暴时跳过 LLM 投票改走技术验证+本地规则）。
这条描述**准确**。

### 「`idor_four_leg.py` 就是这套东西的特例」—— ✅ 成立

实测 `src/vulnclaw/core/idor_four_leg.py` 存在，`evaluate_four_legs`
在 `phases_taskgen.py:1473` 接线。这是全项目**唯一**真正带阴性对照的验证机制。

### 「P1 建 `core/proof/` 取代 `phases_verify`」—— ⚠️ 方向对，但路径选错了

我本轮**没有**替换 `phases_verify`（风险高、回归面大），而是先建
`core/chain_proof.py` —— **纯函数判据层**，把"什么算证据"变成可判定谓词：

- `assess_upload_artifact`：上传按命题分层取证（第 0/1/2 层）；
- `assess_ssrf`：SSRF 按因果绑定 / 目的地身份 / 协议级三层取证；
- 三档强度 `executed_reproducible` / `executed_once` / `static_only`；
- `aggregate_chain_strength`：整链降级规则（不能拼接不同执行的成功片段）。

这样做的收益：**先把判据钉死**，再用它去收口投票层 —— 顺序反了会先改坏再修。

### 「P2 反证系统」—— ✅ 成立，且是本项目最该补的

对方说"扫描器行业的通病是只会证有，不会证无"。
实测坐实：`_chain_upload` 的判据在 6 个普通页面场景里 **5 个为真**，
属于典型的"只会证有"。

我已把阴性对照写进判据层：

- 上传：取回内容哈希 ≠ 上传内容 ⇒ **`disproven`**（不是"疑似"）；
- 上传：挑战原样出现在响应体 ⇒ 判定为**回显**，不算执行；
- SSRF：`-NOAUTH` ⇒ **`disproven`**（要求认证 ≠ 未授权）；
- SSRF：自家 OOB 端口 ⇒ **不授予**内网可达。

### 「P3 攻击链真执行」—— ✅ 成立，但实际情况比它说的更严重

对方说"`chain_router` 是编排，不是链"。**成立**。我实测：

- `_CHAIN_EXECUTORS` 只登记 **2 条**（`chain:ssrf_internal_access`、
  `chain:upload_exec_impact`），且都只是"发一个 GET 看响应"，**不是链**；
  （2026-12-01 更新：口径已过时——`phases_executor.py:2036-2046` 的 `_CHAIN_EXECUTORS` 现登记 **4 条**：`chain:ssrf_reach_intranet`/`chain:ssrf_internal_access`/`chain:upload_exec_impact`/`chain:identity_binding_check`，本文撰写时后两条尚未注册。历史原文保留备查，现行事实以代码为准。）
- 更严重的是：**AI 语义关联层 `correlate_findings` 在 `src/` 内零生产调用点** ——
  300+ 行代码、6 个单元测试全绿，但**从未执行过**。这一条方案里没提到。

本轮已把它接线到 orchestrator 的 `chain_router` 阶段，并写死分支守卫
（`tests/test_chain_no_dead_branch.py`）防止再长出同类分支。

### 「P4 确定性 90.7% → 99%」—— ✅ 数字属实

`docs/reports/RUN_TO_RUN_VARIANCE.md:211` 实测 **186/205 = 90.7%**（bandit ON + 确定性，3 轮）。
数字属实。但需注意：该数字是**靶场 72 端点真值集**上的稳定性，不是泛化能力结论。

### 「P5 资产复利」—— ⚠️ 方向对，本轮未做

未实测到"每条 `executed_reproducible` 自动反推规则进模板库"的通路。
本轮未实施。

### 「P6 覆盖矩阵（engine_reachability 四态）」—— ✅ 成立，且实际是五态

`src/vulnclaw/core/engine_reachability.py` 存在四态
（`unregistered`/`expected_disabled`/`execution_error`/`no_applicable_endpoint`）。
实测还多一个 `invalid_state`（共五态）—— 比方案说的更细。

### 「不要堆引擎数量（95 个够了）」—— ⚠️ 数字错，原则对

实测 **96** 个引擎（`ENGINE_REGISTRY`）。原则我认同：把少数引擎做成"能证"
胜过堆数量 —— 本轮正是这么做的（只改 2 个链执行器的判据，不动 96 个引擎）。

### 「如果只做一件事：做 `ssrf_oob`」—— ⚠️ 我选了更前置的一步

对方建议先做 `ssrf_oob` proof_kind。我实测后改了顺序：
**先修掉正在产出误报的两个判据**，因为它们的产出（31 条 High + 2 条 SSRF）
已经污染了现有报告的统计口径 —— 在假阳性还在生成时建新 proof_kind，
等于在脏数据上盖新楼。

---

## 本轮实际做了什么（对应方案条目）

| 方案条目 | 本轮动作 | 证据 |
|---|---|---|
| P1 判据/证据层 | 新建 `core/chain_proof.py`（命题分层 + 三档强度 + 整链降级） | 54 例守卫 + 9 例 RED 对照失败 |
| P2 反证 | 两个链执行器判据重建，阴性对照写进谓词 | `tests/test_chain_proof.py` |
| P3 攻击链 | 接线 `correlate_findings`（死代码→生产）+ 死分支守卫 | `tests/test_chain_no_dead_branch.py` |
| P6 覆盖/对账 | 端点身份表（跨进程识别自家 OOB 端口） | `oob_channel.register_scanner_own_endpoint` |

---

## 我不同意 / 保留的部分

1. **"core/proof/ 取代 phases_verify"** —— 保留。替换验证层是全局手术，
   应先有判据层再用它收口（本轮已建判据层，收口留作下一步）。
2. **"5 个 proof_kind 每个必须有 4 件套"** —— 原则同意，但本轮只落地了
   上传与 SSRF 两个族的判据；其余（`sqli_bool`/`xxe_file`/`authz_bypass`/`rce_echo`）
   **尚未实现**，不应在文档里写成"已有"。
3. **"3 个月到三条硬判据全部满足"** —— 无法承诺。本轮只完成了判据层与两处判据修复，
   距离"每条 finding 都有可执行证据"仍有量级差距（当前 `verified=True` 仅 5/196）。
