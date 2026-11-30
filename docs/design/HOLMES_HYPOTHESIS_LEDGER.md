# 「福尔摩斯那块东西」：推理层的现状判定与设计

> 文档类型：设计文档（docs/design/）
> 编写日期：2026-10-27
> 来源：用户点名"类似福尔摩斯那块东西" → 全仓取证 → 与 gpt-6-astra 专项讨论
> 讨论方式：真实调用 gpt-6-astra（`https://e3s8.com/v1`，用户提供的 key），
> 返回 3,120 字符。**结论已完整摘录进本文**（含 Astra 原话），不依赖外部文件。
> 注意：`_runtime_cache/` 是 gitignored 的运行时目录，**会被清理** ——
> 原始响应不落库，故本文即唯一可核对记录。

---

## ① 先说结论：这块东西**还没实现**

用户说"类似福尔摩斯那块东西"。我对全仓做了穷尽搜索：

```
grep -ril "福尔摩斯|holmes|sherlock|detective|deduction"  →  零命中
```

仓库里**没有任何**以"福尔摩斯/侦探/演绎"命名的模块。把候选摆出来请 Astra 判断，
它的原话：

> "**最可能指 A，但现有证据不足以说明它已经具备'侦探式推理'。**"
> "若指完整的侦探推理能力，目前应判为**尚未由现有证据证实已实现的产品期望**，
> 不能把 A 的线索描述能力直接算作它。"

（A = `ai/core.py` 的 `ClueGenerator`/`ClueEngine` 线索引擎）

**这条判定很重要**：如果我说"福尔摩斯模块已存在并按 X 强化"，那是编造。
所以本轮的做法是：**先确认它是产品期望而不是既有实现**，再给出可落地的机制设计。

---

## ② 现状：四个候选模块的能力边界

| 模块 | 位置 | 能做什么 | **无法**据此成立的能力 |
|---|---|---|---|
| **A 线索引擎** | `ai/core.py:2679 ClueGenerator` / `:2905 ClueEngine` | 从「基线响应 vs 攻击响应」的单次差异生成可疑线索（状态码/时间/WAF/参数/支付/IDOR），规则过滤"一眼假" | 单次差异**不能**建立跨请求因果；无持久状态 ⇒ 不能累积或撤销假设 |
| **B 独立裁决** | `core/adjudication.py` | 把 finding 摊成自解释证据包，如实列出 missing；记录复核者裁决与四个量 | **事后**证据复核，不会自动产生下一次区分实验 |
| **C AI 投票** | `ai/orchestration/phases/phases_verify.py` | 证据打包喂 LLM 投票 → verdict；QPS 降级时改走技术验证+本地规则 | 多次投票**共享同一份证据**，不能增加独立事实或排除混杂因素 |
| **D ReAct 深挖** | `ai/dispatcher.py ReActAgent` | 选工具、执行探测、按观察继续；每参数 ≤5 轮、预算 150s | 无假设台账与预先声明的判据 ⇒ 轨迹无法证明它**排除了哪些**解释 |

接线实测：

- A **已接线**：`phases_executor.py:1540` 深挖前调 `_generate_clues_for_dive`，
  `dispatcher.py:1804` 的 `_decide_action` 读线索作决策候选；`enable_clue_engine` 默认开。
- 但**在 91 份真实报告与审计台账里找不到任何 clue 产出痕迹**
  （`_runtime_cache/audit/` 只有 `action_outcomes.jsonl` 1347 行，全是
  `distinguish_explanation` 764 / `resolve_prerequisite` 583，**无 clue 记录**）。
- D 实测产出极稀疏：报告里 `source=react_agent` 只有 **3 条**。

> 注意措辞纪律：审计中没有 clue 痕迹，**只能证明目前无法从这些产物验证它
> 实际运行并发挥作用，不能直接推出代码没有执行**（Astra 明确指出了这一点）。

---

## ③ Astra 的设计：`HypothesisLedger`

补一个**持久化的假设台账**，让 A/B/C/D 围绕同一份假设记录工作。

### 每条假设至少包含

```text
id, revision, parent_id
scope                 # 目标、端点、身份、对象、环境及适用时间
claim                 # 有边界、可检验的命题
alternative_explanations
test_spec             # 干预变量、对照、有效性检查
support_predicate
falsify_predicate
evidence_refs         # 指向不可变请求/响应与执行上下文
status                # proposed / testing / supported / falsified / indeterminate
```

### 三条硬约束

1. `support_predicate` 与 `falsify_predicate` 必须是**受限类型的可执行判据**，
   由本地评估器解释；**不能**是 LLM 写出的自然语言，更不能执行模型生成的代码。
2. **第一轮取证前冻结 `revision`**。修改命题或判据必须创建新版本，
   保留旧版本及其失败记录。
3. `supported` 只是**限定命题**得到支持。最终 finding 的 `confirm` 还须通过
   漏洞类型对应的证据门槛和 B 的复核，**不能**把台账状态直接映射成"已确认漏洞"。

### 五步闭环

1. **A 提议假设** —— 每条 clue 绑定 `hypothesis_id`；写不出可执行区分实验的 clue
   保留为观察，**不升级**为漏洞判断。
2. **调度器选择区分实验** —— 每个行动声明它要区分哪些解释、预期结果分别是什么。
   不能区分解释的重复请求**不得**增加支持度。
3. **D 执行取证** —— 写入原始证据引用、身份/对象上下文、时间及失败信息。
   不同租户、身份或环境**不能**直接拼接成证明。
4. **RED 提交竞争解释与反证实验** —— 优先检验"登录页伪装成功""缓存返回公共内容"
   "对象原本共享"等替代解释。**文字反对本身不算反证。**
5. **本地评估器更新状态，B 复核可重建性** —— 有效 RED 结果满足
   `falsify_predicate` ⇒ 该版本必须转 `falsified`；必要对照缺失 ⇒ `indeterminate`。
   C 只能提供争议意见，**不能覆盖**这些机械门槛。

> **实验无效 ≠ 假设被证伪。** 身份过期、对象不存在、正对照失败 ⇒ `indeterminate`。

---

## ④ 三个反模式与机械守卫

Astra 的原话："最危险的自欺是把**解释越来越完整**当成**证据越来越充分**。"

| 反模式 | 发生机制 | 机械守卫（可测试断言） |
|---|---|---|
| **重复证据变成多方佐证** | 同一响应被 A 描述、D 总结、C 多次投票，最后被算成多份支持 | 所有派生材料必须追溯到根观察；覆盖度按**预先声明的实验槽位**计算。断言：复制证据、改写摘要或增加投票后，`satisfied_obligations` 与假设状态**保持不变** |
| **看到结果后移动判据** | 原假设失败后改写命题、缩小范围或删除反证，仍沿用原来的"成功"记录 | 实验开始后冻结命题与判据；修改必须建新 `revision`。断言：原版本判据哈希不可变、反证事件不可删除、新版本**不得继承**旧版本支持状态 |
| **把混杂因素当漏洞因果** | WAF、缓存、会话失效或错误页造成差异，系统据此确认漏洞 | 每种假设定义必需对照与有效性检查。断言：任一必需对照缺失或失败 ⇒ `status != supported` 且不能生成 `confirm`；有效反证命中后，增加 LLM 赞成票**也不能**恢复支持状态 |

Astra 补充：**证据去重不能只靠响应哈希**。独立请求可能返回相同内容，
同一请求也可能产生多种摘要。必须保留 `observation_id`、派生关系和实验槽位，
才能同时识别"重复引用"与"独立复测"。

---

## ⑤ Astra 建议的第一步：IDOR 假设的可重放状态评估器

> "先让一条假设真正走通 `proposed → testing → supported/falsified/indeterminate`，
> 每次转换都能从原始证据重放得出。"

**RED 对照**（Astra 给的验收点）：准备一对隔离场景，令二者状态码、响应长度、
耗时相近：

- 有漏洞场景：A 确实读到私有对象 B 的受保护标记；
- RED 场景：A 只得到具有相同表面特征的**公共占位内容**，没有 B 的受保护标记。

用**同一评估器**重放两组证据，断言前者在权限边界与对照成立时为 `supported`，
后者在有效拒绝条件下为 `falsified`。再移除任一必要对照 ⇒ 必须变 `indeterminate`。

> "验收点是这组反证能否**稳定打回错误结论**，且每次状态变化都能重建。
> 这一步成立后，再把 A 的提议和 D 的行动接入才有可靠约束。"

---

## ⑤之二、gpt-6-astra 第二轮复审（复审**已实现代码**，发现 4 个漏点）

第一版实现写完 47 项测试全绿后，我把**代码本身**（不是方案）交回 astra 复审。
它找出 4 个漏点，其中第 1 个是我实现的**严重逻辑错误**：

### 漏点 1（严重）：该 falsified 却判 supported

初版判定顺序把 `outcome != pass` 在第 8 步**整体过滤掉**，导致第 10 步的
FALSIFY 逻辑部分不可达。穿透输入：同一义务同时给 `pass` + `fail` ⇒
`fail` 被丢掉，最后判 `SUPPORTED`。

> astra 原文：「因此这里存在'该 falsified 却被判 supported'的直接路径。」

**修法**：fail 必须在 pass 过滤**之前**判定，且只在其属于**必需义务**时才构成反证
（`fail_hits & required_obligations`）—— 否则非必需义务的 fail 会误推翻假设。

### 漏点 1b：终态 falsified 可被复活

只拒绝了 `status == PROPOSED`，`status == FALSIFIED` 的假设仍可进 `evaluate`，
一组新的全 pass 观测会把它"复活"成 supported。
**修法**：`evaluate` 入口拒绝终态（`TERMINAL_FALSIFIED`）——
**不能依赖调用方"随后应该调用 transition"**，evaluate 本身不得产生与终态冲突的结论。

### 漏点 2：`reusable_baseline` 豁免了有效性校验

我只让它豁免"因果 bundle 唯一性"，但没有校验它的
`environment_digest` / `target_state_before` / `expires_at`。
结果：过期基线、别租户的对象状态、不同权限上下文的 baseline 都能直接穿透进支持集合。

**修法**：`reusable_baseline` **只能豁免因果 bundle 唯一性，不能豁免有效性检查**。

### 漏点 3：去重键不含 outcome ⇒ 结果依赖输入顺序

同一语义证据（`dedupe_key` 六元组相同）一条 pass、一条 fail，只留一条，
结果取决于谁先出现 —— **非确定性**。

**修法**：保留语义键做去重，同时**检测 outcome 冲突**：同一事实既 pass 又 fail
是矛盾证据 ⇒ `OBSERVATION_CONFLICT` ⇒ indeterminate。
（注意：把 outcome 加进 key 是错的，那会把冲突变成"两条独立佐证"。）

### 漏点 4（最大）：`identity_digest` / `target_state_*` 只存不用

穿透输入（astra 给的原例）：同一 run 内

```
event-1: identity=HIGH, S0 -> S1    # 高权限写入把对象改了
event-2: identity=LOW,  S1 -> S1, outcome=pass   # 低权限读取成功
```

把 `event-2` 当作 `anon_read_private` 的支持证据 ⇒ 只看 `pass` 会判 supported。
`target_state_before/after` 存了也没用，因为 evaluate 根本没校验。

**修法**：支持性观测的环境摘要与目标初态必须与 `TestAttempt` 声明的一致
⇒ `CONTEXT_MISMATCH` ⇒ indeterminate。

> **诚实边界**：期望值来自 `TestAttempt`（受信任的实验声明），
> **不是**拿观测自带的字段互相比较 —— 那样四个字段可以一起伪造。

### 四个漏点的守卫（全部 RED 验证）

回退这四处修复后，**6 项守卫失败**（正是对应的断言）；恢复后 55 项全绿。

| 漏点 | 守卫 | RED |
|---|---|---|
| 1 pass+fail | `test_hole1_pass_and_fail_must_not_yield_supported` | ✅ 失败 |
| 1b 终态复活 | `test_hole1c_falsified_terminal_cannot_be_revived` | ✅ 失败 |
| 2 baseline 穿透 | `test_hole2_reusable_baseline_still_needs_context_check` | ✅ 失败 |
| 3 outcome 冲突 | `test_hole3_same_semantic_conflicting_outcome_is_indeterminate` | ✅ |
| 4 状态污染 | `test_hole4_polluted_state_observation_is_rejected` | ✅ 失败 |

## ⑥ 本轮已落地 / 未落地

### 已落地（2026-10-28 更新）

- **现状判定**：确认"福尔摩斯"在仓库里**不存在**（零命中），是产品期望而非既有实现。
  避免把线索描述能力冒充成侦探推理。
- **`core/chain_proof.py`**：判据层（命题分层、三档强度、机械判据、指纹冻结）。
  这是 `HypothesisLedger` 的**判据底座**。
- **`core/hypothesis.py`：`HypothesisLedger` 最小闭环已建成** ——
  含 `declared` 态的 6 态状态机、不可变 `TestAttempt`、RAW/DERIVED 溯源、
  `dedupe_key` 去重、上下文一致性闸门、可控性闸门。
  **55 项守卫全绿，四处漏点均已修且 RED 验证。**
- **判据指纹覆盖已按 astra 修正扩大**：覆盖 scope + claim + alternatives +
  两个判据(id/version/schema_digest/code_digest) + required_obligations
  （初版只覆盖 claim_id+version，会被不同 scope 复用时误继承旧见证）。

### 已接线（影子模式，2026-10-28）

接线点：`phases_taskgen._four_leg_adjudicate`（IDOR 四腿判定的生产入口）。

口径（保守，**先并行观察再谈接管**）：

- 开关 `settings.hypothesis_ledger_enabled`，**默认 False** ⇒
  行为与接线前**逐字一致**（`idor_four_leg.evaluate_four_legs` 仍是唯一权威）
- 打开后只在返回 dict **附加** `hypothesis` 键 ⇒ 既有调用方零回归
- 附加信息含 `agrees_with_four_leg`（与既有判定的分歧**必须能看见**，
  否则影子接线等于没接）

**影子刻意不重建判据**：`outcome` 直接搬运四腿判定的 per-leg `satisfied`。
桥接函数 `observations_from_idor_legs` 若自己判断"被拒/成功"，
就会形成两套判据 —— astra 反复警告的自欺来源。
`tests/test_hypothesis_wiring.py` 有一条源码级守卫禁止影子出现
`403 / forbidden / REJECT_BODY / ACCEPT_BODY` 这类语义判定。

### 守卫的三次假绿（踩坑记录，写给下一个人）

"影子篡夺 reportable"是最危险的接线错误，我**连做三版**才守住：

| 版本 | 断言 | RED 结果 |
|---|---|---|
| 一版 | `reportable` 是 bool | ❌ 假绿：篡夺后仍是 bool |
| 二版 | 开/关两次结果相等 | ❌ 假绿：四腿判定与影子同为"不成立"时，篡夺不改变结果 |
| 三版 | 强制影子返回 `supported`，断言 `reportable` **不变** | ✅ 篡夺实现立刻失败 |

二版的坑尤其隐蔽：我用四腿不齐的 finding ⇒ `_hold()` 提前返回 ⇒
**影子代码根本没执行** ⇒ 守卫全程空转。故守卫里加了一条自检：
`"hypothesis" in on`，确保影子真的跑了。

### 跨轮次累积已落地（2026-10-28）

`Hypothesis` 原本是 frozen **内存对象**，扫描结束即消失 ⇒ 推理层没有记忆。
现补上 astra 要求的 **append-only 事件流 + 投影器**：

| 组件 | 说明 |
|---|---|
| 事件类型 | `hypothesis_proposed` / `hypothesis_declared` / `test_begun` / `observation_recorded` / `evaluated` |
| 写入 | `append_event()` —— **没有对应的删除/修改 API**（结构性约束，不是约定） |
| 读取 | `load_events()` —— 坏行与未知类型一律跳过 |
| 投影 | `project_hypothesis()` —— 纯函数，从事件流重建 (hypothesis, attempts, observations) |
| 落盘位置 | `_runtime_cache/hypothesis/hypothesis_<target>.jsonl`（gitignored；`VULNCLAW_HYPOTHESIS_LEDGER_DIR` 可覆盖） |

**三条防自欺约束**（对应 astra 反模式②"看到结果后移动判据"）：

- **R1 只能追加**：守卫 `TestAppendOnly::test_no_delete_or_update_api`
  机械断言模块里**不存在** `delete_event`/`update_event`/`truncate_events` 等入口。
- **R2 判据被移动 ⇒ 状态封顶**：`declared` 之后出现指纹不一致的 attempt ⇒
  投影出的状态**封顶在 `declared`**（不得 testing/supported），
  并在 `diagnostics.rejected` 记原因。**不是**跳过那一条继续评估。
- **R3 历史结论不恢复状态**：`evaluated` 事件**只作轨迹**，
  状态永远由 `evaluate()` 从观测重算 —— 否则等于"相信历史结论"，
  而历史结论可能基于已被删改/矛盾的观测。

**跨轮次累积实测**（同目标跑两轮）：

| | 第 1 轮 | 第 2 轮 |
|---|---|---|
| 台账事件累计 | 8 | **16**（append-only 单调） |
| 投影 attempts | 1 | **2** |
| 投影 observations | 4 | **8** |
| `recorded` | True | True |

RED 对照：去掉 R2 封顶 / 让 R3 用历史结论顶状态 ⇒ **2 项守卫失败**；恢复后 21 项全绿。

### 未落地（如实记录，不是"已完成"）

1. **影子仍默认关闭，尚未接管判定** —— 它是并行观察层，不是生产权威。
   （2026-12-01 更新：「默认关闭」已过时——`config/settings.py:1243-1249` `hypothesis_ledger_enabled` 现默认 **True**（P1-8 受限转正：读取型四腿影子默认启用，reportable 仍由 evaluate_four_legs 独家决定；链式实验执行路径 experiment_protocol_enabled 仍默认 False；env `HYPOTHESIS_LEDGER_ENABLED=0` 可整体关闭）。「尚未接管判定」仍成立。历史原文保留。）
   需先积累"分歧"样本再评估是否接管。
2. **A 的 clue 未绑定 `hypothesis_id`** —— 线索仍是自由文本描述，
   写不出区分实验的 clue 目前仍会流向漏洞判断。
3. **无 RED 竞争解释提交通路** —— Astra 第 4 步（主动寻找替代解释）不存在。
   当前 `alternatives` 只是**字段**，没有自动生成竞争解释并提交反证实验的机制。
4. ~~无跨轮次累积~~ —— **已完成**（见上节"跨轮次累积已落地"）。

### 判据结论留痕（`claim_assessed`，2026-10-28 补）

缺口：`chain_proof` 是**纯函数判据层**（设计上不落盘），假设侧有 append-only
事件流 ⇒ 观测落了、假设状态落了，但**"这次判据判了什么"没留痕** ⇒
无法"从证据重放结论"，违反 astra Q2 的"唯一事实源"。

修法：判据结论作为 `claim_assessed` 事件追加到**同一份**台账。

- **不为 `chain_proof` 另建存储**（那会形成两套存储）；
- **不让 `chain_proof` 自己写文件**（判据与存储耦合后就不能纯函数单测）；
- 由调用方 `record_claim_verdict(verdict, target=..., extra=...)` 交给台账。

**`claim_assessed` 不参与状态恢复** —— 与 `evaluated` 同一纪律：
结论永远由 `evaluate()` 从观测重算，不读历史结论。

**未成立的结论也要留痕**：「没测出来」本身是证据；否则复核者无法区分
"没测"与"测了没事"。

`extra` **不得覆盖核心字段**（`verdict`/`claim_id`/`event`）——
否则可伪造结论。守卫已钉。

**输入非法如实返回 False**（实测抓到的缺陷）：初版把 `None` 当空 dict 后
"成功写入"，产生一条 `claim_id`/`verdict` 全空的幽灵记录 ——
**比不记录更糟**（它看起来像有证据）。

守卫 `tests/test_claim_verdict_ledger.py`（24 项），含生产接线断言
（`_chain_ssrf`/`_chain_upload` 必须真的调用，且调用点必须有 `try` 包裹 ——
留痕失败不得炸掉判定）。

### 受信任期望值校验（`TestAttempt` 冻结，2026-10-28 补）

astra 第二轮的最后一处警告：

> "若只是拿观测里的字段互相比较，攻击者可以四个字段一起伪造。"

修法：期望值定义在 `TestAttempt`（实验声明时冻结），观测只能**被比对**，不能自证。

| 字段 | 用途 |
|---|---|
| `identity_digest` | **单身份族**的全局期望身份 |
| `expected_identity_by_obligation` | **多身份族**按义务声明（IDOR 四腿 = 3 个身份） |
| `target_state_before` / `target_state_after` | 发现"同一次执行里状态被前一步污染" |

**为什么需要"按义务"那一层**：IDOR 四腿本身就是三个身份做的
（`anon_read`→匿名、`low_*`→低权、`high_*`→高权）。
用单一 `identity_digest` 校验会把**合法的多身份取证**判成 `CONTEXT_MISMATCH`。
按义务映射优先，未在映射里的义务回落到全局值（不静默跳过）。

**核心守卫**：`test_identity_swap_between_obligations_is_rejected` ——
把 anon 的观测冒充成 high 的 ⇒ 必须被拒。
这是"身份冒用"的直接形态：同一批请求，换个 obligation 标签。

**实测踩到的坑（已修 + 已钉守卫）**：给 `TestAttempt` 加了三个期望值字段后，
**投影器与事件写入都没带上它们** ⇒ 从台账读回的 attempt 期望值为空
⇒ 上下文校验**形同虚设**（探针显示"期望身份义务数: 0"，而内存里明明是 4）。

> 教训：**新增字段必须同时改三处** —— dataclass 定义、事件写入、投影恢复。
> 少任何一处，"校验存在但永不生效"。守卫
> `TestExpectationRoundTrip` 现在机械断言往返完整性，且断言
> **投影后的 attempt 仍然执行身份校验**（不只是内存对象有效）。

### 跨轮次复用（`prior_supported`，2026-10-28 补）

对应《对话》方案 P5「资产复利」的最小版本：同目标再次扫描时，
避免对**判据未变、结论未变**的假设重复取证。

**严格限定**（防"凭历史结论免检"）：

| 条件 | 不满足时 |
|---|---|
| `scope_digest` **完全一致** | 换了目标/对象 ⇒ 不复用 |
| `required_obligations` **完全一致** | 义务集变了 ⇒ 旧见证不适用 |
| 历史**无**被拒 attempt | 判据曾被移动 ⇒ 不复用 |
| 结论必须**从观测重算**为 supported | 只读历史 `evaluated` 字段 ⇒ **不算** |

最后一条是关键：`evaluated` 事件只作轨迹，复用判定必须 `evaluate()`
重算 —— 否则等于"凭历史结论免检"，而历史结论可能基于已被删改/矛盾的观测。

**守卫**（`TestPriorSupportedReuse`，6 条）：
- 匹配 ⇒ 复用；scope 变 / 义务变 / 无台账 / 有被拒 attempt ⇒ 不复用
- **有 attempt + 历史 verdict=supported + 观测只 3 条（缺阴性对照）⇒ 不得复用**
  （这是精准 RED 靶子；RED 注入"相信历史 verdict"会让它失败，已验证）

> 踩坑：该测试最初没接 `ledger` fixture，读到了真实 `_runtime_cache/` 的残留数据
> ⇒ 假红。**测试隔离不足会掩盖真实行为**，与"守卫假绿"是同一族问题。

### RED 竞争解释（`COMPETING_EXPLANATIONS`，2026-10-28 补）

对应 astra 五步闭环第 4 步。用**族级预置表**而非 LLM 生成：

| 族 | 覆盖的替代解释 |
|---|---|
| idor | 对象原本共享 / 缓存返回公共内容 / 登录页伪装成功 / **假拒绝（4xx 但写入成功 ⇒ 回读确认）** |
| ssrf | 只是 DNS 解析 / 后台重试延迟回调 / 回连由扫描器自己发出 |
| upload_exec | 只是文件可访问（静态托管）/ 原样反射 / 不可执行内容也 callback（对照无效） |

每条带 `falsified_by`（具体证伪实验）+ `obligation`（绑定义务，可机械判定）。

**为什么不用 LLM**：① 确定性可重放 ② 可审计 ③ 防幻觉稀释真漏洞。
**缺口（如实）**：覆盖不到目标特有的替代解释（如该业务本就把订单共享给同租户
同事）—— 那需要 IR/人工输入，本模块不假装知道。

接入影子输出 `undeclared_alternatives`。**实测**：某 IDOR 样本暴露 2 条 ——
「登录页伪装成功」+「假拒绝」。
5. ~~`identity_digest` 的期望值来源仍不够强~~ —— **已补**（见下节）；
   仍缺的是"期望值由签名事件/受信任 bundle 导出"，当前由 `TestAttempt`
   在实验声明时冻结。
6. **只接了 IDOR 一族** —— SSRF / 上传执行等族的义务与阴性对照形态
   （astra 第 2 轮给过）尚未登记。

---

## ⑦ 复现与核验

```powershell
# 判据层守卫（54 例）+ 死分支守卫（28 例）
python -m pytest tests/test_chain_proof.py tests/test_chain_no_dead_branch.py -q

# 判据 RED 对照（输出落盘，避开 GBK 控制台）
python _runtime_cache/_proof_red.py
```

Astra 的四轮讨论（chain Q1/Q2/Q3 + reasoning）结论已分别摘录进
`CHAIN_PROOF_CONTRACTS.md` 与本文。`_runtime_cache/` 属运行时目录且会被清理，
**原始响应不落库** ⇒ 文档本身即唯一可核对记录（刻意不写指向运行时目录的引用，
避免"文档引用不存在的文件"这类假保证）。

复现调用：模型 `gpt-6-astra`，`https://e3s8.com/v1/chat/completions`。
**坑**：单条 prompt 超过约 6k 字符会被服务端 `RemoteDisconnected` ⇒ 必须拆段。
