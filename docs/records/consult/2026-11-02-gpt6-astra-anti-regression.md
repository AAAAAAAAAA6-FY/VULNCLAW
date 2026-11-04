<!-- model=gpt-6-astra elapsed=91.0s finish=stop prompt_tokens=1541 completion_tokens=8435 -->

## 1. 把声明语义变成可检查的证据契约

**可以机械检查一部分，但不能仅凭现有代码自动证明自然语言声明正确。** 后置断言能防止“finding 没有要求的证据”，却不能保证断言本身写对了。因此要把契约做成可验证、可追溯的制品，而不是一段自由文本。

### 给每条规则加一份机器可读契约

建议最少包含：

```yaml
rule_id: unsafe_concurrent_write
claim: 存在未受保护的并发写入
scope: 同一共享状态可被多个并发请求修改
evidence_schema:
  - shared_state
  - write_site
  - concurrent_reachability
  - synchronization_analysis
excluded_cases:
  - 仅证明端点接受并发请求
severity_basis: 对共享状态产生不一致写入时的影响
tests:
  positive: [...]
  negative: [...]
owner: ...
```

规则输出带结构化证据，而不只是一段文本：

```python
@dataclass
class Evidence:
    kind: str
    source_id: str
    span: tuple[int, int] | None
    fact_id: str
    provenance: str

@dataclass
class Finding:
    rule_id: str
    type: str
    severity: str
    evidence: list[Evidence]
```

CI 中用独立的检查器验证：

```python
def validate_finding(finding, spec, input_artifact):
    assert finding.rule_id == spec.rule_id
    assert finding.type == spec.claim
    assert spec.evidence_schema.accepts(finding.evidence)
    assert all(evidence_ref_resolves(e, input_artifact)
               for e in finding.evidence)
    assert spec.evidence_predicate(finding.evidence, input_artifact)
```

更强的版本是“**携带证据的 finding**”：规则产生证据，独立检查器验证证据是否满足声明所要求的谓词。检查器应尽量小、可单测，避免把规则实现原样复制一遍，最后变成两个实现一起犯同样的错。

对示例中的并发规则，`成功响应数量 ≥ 2` 只能作为“端点接受了若干并发调用”的证据，不能满足“存在未受保护的共享状态写入”的证据契约。应把“共享状态、写入点、并发可达性、同步保护情况”区分开来。严重度则应描述后果；可以另设置信心度，别用 `Critical` 同时表达“后果很重”和“证据很弱”。

### 如何避免契约清单腐烂

把契约纳入规则的构建和代码审查流程：

- 每个 finding 类型必须映射到一份契约；新增或修改 emit 点却没有对应契约，CI 失败。
- 由静态扫描列出所有 emit 点、声明类型和引用的证据字段；检查漏接、死契约和未覆盖的类型。
- 契约变更必须同时改正例、反例及反例解释，并由规则实现者之外的人审查语义。
- 定期检查契约是否仍与代码、类型定义和测试中的规则 ID 一致。

“独立审查”很重要：如果实现者直接把当前分支条件翻译成契约，通常只是把同一个错误复制了一遍。

### 能否从现有分支反推草稿

可以，但应当只生成**观察草稿**，不能自动宣布它就是语义契约。可从每个 finding emit 点向上分析：

1. 收集控制该 emit 点的路径条件。
2. 追踪条件中字段的来源、转换和比较。
3. 标注每个条件来自输入的哪一部分，以及它只证明了什么观察。
4. 生成待审核草稿，例如“响应体包含字面子串 X”，而不是直接生成“字段未被序列化”。
5. 由领域审查者补充 claim、反例和排除条件。

这类分析可结合 AST/CFG、静态数据流或 SSA、符号执行、运行时分支追踪。分支条件有助于找出**实现实际上检查了什么**，但一般无法从它推断**业务上什么才算成立**。

### 相关成熟方法

- **Design by Contract / 运行时断言**：把前置条件、后置条件和不变量显式化。
- **符号执行、抽象解释、数据流分析**：提取路径条件、证据来源和可能状态。
- **Specification mining**（如 Daikon 一类动态不变量推断）：适合提出候选不变量，不应把推断结果当作正确规范。
- **Property-based / metamorphic testing**：验证输入变化与判定变化之间的语义关系。
- **MC/DC**：检查每个条件是否曾独立影响决策。
- **Proof-carrying data / 可验证证据证书**：适合把 finding 的依据和可独立检查的证据一起交付。

## 2. 覆盖语义前提，而不只覆盖代码路径

先为每条规则定义**原子谓词**，而后采集测试对这些谓词的实际取值。比如一条规则的条件可以标成：

```text
status_ok, body_pattern_matches, header_ok,
baseline_changed, origin_is_local, evidence_is_unescaped
```

每条测试记录至少保留：

```text
(test_id, rule_id, predicate_vector, final_decision, emitted_evidence_ids)
```

其中谓词取值最好用 `T / F / U / NA`，区分“假”“未知”“不适用”，也不要把短路未执行误记成假。

### 统计算法

```python
observed = set()
decisions = {}

for test in test_suite:
    trace = run_rule_with_predicate_tracing(test)
    vector = tuple(trace.value(atom) for atom in atoms)
    observed.add(vector)
    decisions[vector] = trace.finding_emitted

candidate_vectors = enumerate_vectors(atoms, values=("T", "F", "U", "NA"))
feasible = [v for v in candidate_vectors if constraint_solver_says_feasible(v)]
missing = set(feasible) - observed
```

如果每个条件只取 `T/F`，6 个条件最多有 64 种组合，可以完整列出。规模变大时，再报告：

- 每个原子条件是否分别出现过真和假；
- **MC/DC**：每个条件是否有一对测试，仅该条件变化且决策结果随之变化；
- **t-wise / covering-array 覆盖**：比如所有可行的两两或三元组合；
- 真正高风险的规则，仍对指定组合做全组合覆盖。

谓词必须在诊断模式下尽可能独立求值，不能因为原代码短路就把后续条件当作没发生过。遇到依赖关系，要用约束求解或明确的可行性规则排除不可达组合，并报告“不可行”的理由；不要把不可行组合算成测试遗漏。对阈值、长度、数量等条件，还要测试边界附近的代表值，而不只是布尔结果。

这样得到的是**语义前提取值覆盖**，仍不是语义正确性的证明：如果原子谓词本身定义错，覆盖再高也可能测得很整齐地错误。

### Mutation testing 是否适用

适用，尤其适合衡量现有测试能否区分常见错误判据。为规则定义领域化变异，例如：

- `>=` 改成 `>`；
- 字面包含改成转义后包含；
- 忽略来源分类；
- 去掉基线比较；
- 把“存在”改成“全部”；
- 改变状态码或数量阈值。

对变异做两件事：确认变异确实改变了目标语义，再看相应测试是否以**目标断言**失败杀死它。仅仅测试进程退出失败不够，因为可能是无关的解析错误或基础设施问题。

需要防的坑：

- **等价变异**：表面改了代码，但语义没变；应识别并单独统计。
- **无关原因杀死**：测试失败不是因为目标判定错了；要求断言具体 finding、证据或类型。
- **变异过于浅显**：高 mutation score 可能只说明测试抓得到低级错误。应有经过人工审查、来自真实缺陷类型的变异算子。
- **变异不代表真实风险**：报告应按规则族、变异类型、严重度分组，不能只给一个总分。

## 3. 哪些机制最弱，优先保留哪些

**若把 E 当作正确性证据，它是最弱的**：逐项不变证明“没有改变”，不证明原结果正确。但它仍是有用的回归门禁，不应因此删除。

如果只能保留三条、且目标是降低“实现观察不够支撑 finding 声明”的风险，我会选：

1. **F 契约先行**：给判定结果规定应支持什么声明、需要什么证据。前提是契约要独立审查并配反例，否则只是提前冻结错误。
2. **D 负向对照**：确保破坏受保护对象时守卫会触发；同时应为每条重要规则补误报侧的负例。
3. **C 行为差异样本**：要求样本能区分两个判据，而不只是确认新代码被调用。样本的预期结果必须由契约或独立裁定给出。

A 只覆盖少数模块且侧重输入来源；B 主要防重复实现；E 主要防回归。它们仍有价值，但对这个特定缺陷的直接判别力不如上述三条。若能扩展范围，A 的来源事实可作为证据契约的一部分。

## 4. LLM 只解释和排序的工程边界

关键原则：**所有规则结果在调用 LLM 前已经确定；LLM 只能对已有 finding 排序和解释，不能删除、改类型、改严重度或新增 finding。**

### 接口

输入包含不可变 finding 及结构化证据，不把模型的自由文本当作事实来源：

```python
class EvidenceIn:
    id: str
    kind: str
    source_ref: str
    span: tuple[int, int] | None
    excerpt: str | None

class FindingIn:
    id: str
    type: str
    severity: str
    evidence: list[EvidenceIn]

class RankRequest:
    request_id: str
    findings: list[FindingIn]

class RankedItem:
    finding_id: str
    position: int
    preserved_evidence_ids: list[str]
    rationale: str
    cited_evidence_ids: list[str]

class RankResponse:
    status: Literal["ok", "uncertain"]
    items: list[RankedItem]
```

验证器强制：

```python
assert set(response.finding_ids) == set(request.finding_ids)
assert len(response.finding_ids) == len(set(response.finding_ids))
for item in response.items:
    assert set(item.preserved_evidence_ids) == input_evidence_ids[item.finding_id]
    assert set(item.cited_evidence_ids) <= input_evidence_ids[item.finding_id]
```

界面始终保留全部结果；排序只能改变展示顺序。不要让后续分页、过滤或自动处理把“排得靠后”变成事实上的隐藏或拒绝。

### 降级规则

| 失败情况 | 系统行为 |
|---|---|
| 超时、服务不可用 | 保留原 finding，使用确定性的默认排序和模板化解释 |
| 返回不合 schema、ID 不匹配、遗漏证据 | 整批拒绝模型输出，使用上述默认行为，并记录错误 |
| 返回 `uncertain` | 视为 abstain，直接默认行为 |
| 解释引用不存在的证据 | 拒绝该次模型输出；不得把无依据解释展示成事实 |

默认排序应稳定，例如按既有 severity、规则 ID 和 finding ID 排序。记录模型调用成功率、降级原因和被拒绝的输出。

### 可复现性

固定模型快照、提示词版本、输入规范化方式、解码参数和请求构造；如果服务支持 seed，可固定，但不能假设 `temperature=0` 就保证跨运行完全一致。将请求哈希、响应和版本信息记录下来，并对相同哈希优先返回缓存结果。若业务要求严格逐字复现，只有缓存命中或本地确定性实现能提供这个保证。

### 怎样判断有没有正收益

先设安全底线：

- finding 保留率：**100%**；
- 证据 ID 保留率：**100%**；
- 模型改变类型、严重度或接受/拒绝结果：**0 次**；
- 经审查确认的无证据断言：设置极低的硬门槛；超限即回滚。

再用人工标注、盲测对照评估排序和解释：

- 排序的 `NDCG@k` 或审阅者成对偏好；
- 审阅者找到有用结果所需时间；
- 解释引用证据的可核验率；
- 相对原有确定性排序的审阅时间和错误率。

使用同一批样本做盲测或交叉实验，并报告置信区间；不能只统计“用户点了模型推荐项”。这样可以验证模型是否让审阅更快、更准确，而不是只把噪声重新排序。

## 5. 第七种机制：基于语义关系的变形与对抗测试

增加一层 **property-based / metamorphic 测试**，围绕规则声明定义“变了哪些内容，判定应当保持还是翻转”。用生成器持续产生原始样本、语义保持变换和语义改变变换，并由 Hypothesis 一类工具缩减失败样本。

例如，针对文本匹配规则，生成语义保持但表面形式不同的输入：转义、日志回显、模板占位符等。它们不应让“字段未序列化”这类 finding 凭空成立。针对并发类规则，生成能接受并发请求、但没有不安全共享写入的对照。再生成真正改变判定条件的样本，检查 finding 应按契约翻转。

A–F 防不住的部分，是**测试集没有想到某个误报形态**：没有重复代码、没有重构、没有既有守卫，基准也就没有那类反例；而一份不完整契约也可能漏写该情形。变形测试通过系统地产生契约附近的“等价输入”和“近似但不同输入”，持续寻找这种空白。它不能替代契约审查，但能把漏掉的边界变成可复现样例。

## 6. 20 小时的优先级

不要试图在 20 小时内治理 96 个模块。先做一个可量化的垂直切片：优先选择严重度高、使用文本启发式或输入来源依赖强、历史误报多的规则。

| 顺序 | 时间 | 工作 | 机械验收标准 |
|---|---:|---|---|
| 1 | 2 小时 | 为高风险规则建立清单：finding 类型、emit 点、输入谓词、现有测试与失败后果 | 清单覆盖选定范围内全部 emit 点；每个条目有负责人和风险排序；遗漏 emit 点的扫描结果为 0 |
| 2 | 4 小时 | 定义证据 schema 和 finding 校验器，先接入一个高风险规则族 | 每个 finding 都能追溯输入证据；缺字段、引用无效证据、证据类型不符均可被测试稳定拒绝 |
| 3 | 4 小时 | 为优先规则补正例、近似反例和误报形态反例 | 每条规则至少有一个契约正例及两个针对常见误报的负例；CI 对类型、severity 和证据做精确断言 |
| 4 | 3 小时 | 加谓词追踪和组合覆盖报告 | 每条规则输出 `T/F/U/NA` 向量；报告列出未覆盖的可行组合和无法满足的组合；不得把未执行条件误算成假 |
| 5 | 3 小时 | 增加一批领域化 mutation operators 并运行 | 每个变异都标记类型；存活变异有归类和处置；杀死变异的测试必须命中目标断言 |
| 6 | 2 小时 | 为最高风险用例加 property-based / metamorphic 生成 | 生成测试可重复；失败会自动缩减到可复现输入；语义保持变换不产生新 finding |
| 7 | 2 小时 | 接入 CI 门禁并做一次试运行 | 无契约 emit 点、证据校验失败、关键反例失败时 CI 必须失败；基准差异独立报告，不得被“全绿”隐藏 |

这轮的成功标准不是“覆盖全部模块”，而是让选定规则族做到：**每个 finding 有可验证证据、近似误报有自动反例、语义前提覆盖能报告缺口，存活的语义变异有人处理。**