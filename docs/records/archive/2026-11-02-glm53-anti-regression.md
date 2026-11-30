<!-- model=glm-5.3-flashx elapsed=195.3s finish=stop prompt_tokens=1102 completion_tokens=20701 reasoning_len=62294 -->

先给一个总判断：A–F 全部是**一致性机制**——保证"行为不发生计划外变化"。竞态案例属于另一个范畴：**方向性错误**（把良性行为判成漏洞）。一致性机制在原理上就管不着它，这不是 A–F 执行不到位，是类别缺失。Q1/Q2/Q5 的全部内容都是补"方向性机制"；Q3 我会明确说：即使选出 A–F 中最优的三条，也接不住这个案例。

---

## 1. 判据从根上错：三个不依赖靶场的机械方法

你说的"前提条件缺失检测"和"必要条件反向验证"都能落地，对应下面 1.1 和 1.2+1.3。

### 1.1 证据层级静态检查（前提条件缺失检测的静态版）

漏洞声称隐含证据层级要求。竞态超卖是 **State 层**声称（服务器状态被改变），而代码只采样了 **Transport 层**信号（`r.status`）。这个矛盾可静态验证：

```python
LAYER_TRANSPORT, LAYER_CONTENT, LAYER_STATE = 1, 2, 3

CLAIM_MIN_LAYER = {
    "业务逻辑-竞态条件(库存超卖)": LAYER_STATE,
    "XSS-反射型": LAYER_CONTENT,
    ...
}

# 约定式分类（基于你们响应对象的既有约定）
TRANSPORT_ATTRS = {"status", "status_code", "headers", "elapsed", "reason"}
# State 层必须是 core 提供的封闭 API 词汇表：
STATE_APIS = {"state_probe.read", "verify_second_order", "measure_delta", ...}
```

AST walk：从发送请求到 `findings.append` 的路径上，收集实际采样的最高信号层级。`claim_layer > observed_layer` → CI 红，报"声称 State 级漏洞但只采样了 Transport 级信号"。

实现要点：State 层必须是 core 提供的**封闭 API 词汇表**——"读到状态"没有语法特征，只有语义特征，所以必须先定义什么叫状态回读。这正是 B 的"单一事实源 + AST 守卫"模式用在**证据语义**上。用这个检查全仓扫一遍，大概率不止捞出这一个引擎——建议第一周就做全量审计。

### 1.2 Finding 契约注册表 + 必要条件反向验证

每个 finding type 声明发射所需的**判别性证据**，从"声称的漏洞"反推"必要证据"，验证其在场：

```python
CONTRACTS["业务逻辑-竞态条件(库存超卖)"] = FindingContract(
    required=(
        EKind.STATE_DELTA_MEASURED,     # 状态量前后对比且越过阈值
        EKind.CONTROL_GROUP_NEGATIVE,   # 串行/低并发对照组无同样变化
        EKind.ORIGIN_APPLICATION,       # 响应来自 application 而非兜底页
    ),
    forbidden_if=(BenignRule.ALL_SUCCESS_IDENTICAL,),  # 全 2xx 且同模板 → 硬拒
    on_missing=Policy.REJECT,
)
```

关键设计：**REJECT 而非降级**。"允许并发"不是"超卖"的弱形式，是另一个（非）发现；降级只会把 Critical 误报变 Medium 误报。哪个 type 用 REJECT 哪个用 CAP，写进契约按 type 决定。注册表不必一次覆盖 96 个引擎——先收编所有发 Critical/High 的 type，Info/Low 默认放行。

### 1.3 良性假设穷举 → 对抗性负例的**生成规则**

每个 finding type 维护一张良性假设表，从"为什么这可能误报"反推：

```
race_condition_inventory_oversell:
  H1 端点无状态，并发 200 是常态   → trap: 10 并发全 200 且模板一致 → 必须静默
  H2 反代兜底页                    → trap: origin=generic_error 的 200 → 必须静默
  H3 限流                          → trap: 9×200 + 1×429 → 必须静默
```

规则：契约注册表新增 type 时必须同时提交假设表，每条假设落地为至少一个 trap fixture（见 2.1）。这是生成规则，不是一次性补样本。

### 1.4 良性语料零容忍基准

测误报方向不需要靶场——**良性目标是免费的**：自己 demo 应用/管理后台的正常流量录制、静态站、httpbin echo 类端点、11-01 的 example.com。基准定义：整个语料上 **Info 以上零 finding**，进 CI。这是 E 缺失的另一半：E 保护"已判对的不变"，这个保护"不该判的不判"。

---

## 2. fixture 盲区的机械化暴露

### 2.1 最简单也最致命的门：合并门槛

E 只要求基准不变，**不要求新引擎有 fixture**——竞态引擎大概一个 fixture 都没有，照样"逐项不变，等于通过"。合并门槛：

```
每引擎四类 fixture 各 ≥1：
P 正例（存在漏洞，必须 fire）
N 负例（良性，必须静默）
T 陷阱（良性但裸信号命中，即 1.3 假设表产物）
G 通用（origin ∈ {generic_error, edge}，severity 必须 ≤ Medium）
```

如果当初被迫写 P 类（超卖真阳性），写的时候就发现纯 status 判据根本构造不出来——问题在合并前暴露。

### 2.2 判据原子覆盖——"针对判据逻辑的覆盖率"

AST 抽取判据中的布尔原子，埋点跑 583 基准，记录每个原子的 True/False 出现次数：

```python
atoms = extract_boolean_atoms(engine_ast)   # ['r.status == 200', 'success >= 2', ...]
for fx in corpus:
    for atom, val in traced_run(engine, fx):
        cov[engine][atom][val] += 1

blind = [a for a in atoms if len(cov[engine][a]) < 2]
# 恒 True    → 语料没有该条件的反例（N/T 缺失）
# 恒 False/从未执行 → 该分支在基准中零区分力，"全绿"对它无意义
```

竞态引擎在旧基准下会显示：判据原子从未执行。这张表把"583 全绿"翻译成可审计的覆盖事实。

### 2.3 事实层输出覆盖矩阵

给 `classify_origin`/聚类加埋点，统计 引擎 × origin 枚举 × 命中 的矩阵。零值单元格 = 该引擎从没被 generic_error/edge 响应测过——正是 11-01 误报的形态。顺带设门槛：每引擎语料必须含 ≥1 条非 application origin 的 fixture。

### 2.4 基准威力：判据变异测试

全绿只证明"与当前行为一致"，不证明"能检出语义变化"。对判据做**定向变异**（比较符翻转、阈值 ±1、子句删除、and→or），跑基准，算 kill rate：

```python
for mutant in mutate_predicates(engine_ast):   # 只变异判定节点，不动 IO
    if run_benchmark(mutant) == run_benchmark(original):
        surviving.add(mutant)   # surviving 非空 → 基准对该判据语义不敏感
```

surviving mutant 就是"fixture 没覆盖的判据分支"的机械化清单，与 2.2 互补（2.2 说哪些原子没被双向行使，2.4 说改了语义基准能否察觉）。按引擎出"基准威力分"，设 CI 门槛。工具可用 mutmut/cosmic-ray 但限定只变异判定节点。

---

## 3. A–F 评估

| 项 | 判定 | 理由 |
|---|---|---|
| **E** | **最弱，现有形态有害** | 方向盲：保护错误与保护修复力度相同。你自己的案例就是证据——"逐项不变，等于通过"。且它阻止 FP 修复（FP 减少 = 基准变化 = 红），形成反向棘轮 |
| F | 次弱 | 契约停在字段形状，没覆盖判定语义——敞口正是竞态案例这一类 |
| A | 方向对但未激活 | 2/96 接入，是资产不是机制；没有强制点，第 3~96 个引擎永远不会主动接 |
| B | 强 | 便宜、机械、可守卫；暴露弱点：守卫用 re.search 扫源码文本 |
| C | 认识论价值最高但不完整 | ImportError 案例暴露缺口：差异样本只证明"判得不同"，没证明"真的执行到了新路径" |
| D | 必要但窄 | 只保护守卫，且只测了一种破坏方式 |

**保留三条：B（改造）、C（补全）、E（拆分重构）。** 其余不是删除，是升维合并：

- **E 拆两半**：硬门槛 = TP 逐项锁死（TP 回归即红）；软门槛 = FP 方向变化必须逐条标注理由并人工 re-bless，形成基准变更账本。再加一条：**基线本身必须先通过 1.4 良性语料**——在良性语料上有 FP 的基线无资格做锚。
- **C 补执行见证**：

```python
with spy_on(shared_layer) as calls:
    run_engine(fixture)
assert calls.count("is_shared_cacheable") >= 1   # 新实现确实被执行
```

- **D 并入 C 家族**：把守卫、事实层、emit 全当被保护对象，每个配"破坏必红"测试，且破坏方式**矩阵化**：删除 / 注释 / 改名后修调用点 / 恒真化 / `except Exception` 吞 / import 绕过 / 枚举值改字符串。守卫本身一律 AST 化——re.search 扫文本天然防不住注释，这是你们 D 失效的第二个原因。
- **F 扩展为 1.2 的 finding 契约**（接口形状 → 判定语义）。
- **A 由 emit() 瓶颈点强制激活**：evidence bundle 由 core 组装、惰性求值（引擎传入它已有的 response 对象，core 补齐 origin/cluster），引擎"免费"获得 A。

必须说透：**即使这最优三条也接不住竞态案例**。B/C/E 保护"已知正确的行为不退化"；竞态案例是"从未正确过"。Q3 的答案不是选型，是承认 A–F 覆盖回归，方向性错误需要 Q1/Q5 的新机制。

---

## 4. LLM 的正确接入点

**运行时：emit() 之后的裁决位**——此时 origin 分类、聚类、契约校验都已发生，LLM 拿到的是结构化证据束而非原始 HTML。**离线：CI 里的判据批评者**——产出确定性的手工件，无运行时风险。

### 4.1 运行时裁决器

```python
class Verdict(Enum):
    SUPPORTS = "supports"; CONTRADICTS = "contradicts"; INSUFFICIENT = "insufficient"

@dataclass(frozen=True)
class Adjudication:
    verdict: Verdict
    missing_evidence: tuple[EvidenceKind, ...]  # 只能引用 CONTRACTS 的封闭词汇
    benign_hypothesis: str | None               # CONTRADICTS 时必填：那个替代解释
    rationale: str                              # ≤500 字符，仅供人读，不进管道逻辑
    model_id: str; prompt_version: str; evidence_hash: str   # 可重放

def adjudicate(candidate: CandidateFinding, bundle: EvidenceBundle) -> Adjudication
```

触发路由（控成本）：

```python
def should_adjudicate(f, cluster):
    return (f.severity >= HIGH                          # 两条事故都在这命中
         or f.origin != Origin.APPLICATION
         or (cluster.size == 1 and f.severity >= MEDIUM)  # 孤簇 = 没有旁证
         or random() < 0.05)                            # 漂移抽样
```

结果处理——防"不可观测假阴性"的关键是 **LLM 无权删除，只有权隔离**：

- 引擎原始信号**先落账、后裁决**：无论 LLM 说什么，账本里永远有完整记录
- CONTRADICTS → finding 进隔离账本（不删），带 rationale，周报列隔离项供人工抽检
- INSUFFICIENT → 允许引擎按 `missing_evidence` 补证一轮；补不出 → needs_review，永不自动关闭
- 超时/异常/解析失败 → **fail-open**：finding 原样通过，打 `unadjudicated` 标签并计数。模型宕机时代价是一些带标签的误报，不是静默漏报
- temperature=0，`(prompt_version, evidence_hash)` 缓存；**CI 基准永不调 LLM**（基准保持确定性）

### 4.2 防"打地鼠"：让输出可聚合

`missing_evidence` 只能引用契约注册表的封闭 EvidenceKind 集合，自由文本只给人看。于是：

```sql
SELECT engine, missing_evidence_kind, COUNT(*) FROM quarantine
GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 10
```

第一行就是一张**引擎级修复工单**（"race 引擎 47 条 finding 全部缺 STATE_DELTA" → 改引擎，47 条同时消失），而不是逐条人审。

### 4.3 上线门槛：给裁决器自己做 C 式差异测试

用 583 中已标注的 FP + 历史 FP 事故做回归集：已知 TP 否决率必须 = 0；已知 FP 捕获率 ≥ 阈值（如 0.7）才允许挂载。竞态误报就是 eval 集第一条。

### 4.4 离线判据批评者（可能比运行时更有价值）

```python
def critique_criterion(engine_source, contract) -> list[BenignScenario]:
    """LLM：列举满足该判据代码、但不构成 <漏洞类型> 的所有场景。
    输出结构化场景 → 每条生成一个 T 类 fixture → 进 1.3 假设表"""
```

在引擎变更的 CI 上跑，产物是人审后入库的 fixture 文件。这把 1.3 的假设穷举从纯人工变成 LLM 起草 + 人定稿，且完全离线。

---

## 5. 第七种机制：发射瓶颈点 + 严重度治理

上面所有机制都需要一个**执行点**，而你们现在 findings 是引擎直接 append 的——契约、origin 策略、severity 治理无处安放。这是 A–F 之外缺的一类：不是"验证变更"的流程机制，而是"**让非法状态不可表示**"的结构机制：

```python
# core/emitter.py — 全仓唯一出口
def emit(engine: str, draft: FindingDraft, ev: EvidenceBundle) -> EmitResult:
    c = CONTRACTS[draft.type]
    if missing := [k for k in c.required if k not in ev.kinds]:
        return c.on_missing(missing)                 # REJECT / CAP / REVIEW
    for rule in c.forbidden_if:
        if rule.matches(ev): return EmitResult.REJECT(rule)
    if draft.severity >= HIGH and ev.origin != Origin.APPLICATION:
        return EmitResult.DOWNGRADE(reason="origin_not_application")
    return EmitResult.OK(draft)

# 配套 AST 守卫：禁止 core/emitter.py 之外出现 findings.append
```

这一个点同时给 1.2 的契约装上牙齿、强制激活 A（evidence bundle 组装必经 core）、把 severity 从引擎自由变量变成治理输出。

其余候选（按 ROI 排序）：

1. **良性语料零容忍基准**（1.4）——业界对应：OWASP Benchmark 按 expected-result 计分（含 expected-FP 用例）、IDS 调优的白名单回归
2. **事故→fixture 流水线**——每个线上 FP 自动生成 T 类 fixture + 良性假设条目，11-01 类事件从人肉复盘变自动进基准
3. **守卫消防演练**——按破坏方式矩阵定期向演练副本注入破坏，断言 CI 变红（chaos drill 模式）
4. **性质测试**（Hypothesis）：生成任意响应对，断言不变式 `severity ≥ High ⇒ 契约证据齐备 ∧ origin == application`
5. **双实现一致性**——最高危 type 要求两种独立判据（竞态：时序差分 vs 状态回读）一致才允许 Critical

---

## 落地顺序

1. **第 1 周**：emit() 瓶颈点 + 契约骨架（先收编发 Critical/High 的 type）+ origin 策略；AST 守卫禁引擎直 append；全仓跑一次 1.1 层级审计（预期不止捞出一个）
2. **第 2 周**：良性语料 v0（10~20 个 URL，含 example.com）；四类 fixture 合并门槛生效
3. **第 1 个月**：原子覆盖 + 变异威力分进 CI；LLM 裁决器过 eval 门槛后挂载，先只对 severity≥High 生效

理由：第 1 周的三件事分别精确命中你们已发生的两类事故（判据根错类、兜底页类），且全部不依赖靶场。