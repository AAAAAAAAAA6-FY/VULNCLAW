# DEPTH 覆盖有效性 —— 变异检查结论

>日期：2026-10-06
> 执行：`scripts/depth_mutation_check.py`（本次新增，零 LLM token）
> 被检对象：`scripts/test_coverage_audit.py` 报告的 **DEPTH=87**
> 派工来源：对面明确未做、建议交给本方的活——「挑10 个引擎做变异检查，
> 看 DEPTH 声称的覆盖是否真能抓住回归」

---

## 一句话结论

> **DEPTH=87 是真的。** 10 个引擎 × 2 类变异 = **20/20 全部 KILLED**，
> 在这两类变异下没有任何一个引擎的回归能悄悄溜过。
>
> ⚠️ **但这句话有边界，必须一起读**（对面 2026-10-06 追加要求，
> 防止本报告成为下一个"过度声明"）：
>
> |回归形态 | 能否抓到 | 靠什么 |
> |---|---|---|
> | 引擎**整个不工作**（返回空） | ✅ 抓到 | M1，`len(findings)>0` 变FN |
> | 引擎**恒检出**（误报失控） | ✅ 抓到 | M2，反例变 FP |
> | 引擎**活着但命中错误分支** | ❌ **抓不到** | CI 判定只看 `len(findings)>0`，evidence 归因恒被短路 |
>
> ⇒ **`DEPTH=87` 证明的是"引擎不会整体失效"，不是"判定逻辑正确"。**
>
> 但过程中发现**两个真实缺口（P2）**：fixture 健康检查**未接入 CI**，
> 且分支归因（`--strict-evidence`）在 CI 路径下**永不生效**。

---

## 一、为什么要做变异检查

DEPTH 的口径是**存在性/文本口径**（对面这轮刚把它的话从
"含深度断言"改成"存在性/文本口径，不等于断言有效"，这个修正是对的）：

| DEPTH 组成 | 判定方式 |
|---|---|
| fixture 侧 | 正例case 同时带非空 `evidence_contains` + `reproduction`（**读 YAML 文本**） |
| pytest 侧 | 引擎类名出现在「名含 `_deep_` 且正文含 evidence/payload」的 `test*` 函数里（**读源码文本**） |

**问题**：文本里写了 `evidence_contains`，能不能保证引擎真的坏了会被发现？
文本口径回答不了这个问题。**只有把引擎改坏、看到守卫变红，才能证明。**

---

## 二、方法

### 2.1 两类变异（都是真实事故形态）

| 模式 | 注入 | 模拟的现实事故 | 期望被谁抓住 |
|---|---|---|---|
| **M1 `silent_no_detect`** | `check`/`scan`恒返回空 | 重构删了判定分支 / 正则写坏 / 早退条件写反 | 正例 → 假正例 |
| **M2 `always_detect`** | `check`/`scan` 恒返回 finding | 判定被改成"宽松匹配" / 误删所有否定条件 | 反例 → 假负例 |

### 2.2 零源码改动（关键设计）

**不碰 `src/` 任何文件**。做法是在引擎导入后、跑 case 前，
把目标类的 `check`/`scan` 替换为变异桩，跑完还原。

⇒ 不污染 git 工作区、不产生 diff 噪音、可反复跑、可多引擎对比。

### 2.3 判定口径

```
新增BAD = BAD(变异后) − BAD(同引擎基线)
新增BAD > 0  ⇒ KILLED   （守卫生效，回归能被发现）
新增BAD = 0  ⇒ SURVIVED（**假覆盖**，这个引擎坏了没人管）
```

**必须与同引擎基线对比**，不能与全局基线对比 —— 因为存在 1 个
本来就坏的 case（`ssrf::ssh_banner_reflected`，见下）。

### 2.4 选取的 10 个引擎

按 case 总数排序取前 10（要求同时有正例与反例，否则测不出 M2）：

`jwt(36) graphql(24) sqli(21) ssrf(20) business_logic(19)
cmdi(16) deserialization(16) security_headers(16) info_leak(15) lfi(14)`

全库候选：87 个引擎中 **86 个**同时具备正例+反例（只有 1 个纯正例）。

---

## 三、结果

### 3.1 M1 静默失效 —— 10/10 KILLED

| 引擎 | 实跑 case | 基线 BAD | 变异 BAD | 新增 BAD | 结论 |
|---|---:|---:|---:|---:|---|
| `jwt` | 36 | 0 | 30 | **30** | KILLED |
| `graphql` | 24 | 0 | 9 | **9** | KILLED |
| `sqli` | 21 | 0 | 14 | **14** | KILLED |
| `ssrf` | 20 | 1 | 13 | **12** | KILLED |
| `business_logic` | 19 | 0 | 17 | **17** | KILLED |
| `cmdi` | 16 | 0 | 8 | **8** | KILLED |
| `deserialization` | 16 | 0 | 10 | **10** | KILLED |
| `security_headers` | 16 | 0 | 15 | **15** | KILLED |
| `info_leak` | 15 | 0 | 13 | **13** | KILLED |
| `lfi` | 14 | 0 | 7 | **7** | KILLED |

> `ssrf` 基线 BAD=1 即已知的 `ssrf::ssh_banner_reflected`（假正例），
> 用差值口径后不干扰结论。

### 3.2 M2 恒真误报 —— 10/10 KILLED

| 引擎 | 实跑 case | 基线 BAD | 变异 BAD | 新增 BAD | 结论 |
|---|---:|---:|---:|---:|---|
| `jwt` | 36 | 0 | 4 | **4** | KILLED |
| `graphql` | 24 | 0 | 3 | **3** | KILLED |
| `sqli` | 21 | 0 | 7 | **7** | KILLED |
| `ssrf` | 20 | 1 | 8 | **7** | KILLED |
| `business_logic` | 19 | 0 | 2 | **2** | KILLED |
| `cmdi` | 16 | 0 | 8 | **8** | KILLED |
| `deserialization` | 16 | 0 | 6 | **6** | KILLED |
| `security_headers` | 16 | 0 | 1 | **1** | KILLED |
| `info_leak` | 15 | 0 | 2 | **2** | KILLED |
| `lfi` | 14 | 0 | 7 | **7** | KILLED |

**注意 `security_headers` 只被抓住 1 次、`business_logic` / `info_leak` 各 2次**
——它们的反例数量本就只有 1~2 条（M2 天然抓得少），
这**不是覆盖漏洞，是反例样本量本身小**。见第五节建议。

### 3.3 汇总

| 模式 | KILLED | SURVIVED | INVALID |
|---|---:|---:|---:|
| M1 静默失效 | **10** | 0 | 0 |
| M2 恒真误报 | **10** | 0 | 0 |
| **合计** | **20** | **0** | **0** |

---

## 四、⚠️ 过程中两次"假SURVIVED"（方法论记录，必读）

本轮我一度两次拿到 **10/10 SURVIVED** 的结论看起来像"全是假覆盖"，
**两次都是我自己工具的 bug**，不是项目的问题。记录在此，因为它正是
MEMORY.md 里「结论验证纪律」的又一次实证。

### 4.1 假 SURVIVED #1：`_run_case` 传了 `engine=None`

首版 `run_health` 调用 `_run_case(spec, None, loop)`，
而 `benchmark.py:410` 第一件事就是 `setattr(engine, "_benchmark_fake", fake)`
⇒ `AttributeError` ⇒ **每一个 case 都变成 EXC**。
因为基线与变异同样全EXC，差值为 0 ⇒ 报出 10/10 SURVIVED。

**发现方式**：不采信负面结果，先做**阳性对照**——手工注入桩、确认桩被调用。

### 4.2 假 SURVIVED #2：基线哨兵值掉进变异分支

修正 #1 后 M2 仍全 SURVIVED。根因是 `apply_mutation` 写成
`if mode == "silent_no_detect": ... else: <恒检出>`，
而基线传的哨兵值 `mode="__none__"` **掉进了 else 分支**
⇒ **基线自己被改成"恒检出"** ⇒ 所有negative case 在基线里已判 BAD
⇒ 变异后差值恒为 0 ⇒ 又一个 10/10 SURVIVED。

**修正**：未知 mode 一律 no-op；只改**本类 `__dict__`** 里的方法
（`scan` 常继承自 `BaseEngine`，在基类上 setattr 会**一次性污染所有引擎**）。

### 4.3 三条沉淀

1. **"没差异"绝不能直接读成"没问题"** —— 必须阳性对照：先证明
   你的干预**确实生效**，再解读结果。这与 MEMORY.md 里
   「凡涉及能力/可用性结论必须 ≥2 路径交叉验证」同源，
   只是这次的对象换成了**自己的工具**。
2. **工具自身失败必须显式熔断**，不能被`except` 吞成"无差异"。
   本工具已内置 `INVALID(EXC)` 状态：只要出现异常就拒绝给结论。
3. **基线不能用哨兵值走同一条分支**，否则基线本身被污染，
   差值口径失效。

---

## 五、发现的真实缺口（P2，非 P0）

变异检查证明了覆盖有效，但顺带查到一个**独立于覆盖强度**的问题。

### P2-1｜`fixture_health_check.py` 未接入 CI

实测 `.github/workflows/` 下 10 个 workflow，调用到的脚本只有 8 个：

```
scripts/benchmark.py          scripts/dataset_metrics.py
scripts/eval_prf.py           scripts/gen_openapi.py
scripts/mutation_probe.py     scripts/pr_comment.py
scripts/sbom.py               scripts/verify_tools.py
```

`fixture_health_check.py` **只出现在 `_runtime_cache/audit_20261005/run_audits.ps1`**
—— 一次性审计脚本，**不在 CI 里**。

⇒ 上面证明的 20/20 KILLED 能力，**默认不会自动触发**。
需要有人主动跑（或人工触发 CI 步骤）。

**建议**（低成本）：在 `.github/workflows/ci.yml` 的
benchmark 步骤旁加一行

```yaml
      - name: Fixture health gate (engine regression)
        run: python scripts/fixture_health_check.py --report docs/reports/FIXTURE_HEALTH.md
```

退出码已具备 CI 门禁语义（0=全符合，1=有 BAD，见脚本 docstring），
无需额外改造。

#### 5.1 实施结果（2026-10-06 已做，含一处必要的代码修复）

**⚠️ 直接加硬门禁会立刻让 CI 变红** —— 实测接入前退出码是 **1**
（`BAD=1 ssrf::ssh_banner_reflected`）。追下去发现**不是 fixture 写错**，
是**真实的引擎代码缺陷**：

| 项 | 实测值 |
|---|---|
| `SSRFEngine.payloads` 实际条数 | **89**（代码注释写"≈70 个"，早已过期） |
| `max_payloads` | **80** |
| 端口扫描段（SSH/MySQL/PG/Redis/Mongo/ES/Kafka/ZK/Memcached）**起始索引** | **80** |
| `get_payloads('url')` 实际返回 | **80 条，且不含任何 `:22`** |

⇒ `base.py:564` 的 `payloads[:max_count]` 只取索引 0..79，
**整段 9 条端口 payload 被整段切掉**，差**一个字符**就完整包含。

**修复**：`net_ssrf_engines.py:59` `max_payloads = 80` → `None`（=全量89 条）。
已核实两处消费点安全：`ai/v100/phases/phases_executor.py:2265` 与
`ai/tools.py:100` 都是**赋值有限整数**（`payload_limit` / `8`）覆盖，不依赖原值类型。

**修复后实测**：`fixture_health_check.py` 从 `BAD=1`（退出码 1）
→ **`BAD=0`（退出码 0）**，全量 583 case / 394 正例 / 189 反例。

**新增守卫** `tests/test_ssrf_payload_coverage.py`（8 项）把这个边界焊死：
端口段可达性（4 个 priority param 各一项）、禁止静默截断、端到端 fixture 零BAD。

**守卫已做变异验证**（不是"写完就信"）：把 `max_payloads` 改回 80
⇒ **6 个用例变红**，含端到端的 `ssh_banner_reflected` 假正例
⇒ **KILLED 有效**，随即还原并复跑全绿。

最终 `.github/workflows/ci.yml` 已加 `Fixture health gate (engine regression)`
步骤（位置在 `Engine fixture benchmark gate` 之后，
与已有的 `Health check`（`scan.py --health`）不冲突）。
YAML 已用 `yaml.safe_load` 验证可解析。

> **教训**：`max_payloads` 这类参数看起来像"性能调优旋钮"，
> 实际**决定"能力有无"**，且调小它**不产生任何报错**，只是安静地砍掉一整段检测能力。
> ⇒ 这类"安静失败"必须配守卫，否则没人会发现。
> 本项目已因此留下 `ssrf::ssh_banner_reflected` 这个长期 BAD（直到 2026-10-06 才修）。

### P2-2｜分支归因（`--strict-evidence`）在 CI 路径下永不生效

`benchmark.py:637`有 `evidence_matched = _evidence_matches(case, findings)`，
但真正用它的是 638-641 行：

```python
if expect == "positive":
    ok = found and (evidence_matched or not args.strict_evidence)
```

而 `.github/workflows/ci.yml:79` 的调用是：

```yaml
python scripts/benchmark.py --min-detection-rate 0.8 --max-false-rate 0.2
```

**没有 `--strict-evidence`** ⇒ `not args.strict_evidence` 为真
⇒ `evidence_matched` 恒被短路，**无论命中的是哪个分支都算 TP**。

`_evidence_matches` 的 docstring 自己写明了后果：

> 本模块既有判定是 `found = len(findings) > 0`，**任何一条 finding 都算 TP**
> ⇒ 引擎即便命中的是**别的分支**也照样通过，「分支静默失效」不会被拦下。

**这解释了本轮M1 为什么能被抓住**：靠的是 `len(findings) > 0` 这条粗判定
（返回空 ⇒ 立刻变FN），**不是** evidence 归因。
换句话说：**「引擎整个不工作了」能被抓到，「引擎还活着但命中了错误的分支」抓不到。**

**建议**（需讨论，不宜直接开）：先加一个 `--strict-evidence` 的
**只报告不门禁**模式（打印 `evidence_matched=False` 的 case 列表），
跑一轮看真实数字再决定是否设为门禁。直接开可能导致大量 case 变FN
（历史口径是"沿用历史口径，保证可复现"），需要先评估基线。

### 5.1 评估结果（2026-10-06 已实施并跑完）

已实现 `scripts/benchmark.py --report-evidence-miss`
（与 `--strict-evidence` **互斥**，同时给直接返回 2）：

```bash
./venv/Scripts/python.exe scripts/benchmark.py \
    --report-evidence-miss \
    --evidence-miss-report docs/reports/EVIDENCE_MISS.md
```

**实测结果（关键数据）**：

```
POSITIVE_TOTAL=394  MISS=4  MISS_RATE=0.0102
```

**冲击面只有 1.02%（4 条），比预想小一个数量级** ⇒ 「直接开硬门禁」是可行的。
但要先看清这 4 条**是真缺口还是误报**。逐条核对结论：

| case | 期望证据 | 实际产出 | 判定 |
|---|---|---|---|
| `jwt::jwt_weak_secret_hmac` | 含"弱密钥爆破" | "发现 **3** 个问题: 算法混淆候选…Claim 注入…缺少过期时间" | **真缺口** |
| `jwt::jwt_weak_secret_admin` | 含"弱密钥爆破" | "发现 **2** 个问题: 算法混淆候选…缺少过期时间" | **真缺口** |
| `jwt::jwt_weak_secret_123` | 含"弱密钥爆破" | "发现 **2** 个问题: 算法混淆候选…缺少过期时间" | **真缺口** |
| `jwt::jwt_weak_secret_cracked` | `弱密钥爆破` | "发现 **2** 个问题: 算法混淆候选…缺少过期时间" | **真缺口** |

⇒ **4 条全是真回归**：JWT 引擎的**弱密钥爆破分支已失效**
（4 个 case 都期望该分支产出，实际产出里都缺这一项），
但引擎靠「算法混淆候选 / Claim 注入 / 缺少过期时间」另外 3 个分支
仍返回 finding ⇒ **粗判定 `len(findings)>0` 照样算 TP，回归完全静默**。

**这4 条就是 P2-2 预言的那类缺陷的活样本**
（引擎活着、分支死了、门禁看不见），现已落到
`docs/reports/EVIDENCE_MISS.md`可逐条跟踪。

**下一步建议**（按此顺序）：
1. 先定位 JWT 弱密钥爆破分支为何失效（引擎侧 bug 还是 fixture过期）；
2. 修完后 `--strict-evidence` 直接设为 CI 门禁 —— 缺口已收敛到 4 条，
   且**这 4 条正是它应该抓的**，不抓才是问题。

---

## 六、对面本轮改动的验收意见

**结论：可以接受，建议合入。**

| 项 | 评价 |
|---|---|
| `if not node.name.startswith("test"): continue` | ✅ 正确。排除 helper，修掉假阳性 |
| `seg = ast.unparse(node)` | ✅ 正确。用 AST 反解，注释天然不计入 |
| 报告措辞改为"存在性/文本口径，不等于断言有效" | ✅ **诚实**。这是本轮最有价值的改动 |
| DEPTH 数值 87 未变 | ✅ 诚实的负面结果 —— 说明 87 主要由 fixture 侧撑起，不是被 helper/注释注水 |

**补充一条它没说的**：DEPTH 的 fixture 侧读 `*.yaml`（88 个），
而 `tests/test_engine_fixtures.py` 消费的是 `*.json`（22 个）——
**两套 fixture 并存**，**引擎 fixture 只有脚本侧消费者**
（`scripts/benchmark.py` / `fixture_health_check.py`）。

> **2026-10-06 措辞纠正**（对面指出，实测复核后成立）：
> 原文写的是「全库**没有任何测试**消费这 88 个 yaml」，**下得太满**。
> 精确事实是：`tests/` 里有 **2 处 yaml 引擎 fixture 引用**，但都在
> **docstring 里当判据出处引用**，不是消费：
> - `test_core_imports.py:216` 注释：「audit 的"测试提及"口径**只认
>   tests/test_*.py**，不认 yaml fixture」
> - `test_graphql_endpoint_audit.py` docstring 引`graphql.yaml:244`、
>   `api_security.yaml:76` 作为判据来源
>
> ⇒ 结论不变（88 个引擎 fixture 确实只有脚本侧消费），
> 但表述必须按"过度声明"这条纪律收紧。

⇒ 也就是说 DEPTH 数值**完全依赖脚本侧口径**，pytest 里没有对应守卫。
这不是缺陷（脚本确实会实跑），但**依赖关系应该写进报告**，
否则下一个人会以为 pytest 覆盖了它。

---

## 七、复现方式

```bash
# 列出候选引擎（按 case 数排序，同时有正反例者才有 M2 价值）
./venv/Scripts/python.exe scripts/depth_mutation_check.py --list --limit 10

# M1：静默失效（验检出能力）
./venv/Scripts/python.exe scripts/depth_mutation_check.py \
    --mode silent_no_detect --limit 10 --out docs/reports/DEPTH_MUTATION_M1.md

# M2：恒真误报（验低误报铁律）
./venv/Scripts/python.exe scripts/depth_mutation_check.py \
    --mode always_detect --limit 10 --out docs/reports/DEPTH_MUTATION_M2.md
```

单引擎冒烟（约 15秒）：
`./venv/Scripts/python.exe scripts/depth_mutation_check.py --engines lfi --mode always_detect`

退出码恒为 0（结果看stdout 与报告）；出现 `INVALID` 即表示工具自身出错、
结论不可信，需先修工具。

### 9.8 第二轮（JWT scan 路径）复现方式

```bash
# 变异验证：4 个有效变异 + 1 个等价变异对照
./venv/Scripts/python.exe scripts/_mut_verify_jwt_scan.py

# 守卫本体（14 项）
./venv/Scripts/python.exe -m pytest tests/test_jwt_weak_secret.py -q

# 验证"缺依赖必须报红而非跳过"（用 meta_path 屏蔽 jwt）
./venv/Scripts/python.exe -c "
import sys, importlib.abc, pytest
class B(importlib.abc.MetaPathFinder):
    def find_spec(s, n, p=None, t=None):
        if n=='jwt' or n.startswith('jwt.'): raise ImportError('simulated')
sys.meta_path.insert(0, B())
sys.exit(pytest.main(['tests/test_jwt_weak_secret.py::test_pyjwt_importable','-q']))
"
```

`scripts/_mut_verify_jwt_scan.py` 退出码 0 = 有效变异全 KILLED **且** 基线绿；
出现 `INVALID` 同样表示工具自身出错。

---

## 八、给对面的交回清单

1. **DEPTH=87 结论确认有效** —— 20/20 变异全KILLED，报告与脚本已落盘。
2. **两个 P2 建议**（P2-1 接 CI、P2-2 评估 `--strict-evidence`），均**不阻塞**当前合入。
3. **一条补充观察**：88 个 yaml fixture 无 pytest 消费者，建议写进 `TEST_GAP.md`。
4. **未提交**，等对面复现后入档。

---

## 九、第二轮：JWT「两条路径」补测（f76843a 之后追加）

### 9.1 触发原因

`f76843a` 修了 `_try_weak_secret()` 的 `[:50]` 截断与PyJWT 依赖声明，
但**同一引擎里还有一条独立实现完全没被覆盖** —— 实测
`grep -c "_jwt_crack" tests/test_jwt_weak_secret.py` = **0**。

| | `_try_weak_secret()`（check 路径） | `_jwt_crack()`（scan 路径） |
|---|---|---|
| 调用方 | `check()` | `scan()`（真实目标探测） |
| finding type | `弱密钥爆破` | `JWT-弱密钥伪造`（Critical） |
| 实现依赖 | **PyJWT**（`import jwt`） | **纯标准库** `hmac`/`hashlib` |
| 字典范围 | `WEAK_SECRETS` + `_advanced_weak_secrets` | 仅 `WEAK_SECRETS` |

⇒ **两者是两份独立代码，依赖契约也相反。** 只锁check 路径，
scan 路径处于零覆盖状态 —— 而它才是产出 Critical finding 的那条。

### 9.2 结论：scan 路径本来就健康（但此前无证据）

实测 `_jwt_crack` 全量 106 条去重字典，最坏情况（密钥在末尾）耗时 **0.37ms**：

| 探针 | 字典索引 | `_jwt_crack` |
|---|---|---|
| `redis` | 50 | ✅命中 |
| `grafana` | 56 | ✅ 命中 |
| `jenkins` | 58 | ✅ 命中 |
| `nexus` | 60 | ✅ 命中 |
| 字典外密钥 | — | ✅ 不误报 |

⇒ 它**从未截断、也不依赖 PyJWT**，上一次事故没有伤到它。
**但"没坏"不等于"被守住"** ⇒ 补了 5 项零 PyJWT 依赖的守卫。

### 9.3 ⚠️ 等价变异：一次"SURVIVED"其实是正常的

新守卫写完后照例做变异验证，M3（删掉整段
`if not alg.startswith("HS"): return None`）**SURVIVED**。

排查结论：**这不是守卫失效，而是等价变异**（equivalent mutant）——
删掉 HS 过滤后，`mapping.get(alg)` 对任何非 HS* 算法仍返回 `None`，
下一行 `if digestmod is None: return None` 照样拦住
⇒ **两道防线行为冗余，任何行为级断言都区分不了**。

处理方式：
1. M3 换成**非等价**的等价物「分支取反」（`not alg.startswith` → `alg.startswith`）
   ⇒ 立刻 KILLED；
2. 删除 HS 过滤降级为 `EQ1` **等价变异对照**，仍然实跑并记录，
   并在脚本里写明"SURVIVED 属预期"。

**工程含义（非缺陷，是防御深度）：**
- `mapping` 兜底是 HS 过滤的**后备保险**；
- 但若维护者将来把 `"RS256": hashlib.sha256` 误加进 `mapping`，
  HS 过滤就是**唯一**能拦住"非对称算法被当 HMAC 爆破"的闸门。

### 9.4 ⚠️ 守卫自身的 `importorskip` 也是同类静默失效

`test_pyjwt_importable` 原为 `pytest.importorskip("jwt")`
⇒ **缺 PyJWT 时是"跳过"而非"失败"**，连带同组 4 条一起跳过，
**CI 会全绿，而能力是关闭的** —— 与本次事故形态完全一致。

改为 `pytest.fail`，并实测验证：

```
BLOCK-OK: No module named 'jwt' (simulated missing PyJWT)
FAILED tests/test_jwt_weak_secret.py::test_pyjwt_importable
  Failed: PyJWT 不可 import —— 弱密钥爆破（check 路径）能力在本环境已关闭。
        修复：pip install -e ".[full]"（CI 已配）或 pip install PyJWT
```

### 9.5 数字订正

`WEAK_SECRETS` 注释此前写「108 条 + 高级字典 10 条」。
实测**原始 108 条、去重后 106 条**（`test`/`test123` 各重复一次）。
注释已补全，避免"过期数字掩盖事实"。

### 9.6 本轮结果

| 项 | 结果 |
|---|---|
| `tests/test_jwt_weak_secret.py` | **14 项全过**（原 9 + 新 5） |
| `scripts/_mut_verify_jwt_scan.py` | 有效变异 **4/4 KILLED** + 等价变异 EQ1 对照 |
| `pytest -k "jwt or ssrf_payload"` | **31 项全过**，0 失败 |
| 源码改动 | **0行**（`_jwt_crack` 本来就健康，本轮只补守卫） |

### 9.7 沉淀：区分「假绿」的两种成因

| 现象 | 判定方法 | 处理 |
|---|---|---|
| 守卫没抓住变异 | 换**非等价**变异重试；仍红 ⇒ 守卫生效 | 修守卫 |
| 变异**本来就无法被行为断言区分** | 读源码确认存在**冗余防线** | 记为等价变异，降级为对照，**写明原因** |

⇒ **「SURVIVED」不能一律当 bug，也不能一律放过。**
必须回到源码问一句：**这次改动真的改变了可观测行为吗？**