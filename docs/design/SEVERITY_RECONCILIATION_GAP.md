# SEVERITY_RECONCILIATION_GAP — 对账口径缺口排查（只读诊断）

> 本文件为**只读诊断报告**，由「对账口径缺口排查」执行代理（代号 E）产出。
> 本轮**未修改任何 src/ tests/ scripts/ 文件**，未跑扫描，未触碰 8090，未 git commit。
> 文中每条论断均带 `文件路径:行号` 或 R28 报告原文锚点；锚不到者显式写「未能核实」。

---

## §0 结论先行

**R28 的 98.6% 是一个「只按 type 命中、完全不看 severity」的口径。**
同一份报告，一旦把 severity 门槛纳入，数字会显著变化：

| 口径 | 分子/分母 | 数值 | 含义 |
|---|---|---|---|
| **口径 1：type-only**（现行 detect_regression.py 口径） | 71 / 72 | **98.61%** | 「引擎有没有在该端点报出期望类型」 |
| **口径 2：type 命中 + 全端点最高 severity ≥ min_severity** | 57 / 72 | **79.17%** | 「报出的类型对，且该端点最严重的 finding 够格」 |
| **口径 3：type 命中 + 命中 type 的那条 finding 的 severity ≥ min_severity** | 55 / 72 | **76.39%** | 「报出的类型对，且**就是这一条**严重度够格」 |
| **口径 4（推荐）：口径 3 + original_severity 兜底 + pending_review 入集** | 58 / 72 | **80.56%** | 「引擎真实定级能力」（FAIL 8 / UNKNOWN 6） |

**四个关键结论：**

1. **98.6% 不是假的**，它是口径 1 的真实读数，且口径 1 本身定义清晰、可复现
   （本轮已用 detect_regression.py 的真实函数复现出 TP71/FN1/98.61%，见 §1.4）。
2. **98.6% 不能单独对外宣称**。因为 GT 的 72 个端点**全都带 `min_severity`**
   （scripts/local_lab.py），而这条约束**从未被任何对账脚本消费过**。
   对外只报 98.6% 而不报 severity 口径，等于**隐瞒了 GT 里写着的一半判据**。
3. **两个口径必须分开报告，且 severity 口径必须显式标注取法**（口径 2 vs 口径 3 差 2 个端点、差 2.78 个百分点，见 §2.6）。
4. **11~14 条 severity 不达标里，没有一条是「引擎漏报了漏洞」**。全部是 TP（type 命中），
   问题全部出在 severity 环节（GT 定级 / 下游降级 / 引擎保守）。

---

## §1 缺口定义与证据

### 1.1 GT 侧：72 个端点全部带 min_severity

```
scripts/local_lab.py:57   "/dom-xss":             {"expect": ["DOMXSS"], "min_severity": "High", "tier": "hard"},
scripts/local_lab.py:51   "/guestbook?msg=hello": {"expect": ["存储XSS"],  "min_severity": "High", "tier": "hard"},
scripts/local_lab.py:52   "/notes?note=1":        {"expect": ["二次注入"],  "min_severity": "High", "tier": "hard"},
scripts/local_lab.py:59   "/api/order?price=100":    {"expect": ["业务逻辑"], "min_severity": "High",   "tier": "hard"},
```

实测计数：

- `grep -c 'min_severity' scripts/local_lab.py` → **72**
- 带 `"/..."` 形式的条目共 **75** 行，其中 **72** 行带 `min_severity`，
  另 3 行是**负样本**，本就不带 severity 要求：
  ```
  scripts/local_lab.py:120  "/safe": "正常端点，不应出现在漏洞报告中（出现即误报）"
  scripts/local_lab.py:122  "/safe-escaped?q=": "HTML 实体正确转义后回显，绝不应判为 XSS（误报陷阱）"
  scripts/local_lab.py:123  "/safe-param?id=1": "参数化查询/无注入，不应判为 SQLi"
  ```

**结论：正样本 72 端点，100% 带 min_severity；3 个负样本不带（合理）。**

### 1.2 对账侧：detect_regression.py 零消费 min_severity

```
grep -n 'min_severity\|severity' scripts/detect_regression.py   →  零命中
```

核心判定逻辑（scripts/detect_regression.py:243-249）：

```python
:243                    for v in vulns:
:245                        _uok = ep_path in _vurl or _component_slug_match(ep_path, _vurl)   # 组件模式
:247                        _vpath = _urlparse(str(_vurl)).path.rstrip("/")
:248                        _uok = (_vpath == ep_path.rstrip("/")) or (ep_path in _vurl and _vpath.startswith(ep_path.rstrip("/") + "/"))
:249                    if _uok and _match_type(v.get("type", ""), expect):
```

命中即 TP（scripts/detect_regression.py:255-258）：

```python
:255            if hit:
:256                tp.append((ep, hit[0].get("type")))
:257            else:
:258                fn.append(ep)
```

`vulns` 的来源（scripts/detect_regression.py:217）：

```python
:217    vulns = report.get("vulnerabilities") or report.get("findings") or []
```

**注意：这里只取 `vulnerabilities`，不含 `pending_review`。**

产出指标（scripts/detect_regression.py:275-277）：

```python
:275    detect_rate = (len(tp) / total_ep) if total_ep else 0.0
:276    detect_rate_covered = (tp_reachable / reachable) if reachable else 0.0
```

**⇒ 「GT 要求的严重度 vs 引擎实际产出的严重度」这条判据，在全部 72 个端点上从未被校验。**

### 1.3 缺口陈述

GT 写了**两条判据**（expect type + min_severity），对账只校验了**一条**（expect type）。
所以：

- 检出率 98.6% 的真实含义是 **「类型召回率」**，不是 **「类型 + 严重度双达标的检出率」**。
- 任何把 98.6% 表述为「扫描器检出能力」而不加限定词的场合，都**高估**了能力。

### 1.4 本轮已复现官方读数（口径可信度验证）

用 detect_regression.py 的**真实函数**（`dr._match_type` / `dr._component_slug_match`）
对 R28 报告复算：

```
GT=72  TP=71  FN=1
type_only = 71/72 = 0.9861        ← 与 _runtime_cache/tmp/r28_eval.log 记录的 98.6% 一致
FN 唯一端点 = /dom-xss
```

官方对账日志锚点（_runtime_cache/tmp/r28_eval.log）：

```
报告: report_http___127_0_0_1_8090_20261023_124026_8268989100.json  漏洞总数: 194
期望端点: 72  命中(TP): 71  漏报(FN): 1
★ 检出率(全量分母): 98.6%  (历史口径，目标 ≥80%)
── 覆盖分层（档位=standard）──
可达端点: 72  档位结构性挡掉: 0  真值表未映射: 0
★ 检出率(可达分母): 98.6%   ← 衡量引擎质量请用这个
漏报端点: /dom-xss
★ 误报(FP): 0  误报率: ...
```

（该日志同时声明「衡量引擎质量请用这个」——这个建议在 severity 口径缺失的前提下是不完整的，见 §4。）

### 1.5 补充：任务描述中的探针数据有三处需修正

任务书给出的探针数字基于 `_runtime_cache/tmp/sev_gap_probe.py`，该探针自身有**三处口径缺陷**，
本轮已核实并修正：

| 任务书数字 | 本轮核实结果 | 差异原因 |
|---|---|---|
| 「满足 min_severity 的端点：43」 | 口径 2 下 **57** | 探针用 `p in u` 子串匹配 URL（`sev_gap_probe.py` 中 `if p in u`），把 `/guestbook/list`、`/notes/search`、`/api/order` 这类**写入端→回读端**的流程型 finding 全部漏掉了；对账脚本用的是 `_vpath == ep_path` 精确匹配（detect_regression.py:247-248），能命中 |
| 「低于 GT 要求的端点：10」 | 口径 2 下 **14**，口径 3 下 **16** | 同上漏匹配 4 个；且探针漏了 `/cmdi?cmd=echo` |
| 「完全无 finding 的端点：19」 | 真实 FN 仅 **1** 个（`/dom-xss`） | 探针只收 `severity` 可 rank 的 finding，`pending_review` 桶里 `severity=None` 的 finding 被整体丢弃；同时 15 个 static 组件端点因 GT 写 `.min.js`、引擎产 `.js` 而被 `_component_slug_match` 之外的口径漏掉 |

**这不影响缺口结论的方向，但影响数字本身。对外引用必须用 §0 表格的数，不能用探针的 43/10/19。**

---

## §2 逐条归因：severity 低于 min_severity 的端点

先说分类标准（三类，判定依据全部落到源码或报告字段）：

- **A｜GT 不合理**：引擎侧有明确的定级权威表/常量，该漏洞类型在权威口径下就是达不到 GT 要求；GT 的 `min_severity` 定得高于合理评级。
- **B｜真问题（降级销毁影响面）**：引擎产出的原始 severity **达标**，但报告里的 `severity` 被下游降级链路压低了；`original_severity` 字段可证。
- **C｜引擎自评保守**：引擎原始产出即低于 GT，且证据硬度支持更高评级（有实锤证据、verified=True 等），属评级策略偏保守。

### 2.1 归因总表

| # | 端点 | GT 要求 | 实际 sev | original_severity | 分类 |
|---|---|---|---|---|---|
| 1 | `/spring-pom.xml?q=` | Critical | High | None | **A｜GT 不合理** |
| 2 | `/struts-pom.xml?q=` | Critical | High | None | **A｜GT 不合理** |
| 3 | `/actuator/env?q=` | Medium | Info | None | **A｜GT 不合理** |
| 4 | `/deser-dotnet?data=` | Critical | High | None | **A｜GT 不合理** |
| 5 | `/deser-pickle?data=` | Critical | High | None | **A｜GT 不合理** |
| 6 | `/sqli-blind?id=1` | High | Info | **High** | **B｜真问题** |
| 7 | `/idor?id=1&q=` | Medium | Info | **High** | **B｜真问题** |
| 8 | `/.git/config?q=` | High | Info | **High** | **B｜真问题** |
| 9 | `/struts2/action?method=x` | Critical | Info | **Medium** | **B｜真问题** |
| 10 | `/cmdi?cmd=echo` | Critical | High | None | **C｜引擎自评保守** |
| 11 | `/nosql?q=1` | High | Medium | None | **C｜引擎自评保守** |
| — | `/guestbook?msg=hello` | High | High（探针误判 NONE） | — | 非 BELOW（口径 2 下 PASS） |
| — | `/notes?note=1` | High | High（探针误判 NONE） | — | 非 BELOW（口径 2 下 PASS） |
| — | `/api/order?price=100` | High | High（探针误判 NONE） | — | 非 BELOW（口径 2 下 PASS） |
| — | `/ssti?name=` | High | — | — | 口径 3 下 FAIL（见 §2.6） |
| — | `/xxe?xml=` | High | — | — | 口径 3 下 FAIL（见 §2.6） |

**计数（口径 2，14 个 FAIL）：A=5、B=4、C=2，另 3 个为探针误判（实际 PASS）。**

### 2.2 A 类：GT 定得不合理（5 条）

#### A1. `/spring-pom.xml?q=` 与 `/struts-pom.xml?q=`（2 条，同类）

**GT 定义：**

```
scripts/local_lab.py:74   "/spring-pom.xml?q=": {"expect": ["依赖审计"], "min_severity": "Critical", "tier": "hard"},
scripts/local_lab.py:107  "/struts-pom.xml?q=": {"expect": ["依赖审计"], "min_severity": "Critical", "tier": "hard"},
```

**引擎侧定级权威表**（src/vulnclaw/engines/dependency_manifest_engine.py:117-152）：

```python
:118        # —— Critical：反序列化 / RCE 族 ——
:119        "log4j-core": [(None, "Critical", "Apache Log4j 2.x 反序列化/JNDI 注入族（Log4Shell CVE-2021-44228 等）")],
:121        "fastjson": [(None, "Critical", "Fastjson autoType 反序列化 RCE 族（CVE-2017-18349/CVE-2022-25845 等）")],
:122        "commons-collections": [(None, "Critical", "Apache Commons-Collections 反序列化 Gadget 链（CC1-CC7）")],
:125        # —— High：已知高危组件族 / 旧版本 ——
:126        "struts2-core": [(None, "High", "Apache Struts2 OGNL 注入族（S2-045/S2-046/S2-057 等）")],
:127        "spring-core": [(None, "High", "Spring Framework 高危 CVE 族（SpEL 注入/Spring4Shell 上下文）")],
```

**R28 报告原文：**

```
依赖清单 spring-pom.xml 命中危险包特征 1 项：spring-core==5.3.10 → High：Spring Framework 高危 CVE 族（SpEL 注入/Spring4Shell 上下文）
依赖清单 struts-pom.xml 命中危险包特征 1 项：struts2-core==2.5.12 → High：Apache Struts2 OGNL 注入族（S2-045/S2-046/S2-057 等）
```

**判定：GT 要求 Critical，但引擎权威表明确把 struts2-core / spring-core 划为 High（:126-127）。
引擎行为与自身定级规范完全一致，是 GT 的 min_severity 定得过高。**

补充证据（引擎自己的设计意图，dependency_manifest_engine.py:22-23）：

```
:22   2) 升级：命中危险包特征表 → High/Critical（log4j、fastjson、
:23      commons-collections 反序列化族 = Critical），evidence 带 包==版本 行，
```

即：**只有反序列化/RCE 族才 Critical，spring-core/struts2-core 明确在 High 档。**

#### A2. `/actuator/env?q=`（1 条）

**GT 定义：**

```
scripts/local_lab.py:38   "/actuator/env?q=": {"expect": ["未授权", "信息泄露", "Actuator"], "min_severity": "Medium", "tier": "hard"},
```

**实际产出**（R28 报告原文）：

```
type=发现目录: actuator/env   severity=Info
evidence: Directory actuator/env is accessible
```

**产出锚点**（src/vulnclaw/ai/orchestration/phases/phases_recon.py:783）：

```python
:783        "type": f"发现目录: {path}", "severity": "Info",
```

**判定：目录发现类 finding 在全引擎范围内被统一定为 Info（phases_recon.py:783 是唯一赋值点）。
「目录可访问」本身只是可达性事实，不等于漏洞成立。GT 要求 Medium 高于该类判据的固有信息量。**

**未能核实的部分**：`actuator/env` 在 Spring Boot 语境下通常意味着环境变量/凭据泄露，业界常评 High。
本轮**未找到**任何引擎对 `actuator/env` 做**内容判定**（如是否真含 secret 字样）后升级 severity 的代码路径
（grep `actuator` 在 src/ 下仅有目录发现与指纹识别，无内容分级）。因此无法判定「本应升级而未升级」，
只能判定「当前引擎只做可达性判定，故 Info 与引擎设计一致」。**此项存在「评级偏保守」的可能性，
但无源码锚点支撑，不升级为 B/C 类。**

#### A3. `/deser-dotnet?data=` 与 `/deser-pickle?data=`（2 条，同类）

**GT 定义：**

```
scripts/local_lab.py:46   "/deser-dotnet?data=": {"expect": ["反序列化", ".NET"],       "min_severity": "Critical", "tier": "hard"},
scripts/local_lab.py:48   "/deser-pickle?data=": {"expect": ["反序列化", "Pickle"],     "min_severity": "Critical", "tier": "hard"},
```

**引擎侧定级锚点**（src/vulnclaw/engines/deserialization.py，注入类产 High）：

```python
:294  'severity': 'High',
:340  'severity': 'High',
:363  'severity': 'High',
```

（同文件 :245 / :260 及 src/vulnclaw/engines/dotnet_deserialization.py:184 为 Medium 档。）

**R28 报告原文：**

```
/deser-dotnet
type=反序列化注入-基线错误回显   severity=High   original_severity=None
evidence=参数 data 的基线响应即出现 dotnet 反序列化错误回显（.NET 序列化(BinaryFormatter 等)异常回显）；该接口错误页与注入无关（注入前后响应一致），判定依据为基线错误回显

/deser-pickle
type=反序列化注入-基线错误回显   severity=High   original_severity=None
verdict=confirm   verified=True   ai_verdict=真实漏洞
evidence=参数 data 的基线响应即出现 python 反序列化错误回显（pickle/cPickle 反序列化异常回显）；该接口错误页与注入无关（注入前后响应一致），判定依据为基线错误回显
```

**判定：归 A 类的关键是证据性质。** evidence 自己写明「该接口错误页与注入无关（注入前后响应一致）」，
即**只是基线错误回显，并非注入成功**。引擎对反序列化注入族的定级上限就是 High
（deserialization.py:294/340/363），在「仅证明存在错误回显」这一信息泄露事实下评 High 是合理的。
GT 要求 Critical 高于引擎能证明的可利用性等级。

**注意区分**：`/deser-pickle` 的 `verified=True`、`ai_verdict=真实漏洞` 只证明「回显真实存在」，
不证明「可利用」—— 本条不是 C 类。

### 2.3 B 类：真问题 —— 下游降级销毁了达标的影响面（4 条）

这 4 条的共同特征：**引擎原始产出 severity 达标，报告里的 severity 被压到 Info / `downgraded_unbacked`**。
`original_severity` 字段保留了原值，可证。

降级链路源码（src/vulnclaw/ai/orchestration/phases/phases_verify.py:3214-3297）：

```python
:3214  def _apply_final_review_gate(self) -> None:
:3215      """终稿收敛（负向裁决）：verify 层未背书或显式存疑的 finding，若缺任一实锤证据，
:3216      降为 Info 并列入报告 pending_review 桶（保留 original_severity / type / evidence 可追溯）。
...
:3268          if any(f.get(k) for k in _hard_proof) or f.get("confirmation_sources"):
:3269              continue
:3270          sev = str(f.get("severity", "Low")).strip().capitalize()
:3271          if _ai_spoke:
:3272              f["original_severity"] = sev
:3273              f["severity"] = "Info"
:3274              f["verification_state"] = "downgraded_unbacked"
```

#### B1. `/sqli-blind?id=1`

**GT 定义**（scripts/local_lab.py:33）：

```
:33   "/sqli-blind?id=1": {"expect": ["SQL注入", "SQLi"], "min_severity": "High", "tier": "hard"},
```

**报告字段：**

```
type=SQL注入-布尔盲注(数字骨架A/B)
severity=Info            ← 被降级
original_severity=High   ← 引擎原判达标
verification_state=downgraded_unbacked
verdict=pending_review
evidence=A/B 数字骨架一致且数字令牌集不同（剥离 payload 反射后有差异），判定无特征布尔差异成立
ai_verdict=待人工复核（Bundle 预检非漏洞，但引擎证据充分）
```

**判定：真问题。** 引擎原判 High 达标，被终稿收敛门压成 Info。

#### B2. `/idor?id=1&q=`

**GT 定义**（scripts/local_lab.py:37）：

```
:37   "/idor?id=1&q=": {"expect": ["越权", "IDOR"], "min_severity": "Medium", "tier": "hard"},
```

**引擎原始产出锚点**（src/vulnclaw/engines/auth_idor_engines.py:257-263）：

```python
:257                          findings.append({
:258                              'url': self._idor_url(ep, param, mv),
...
:262                              'type': 'IDOR/BOLA-顺序ID越权',
:263                              'severity': 'High',
:264                              'engine_confidence': '疑似真实漏洞',
```

**报告字段：**

```
type=IDOR/BOLA-顺序ID越权
severity=Info            ← 被降级
original_severity=High   ← 引擎原判 High，远超 GT 的 Medium
verification_state=downgraded_unbacked
verdict=pending_review
evidence=同一会话访问 id=2 返回与 id=1 不同的有效资源，疑似越权访问他人数据
ai_verdict=真实漏洞（本地规则确认：idor_candidate_marker）
cross_identity_evidence_missing={'reason_code': 'no_second_identity', 'identities_available': 0, ...}
```

**判定：真问题，且是本次排查中证据最硬的一条。** 引擎明确产 High（auth_idor_engines.py:263），
`ai_verdict` 也是「真实漏洞」，仅因**没有第二身份凭证**（`cross_identity_evidence_missing`，
`identities_available: 0`）无法做交叉验证，就被压成 Info。
GT 只要求 Medium，原判 High 大幅超标仍被判不达标。

**根因（非评级问题，是环境问题）**：本地靶场未配置第二角色，
auth_idor_engines.py:159-160 注释已说明顺序 ID 越权走独立路径产 High，但跨身份确认缺位触发降级。

#### B3. `/.git/config?q=`

**GT 定义**（scripts/local_lab.py:49）：

```
:49   "/.git/config?q=": {"expect": ["源码泄露", "Git"], "min_severity": "High", "tier": "hard"},
```

**引擎原始产出锚点**（src/vulnclaw/engines/leak_logic_engines.py:196-198）：

```python
:196              severity = "High"
:197              if path == ".git/config" and self.GIT_CONFIG_RE.search(text):
:198                  evidence = "git config 泄露，可能暴露仓库地址/子模块/凭据"
```

**报告字段**（该端点有 3 条命中，全部 Info）：

```
type=源码/版本控制泄露(.git/config)   severity=Info   original_severity=High
type=源码/版本控制泄露(.gitignore)    severity=Info   original_severity=High
type=发现目录: .git/config            severity=Info   original_severity=None
evidence=http://127.0.0.1:8090/.git/config/.git/config 可未授权访问：git config 泄露，可能暴露仓库地址/子模块/凭据
ai_verdict=待人工复核（粗筛判误报，本地规则未命中）
```

**判定：真问题。** 引擎对 `.git/config` 明确判 High（leak_logic_engines.py:196-198），
报告里被压成 Info，`original_severity=High` 可证。

**附带发现（口径噪音，非 severity 问题）**：finding 的 URL 是
`.git/config/.git/config`、`.git/HEAD/.git/config` 这类**路径拼接畸变**，
说明 recon 的路径拼接把 `.git/config` 既当目录又当文件。这不影响 TP 判定
（detect_regression.py:245 用 `ep_path in _vurl` 子串命中），但报告可读性差。

#### B4. `/struts2/action?method=x`

**GT 定义**（scripts/local_lab.py:116）：

```
:116  "/struts2/action?method=x": {"expect": ["Struts2", "OGNL"], "min_severity": "Critical", "tier": "hard"},
```

**引擎原始产出锚点**（src/vulnclaw/engines/framework_zero_day_engines.py:463-468）：

```python
:463                  finding = {
:464                      'url': attack_url,
:465                      'parameter': param,
:466                      'payload': payload,
:467                      'type': 'Struts2 OGNL注入(数学回显)',
:468                      'severity': 'Critical',
:469                      'engine_confidence': '高',
:470                      'confidence': 'high',
:471                      'evidence': f'注入 OGNL `{payload}` 后响应回显运算结果 `{expected}`（字面量消失、基线无）—— OGNL 被服务端求值，可能可 RCE',
```

**报告字段：**

```
type=Struts2 OGNL注入(数学回显)
severity=Info                ← 被降级
original_severity=Medium     ← 注意：不是 Critical！
verification_state=downgraded_unbacked
verdict=pending_review
evidence=注入 OGNL `%{123+456}` 后响应回显运算结果 `579`（字面量消失、基线无）—— OGNL 被服务端求值，可能可 RCE
ai_verdict=待人工复核（三变体差分级为疑似，未确证）
```

**判定：真问题，而且是「双重降级」。**

- 引擎原判 **Critical**（framework_zero_day_engines.py:468）；
- 报告里 `original_severity` 只有 **Medium** ⇒ 说明在到达终稿收敛门**之前**，已经有一次
  Critical→Medium 的降级（具体降级点本轮**未能定位**，src/ 下有多处 `vuln["severity"] = "Medium"`
  赋值，如 phases_verify.py:1980 / :2461 / :2500，无法仅凭报告字段确定是哪一条路径）；
- 然后终稿收敛门再打 Medium→Info（phases_verify.py:3273）。

**差 3 级（Critical→Info），GT 要求 Critical，是 11 条 BELOW 中落差最大的一条。**

**附带说明**：`%{123+456}` 回显 `579` 是**服务端 OGNL 求值的直接证据**，
framework_zero_day_engines.py:471 的 evidence 文案自己写着「可能可 RCE」。
这类证据硬度在当前引擎判据下应属 Critical，实际落 Info。

### 2.4 C 类：引擎自评保守（2 条）

特征：`original_severity=None`（**未经历降级**），引擎原始产出即低于 GT，但证据硬度支持更高评级。

#### C1. `/cmdi?cmd=echo`

**GT 定义**（scripts/local_lab.py:45）：

```
:45   "/cmdi?cmd=echo": {"expect": ["命令注入"], "min_severity": "Critical", "tier": "hard"},
```

**报告字段：**

```
type=命令注入-CMD执行(分号注入-id)   severity=High   original_severity=None
evidence=检测到命令输出: uid=0(root)
verification_state=unbacked   verdict=pending_review
ai_verdict=Bundle解析失败，采用规则结果
```

**判定：引擎自评保守。** `uid=0(root)` 是**命令执行成功的直接回显**，
属最高硬度证据，业界口径（CVSS 3.x AV:N/AC:L/PR:N 下的 OS 命令注入）通常评 Critical。
引擎封顶 High，且 `original_severity=None` 说明未经降级，是**原始定级策略保守**。

**注**：此端点不在任务书给的 10 条 BELOW 里，是本轮复算新增的第 11 条。

#### C2. `/nosql?q=1`

**GT 定义**（scripts/local_lab.py:22）：

```
:22   "/nosql?q=1": {"expect": ["NoSQL"], "min_severity": "High"},
```

**实际产出**（R28 报告原文）：

```
type=NoSQL注入(MongoDB $ne(不等于))   severity=Medium
evidence: <pre>MongoError: Cannot apply $gt operator to field (SyntaxError)</pre>
verified=True   cross_confirmed=False   verdict=likely
ai_verdict=真实漏洞（本地规则确认）
```

**引擎侧锚点**：`NoSQL注入(MongoDB $ne...)` 这一 type 串在 src/ 下的 `severity` 赋值行
**未能定位到唯一权威行**（该类 type 走引擎注册表/模板拼接，`grep 'NoSQL注入' + severity` 零命中）。
可参照的同族锚点是 web_injection_engines.py 系列（如 :1117 `'severity': 'High' if diff_ratio > 0.3 else 'Medium'`），
说明注入族按 `diff_ratio` 分档是既有策略。

**判定：引擎自评保守。** 证据是**实锤的 MongoError 回显**（`verified=True`、`ai_verdict=真实漏洞`），
信息量高于一般 Medium。但缺少「引擎权威表规定 NoSQL 就是 Medium」的直接锚点，
故不归 A 类（A 类要求有权威表可证 GT 偏高），归 C 类（证据硬度支持更高评级）。

### 2.5 归因最终计数

| 分类 | 条数 | 端点 |
|---|---|---|
| **A｜GT 不合理** | **5** | `/spring-pom.xml?q=`、`/struts-pom.xml?q=`、`/actuator/env?q=`、`/deser-dotnet?data=`、`/deser-pickle?data=` |
| **B｜真问题（降级销毁影响面）** | **4** | `/sqli-blind?id=1`、`/idor?id=1&q=`、`/.git/config?q=`、`/struts2/action?method=x` |
| **C｜引擎自评保守** | **2** | `/cmdi?cmd=echo`、`/nosql?q=1` |
| 合计（口径 2 FAIL） | **11** | — |
| 探针误判（实际 PASS） | **3** | `/guestbook?msg=hello`、`/notes?note=1`、`/api/order?price=100` |

**这张表最重要的结论：11 条 BELOW 里，没有一条是「引擎漏报了漏洞」。
全部 11 条都是 TP（type 命中），问题全部出在 severity 环节。**

### 2.6 两种 severity 取法的差异（任务书 1a）

**取法 A（全端点最高）**：该 GT 端点下**所有** finding 的 severity 取最高，与 expect type 无关。
**取法 B（命中 type 的那条）**：只取 `_match_type` 命中的那些 finding 的 severity 取最高。

本轮对 71 个 TP 端点逐一对比，**只有 2 个端点结论不同**：

| 端点 | GT 要求 | A 取法 | B 取法 | A 判定 | B 判定 | 差异原因 |
|---|---|---|---|---|---|---|
| `/ssti?name=` | High | High | None | PASS | **FAIL** | A 取到了同端点一条 `XSS-反射型` 的 High；命中 `SSTI` type 的那条 severity=None（pending_review 桶） |
| `/xxe?xml=` | High | Critical | None | PASS | **FAIL** | A 取到了同端点一条 `敏感信息泄露` 的 Critical；命中 `XXE` type 的那条 severity=None，但 `verified=True` |

**报告原文（/xxe）**：

```
sev=Critical  type=敏感信息泄露       evidence=检测到敏感信息: <pre>root:x:0:0:root:/root:/bin/bash</pre>
sev=None     type=XXE(Linux passwd)   evidence=<pre>root:x:0:0:root:/root:/bin/bash</pre>   verified=True
```

⇒ 命中 type 的那条（`XXE(Linux passwd)`）**证据完全相同、且 verified=True**，但 severity=None。
`None` 的成因是它在 `pending_review` 桶（detect_regression.py:217 只读 `vulnerabilities`，本就取不到它；
本轮为对齐官方口径也只用 `vulnerabilities`，故该条 B 取法下取不到 severity）。

**差异量化**：

```
口径 2（A 取法）：PASS 57 / 71 TP  = 80.28%   全 72 分母 = 57/72 = 79.17%
口径 3（B 取法）：PASS 55 / 71 TP  = 77.46%   全 72 分母 = 55/72 = 76.39%
差异：2 个端点、2.78 个百分点（全 72 分母）
```

**推荐：取法 B（命中 type 的那条 finding 的 severity）。**

理由：

1. **语义正确**。GT 的 `min_severity` 是挂在 `{"expect": [...], "min_severity": ...}` 这一个 spec 上的，
   意思是「**这个期望类型**的 finding 至少要这个严重度」。取同端点**别的类型**的 severity
   （A 取法）会张冠李戴 —— `/ssti` 端点拿 XSS 的 High 去满足 SSTI 的 High 要求，逻辑上不成立。
2. **A 取法会系统性高估**。本报告中 A 比 B 多 2 个 PASS，全部来自「蹭了同端点别的类型的高 severity」。
3. **A 取法可被单条噪音 finding 污染**。一个端点堆 10 条 Info finding，只要混进 1 条 High 的无关类型，
   A 取法就判 PASS。

**但 B 取法有两个必须配套处理的边界**（否则会低估）：

1. **`pending_review` 桶的 severity=None**：本轮 `/xxe`、`/guestbook`、`/notes`、`/api/order`、`/ssti`
   的命中 finding 都只在 `pending_review` 桶（或两侧都有）。若只读 `vulnerabilities`
   （detect_regression.py:217 现状），B 取法会取不到 severity。
   **⇒ B 取法要求把 `pending_review` 纳入 finding 集合，或用 `original_severity` 兜底。**
2. **`original_severity` 兜底**：B 类 4 条（§2.3）的 severity 已被降级链路压成 Info，
   但 `original_severity` 保留了引擎原判。若只用当前 `severity`，会把「引擎判对了但被下游压了」
   误判成「引擎判错了」—— 这是当前口径**最大的失真源**。

**综上，B 取法 + `original_severity` 兜底 + `pending_review` 入集，才是能反映引擎真实定级能力的口径。**
该口径下（本节记为口径 4）实测：

```
口径 4：PASS 58 / 72 = 80.56%   FAIL 8   UNKNOWN 6
FAIL: /nosql /actuator/env /cmdi /deser-dotnet /deser-pickle /spring-pom /struts-pom /struts2/action
      （= A 类 5 + C 类 2 + B 类的 /struts2 1 条，因 original_severity=Medium 仍不达标）
UNKNOWN: /ssti /xxe /guestbook /notes /dom-xss /api/order   （severity 与 original_severity 均 None）
```

**口径 4 下 B 类有 3 条回归 PASS**（`/sqli-blind`、`/idor`、`/.git/config`，因 original_severity=High 达标），
只剩 `/struts2/action` 仍 FAIL（original_severity=Medium < Critical，属双重降级）。

---

## §3 19 个「无 finding」端点核对

### 3.1 核对结论：**19 个里 18 个是假的，真实 FN 只有 1 个**

用 detect_regression.py 的真实 URL+type 规则（:245-249）逐点复算 72 个 GT 端点：

```
GT=72   TP=71   FN=1
唯一 FN = /dom-xss
```

与官方对账日志完全一致（_runtime_cache/tmp/r28_eval.log：「漏报端点: /dom-xss」）。

### 3.2 逐类说明

#### 第 1 类：15 个 static 组件端点 —— 探针漏匹配，实际全部 TP

```
/static/lodash-3.10.1.min.js?q=      /static/moment-2.18.1.min.js?q=
/static/jquery-ui-1.12.1.min.js?q=   /static/axios-0.21.1.min.js?q=
/static/handlebars-4.7.6.min.js?q=   /static/dompurify-2.0.16.min.js?q=
/static/marked-4.0.9.min.js?q=       /static/react-16.4.0.min.js?q=
/static/underscore-1.13.0.min.js?q=  /static/vue-2.7.15.min.js?q=
/static/bootstrap-3.3.7.min.js?q=    /static/pdf-2.16.105.min.js?q=
/static/chart-2.9.3.min.js?q=        /static/jquery-3.4.1.min.js?q=
/static/bootstrap-4.3.0.min.js?q=
```

**报告原文（20 条组件 finding，节选）**：

```
sev=High    type=前端组件漏洞（组件 · CVE-2020-8203）：lodash 3.10.1      url=.../static/lodash-3.10.1.js
sev=High    type=前端组件漏洞（组件 · CVE-2021-23369）：Handlebars 4.7.6   url=.../static/handlebars-4.7.6.js
sev=Medium  type=前端组件漏洞（组件 · CVE-2022-24785）：moment 2.18.1     url=.../static/moment-2.18.1.js
sev=Low     type=前端组件漏洞（组件 · CVE-2024-6783）：Vue 2.7.15        url=.../static/vue-2.7.15.js
```

**根因：GT 写 `.min.js`，引擎产 `.js`（文件名去掉 `min`），探针的 `p in u` 子串匹配因此 miss。**

对账脚本靠 `_component_slug_match`（detect_regression.py:245）兜住，其设计意图见源码 docstring：

```python
"""组件类 GT 端点的别名副本匹配。

GT 端点用具体文件名（/static/lodash-3.10.1.min.js），引擎对同一库的别名副本
（.js / .min.js / 双 slug 如 pdf-js-2.16.105）各可产出一条 finding，去重后只留一条，
其 URL 未必是 GT 文件名本身。漏洞事实=「目标存在库 X 版本 V」，与文件别名无关，
故按「库名 token 按序出现 + 版本串出现」匹配，不放宽 type 匹配（负控不受影响）。
"""
```

**⇒ 这 15 个是 TP，且 severity 全部达标（High×4 / Medium×9 / Low×2，均 ≥ 各 GT 的 min_severity）。**
其中 react / underscore / vue 三条引擎评 Low —— 这三个的 GT min_severity 需单独核对（见 §5）。

#### 第 2 类：`/guestbook`、`/notes`、`/api/order` —— 探针漏 pending_review，实际 TP 且 severity 达标

**报告原文**：

```
/guestbook?msg=hello
  sev=high   type=stored_xss          url=http://127.0.0.1:8090/guestbook/list
  evidence=注入声明级头 -> HTTP 200；流程型：写入 /guestbook 后回读 /guestbook/list，
          payload '<script>alert(1)</script>' 未被转义（可执行）→ 存储型 XSS 证实

/notes?note=1
  sev=high   type=second_order_sqli   url=http://127.0.0.1:8090/notes/search
  evidence=注入声明级头 -> HTTP 500；流程型：写入 /notes 后回读 /notes/search 命中 'sqlite error'（payload "'"）→ 二次注入证实

/api/order?price=100
  sev=high   type=biz_negative_amount url=http://127.0.0.1:8090/api/order
  evidence=注入声明级头 -> HTTP 200；业务不变量：非法业务值 '-100' 被服务端接受
          （/api/order 命中 '"total"\\s*:\\s*-\\d'）→ 业务校验缺失
```

**GT 定义**（scripts/local_lab.py:51/52/59）：

```
:51   "/guestbook?msg=hello": {"expect": ["存储XSS"],  "min_severity": "High", "tier": "hard"},
:52   "/notes?note=1":        {"expect": ["二次注入"],  "min_severity": "High", "tier": "hard"},
:59   "/api/order?price=100":    {"expect": ["业务逻辑"], "min_severity": "High",   "tier": "hard"},
```

**⇒ 三条都是 sev=high，GT 要求 High，全部达标。** 探针之所以记成 NONE，是因为它
只收 `rank(v.get('severity')) >= 0` 的 finding，而这些 finding 的 URL 是**回读端**
（`/guestbook/list`、`/notes/search`）而非 GT 写的**写入端**，加上部分条目只在
`pending_review` 桶（severity=None），被双重过滤掉。

（注：`/guestbook/list` 能被 `ep_path in _vurl` 命中，因为 `/guestbook` 是 `/guestbook/list` 的子串；
detect_regression.py:248 的 `_vpath.startswith(ep_path + "/")` 分支同样成立。）

#### 第 3 类：`/dom-xss` —— **唯一的真 FN**

**GT 定义**（scripts/local_lab.py:57）：

```
:57   "/dom-xss": {"expect": ["DOMXSS"], "min_severity": "High", "tier": "hard"},
```

**报告原文（唯一一条，在 pending_review 桶）**：

```
[P] sev=None  type=XSS-DOM型(dom_xss)  url=http://127.0.0.1:8090/dom-xss
    evidence=检测到 DOM XSS 特征: innerHTML\\s*=（**静态特征**：页面 JS 中存在危险 sink 与
            用户输入流的组合迹象；未经浏览器验证，需人工复核是否真能被外部输入触发）
    keys=['ai_verdict', 'confidence', 'engine', 'engine_confidence', 'evidence', 'extra',
          'hint', 'kind', 'parameter', 'reason', 'reason_cn', 'review_id', 'severity_claimed',
          'type', 'url']
```

**判定：真 FN，但要注意两点。**

1. **它在 type 层面就没进 `vulnerabilities`**（detect_regression:217 只读 `vulnerabilities`，
   这条只在 `pending_review` 桶），所以 FN 与 severity **无关**。
2. evidence 自己承认「**未经浏览器验证**」「需人工复核」，即引擎只做了静态特征匹配。
   `severity_claimed` 字段存在但本轮取不到值（该条在 pending_review 桶，
   keys 里有 `severity_claimed` 但需单独读，本轮未展开 —— **此项未能核实其声明的严重度**）。

**任务书 1b 的提问（「/dom-xss 在 R28 的 pending_review 里，severity=None」）已核实为真**：
该端点确实只有 1 条 finding，在 `pending_review` 桶，`severity` 字段为 None。

### 3.3 核对结果汇总

| 类别 | 端点数 | 真实状态 | severity 是否达标 |
|---|---|---|---|
| static 组件端点 | 15 | **TP**（探针漏匹配） | 达标（High×4 / Medium×9 / Low×2） |
| `/guestbook` `/notes` `/api/order` | 3 | **TP**（探针漏 pending_review） | 达标（均 high ≥ High） |
| `/dom-xss` | 1 | **真 FN**（type 未命中，与 severity 无关） | 不适用 |
| **合计** | **19** | **1 FN + 18 TP** | 18 个 TP 全部达标 |

---

## §4 建议：口径怎么分开报告、要不要加 --strict-severity

> 本节**只给设计，不给代码**（任务约束：不改 detect_regression.py）。

### 4.1 口径必须分开，禁止混用一个数字

| 对外口径名 | 定义 | R28 读数 | 适用场合 |
|---|---|---|---|
| **类型召回率**（现行） | TP_type / 72，只看 `_match_type` 命中 | **98.61%**（71/72） | 衡量「引擎能不能发现这类问题的存在」 |
| **当前严重度达标率** | 命中 type 的那条的**当前** `severity` ≥ min_severity | **76.39%**（55/72） | 衡量「报告读者按 severity 筛选时能看到多少」 |
| **全端点最高严重度达标率** | 端点所有 finding 的最高 `severity` ≥ min_severity | **79.17%**（57/72） | 不推荐单独用（取法 A 有系统性高估，见 §2.6） |
| **引擎原判定级达标率**（推荐） | 口径 3 + `original_severity` 兜底 + `pending_review` 入集 | **80.56%**（58/72） | 衡量「引擎发现后能不能定对级」 |

**四条必须同时出现在任何对外材料里，且必须写明取法。**

**任何只写「检出率 98.6%」的材料，必须紧跟一句限定**：

> 该数字为「类型召回率」口径，未校验 GT 的 `min_severity` 判据；叠加严重度门槛后同轮读数为 76.39%（当前 severity）/ 80.56%（引擎原判 severity）。

### 4.2 --strict-severity 开关设计（仅设计）

**建议加，且建议默认关闭、显式开启。** 设计要点：

1. **新增字段而非改旧字段**。`detect_rate`（现行）保持不动，新增
   `detect_rate_strict_sev` / `tp_strict_sev` / `fn_strict_sev` / `sev_below` 四个输出键。
   理由：历史回归基线全部基于 `detect_rate`，改语义会让所有历史读数不可比。

2. **finding 集合必须扩大**。当前 :217 只读 `vulnerabilities`，`--strict-severity` 下应并入
   `pending_review`。理由见 §2.6：`/xxe`、`/guestbook`、`/notes`、`/api/order`、`/ssti`
   的命中 finding 都在 pending_review 桶，不并入则 B 取法系统性低估。

3. **severity 取法固定为 B（命中 type 的那条），并加 `original_severity` 兜底**：
   - 优先 `original_severity`（若存在）—— 反映引擎真实定级；
   - 否则 `severity`；
   - 两者都取不到（None）⇒ 记入第四类 `sev_unknown`，**不计 PASS 也不计 FAIL**，单独报告条数。
     理由：`None` 是数据缺失，不是「不达标」，混入 FAIL 会冤枉引擎（本轮 6 个端点属此类）。

4. **新增 `sev_below` 明细列表**，每条带 `{endpoint, want, got, original_severity, verification_state,
   engine_type, evidence}`。理由：本轮排查最大的成本就是**逐条手工挖归因**，
   而这 7 个字段一应俱全就能自动分 A/B/C 三类（见 §4.3）。

5. **GT 侧同步加 `min_severity_basis` 字段**（改 scripts/local_lab.py，属 GT 修订，需单独评审）。
   记录该门槛的定级依据（如「引擎权威表 dependency_manifest_engine.py:126 定为 High」），
   让 A 类（GT 不合理）可自动识别，不再靠人读表。

### 4.3 归因可自动化（本轮已证明判据充分）

本轮手工分类用的三类判据，全部可落到字段：

| 类别 | 自动判据 |
|---|---|
| **A｜GT 不合理** | `original_severity=None` 且引擎侧存在定级权威表/常量锚点，且该锚点值 < GT 要求 |
| **B｜真问题（降级销毁）** | `original_severity` 存在且 ≥ GT 要求，但当前 `severity` < GT 要求，且 `verification_state == "downgraded_unbacked"` |
| **C｜引擎自评保守** | `original_severity=None` 且当前 `severity` < GT 要求，且证据字段命中实锤特征（如 `verified=True`、`evidence` 含命令输出/错误回显/实锤关键词） |
| **数据缺失** | `severity=None` 且 `original_severity=None` |

B 类的判据在本轮 4 条上 100% 成立（§2.3），是最值得优先自动化的类别。

### 4.4 降级链路的可见性修复（优先级最高）

B 类 4 条暴露的问题**比 severity 口径本身更严重**：

`phases_verify.py:3214-3297` 的 `_apply_final_review_gate` 会把引擎原判 High/Critical 的 finding
压成 Info 并移入 `pending_review`。其 docstring（:3215-3216）自述目的是「保留 original_severity / type / evidence 可追溯」，
**但报告 summary 的严重度分布统计并不读 original_severity**，导致：

- `/struts2/action`（OGNL 服务端求值实锤，引擎判 Critical）在报告 severity 分布里算 Info；
- `/idor`（引擎判 High，AI 也判「真实漏洞」）算 Info；
- 报告 summary 的 critical/high 计数被系统性拉低。

该源码注释里已有同类事故记录（phases_verify.py:3242-3244）：

```
:3242      实测 http://127.0.0.1:8090/.env（status=200、evidence 明确、原判 Critical）
:3243      被压成 Info ⇒ 报告 summary 出 critical=0/high=0 ⇒ 整份报告严重度分布失真。
:3244      这也解释了历史读数"Crit+High 仅 1.6%"为何长期偏低（AI 常不可用）。
```

**⇒ 说明这个问题 2026-10-18 已被识别并部分修复（:3245-3263 区分了「AI 表态存疑」与「AI 缺席」），
但 B 类 4 条证明修复不完整：`/idor` 的 `ai_verdict` 明明是「真实漏洞（本地规则确认）」，仍被降级。**

**建议（设计层面）**：summary 的严重度分布改为双轨 ——
`severity_stats`（当前，供筛选）+ `original_severity_stats`（引擎原判，供能力评估）。
**不改 severity 本身**，只加一个并存的统计视图。

---

## §5 未覆盖与风险

### 5.1 未能核实的项（明确列出，不编）

1. **`/struts2/action` 的 Critical→Medium 第一次降级点**。
   报告 `original_severity=Medium` 而引擎产 Critical（framework_zero_day_engines.py:468），
   中间必有一步降级，但 src/ 下有多处 `vuln["severity"] = "Medium"`（如 phases_verify.py:1980/2461/2500、
   phases_executor.py:1890），**无法仅凭报告字段定位唯一路径，未核实**。
2. **`/dom-xss` 的 `severity_claimed` 值**。该 finding 在 pending_review 桶，keys 含
   `severity_claimed`，本轮未展开读取，**未核实**。
3. **`actuator/env` 是否应做内容分级**。未找到引擎对 actuator 端点做「是否含 secret」的
   内容判定代码，因此无法判定「本应升级而未升级」，只能判定「当前引擎只做可达性判定」。
4. **`react-16.4.0` / `underscore-1.13.0` / `vue-2.7.15` 三个 Low 评级是否满足各自 GT 的 min_severity**。
   这三个端点的 GT min_severity 本轮**未逐个提取核对**（§3.2 说「达标」是基于这 15 个端点
   在口径 2 下全部 PASS 的反推，非逐条核对）。
5. **口径 4 的 58/72 是实测值**，但其 PASS/FAIL/UNKNOWN 三分类中，
   UNKNOWN 的 6 个端点若后续补上 severity，数字会变（可能升也可能降）。
   **对外引用口径 4 时必须同时给出 UNKNOWN=6，不能只给 80.56%。**

### 5.2 本报告的适用边界

1. **单报告单点结论**。全部数字来自 **R28 一份报告**
   （`_runtime_cache/reports/report_http___127_0_0_1_8090_20261023_124026_8268989100.json`），
   靶场 `http://127.0.0.1:8090`，`scan_profile=standard`。
   **不可外推到其他靶场、其他档位、其他版本。**
2. **R28 的 AI 侧不可用**。多条 finding 的 `ai_verdict` 是
   「Bundle解析失败，采用规则结果」「LLM降级」，`_ai_degraded=True`。
   **AI 可用时降级行为可能不同，B 类条数可能变化。**
3. **探针脚本本身有缺陷**（§1.5），其输出不可直接引用。建议废弃
   `_runtime_cache/tmp/sev_gap_probe.py`，或按 §4.2 重写。
4. **GT 的 min_severity 本身未经评审**。本轮证明 5 条 A 类（GT 不合理）指向
   `scripts/local_lab.py` 的定级偏高，但**修订 GT 属独立变更，需单独评审，本报告不提出改法**。

### 5.3 优先级建议（按投入产出排序）

| 优先级 | 动作 | 理由 |
|---|---|---|
| **P0** | 所有对外材料的口径拆分（§4.1） | 零代码改动，直接止损「98.6% 单独外宣」的风险 |
| **P0** | summary 增加 `original_severity_stats` 双轨统计（§4.4） | 修 B 类根因，让严重度分布不再失真 |
| **P1** | `--strict-severity` 开关（§4.2） | 让 severity 判据进入回归，堵住「GT 写了但不查」 |
| **P1** | B 类归因自动化（§4.3） | 4 条已证明判据充分，可省掉每轮手工挖归因 |
| **P2** | GT 的 `min_severity` 评审（5 条 A 类） | 需产品/安全口径输入，非纯工程决策 |
| **P2** | C 类 2 条的定级策略评估（`/cmdi` `uid=0(root)` 未评 Critical） | 属评级策略问题，需定级规范输入 |

---

## §6 本轮改动清单

- **新建**：`docs/design/SEVERITY_RECONCILIATION_GAP.md`（本文件）
- **临时探针**（`_runtime_cache/tmp/`，运行时目录，可删）：
  `sev_detail_probe.py`、`sev_detail_probe2.py`、`nofind_probe.py`、`url_match_probe.py`、
  `match_type_probe.py`、`regression_reprobe.py`、`static_probe.py`、`full_recalc.py`、
  `vulns_only_recalc.py`、`import_dr.py`、`exact_recalc.py`、`two_takings.py`、
  `cmdi_detail.py`、`sev_anchor.py`、`sev_logic.py`、`dep_table.py`、`sev_sources.py`、
  `idor_anchor.py`、`idor_sev.py`、`idor_263.py`、`idor_report.py`、`downgrade.py`、
  `downgrade_ctx.py`、`below_evidence.py`、`final_anchors.py`、`a1.py`–`a9.py`、`fs2.py`、
  `real_impl.py`、`search_986.py`、`defn_probe.py`、`strict_calc.py`
- **未修改**：任何 `src/` `tests/` `scripts/` 文件；任何 `docs/design/` 已有文档
- **未执行**：扫描、触碰 8090、git commit

---

*报告完*