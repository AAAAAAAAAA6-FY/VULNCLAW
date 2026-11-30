# 防过拟合专项审计：vulnclaw 通用化能力与靶场耦合度体检

> 版本基准：vulnclaw v1.0.x（`src/vulnclaw`）｜生成日期：2026-10-22
> 源码锚点：`scripts/local_lab.py`（真值表）、`src/vulnclaw/ai/orchestration/phases/phases_taskgen.py`（端点→引擎派发）、`src/vulnclaw/modules/recon.py`（候选端点生成）、`src/vulnclaw/core/vulnspec/builtin.py`（漏洞规格 oracle）
> 审计范围：**只读**。本轮未修改任何 `src/`、`tests/` 文件，未运行扫描，未启停靶场，未提交 git。

---

## 0. 一句话结论

vulnclaw 的**检测能力本身是通用的**（全部判定走「端点 + 参数 + 引擎 + 证据」四元组），
但**端点发现层与真值靶场强耦合**：把 lab 专有常量全部剥离后，靶场改名/换端口场景下
**72 条真值端点中仍有 17 条结构性不可达**（Union-Generic 覆盖率 55/72 = 76.4%）。
耦合集中在 5 个文件、**79 处会改变判定的字面量**上，其中
`modules/recon.py`（46 处）与 `phases_taskgen.py`（19 处）占了 65 处。

---

## 1. 口径与真值表画像

### 1.1 真值表来源

`scripts/local_lab.py` 的 `EXPECTED_FINDINGS` 是唯一权威（审计脚本
`scripts/detect_regression.py:30-40` 与 `scripts/eval_prf.py:182-183` 都是
`import local_lab` 直接取同一份表）。

| 指标 | 值 | 采集方式 |
|---|---|---|
| `endpoints` 总数 | **72** | 正则解析 EXPECTED_FINDINGS 逐行取 |
| 其中 `tier="hard"` | **62** | 同上 |
| 其中 `tier="base"` | **10** | 同上 |
| `negatives`（误报陷阱） | **3** | `/safe`、`/safe-escaped?q=`、`/safe-param?id=1`（`local_lab.py:119-124`，键值对形式） |
| 校准路由 | `/__baseline__` | `local_lab.py:125` notes 明说「GET /__baseline__ 返回此 JSON」 |

> 解析坑（已在审计中修正）：正则抓到的路径**不含前导斜杠**（如 `xss?q=`），
> 匹配前必须自行补 `/`，否则匹配率会假性为 0。

### 1.2 严重度与检测家族分布

`min_severity` 分布：High **28** / Low **18** / Medium **15** / Critical **11**。

`expect` 家族分布（按首个 token 归并）：

| 家族 | 条数 | 家族 | 条数 |
|---|---|---|---|
| 依赖审计（dependency audit） | 20 | SQL 注入 | 3 |
| CVE（组件版本） | 19 | XSS | 3 |
| 组件暴露（component） | 19 | SSRF | 2 |
| 密钥/信息泄露 | 1 | 命令注入 | 2 |
| CORS | 1 | Struts2/OGNL、Shiro、rememberMe | 各 1 |

**结构性事实**：72 条里有 **20 条（28%）** 属于 SCA / 依赖清单形态
（19 条 `/static/*` 前缀 + `/.git/config`），
**44 条（61%）** 属于「组件版本 / 依赖审计 / 组件暴露」这类
**「只有拿到具体文件内容才能判」**的形态。
换句话说：**这个靶场主要在考「能不能找到并读到正确的文件」，不是在考「SQL 注入探针准不准」。**

---

## 2. 端点发现链的覆盖度（三层量化）

vulnclaw 把端点送到引擎面前有三条路，审计对每条路都做了量化。

### 2.1 路由层：`_NOPARAM_PATH_HINTS`（无参端点 → 引擎）

`src/vulnclaw/ai/orchestration/phases/phases_taskgen.py:217-247`，共 **25** 条正则。

- 对 72 条真值端点，命中 **31** 条，未命中 **41** 条。
- 未命中的 41 条 = 20 条 SCA/清单形态 + `/shiro/app`（其余 21 条靠 `_PARAM_PATH_ENGINE_HINTS`）。
- 命中里**只有 4 条是 lab 专有正则独占覆盖**：

| file:line | 正则 | 引擎/参数 | 独占覆盖的真值端点 |
|---|---|---|---|
| `phases_taskgen.py:219` | `r'/api/order'` | `business_logic` / `price` | `/api/order?price=100` |
| `phases_taskgen.py:220` | `r'/api/coupon'` | `business_logic` / `code` | `/api/coupon?code=SAVE10` |
| `phases_taskgen.py:221` | `r'/guestbook'` | `xss` / `msg` | `/guestbook?msg=hello` |
| `phases_taskgen.py:222` | `r'/notes'` | `sqli` / `note` | `/notes?note=1` |

- 另有 **5 条半通用**（既含 lab 形状又含通用语义词）：
`:224` `/xss-attr|/xss-filter|/dom-xss`、`:225` `/sqli-blind|/sqli-db2`、
`:226` `/cmdi-blind`、`:227` `/ssrf-blind`、`:228` `/deser-`。
- 其余 **22 条命中全部来自通用语义词**
（`/deser|/unserial`、`/sqli|/sql|/inject`、`/xss|csp|/reflect`、
`/secrets|/\.env`、`/ssrf|/fetch|/proxy|/callback`、`/cmdi|/exec|/shell|/ping|/rce|/cmd`、
`/ssti|/template|/render`、`/xxe|/xml|/parse`、`/lfi|/include|/path`、
`/upload|/file`、`/ldap`、`/struts`、`/redirect`、`/cors`、`/actuator`）。

> **结论 1**：路由层 25 条 hint 里只有 **4 条**是「只对 lab 有效」的，
> 且这 4 条覆盖的真值端点也只占 72 条中的 4 条（5.6%）。
> **路由层本身不是过拟合主因。**

### 2.2 参数层：`_PARAM_PATH_ENGINE_HINTS`（带参端点 → 引擎）

`phases_taskgen.py:152-171`，共 **15** 条。
**零 lab 专有字面量**（`/cors`、`/ldap`、`/struts` 等都是通用漏洞语义词）。
⇒ **参数层零过拟合。**

### 2.3 发现层：`wellknown_probe_candidates()`（候选端点生成）

`src/vulnclaw/modules/recon.py:284-304`，顺序即优先级：

    A 类 清单文件 (:298) → B 类 前端库 (:300) → C 类 隐藏页 (:302)
    最后 return out[:WELLKNOWN_PROBE_MAX_CANDIDATES]   # :304，上限 340

**实跑结果**（`python -P`，`sys.path.insert(0,'src')` 后直接调用该函数）：

| 指标 | 值 |
|---|---|
| 实际生成候选数 | **299**（未触 340 上限） |
| 覆盖真值端点 | **68 / 72** |
| 未覆盖的 4 条 | `/ssti?name=`、`/nosql?q=1`、`/ldap?user=admin`、`/actuator/env?q=`（C 类隐藏页表里没有这四个裸路径） |
| 关键端点在候选序中的排名 | `/notes` 第 **149**、`/cors` 第 **167**、`/struts2/action` 第 **168**、`/shiro/app` 第 **169** |

> **结论 2**：候选生成的**广度**够（68/72），但**关键端点排在 150+ 位**。
> 一旦预算从 340 往下收（`WELLKNOWN_PROBE_MAX_CANDIDATES`）或
> A/B 段候选变多，**先被丢的正是这批「隐藏页」**。这是顺序型脆弱，不是数量型脆弱。

---

## 3. 耦合点精确清单（AST 分类，CODE vs DOCSTRING）

方法：用 `ast` 解析全部 `.py`，把「docstring 节点」与「真实代码字面量」分开统计，
再用 50 个 lab 专有 token 做匹配（lab 隐藏页 21 条路径、9 个 lab 专有 manifest basename、
19 条 `/static/` 真值文件名、`/guestbook`、`/api/order`、`/api/coupon`、`/notes`、
`/dom-xss`、`/xss-attr`、`/xss-filter`、`/sqli-blind`、`/sqli-db2`、`/cmdi-blind`、
`/ssrf-blind`、`/deser-*`、`/struts2/action`、`/shiro/app`、`/secrets.js`、
`/gradle.lockfile`、`/package-lock.json`、`evil-test-123456`、`local_lab`、
`EXPECTED_FINDINGS`、`__baseline__` 等）。

| 范围 | 命中文件 | CODE（会改变判定） | DOCSTRING（仅说明） |
|---|---|---|---|
| `src/vulnclaw`（307 个 py） | 10 | **88** | 9 |
| `tests/`（358 个 py） | 37 | **291** | 26 |

### 3.1 `src/` CODE 88 处逐文件分布

| 文件 | 数量 | 性质 |
|---|---|---|
| `modules/recon.py` | **46** | 候选生成：manifest basename 9 + `/static/` 版本化真值文件名 19 + 隐藏页表首 21 条 lab 路径 |
| `ai/orchestration/phases/phases_taskgen.py` | **19** | hint 正则 8 + manifest basename 副本 10 + `secrets.js` 白名单 1 |
| `core/vulnspec/builtin.py` | **10** | 7 条 spec 的 flow/logic/oob **oracle 端点锚点** |
| `engines/dependency_manifest_engine.py` | 3 | `package-lock.json` / `gradle.lockfile` / `deps.json`（**生态通用文件名**） |
| `engines/input_content_engines.py` | 3 | 敏感路径表 `/package-lock.json`、`/gradle.lockfile`、`/secrets.js` |
| `config/settings.py` | 2 | `package-lock.json`（**生态通用词条**） |
| `core/vulnspec/runner.py` | 2 | `"<dom-xss>"` 探针标记串（**探针自标记**） |
| `code/dependency_scanner.py` | 1 | `package-lock.json`（**生态通用词条**） |
| `core/utils.py` | 1 | `__baseline__`（校准路由剔除） |
| `engines/input_header_engines.py` | 1 | `https://evil-test-123456.com`（CORS 攻击者 Origin 首项） |

**判定**：真正「只对 lab 有效且会改变判定」的 =
`recon.py` 46 + `phases_taskgen.py` 19 + `builtin.py` 10 + `input_content_engines.py` 3 + `utils.py` 1 = **79 处，集中在 5 个文件**。
其余（`package-lock.json` / `gradle.lockfile` / `deps.json` 是真实生态文件名；
`<dom-xss>` 是探针自标记；`evil-test-123456.com` 是通用 CORS 测试域）
**不构成过拟合**。

### 3.2 逐行清单（CODE 级，会改变判定的 79 处）

**`modules/recon.py`（46 处）**
- `:95-99` manifest basename 9 个 lab 专有：`spring-pom.xml`、`requirements-extra.txt`、
  `deps.json`、`deps-npm-extra.json`、`requirements-more.txt`、`fastjson-pom.xml`、
  `package-lock.json`、`jackson-pom.xml`、`struts-pom.xml`
- `:133-151` `/static/` 版本化真值文件名 19 条（`jquery-1.7.1.js` … `knockout-3.4.0.js`）
- `:160-164` `WELLKNOWN_HIDDEN_PAGE_PATHS` 表首 21 条 lab 真值路径，
  且 `:164` 行尾注释 `# 2026-10-21：GT 端点（R17 漏报）` —— **过拟合的时间戳证据**

**`phases_taskgen.py`（19 处）**
- `:55` `_STATIC_JS_ALLOWLIST = frozenset({"secrets.js", "secrets.min.js", "config.js"})`
- `:80-83` manifest basename 副本 10 个
- `:219-228` hint 正则 8 条（4 条 lab 专有 + 4 条半通用）

**`core/vulnspec/builtin.py`（10 处）**
- `:605` `"/guestbook"` + `:606` `"/guestbook/list"`（stored_xss flow oracle）
- `:622` `"/notes"` + `:623` `"/notes/search"`（second_order_sqli flow oracle）
- `:706` `"maven:log4j-core(gradle.lockfile)"`（版本特征串）
- `:746` `"/dom-xss"`（dom_xss oracle）
- `:762` `"/api/order"`（biz_negative_amount logic.path）
- `:781` `"/api/coupon"`（biz_coupon_reuse logic.path）
- `:801` `"/ssrf-blind"`（blind_ssrf oob）
- `:813` `"/cmdi-blind"`（cmd_blind oob）

**`engines/input_content_engines.py`（3 处）**：`:837` `/package-lock.json`、`:838` `/gradle.lockfile`、`:839` `/secrets.js`

**`core/utils.py`（1 处）**：`:4681` `_CALIBRATION_ENDPOINT_SEGMENTS = frozenset({"__baseline__"})`
（`:4676-4680` 注释说明：校准路由被爬虫收进池 ⇒ lfi/deser/ssrf 三条 High 假阳性，故统一剔除）

### 3.3 与耦合相关但**不是**字面量的三处结构性耦合

1. **`phases_taskgen.py:1265-1293` `_stateful_spec_paths()` + `:1296+` `_prepend_stateful_spec_urls()`**
   —— 把上面 7 条 spec 的 oracle 端点**置顶**到 `eps` 最前，再按 `eps[:budget]` 截断
   （budget = `settings.vulnspec_max_endpoints or 10`）。
   ⇒ **spec 锚点端点不进前 10 就整轮零探测**。这是「用 oracle 换召回」的显式设计，
   同时也是最硬的一处靶场耦合。
2. **`core/http_client.py:113-123` `url_in_scope` 回环豁免**
   —— `:113-119` 注释自述：72 条真值端点中 69 个探测失败会使 Recall 变成假指标；
   `:120-121` 明说私网段 10/172.16/192.168 **不豁免**。
   ⇒ 这是**对本地靶场链路的必要豁免**，不是判定逻辑污染，但会让「本机跑分」的指标偏高。
3. **`core/scan_profiles.py:287` fast 档 description 含 `xxe/ldap/cors/组件CVE/依赖清单/业务逻辑`**
   —— 只是文案，但 fast 档引擎集 = `PRIORITY_P0 + FAST_COVERAGE_ENGINES`，**文案描述的是该档真实引擎集**。

---

## 4. 改名实验：把 lab 专有常量全剥离后还剩多少

**实验方法**（只读模拟，不改代码）：
1. 从 `recon.py` 的三张常量表里剥离全部 lab 专有条目
   （`DEPENDENCY_MANIFEST_BASENAMES` 9 个、`WELLKNOWN_STATIC_LIB_EXTRA` 中 lab 真值形态 19 个、
   `WELLKNOWN_HIDDEN_PAGE_PATHS` 表首 21 条）；
2. 重新走 `wellknown_probe_candidates()` 的 A→B→C 顺序 + 340 截断；
3. 并入「首页链接 + 通用 hint」作为通用可达集合。

| 场景 | 候选数 | 覆盖真值端点 | 说明 |
|---|---|---|---|
| 当前代码（保留 lab 常量） | 299 | **68 / 72** | 漏 `/ssti`、`/nosql`、`/ldap`、`/actuator/env` |
| 剥离全部 lab 专有常量 | **258** | **34 / 72** | 纯派生（清单 11 + 库 116 + 通用隐藏页 129） |
| 改名实验 Union（剥离后 ∪ 首页链接 ∪ 通用 hint） | — | **55 / 72** | 首页 13 条 + 通用 hint 27 条补回 21 条 |

**改名/换端口后仍结构性不可达的 17 条**：

    /api/coupon   /api/order   /guestbook   /notes   /idor
    /deps.json    /deps-npm-extra.json   /package-lock.json
    /requirements-extra.txt   /requirements-more.txt
    /spring-pom.xml   /fastjson-pom.xml   /jackson-pom.xml
    /static/angular-1.7.9.min.js   /static/chart-2.9.3.min.js
    /static/knockout-3.4.0.js      /static/pdf-2.16.105.min.js

分类：
- **业务语义型 5 条**（`/api/coupon`、`/api/order`、`/guestbook`、`/notes`、`/idor`）——
  依赖 lab 专有 hint 正则 + 隐藏页表首 + 通用 hint 无对应词。真实靶场里这些路径本来就要靠爬虫/字典命中，
  **这是真·通用性缺口，不是靶场特例**。
- **清单文件名型 8 条**（`deps.json`、`deps-npm-extra.json`、`package-lock.json`、
  `requirements-extra.txt`、`requirements-more.txt`、`spring-pom.xml`、`fastjson-pom.xml`、
  `jackson-pom.xml`）—— 命名带 lab 口味（`*-extra`、`*-more`、`<组件>-pom.xml`）。
  真实世界里 `package-lock.json`/`requirements.txt` 会被通用 basename 表命中，
  但这些**变体命名**不会被。
- **前端库文件名型 4 条**（`angular-1.7.9.min.js`、`chart-2.9.3.min.js`、
  `knockout-3.4.0.js`、`pdf-2.16.105.min.js`）——
  slug 化不匹配（`pdf.js`→`pdf-js`、`chart.js`→`chart-js`）+
  `knockout` 在 42 个 component label 内但版本表无版本号。

> **结论 3（核心）**：**改名实验下 76.4%（55/72）是通用可达上限**，
> 丢掉的 17 条里有 5 条（业务语义型）是任何靶场都会遇到的真实缺口，
> 12 条是「lab 命名口味」导致的假性缺口。
> 换句话说：**通用化缺口的真实规模是 5 条，不是 17 条**；
> 其余 12 条应该通过「更通用的命名推导」而不是「加常量」来补。

---

## 5. 测试层的耦合（固化回路风险）

`tests/` 命中 lab 专有字面量 **CODE 291 处 / 37 个文件**。Top：

| 文件 | 数量 | 固化内容 |
|---|---|---|
| `tests/test_wellknown_path_probe.py` | 48 | 直接断言 lab 隐藏页/库文件名的探测结果 |
| `tests/test_stored_track_regression.py` | 34 | `/guestbook` 存储型链路 |
| `tests/test_noparam_dispatch.py` | 28 | hint 派发到 lab 专有正则 |
| `tests/test_crawled_item_absolutize.py` | 19 | 15 个 lab 路径的 URL 绝对化 |
| `tests/test_js_endpoint_consumption.py` | 19 | JS 端点消费 |
| `tests/test_taskgen_manifest_mapping.py` | 14 | manifest → 引擎映射 |
| `tests/test_baseline_comparison.py` | 13 | 写死 `http://127.0.0.1:8090/x?q=vulnclawAA` |
| `tests/test_finding_type_alignment.py` | 13 | finding type 字符串对齐 |
| `tests/test_info_leak_self_path.py` | 13 | 自身路径泄露 |
| `tests/test_eval_prf.py` | 12 | 对账脚本口径 |
| `tests/test_dependency_manifest_endpoints.py` | 10 | 清单端点 |
| `tests/test_cors_engine_budget.py` | 8 | 本轮 CORS 预算修复的回归 |
| `tests/test_single_side_idor.py` | 8 | IDOR 单边用例 |

**风险**：这些测试把 lab 形状**固化成了回归基线**。若为了「通用化」删掉 lab 常量，
会有大批测试变红 ⇒ 团队会倾向于「把常量加回去」而不是「把测试改成参数化」。
**这是过拟合最强的固化机制，比 src 里的字面量更值得处理。**

---

## 6. 建议（按性价比排序，均为后续任务，不在本轮实施）

| 优先级 | 动作 | 落点 | 预期收益 |
|---|---|---|---|
| P0 | 把 `recon.py:95-99`、`:133-151`、`:160-164` 的 lab 专有条目**移到独立 data 文件**（如 `data/lab_endpoints.json`），并让核心逻辑**只读通用规则 + 可选覆盖文件** | `modules/recon.py` + 新增 data | 常量可见性可控；改名实验变成「关掉覆盖文件」即可复现 |
| P0 | 把 37 个含 lab 字面量的测试改成**参数化 fixture**（真值表驱动的表驱动测试） | `tests/` | 解除回归固化，去掉「改回常量」的回拉力 |
| P1 | 修 slug 化不匹配：`pdf.js→pdf-js`、`chart.js→chart-js` 导致 `/static/pdf-*.min.js` 覆盖不到 | `recon.py:239-247` `_lib_slug()` | 直接补回改名实验里 4 条里的 2 条 |
| P1 | 业务语义型 5 条（`/api/order` 类）改由**内容/行为发现**（表单 POST、二阶跳转、参数命名）而非路径词命中 | `phases_taskgen.py:219-222` | 补上唯一一类「任何靶场都有」的缺口 |
| P2 | `WELLKNOWN_PROBE_MAX_CANDIDATES` 的**顺序公平性**：当前 C 类隐藏页整体排在 150+ 位，预算一收先丢 | `recon.py:284-304` | 抗预算收缩 |
| P2 | `builtin.py` 7 条 oracle 锚点改为「**先按 spec 类型找候选，再回填 oracle**」的两段式 | `core/vulnspec/builtin.py` + `phases_taskgen.py:1265+` | 去掉「oracle 端点置顶」这一最硬耦合 |
| P3 | `url_in_scope` 回环豁免在**报告里显式标注**（本次指标含靶场豁免增益） | `core/http_client.py:113-123` | 指标诚实 |

---

## 7. 审计方法与可复现命令

所有数字均为**实跑采集**，非目测。核心命令（全部只读）：

    # 1) 真值表规模与分布
    #    逐行解析 scripts/local_lab.py 的 EXPECTED_FINDINGS，
    #    正则抓到的路径需自行补前导 '/'

    # 2) recon 候选生成实跑
    python -P -c "import sys,json; sys.path.insert(0,'src'); \
      from vulnclaw.modules.recon import wellknown_probe_candidates as f; \
      json.dump(f(), open('_runtime_cache/tmp/cand.json','w'))"

    # 3) AST 精确分类 CODE vs DOCSTRING
    #    ast.parse -> 收集 Module/FunctionDef/AsyncFunctionDef/ClassDef 的首个 Expr Constant 作为 docstring 节点
    #    其余 ast.Constant(str) 命中 lab 专有 token 集合者计为 CODE

    # 4) 改名实验：剥离 lab 专有常量后重跑 2)，并入首页链接 + 通用 hint

**工具坑（供后续复现者参考）**
- bash 里跑 python 必须 `python -P`，且先 `sys.path.insert(0,'src')`，
  否则 `_runtime_cache/tmp/_queue.py` 会遮挡 stdlib 导致 `UnicodeEncodeError: gbk`。
- python 向 stdout 打印中文在 GBK 控制台会抛 `UnicodeEncodeError` → 落盘后 `cat` 或 `encode('ascii','replace')`。
- `ops_grep` 不带 `path` 参数搜全 `src/` 会 120s 超时，需指定 `path` 或分批。

---

## 8. 本轮未覆盖 / 存疑

1. **未做运行时验证**：改名实验是**静态模拟**（剥离常量后重跑候选生成函数），
   未真实改端口/改路径跑一次全量扫描，因此「17 条不可达」是**发现层**结论，
   不含引擎层/验证层可能的二次发现。
2. **未审计引擎内部判定逻辑**（除 `builtin.py` oracle 锚点外）——
   本轮结论是「端点发现层耦合」，对「引擎判定是否通用」未做逐引擎核查。
3. **DOCSTRING 9 处**（`orchestrator.py:68`、`phases_taskgen.py:436`、
   `business_ir/features.py:244`、`dependency_manifest_engine.py:8`、
   `logic_leak_engines_2.py:482`、`state_chain.py:223`、`stored_tracker.py:364`、
   `cve_ingest.py:7`、`scan_runner.py:1213`）里含大量「靶场实测」复盘叙述，
   本轮按「不影响判定」归为 DOCSTRING，但它们对**后续工程师的心智模型**有影响，
   长期仍应清理或迁到独立复盘文档。
4. **`tests/` 291 处**只做了计数与 Top 列表，没有逐文件判定「哪几处是必须改的断言、
   哪几处只是常量声明」；P0 建议里的「参数化」工作量因此**未估时**。
5. 本轮**未运行任何 pytest**：审计为纯只读，不涉及代码改动；
   仓库当前工作树含多队友并行修改，全量 pytest 的基线失败项与本审计无关。

---

## 附：一句话版本

> vulnclaw 的引擎是通用的，**发现层是半通用的**：
> 改掉靶场名字还能拿到 55/72；
> 差的 17 条里只有 5 条（业务语义型）是真缺口，
> 其余 12 条是 lab 命名口味造成的假缺口；
> 而把 lab 形状真正固化下来的不是 src 里的常量，
> 而是 **37 个测试文件里的 291 处断言**。

---

## 9. 双模型交叉评审与回应

> 评审于 2026-10-24 执行，双模型交叉：gpt-6-astra（65.9s，1872 字符）与 claude-opus-5-5（91.4s，1972 字符）。
> 评审原文落 `_runtime_cache/tmp/gen_review_gpt-6-astra.md`、`_runtime_cache/tmp/gen_review_claude-opus-5-5.md`（带 `gen_` 前缀，与他人产物隔离），提示文件 `_runtime_cache/tmp/gen_review_prompt.md`。
> **两个模型在互不知情的情况下独立命中了同一个算术矛盾（§3 的 46 / 79 / 82）和同一个方法论要害（「12 条假性缺口」的划分不成立）**，且 A 节给出一致判定：三条主结论**全部为「部分成立」**。本节逐条裁决。
> 本节为**追加章节**，上文 0–8 节与附表一字未改；所有更正以本节记录为准，不在上文就地改写（保留审计原貌可追溯）。

### 9.0 两模型对本文三条结论的判定

| 本文结论 | gpt-6-astra 判定 | claude-opus-5-5 判定 | 处置 |
|---|---|---|---|
| 结论 1（路由层 25 条 hint 只有 4 条 lab 专有，故路由层不是过拟合主因，§2.1） | **部分成立**。31/72 只说明静态命中，「不是主因」缺比较实验；须分别移除通用 / 半通用 / 专用规则做**消融**才谈得上因果排序 | **部分成立**。方向对，但 5 条「半通用」（`/sqli-blind` / `/cmdi-blind` / `/ssrf-blind` / `/deser-`）**本身就是 lab 命名口味**，应并入 lab-flavored；若并入，「22 条来自通用词」会缩水。31/72 仅 43%，是相对结论 | **采纳（主）**。结论 1 降级为「**相对结论，且未经消融验证**」：口径改为「25 条中 4 条纯 lab 专有 + 5 条 lab-flavored = **9 条（36%）依赖 lab 形状**」；不再称「路由层不是主因」，改为「路由层不是唯一耦合来源，其贡献未经验证」。5 条半通用按 opus 意见从「半通用」改判为「lab-flavored」 |
| 结论 2（src/ 88 处 CODE，其中 79 处会改变判定、集中 5 文件，§3） | **部分成立**。79 与 82 冲突；且「token 命中」≠「实际改变判定」，需调用可达性 / 启用条件证明 | **部分成立，有算术瑕疵**。recon 子项 9+19+21=**49**≠46，故 lab-only 应为 49+19+10+3+1=**82** 而非 79；「9 处不构成过拟合」对 `package-lock.json` / `gradle.lockfile` 成立，但 `<dom-xss>`、`evil-test-123456.com` 的判定标准未给出 | **采纳，且本文自述确有硬伤**（见 9.1 第 1 条）。§3.1 的 `recon.py 46` 与 `79 处` 两个数**本轮废止**，以 9.1 复算值为准；「会改变判定」改称「**会改变候选集**」（仅指 `wellknown_probe_candidates` 输出），判定层影响标记为未证 |
| 结论 3（改名实验 55/72=76.4% 为通用可达上限；17 条 = 5 条真缺口 + 12 条假性缺口，§4） | **部分成立；「真实缺口只有 5 条」不成立**。17 条只能称为「该静态模型未覆盖」，不能称全系统「结构性不可达」；文件名型 / 业务语义型是**机制分类**，不能当作真假分类 | **部分成立，「真假缺口」划分最可疑**。12 条要靠的命名推导规则若源自同一靶场，则「假性缺口」只是过拟合的抽象化包装；5 条业务语义型判为真缺口较站得住 | **采纳（核心修正）**。「**假性缺口**」这一称谓**废止**：12 条改称「**命名型缺口（机制：命名推导未覆盖）**」，与 5 条「**语义型缺口（机制：路径词命中不了）**」并列，**两者都是真实漏检，只是成因不同，不再分真假**。§4 结论 3 的「真实规模是 5 条」改判为「**语义型 5 条 + 命名型 12 条 = 17 条候选集缺口，全部计入**」 |

### 9.1 本次评审发现的本文硬伤（含本轮复算证据）

复算脚本 `_runtime_cache/tmp/gen_recheck.py`（只读，不改不动 src/），输出 `_runtime_cache/tmp/gen_recheck.out.txt`。

**1. 算术不自洽（两模型独立命中，本轮已证实）**

`src/vulnclaw/modules/recon.py` 三段区间内字面量实测：`:95-99` 共 **16** 条（其中被本文标为 lab 专有的 9 条）、`:133-151` 共 **19** 条、`:160-164` 共 **21** 条；三段**两两交集为空**（无跨段重复，不可抵扣）。

    文档自述 9 + 19 + 21 = 49，而 §3.1 表写 recon.py = 46        ← 差 3
    则 5 文件 lab-only 合计应为 49 + 19 + 10 + 3 + 1 = 82        ← §3.1 写 79

⇒ **§3.1 的 `recon.py 46` 与 `79 处` 两个数不能成立**。本轮采信 **49 / 82**（含 `package-lock.json` 的口径）。
另附一处自我矛盾：`package-lock.json` 在 §3.2 被算进 `recon.py:95-99` 的 9 条 lab 专有，**同时**在 §3.1 被列为「生态通用文件名、不构成过拟合」，同一 token 两种归类。若按后一口径剔除，recon 为 **48**、合计为 **81**——§3.1 的 46 / 79 在两种口径下都取不到。
**本轮未就地改上文**（保留审计原貌），以本节为准；后续若重写 §3，须先解决 `package-lock.json` 的归类。

**2. 单位混用（astra 命中，本文成立）**

§2.1「其余 **22** 条命中全部来自通用语义词」——25 条减 4 条专用减 5 条半通用，只剩 **16 条规则**。「22」是端点数不是规则数；且与 §3.2 的「hint 正则 8 处」（4 专用 + 4 半通用，与 §2.1 的 4+5 也对不上）口径不同。⇒ §2.1 的 22 须标注单位，§3.2 的 8 与 §2.1 的 4+5 须二选一。

**3. 76.4% 被当成通用上限（两模型独立命中）**

72 条中 20 条 SCA / 清单型、44 条（61%）是「要拿到文件内容才能判」的形态 ⇒ 55/72 是**在这个靶场构成下**的可达率。换一个以 API / 业务流为主的目标，分母构成不同 ⇒ 76.4% **不可外推为工具通用天花板**。

**4.「引擎是通用的」越界（opus 命中，与本文 §8 自述直接冲突）**

§0 与附的一句话版本断言「**检测能力本身是通用的**」，但 §8 第 2 条自承「**未审计引擎内部判定逻辑**」。§3 只数了 `input_content_engines.py` 的 3 处字面量，**字面量少推不出判定逻辑通用**。⇒ 该断言降级为「**引擎层字面量耦合已查且很少；引擎判定逻辑通用性未审计（§8 第 2 条）**」。

**5.「17 条结构性不可达」应限定到发现层（两模型独立命中）**

改名实验是**静态模拟**（只重跑候选生成函数），未真实改端口 / 改路径跑全量扫描。动态发现（首页爬取、表单 POST、二阶跳转、脚本解析）可能补回部分 ⇒ 17 条应称「**候选生成层不可达**」，不是端到端不可达。

**6.「测试层 291 处是最强固化机制」无排序证据（两模型独立命中）**

291 是字面量出现次数，不等于「删常量后会变红的断言数」；§8 第 4 条自承 tests/ 只计数、未逐文件判定。固化强度（团队会不会为了过测而把常量加回去）是**流程问题**，与「工具是否通用」这个**产品问题**不同轴，不可排序。⇒ 该排序改称本文的**一项待验证假设**，不作结论。

**7. 候选排名与「顺序型脆弱」证据不足（两模型独立命中）**

299 条未触 340 上限 ⇒ 候选生成阶段**当前没有发生截断**。`/notes` 第 149 位的脆弱只在 §3.3(1) 的 `vulnspec_max_endpoints` 默认 **10** 那条截断上成立；§2.3 把两套 budget（340 与 10）混用。⇒ §2.3 结论 2 改称「**在 spec 置顶 + budget=10 的截断下存在顺序脆弱；在 340 上限下当前未截断**」。

**8. 建议优先级与风险不对应（astra 命中）**

§6 的 P0「把 lab 条目移到独立 data 文件」**只改变存放位置**，默认继续加载则耦合原样保留，收益是「可见性」不是「解耦」；而被 §3.3 称为「**最硬的一处靶场耦合**」的 spec 锚点置顶只列 **P2**——自相矛盾。⇒ 本节把 P0 的预期收益改写为「**可关断**（评测时关掉覆盖文件即复现改名实验）」，并把该矛盾记录在案（待下轮重排，不就地改 §6）。

### 9.2 逐条裁决表

判定列：采纳 = 接受并改口径；部分采纳 = 接受所指缺陷但不接受全部推论；不采纳 = 认为该条不成立并给出反证。

| # | 来源 | 评审意见要点 | 判定 | 落点（本文小节 / 源码 file:line） |
|---|---|---|---|---|
| 1 | 两模型 | §3 的 46 / 79 与 9+19+21=49、82 冲突 | **采纳** | §3.1 表 `recon.py 46`、§3.1 判定行 `79 处`；源码 `modules/recon.py:95-99` / `:133-151` / `:160-164` |
| 2 | 两模型 | 76.4% 不是通用可达上限，受靶场样本构成（61% 文件读取类）限制 | **采纳** | §4 结论 3、附一句话版本；§1.2 结构性事实 |
| 3 | astra | 「假性缺口」标准不成立：命名不常见只能降低代表性权重，不能消除漏检事实 | **采纳** | §4 结论 3 的 12 条分类、附一句话版本「假缺口」措辞 |
| 4 | opus | 12 条要靠的命名推导规则若源自同一靶场，则只是把**常量过拟合换成规则过拟合** | **采纳** | §4 结论 3、§6 P1（slug 化 / 命名推导建议） |
| 5 | opus | 5 条「半通用」（`/sqli-blind` 等）本身是 lab 命名口味，应并入 lab-flavored | **采纳** | §2.1 半通用清单 `phases_taskgen.py:224-228` |
| 6 | 两模型 | 「引擎通用」与 §8「未审计引擎内部判定逻辑」冲突 | **采纳** | §0 一句话结论、附一句话版本；§8 第 2 条 |
| 7 | 两模型 | 「17 条结构性不可达」应限定为「候选生成层不可达」 | **采纳** | §4 标题段、§4 结论 3；§8 第 1 条 |
| 8 | 两模型 | 「测试层 291 处是最强固化」缺排序证据，291 是出现次数不是断言数 | **采纳（降级为假设）** | §5 风险段、附一句话版本末句；§8 第 4 条 |
| 9 | 两模型 | 排名 149 与「顺序脆弱」缺有效预算证据，340 与 10 两套 budget 混用 | **采纳** | §2.3 结论 2、§3.3(1) `phases_taskgen.py:1265-1293` |
| 10 | astra | 结论 1 缺消融实验，「贡献小」推不出「不是主因」 | **采纳** | §2.1 结论 1 |
| 11 | astra | §2.1「22 条命中」单位混用，且与 §3.2「hint 正则 8 处」口径不一 | **采纳** | §2.1、§3.2 `phases_taskgen.py:219-228` |
| 12 | astra | P0「移到 data 文件」只是换位置；「最硬耦合」却只列 P2 | **采纳（记录）** | §6 P0 第 1 行、§6 P2 第 2 行、§3.3(1) |
| 13 | astra | 55/72 是该静态模型的覆盖结果，不等于系统能力 | **采纳** | §4 结论 3 |
| 14 | astra | 「79 处会改变判定」需调用可达性证明，token 命中 ≠ 改变判定 | **采纳（限缩口径）** | §3.1 判定行、§3.2 标题「会改变判定」 |
| 15 | opus | `<dom-xss>`、`evil-test-123456.com` 判为「不构成过拟合」的标准未给出 | **采纳** | §3.1 表末 `core/vulnspec/runner.py`、`engines/input_header_engines.py` 两行 + 判定段 |
| 16 | opus | 31/72 仅 43% 命中率，「不是主因」须注明是相对结论 | **部分采纳** | §2.1 结论 1（改为「未经消融的相对结论」，保留原文数字不动） |
| 17 | opus | 「通用化缺口真实规模是 5 条」应改为「语义型 5 + 命名型 12 = 17，成因不同」 | **采纳** | §4 结论 3 末段、附一句话版本 |
| 18 | 两模型 | 反问：12 条命名推导规则是否在**独立外部应用**上验证过有效 | **采纳（记为未答）** | 本文**无法回答**：`<组件>-pom.xml`、`deps.json`、`requirements-extra.txt`、slug 化均从本靶场归纳，无独立验证。列为 §6 P1 的**前置验收项** |
| 19 | astra | 反问：冻结全部真值启发常量后，在**未见过的独立应用**与**等价随机改名靶场**上端到端召回各是多少 | **采纳（记为未答）** | 本文**无此数据**：§8 第 1 条已承认未做运行时验证。列为 §6 P1 的**前置验收项** |
| 20 | astra | D 反驳「成立部分」：自有靶场回归允许固定路径 / 真值，本身不是缺陷 | **采纳** | §5（tests/ 常量作为评测装置的正当性） |
| 21 | astra | D 反驳「不成立部分」：评测装置含答案 ≠ 授权扫描器使用答案；须分报「回归成绩」与「独立泛化成绩」 | **采纳（新增口径）** | §6 表外：所有源自靶场的数字须标注 `[靶场回归]` 或 `[独立泛化]`，后者当前为空 |
| 22 | opus | D 反驳「不成立部分」：tests/ 的正当性不能偷换到 src/；src/ 常量进生产二进制，是产品问题 | **采纳** | §5 与 §0 的类别混淆；§6 优先级据此重排（src 的 82 处优先于 tests 的 291 处） |
| 23 | opus | 「12 条要靠命名推导补」⇒ 推导规则本身需独立验证 | **与 #4 / #18 合并采纳** | §6 P1 第 1 行（slug 化建议） |
| 24 | astra | 「59 处 → 5 条」桥梁缺失，59 未定义 | **不采纳（举证不足）** | 本文**未使用「59」这一中间量**：§0 出现的是 46+19=**65** 处，§3 只出现 79 / 82 与 46 / 49，§4 只出现 17 / 5 / 12。该数字疑由评审方转写引入，不予采纳 |

> **裁决统计**：**采纳 21 条**（含 1 条部分采纳、2 条「记为未答」的前置验收项）、**不采纳 1 条**、合并重复 2 条（#23 并入 #4 / #18）。

### 9.3 两模型最关键的一个反问（并列）

- **gpt-6-astra**：把所有由这 72 条真值启发的常量和推导规则冻结后，在作者未见过的独立应用、以及保持功能等价的随机改名靶场上，**端到端召回率分别是多少**？
- **claude-opus-5-5**：那 12 条要靠的命名推导规则（`deps.json`、`<组件>-pom.xml`、`requirements-extra.txt` 等），**是从这个靶场归纳出来的，还是在至少一个独立的外部应用上验证过有效**？

**我的回应**：这两问指向**同一个未答项**——本文所有「通用性」结论都**只在同一个靶场上取过样**，连用来补救的推导规则也不例外。因此把这两问**升格为 §6 P1 建议的硬前置验收项**；在此之前，P1 的「命名推导补 12 条」**不得计入任何通用化收益**：

1. **独立泛化集**：至少一个非本靶场目标（技术栈 / 语言 / 业务域均不同），判据定稿后才构造，只跑一次；产出「独立泛化成绩」。
2. **等价改名集**：保持功能等价、仅随机化路径与文件名（含 `<组件>-pom.xml` / `requirements-extra.txt` / `static/<lib>-<ver>.js` 三类命名），产出「改名成绩」。
3. **规则来源标注**：任何新增命名推导规则（含 `_lib_slug()` 的 slug 化）必须写明从哪个样本归纳；源自本靶场者，在独立泛化集验证前一律按**未验证**对待。

### 9.4 由评审产生的口径修订汇总（不在上文就地改写，以本节为准）

1. **计数**：§3.1 的 `recon.py 46` → **49**；`79 处` → **82**（按剔除 `package-lock.json` 的口径则为 48 / 81）。§3.1 的 46 / 79 **废止**。
2. **称谓**：「真缺口 5 / 假性缺口 12」→「**语义型缺口 5 + 命名型缺口 12 = 17，全部计入**」。§4「真实规模是 5 条」**废止**。
3. **范围**：「17 条结构性不可达」→「**候选生成层**不可达 17 条」（端到端可达数未知，可能更高）。
4. **能力断言**：「检测能力本身是通用的」→「**引擎字面量耦合已查且很少；引擎判定逻辑通用性未审计**」。
5. **上限**：55/72 = 76.4% 标注为「**当前靶场构成下的候选集可达率**」，**不是工具通用上限**。
6. **排序**：「测试层 291 处是最强固化机制」→「**待验证假设**」；src 的 82 处（产品问题）与 tests 的 291 处（流程问题）分列，**不排序**。
7. **结论 1**：25 条 hint 中 **9 条**（4 纯 lab + 5 lab-flavored）依赖 lab 形状；「路由层不是主因」→「**贡献未经消融验证**」。
8. **脆弱性**：§2.3 的顺序脆弱限定在 `vulnspec_max_endpoints` 默认 10 的截断上；340 上限下当前未截断。
9. **收益口径**：P0「移到 data 文件」的收益是「**可关断**」（关掉覆盖文件即复现改名实验），不是解耦。
10. **数字标注**：全文源自靶场的数字须带 `[靶场回归]`；`[独立泛化]` 一栏当前**为空**（对应 9.3 的前置验收项）。

### 9.5 本文仍未回答的三件事（评审后新开项，不在本轮解决）

1. **独立泛化集 / 等价改名集的实测数字**（9.3 两项）—— 本轮未构造、未运行。
2. **引擎判定逻辑的逐引擎通用性审计**（§8 第 2 条）—— 经本次评审从「未做」升格为「与 §0 主结论直接冲突，须优先补」。
3. **§6 优先级重排**——评审指出「最硬耦合（spec 锚点置顶）列 P2、只换位置的 P0 列最前」自相矛盾；本轮只记录矛盾，**留给下轮连同 9.3 的验收结果一起重排**，不在本节擅自改 §6。
