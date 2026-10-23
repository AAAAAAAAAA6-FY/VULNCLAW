# 2026-10-21 存储型 XSS / 二次注入引擎侧可检出化修复

范围：仅引擎侧两文件 `src/vulnclaw/engines/state_chain.py`、`src/vulnclaw/engines/stored_tracker.py`。
任务派发侧（`ai/v100/phases/phases_taskgen.py` 的无参端点分支）不在本记录范围。

## 1. 背景与靶场语义

靶场 `scripts/local_lab.py`（监听 `http://127.0.0.1:8090`）的两条 GT 端点：

- `EXPECTED_FINDINGS`（`scripts/local_lab.py:51-52`）：
  - `/guestbook?msg=hello` → expect `存储XSS`，`min_severity=High`，`tier=hard`
  - `/notes?note=1` → expect `二次注入`，`min_severity=High`，`tier=hard`
- `/guestbook` 写入面（`:622-628`）：`val = q.get('msg',[''])[0]`，入库，响应不回显、不转义；
- `/guestbook/list` 消费面（`:629-633`）：`body = ''.join(_STORE['guestbook'])` 后**裸拼接**进 `<div id="gbook">` —— 零转义，存储型 XSS sink；
- `/notes` 写入面（`:634-639`）：`val = q.get('note',[''])[0]`，入库，响应 `<pre>note saved</pre>`；
- `/notes/search` 消费面（`:640-648`）：`key = ''.join(_STORE['notes'])`；只要拼接结果含 `'` 或 `"` 就走 **HTTP 500** 分支并把 `SQLite error: SELECT * FROM notes WHERE body='<key>' near syntax error` 吐回正文 —— 二阶注入 sink **只以 5xx 形态出现**；
- `_STORE`（`:129`）无上限，且首页链接（`:152-158`）**没有**链到两个消费面，所以链接爬取永远到不了 `/guestbook/list`、`/notes/search`。

R17 对账口径（`scripts/detect_regression.py:111-113` `_match_type` + `:237-238`）：
一条 finding 记 TP 需同时满足 `ep_path in finding['url']` 与 `_match_type(finding['type'], expect)`。
消费面 URL `…/guestbook/list`、`…/notes/search` 均包含对应基线路径，URL 侧天然满足。

## 2. 根因（四条，逐条 file:line）

| # | 断点 | 证据 |
|---|---|---|
| R1 | **HTTP 去重重放把回读变成陈旧快照** | `src/vulnclaw/core/utils.py:2701` `_no_dedup = bool(kwargs.pop('no_dedup', False))`；`:2702` 命中去重则 `:2705-2707` `_dedup_replay(...)` **返回首次真实响应**。回读同一个消费 URL 拿到的是第一次的正文，本轮新注入的标记不在里面 → 判定恒为否。`:2695-2700` 注释已把该旁路写成证据路径用途。 |
| R2 | **消费端 5xx 被一律丢弃，二阶注入的唯一出口正好是 5xx** | 改前 `stored_tracker.py` `_read_back` `if str(status)[:1] in ("4","5"): return None`；`state_chain.py` `_detect_second_order` `if str(status)[0] in ("4","5"): continue`。`/notes/search` 的报错面按靶场代码**只**走 500。 |
| R3 | **消费端点清单拿不到** | `phases_executor.py:3108-3110` 仅对 `state_chain` 注入 `kwargs["endpoints"]`；`stored_tracker` 在参数级路径拿不到任何清单。兜底爬取返回的是首页导航链接（首页不链消费面），真实消费面排在 `max_consumers` 预算之外。 |
| R4 | **`scan()` 路径根本没做存储型判定** | 改前 `stored_tracker.scan()` 直接 `return []`；改前 `state_chain.scan()` 只调 `_detect_bypass`，`_detect_second_order` 只在 `check()` 里被调用。而 `phases_executor.py:2504-2509` 的「`check()` 兜底」只在 **没有任何非 `BaseEngine` 类定义 `scan`** 时才触发 —— 两个引擎都重写了 `scan`，于是目标级路径上的 `check()` 永远不会被调用。 |

补充（实测中新发现、同一类）：改写后的 `scan()` 一度按**命中数**收预算，零命中目标会把端点池逐个探完（实测 20 个写入端 = 140 个请求），见 §4 PATCH F/G。

## 3. 修复清单（全部通用能力，无靶场路径/参数名硬编码）

### PATCH A/B —— 证据重观测（`no_dedup=True`）

两个引擎的「注入」与「消费端回读」全部改为 `async_get(..., no_dedup=True)`：
`stored_tracker.py:126-133`（注入）与 `:274-276`（回读）；`state_chain.py:283-289`（注入）与 `:300-304`（回读）。
只读消费端的 GET，不改扫描其余部分的行为。

### PATCH C/D —— 消费端并允许 5xx

- `stored_tracker._read_back`（`:287-294`）：`is_error_page = str(status)[:1] == "5"`；`if tagged in text and not is_error_page:` 才判 `stored_xss`（**存储型 XSS 仍只认 2xx**）；
- `stored_tracker._read_back`（`:311`）：`window = low if is_error_page else low[max(0, idx - 400): idx + 400]` —— 2xx/3xx 保持 ±400 同窗（保住既有用例「远端无关 SQL 报错不算」），5xx 扫全文（靶场 `/notes/search` 把报错放正文开头、存储值放开尾，中间可隔 KB 级；且该 5xx 正文里出现本次随机标记，本身已证明存储值到达了消费面）；
- `state_chain._detect_second_order`（`:313`、`:317-323`）：4xx 跳过；无本次标记跳过；`if str(status)[0] == "5" and not self._has_error_indicator(text): continue` —— 5xx 必须同时带 SQL/数据库/异常类指示物。

### PATCH E —— 消费端自派生 + 顺序

两个引擎新增 `_derived_read_urls(url)`（`stored_tracker.py` 段起始 `:323` 附近、`state_chain.py:222`），
按行业惯例的通用只读后缀 `<base>/list|all|view|show|detail|search|index` 派生同源只读候选（自身路径排除、硬上限、去重）。
`_consumer_endpoints`（`stored_tracker.py:286-321`）改为**派生候选在前、同源爬取在后**补齐。
fail-closed 不变：候选再多，最终仍必须正文出现**原样标记/原样标签**才报。

### PATCH H —— `scan()` 路径真正执行存储闭环 + 引号载荷

- `state_chain.scan()`（`:113-176`）：先对写入端点跑 `_detect_second_order`，再跑 `_detect_bypass`；消费池 = 派生候选 + 非写入路径的传入端点，调用点传 `consumer_budget=self._MAX_DERIVED_CONSUMERS`（`:175`）；
- `stored_tracker.scan()`（`:161-207`）：对写入端点逐个跑完整 `check()` 闭环；
- `_detect_second_order` 新增关键字参数 `consumer_budget`（`:250`、`:261-265`）：外部清单仍按 `_MAX_PROBE_PER_URL - 1`，自派生候选按 `_MAX_DERIVED_CONSUMERS`（`:76`）；
- `state_chain` 注入载荷由裸标记改为 `payload = f"{token}'-- "`（`:276`）—— 裸标记永远拼不出 SQL 语法错误，5xx 报错面永不出现；引号放在标记**之后**，`_MARKER_RE = re.compile(r"stchain_[0-9a-f]{8}\b")`（`:44`）仍命中，证据与误报口径不变。与 `stored_tracker.py:122` 的 `probe = f"{tagged}'--"` 对齐。

### PATCH F/G —— 预算卡「探测组数」而不是「命中数」

`stored_tracker.py:195-207`、`state_chain.py:144-155`：`probed = 0` … `if probed >= _SCAN_MAX_PAIRS: break` … `probed += 1`（`_SCAN_MAX_PAIRS = 4`）。
命中数由目标决定、不是请求量的上界；按命中数收预算会让零命中目标线性膨胀请求量。

## 4. 验证

### compile

```
./venv/Scripts/python.exe -c "import py_compile; [py_compile.compile(f, doraise=True) for f in ['src/vulnclaw/engines/state_chain.py','src/vulnclaw/engines/stored_tracker.py']]; print('COMPILE OK')"
```
→ `COMPILE OK`，exit 0。

### 定向 pytest

```
./venv/Scripts/python.exe -m pytest tests/test_stored_tracker.py tests/test_state_chain.py tests/test_stored_track_regression.py tests/test_finding_type_alignment.py tests/test_engine_fixtures.py tests/test_engine_inventory.py tests/test_global_engine_priority.py tests/test_core_registry.py tests/test_engine_schema.py tests/test_engine_confidence_field.py -o addopts="" -q --tb=short --continue-on-collection-errors
```
→ `417 passed in 91.09s (0:01:31)`，exit 0。

新增 `tests/test_stored_track_regression.py`（17 例，自带假传输层 + 禁网夹具 `monkeypatch.setattr("vulnclaw.modules.recon.crawl_same_origin", ...)`），覆盖：
XSS 原样标签命中 / 5xx SQL 消费面命中 / 证据请求必带 `no_dedup=True` / 转义标签不报 / 4xx 不算消费证据 / 5xx 不算 XSS 证据 / 2xx 远端报错不报 / 5xx 无报错特征不报 /
端点池按写入面处理 / 外部清单尊重 2 消费者上限 / 无参数时零请求 / 探测预算常数 / R17 alias 对齐（`_match_type`）。

### 真靶场直连（`scripts/local_lab.py`，`http://127.0.0.1:8090`）

```
./venv/Scripts/python.exe _runtime_cache/tmp/stored_track/probe4.py
```
真实输出（exit 0）：

```
=== http://127.0.0.1:8090/notes?note=1
  chain findings: [('stored_second_order', 'http://127.0.0.1:8090/notes/search', 'medium')]
  tracker findings: [('二阶SQL注入-存储内容致报错回显', 'http://127.0.0.1:8090/notes/search', 'High')]
=== http://127.0.0.1:8090/guestbook?msg=hello
  chain findings: [('stored_second_order', 'http://127.0.0.1:8090/guestbook/list', 'high')]
  tracker findings: [('存储型XSS-存储内容未转义回显', 'http://127.0.0.1:8090/guestbook/list', 'High')]
```

两条 GT 端点在目标级 `scan()` 路径上均产出 TP 形态 finding，注入载荷分别为 `note=stchain_…%27--+` 与 `msg=%3Ci%3Evstored…%3C%2Fi%3E%27--`。

## 5. 未覆盖 / 存疑

- finding `type` 词表按 lead 裁决**未改动**（`存储型XSS-存储内容未转义回显` / `二阶SQL注入-存储内容致报错回显` / `stored_second_order`）。R17 侧靠 `scripts/detect_regression.py` 的 alias 桥（`存储xss → 存储型xss`、`二次注入 → 二阶sql注入`）才能匹配；`stored_second_order` 不在任何 alias 表内，单独看它是 FN，真正兜底的是 `stored_tracker`。
- `scripts/detect_regression.py` 的 tier 归因（`存储xss → engine xss`、`二次注入 → engine sqli`）不认这两个引擎，属派发/归因侧，不在本次范围。
- 「传入/派生清单里**不带参数名**的写入端点」无法探测：引擎坚持不猜参数名（`_writer_pairs` 只接受显式 param 或带 query 的 URL），这类形状下零请求零 finding（单测 `test_scan_without_params_makes_no_request` 固化）。
- 派生只读候选是通用惯例后缀，覆盖不到自定义命名的消费面；这类站点仍依赖 recon 层的端点发现。
