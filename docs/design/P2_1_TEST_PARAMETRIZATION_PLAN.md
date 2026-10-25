# P2-1 测试参数化：`127.0.0.1:8090` 硬编码全量清点与改造方案

> 生成日期：2026-10-25｜分支任务：路 2「换靶场不掉」第二步（P2-1）
> 审计范围：**只读**。本轮未修改 `tests/`、`src/`、`scripts/` 任何文件，未运行扫描，未启停 8090，未提交 git。
> 唯一产出：本文件。
> 采集命令（唯一口径，全部数字可复现）：
> ```bash
> grep -rn "127.0.0.1:8090" tests/ --include="*.py" | wc -l      # → 173 行
> grep -rln "127.0.0.1:8090" tests/ --include="*.py" | wc -l     # → 45 文件
> grep -rc  "127.0.0.1:8090" tests/ --include="*.py" | grep -v ":0$"
> ```

---

## 0. 一句话结论

**173 处里只有 11 处是真正的靶场耦合（A 类），占 6.4%。** 其余 162 处是
「夹具基址常量（19）＋ mock 入参/期望值（123）＋ 注释与 docstring（14）」，属于
**纯字面量替换**，不做替换也只是「换靶场时测试描述失真」，不会让测试判错。

因此 P2-1 的正确抓手不是「173 处一起参数化」，而是：

| 优先级 | 范围 | 处数 | 改造性质 |
|---|---|---|---|
| **P0（必须）** | A 类断言 | **11** | 真耦合，必须参数化 |
| **P1（应做）** | B 类常量 | **19** | 抽 `tests/lab.py` 单一事实源 |
| **P2（可选）** | C 类 mock 值 | **123** | 机械替换为常量引用，收益是「改名成本归零」 |
| **P3（不动）** | D 类注释 | **14** | 无行为影响，保留历史实证价值 |

> ⚠️ 与任务书假设的偏差（必须对齐）：任务书把「A 类＝断言靶场特定路径存在」定为
> 「必须参数化」的大头，实测 **A 类只有 11 处**，不是大头。真正的大头是 C 类 123 处，
> 而 C 类是**低风险机械替换**。反过来，**最危险的不是 A 类，而是 B 类转 fixture 的写法**
> ——见第 4 节。这个偏差本身就是本轮最重要的发现：**耦合度被高估了，风险点被放错了位置。**

---

## 1. 全量清点（45 文件，按命中数降序）

> 口径：`n` = 该文件命中**处数**（同一行出现两次算 2，如 `test_e33:189`、`test_oob:7`）。
> A=断言靶场路径（真耦合）｜A2=断言但只含 host/port 字面量（非靶场路径名）｜
> B=常量/夹具基址｜C=mock 入参/期望值｜D=注释与 docstring。
> A+A2 合并即任务书定义的「断言类」。

### 1.1 Top 15 文件（合计 131 处 / 74.9%）

| # | 文件 | n | A | A2 | B | C | D |
|---:|---|---:|---:|---:|---:|---:|---:|
| 1 | `tests/test_e33_pure_http_crawler.py` | 13 | 2 | 2 | 0 | 7 | 2 |
| 2 | `tests/test_js_library_cve_dedup.py` | 12 | 0 | 0 | 0 | 12 | 0 |
| 3 | `tests/test_detection_line1.py` | 11 | 5 | 0 | 0 | 6 | 0 |
| 4 | `tests/test_js_library_cve_haystack.py` | 11 | 1 | 0 | 0 | 10 | 0 |
| 5 | `tests/test_oob_dedup_granularity.py` | 11 | 0 | 1 | 0 | 9 | 1 |
| 6 | `tests/test_crawled_item_absolutize.py` | 9 | 2 | 0 | 1 | 6 | 0 |
| 7 | `tests/test_noparam_dispatch.py` | 9 | 1 | 1 | 0 | 7 | 0 |
| 8 | `tests/test_safe_negatives_no_fp.py` | 9 | 0 | 0 | 0 | 9 | 0 |
| 9 | `tests/test_baseline_comparison.py` | 8 | 0 | 0 | 0 | 8 | 0 |
| 10 | `tests/test_single_side_idor.py` | 8 | 0 | 0 | 0 | 8 | 0 |
| 11 | `tests/test_endpoint_param_chain.py` | 7 | 0 | 0 | 1 | 5 | 1 |
| 12 | `tests/test_endpoint_param_chain_real_taskgen.py` | 7 | 0 | 0 | 1 | 6 | 0 |
| 13 | `tests/test_engines_core.py` | 6 | 0 | 0 | 0 | 6 | 0 |
| 14 | `tests/test_recon_liveness_gate.py` | 6 | 0 | 0 | 0 | 3 | 3 |
| 15 | `tests/test_http_bucket_feedback.py` | 4 | 0 | 2 | 0 | 2 | 0 |

### 1.2 其余 30 文件（合计 44 处 / 25.1%）

| # | 文件 | n | A | A2 | B | C | D |
|---:|---|---:|---:|---:|---:|---:|---:|
| 16 | `tests/test_identity_ladder.py` | 4 | 0 | 0 | 2 | 2 | 0 |
| 17 | `tests/test_finding_type_alignment.py` | 3 | 0 | 0 | 1 | 1 | 1 |
| 18 | `tests/test_lab_exemption.py` | 3 | 0 | 1 | 0 | 2 | 0 |
| 19 | `tests/test_param_mining_taskgen.py` | 3 | 0 | 0 | 0 | 2 | 1 |
| 20 | `tests/test_benchmark_eval.py` | 2 | 0 | 0 | 0 | 2 | 0 |
| 21 | `tests/test_js_component_verify_landing.py` | 2 | 0 | 0 | 2 | 0 | 0 |
| 22 | `tests/test_plan_d.py` | 2 | 0 | 1 | 0 | 1 | 0 |
| 23 | `tests/test_taskgen_empty_engine_scores.py` | 2 | 0 | 0 | 1 | 1 | 0 |
| 24 | `tests/test_transport_sentinel_guard.py` | 2 | 0 | 0 | 0 | 0 | 2 |
| 25 | `tests/test_chain_info_echo_signal.py` | 1 | 0 | 0 | 1 | 0 | 0 |
| 26 | `tests/test_core_imports.py` | 1 | 0 | 0 | 0 | 1 | 0 |
| 27 | `tests/test_cors_engine_budget.py` | 1 | 0 | 0 | 1 | 0 | 0 |
| 28 | `tests/test_dataset_metrics.py` | 1 | 0 | 0 | 0 | 1 | 0 |
| 29 | `tests/test_dependency_manifest_endpoints.py` | 1 | 0 | 0 | 1 | 0 | 0 |
| 30 | `tests/test_dom_xss_static_signal.py` | 1 | 0 | 0 | 0 | 1 | 0 |
| 31 | `tests/test_egress_ssrf_guard.py` | 1 | 0 | 0 | 0 | 1 | 0 |
| 32 | `tests/test_engine_allowlist_empty_guard.py` | 1 | 0 | 0 | 1 | 0 | 0 |
| 33 | `tests/test_eval_prf.py` | 1 | 0 | 0 | 0 | 1 | 0 |
| 34 | `tests/test_evidence_rules.py` | 1 | 0 | 0 | 0 | 1 | 0 |
| 35 | `tests/test_ffuf_cache_key.py` | 1 | 0 | 0 | 0 | 0 | 1 |
| 36 | `tests/test_ffuf_silent_output_guard.py` | 1 | 0 | 0 | 0 | 0 | 1 |
| 37 | `tests/test_js_endpoint_consumption.py` | 1 | 0 | 0 | 1 | 0 | 0 |
| 38 | `tests/test_js_library_cve_concurrency.py` | 1 | 0 | 0 | 1 | 0 | 0 |
| 39 | `tests/test_loopback_budget_exempt.py` | 1 | 0 | 0 | 1 | 0 | 0 |
| 40 | `tests/test_recon_p0_group_liveness.py` | 1 | 0 | 0 | 0 | 0 | 1 |
| 41 | `tests/test_scope_enforcement.py` | 1 | 0 | 0 | 0 | 1 | 0 |
| 42 | `tests/test_taskgen_crawl_bundle_cap.py` | 1 | 0 | 0 | 1 | 0 | 0 |
| 43 | `tests/test_taskgen_manifest_mapping.py` | 1 | 0 | 0 | 1 | 0 | 0 |
| 44 | `tests/test_utils_obfuscate.py` | 1 | 0 | 0 | 0 | 1 | 0 |
| 45 | `tests/test_wellknown_probe_loss.py` | 1 | 0 | 0 | 1 | 0 | 0 |

### 1.3 清点校正（防捏造）

| 指标 | 值 | 说明 |
|---|---:|---|
| 命中**行数** | **173** | `grep -rn … \| wc -l` |
| 命中**处数** | **175** | 2 行各含 2 次：`test_e33_pure_http_crawler.py:189`、`test_oob_dedup_granularity.py:7` |
| 文件数 | **45** | `grep -rln` |
| 上一轮口径 | 291 处 / 37 文件 | 本轮 173 处 / 45 文件 ⇒ 处数 −118，**文件数 +8** |

> **文件数反而变多的解读**：上一轮 291 处集中在 37 个文件，本轮 173 处分散到 45 个文件，
> 说明新增的 8 个文件是**新写的测试**，且它们一出生就带 8090 字面量（例如
> `test_e33_pure_http_crawler.py` 13 处、`test_oob_dedup_granularity.py` 11 处）。
> 也就是说：**清理速度跑不过新增速度**。不先立「禁止新增硬编码」的守卫（见 §5.3），
> 参数化做完一轮，下一轮数字还会涨回去。

---

## 2. 四类分类（处数口径，合计 175）

| 类 | 定义 | 处数 | 占比 | 处理 |
|---|---|---:|---:|---|
| **A** | 断言**靶场特定路径**存在/相等（真耦合） | **11** | 6.3% | **必须参数化** |
| **A2** | 断言成立，但字面量只含 host/port（无靶场路径名） | **8** | 4.6% | 常量替换（并入 B 的处理方式） |
| **B** | 仅作 fixture base_url / 模块级常量 | **19** | 10.9% | 抽单一事实源 |
| **C** | mock 入参 / 期望值里出现 | **123** | 70.3% | 评估后可改相对路径或常量引用 |
| **D** | 注释 / docstring | **14** | 8.0% | 忽略 |

> A 类 = A + A2 = **19 处**。任务书说的「断言靶场特定路径存在」严格口径是 **A=11**；
> A2 的 8 处断言的是「host/port 解析」「豁免判定」「去重键」等**与路径名无关**的行为，
> 换靶场后语义不变，只是字面量要跟着换。

### 2.1 A 类（11 处，真耦合，必须参数化）

| 文件:行 | 样本 | 为什么是真耦合 |
|---|---|---|
| `test_crawled_item_absolutize.py:44` | `assert out["url"] == "http://127.0.0.1:8090/deser-php?data=1"` | 断言里写死了靶场路径 `/deser-php` |
| `test_crawled_item_absolutize.py:77` | `assert url.startswith("http://127.0.0.1:8090/xss-attr?")` | `/xss-attr` 是 lab 命名口味 |
| `test_detection_line1.py:243` | `assert out == ["http://127.0.0.1:8090/idor?id=1"]` | 写死 `/idor` |
| `test_detection_line1.py:247` | `assert plain == ["http://127.0.0.1:8090/idor"]` | 同上 |
| `test_detection_line1.py:255` | `assert out2 == ["http://127.0.0.1:8090/idor?id=2&q=1"]` | 同上 |
| `test_detection_line1.py:263` | `assert out3 == ["http://127.0.0.1:8090/idor?id=1"]` | 同上 |
| `test_detection_line1.py:267` | `assert out4 == ["http://127.0.0.1:8090/idor"]` | 同上 |
| `test_e33_pure_http_crawler.py:223` | `assert "http://127.0.0.1:8090/xss?s=1" in out` | 写死 `/xss` |
| `test_e33_pure_http_crawler.py:224` | `assert "http://127.0.0.1:8090/sqli?id=1" in out` | 写死 `/sqli` |
| `test_js_library_cve_haystack.py:95` | `assert "http://127.0.0.1:8090/index.html" not in urls` | 反向断言写死路径 |
| `test_noparam_dispatch.py:130` | `assert out.count("http://127.0.0.1:8090/guestbook") == 1` | 写死 `/guestbook`（有状态锚点） |

### 2.2 A2 类（8 处，断言但非靶场路径耦合）

| 文件:行 | 样本 | 判定依据 |
|---|---|---|
| `test_e33_pure_http_crawler.py:206` | `assert _with_scheme_candidates("127.0.0.1:8090") == [...]` | 测的是 scheme 补全逻辑，输入是裸 host:port |
| `test_e33_pure_http_crawler.py:232` | `assert "https://127.0.0.1:8090/a" in out` | 测的是 https 候选 |
| `test_http_bucket_feedback.py:204` | `assert _target_host("http://127.0.0.1:8090/a?b=1") == "127.0.0.1"` | 测 host 提取（会剥端口） |
| `test_http_bucket_feedback.py:253` | `assert http_request_count("127.0.0.1:8090") == n0 + 3` | 测请求计数桶 |
| `test_lab_exemption.py:55` | `assert guard_on.require_approval(op, "url=http://127.0.0.1:8090") is False` | 测回环豁免判定 |
| `test_noparam_dispatch.py:144` | `assert all(u.startswith("http://127.0.0.1:8090/") for u in out)` | 测拼出的 URL 前缀一致 |
| `test_oob_dedup_granularity.py:63` | `assert k == "cmdi:http://127.0.0.1:8090"` | 测去重键格式 |
| `test_plan_d.py:102` | `assert not A("http://127.0.0.1:8090/x", ["http://127.0.0.1:8791/"])` | 测跨端口 scope 判定 |

### 2.3 B 类（19 处，仅作 fixture base_url / 常量）

| 文件:行 | 样本 |
|---|---|
| `test_cors_engine_budget.py:30` | `_BASE = "http://127.0.0.1:8090"` |
| `test_crawled_item_absolutize.py:16` | `BASE = "http://127.0.0.1:8090/"` |
| `test_dependency_manifest_endpoints.py:28` | `ROOT = "http://127.0.0.1:8090"` |
| `test_engine_allowlist_empty_guard.py:31` | `SCAN_TARGET = "http://127.0.0.1:8090/"` |
| `test_finding_type_alignment.py:81` | `BASE = "http://127.0.0.1:8090"` |
| `test_identity_ladder.py:251-252` | `LAB = "http://127.0.0.1:8090" / CLEAN = "127.0.0.1:8090"` |
| `test_js_component_verify_landing.py:37,87` | `_JS_URL = "…/static/jquery-1.7.1.js" / self.target = "…"` |
| `test_js_endpoint_consumption.py:36` | `_BASE = "http://127.0.0.1:8090"` |
| `test_js_library_cve_concurrency.py:23` | `_BASE = "http://127.0.0.1:8090"` |
| `test_loopback_budget_exempt.py:16` | `LOOPBACK = "http://127.0.0.1:8090/x"` |
| `test_taskgen_crawl_bundle_cap.py:40` | `SCAN_TARGET = "http://127.0.0.1:8090/"` |
| `test_taskgen_empty_engine_scores.py:110` | `SCAN_TARGET = "http://127.0.0.1:8090/"` |
| `test_taskgen_manifest_mapping.py:146` | `SCAN_TARGET = "http://127.0.0.1:8090/"` |
| `test_wellknown_probe_loss.py:25` | `BASE = "http://127.0.0.1:8090"` |
| `test_chain_info_echo_signal.py:47` | `_URL = "http://127.0.0.1:8090/x?q=1"` |
| `test_endpoint_param_chain.py:72` | `return "http://127.0.0.1:8090"`（fixture 返回值） |
| `test_endpoint_param_chain_real_taskgen.py:23` | `self.target = "http://127.0.0.1:8090/"` |

### 2.4 C 类（123 处，mock 入参 / 期望值）—— 分组评估

C 类**不能一刀切**，按「改成相对路径是否安全」分三档：

| 档 | 说明 | 处数 | 可改相对路径？ |
|---|---|---:|---|
| **C1 可改** | 被测函数只吃 path（不解析 host） | 约 41 | ✅ 可改 `/xss?q=1` |
| **C2 需保留 host** | 被测逻辑依赖 netloc：`_target_host`、`clean_subdomain`、scope 判定、`_fallback_crawl`、dedup key | 约 38 | ❌ 必须保留完整 URL |
| **C3 断言回显** | 被测函数原样回显输入（absolutize / merge_endpoints / scan(target=…)），期望值必须与入参同源 | 约 44 | ⚠️ 改成常量引用，不能改相对路径 |

代表样本：

- **C1**：`test_safe_negatives_no_fp.py:77` `_run_crlf(mod, "http://127.0.0.1:8090/safe", "id")` —— 只做 path 路由匹配，可改 `"/safe"`。
- **C2**：`test_identity_ladder.py:206` `stats={r: {"domain": "127.0.0.1:8090"} …}` —— domain 字段参与 host 归一，必须保留。
- **C3**：`test_engines_core.py:1943` `merge_endpoints([], [{"url": "http://127.0.0.1:8090/__baseline__"}])` —— 断言会原样回显，改相对路径会让期望值也跟着变形。

> 结论：**C 类的正确改法不是「改相对路径」，而是「改常量引用」**（`LAB_BASE + "/safe"`）。
> 任务书里「评估是否可改成相对路径」的假设，实测只有 C1 那 41 处成立。

### 2.5 D 类（14 处，注释与 docstring）

13 行 / 14 处，全部是历史实证记录（`实测：… → 0`、`铁证（scripts/local_lab.py @127.0.0.1:8090）`）。
**建议保留原样**——它们记录的是「当时在 8090 上真实观测到的数字」，改写反而毁掉证据价值。

样本：`test_transport_sentinel_guard.py:211`、`test_recon_liveness_gate.py:7`、`test_ffuf_cache_key.py:293`。

---

## 3. Top 3 文件改造方案（diff 草案）

> 说明：任务书点名的 `test_wellknown_path_probe.py` 与 `test_stored_track_regression.py`
> 在 `127.0.0.1:8090` 口径下**命中 0 处**，已实测确认：
> - `test_stored_track_regression.py` 全程用 `http://t/` 作占位（见 :125/:130/:214/:310），**已经是参数化范本**；
> - `test_wellknown_path_probe.py` 只在 :209 用 `http://127.0.0.1:1`（刻意不可达端口，测容错），**无 8090 耦合**。
>
> 因此第 3 节改为对**真实 Top 3 且含 A 类**的文件出方案，并把这两个文件作为
> **正面范本**引用。这是对任务书输入的必要校正，不是缩小范围。

### 3.0 前置：新增 `tests/lab.py`（单一事实源，所有改造的地基）

```python
# tests/lab.py  —— 新建（唯一允许新增的测试侧文件）
"""测试用靶场基址单一事实源。

为什么需要：45 个文件各自写死 127.0.0.1:8090，换靶场/换端口要改 173 处，
且新写的测试一出生就带字面量（实测：文件数 37→45 逆势上涨）。

用法：
    from tests.lab import LAB_BASE, lab_url
    lab_url("/xss?q=1")   -> "http://127.0.0.1:8090/xss?q=1"

改基址只需设环境变量，无需改代码：
    VULNCLAW_TEST_LAB_BASE=http://10.0.0.5:9000 pytest tests/ -q
"""
import os

_DEFAULT = "http://127.0.0.1:8090"
LAB_BASE = os.environ.get("VULNCLAW_TEST_LAB_BASE", _DEFAULT).rstrip("/")
LAB_HOSTPORT = LAB_BASE.split("://", 1)[-1]   # "127.0.0.1:8090"

def lab_url(path: str) -> str:
    """拼绝对 URL。path 必须以 / 开头，避免拼出 http://hostxss。"""
    assert path.startswith("/"), f"lab_url 只接绝对路径，收到 {path!r}"
    return LAB_BASE + path
```

> **注意**：`tests/lab.py` 必须放 `tests/` 下（不是 conftest），因为它要被
> `from tests.lab import …` 直接 import；conftest 只负责 fixture，放常量会被
> 模块级常量（如 `BASE = …`）在 import 期读取时拿不到。

---

### 3.1 `tests/test_detection_line1.py`（A 类最密集，5 处 A + 6 处 C）

**改前**（:239-247、:251-267、:277、:284）：

```python
def test_line1_appends_idor_query():
    target = "http://127.0.0.1:8090/"
    out = _derive(target, keep_query=True)
    assert out == ["http://127.0.0.1:8090/idor?id=1"], f"未补 idor query: {out}"

    plain = _derive(target, keep_query=False)
    assert plain == ["http://127.0.0.1:8090/idor"], f"默认行为被改变: {plain}"

def test_line1_does_not_duplicate_query():
    target = "http://127.0.0.1:8090/"
    out2 = _derive(target, keep_query=True, existing="?id=2&q=1")
    assert out2 == ["http://127.0.0.1:8090/idor?id=2&q=1"], f"query 被重复追加: {out2}"

def test_line1_absolutizes_relative_endpoint():
    target = "http://127.0.0.1:8090/"
    _recon_brief = {"crawled_endpoints": ["http://127.0.0.1:8090/idor"]}
    out3 = _derive(target, brief=_recon_brief)
    assert out3 == ["http://127.0.0.1:8090/idor?id=1"], f"绝对 URL 未补 query: {out3}"

def test_line1_keeps_query_when_disabled():
    target = "http://127.0.0.1:8090/"
    out4 = _derive(target, keep_query=False)
    assert out4 == ["http://127.0.0.1:8090/idor"], f"keep_query=False 被改变: {out4}"
```

**改后**：

```python
from tests.lab import LAB_BASE, lab_url

def test_line1_appends_idor_query():
    target = lab_url("/")
    out = _derive(target, keep_query=True)
    assert out == [lab_url("/idor?id=1")], f"未补 idor query: {out}"

    plain = _derive(target, keep_query=False)
    assert plain == [lab_url("/idor")], f"默认行为被改变: {plain}"

def test_line1_does_not_duplicate_query():
    target = lab_url("/")
    out2 = _derive(target, keep_query=True, existing="?id=2&q=1")
    assert out2 == [lab_url("/idor?id=2&q=1")], f"query 被重复追加: {out2}"

def test_line1_absolutizes_relative_endpoint():
    target = lab_url("/")
    _recon_brief = {"crawled_endpoints": [lab_url("/idor")]}
    out3 = _derive(target, brief=_recon_brief)
    assert out3 == [lab_url("/idor?id=1")], f"绝对 URL 未补 query: {out3}"

def test_line1_keeps_query_when_disabled():
    target = lab_url("/")
    out4 = _derive(target, keep_query=False)
    assert out4 == [lab_url("/idor")], f"keep_query=False 被改变: {out4}"
```

**意图保持性论证**：
- 被测函数是纯字符串拼接（`target.rstrip("/") + path`），改基址不改任何分支；
- 断言仍逐字符比较，**没有放宽成 `in` 或 `startswith`**；
- 唯一变化：字面量从 173 处收敛到 `tests/lab.py` 1 处。
- 收益：:277 的 mock `return ["http://127.0.0.1:8090/idor?id=1"]` 与 :263 的断言现在**自动同源**，
  不会再出现「改了 mock 忘改断言」的假失败。

---

### 3.2 `tests/test_e33_pure_http_crawler.py`（命中最多 13 处，含 2A + 2A2 + 7C + 2D）

**改前**（节选 :189-232）：

```python
async def test_fallback_crawl_adds_scheme():
    pages = {
        "http://127.0.0.1:8090": (
            200, '<a href="/xss?s=1">x</a><a href="/sqli?id=1">s</a>'),
    }
    out = await _collector()._fallback_crawl("127.0.0.1:8090")
    assert "http://127.0.0.1:8090/xss?s=1" in out
    assert "http://127.0.0.1:8090/sqli?id=1" in out

async def test_fallback_crawl_tries_https():
    pages = {"https://127.0.0.1:8090": (200, '<a href="/a">A</a>')}
    out = await _collector()._fallback_crawl("127.0.0.1:8090")
    assert "https://127.0.0.1:8090/a" in out
```

**改后**：

```python
from tests.lab import LAB_BASE, LAB_HOSTPORT, lab_url

async def test_fallback_crawl_adds_scheme():
    pages = {
        LAB_BASE: (
            200, '<a href="/xss?s=1">x</a><a href="/sqli?id=1">s</a>'),
    }
    out = await _collector()._fallback_crawl(LAB_HOSTPORT)
    assert lab_url("/xss?s=1") in out
    assert lab_url("/sqli?id=1") in out

async def test_fallback_crawl_tries_https():
    _https = "https://" + LAB_HOSTPORT
    pages = {_https: (200, '<a href="/a">A</a>')}
    out = await _collector()._fallback_crawl(LAB_HOSTPORT)
    assert _https + "/a" in out
```

**意图保持性论证**：
- `_fallback_crawl` 的真实契约是「裸 host:port 进去，补 http/https 两套候选」。
  `LAB_HOSTPORT` 就是 `127.0.0.1:8090` 的等值替换，**测试仍在验证「补 scheme」这件事本身**；
- 用 `_https` 局部变量而非写死 `https://127.0.0.1:8090`，保证换基址时 https 分支跟着走；
- ⚠️ 注意 `LAB_HOSTPORT` 必须从 `LAB_BASE` **派生**（`split("://")[-1]`），
  不能独立写死——否则换端口时两者会不同步（这是本文件最容易踩的坑）。

---

### 3.3 `tests/test_noparam_dispatch.py`（9 处，含 1A + 1A2 + 7C）

**改前**（:108-145）：

```python
def test_prepend_keeps_stateful_anchors_within_budget():
    budget = 10
    eps = [f"http://127.0.0.1:8090/ep{i}" for i in range(40)]
    out = m._prepend_stateful_spec_urls(eps, "http://127.0.0.1:8090/")
    want = set(m._stateful_spec_paths())
    anchors = {urlparse(u).path for u in out[:budget]} & want
    assert len(anchors) == len(m._stateful_spec_paths()), (
        f"预算 {budget} 内只覆盖 {len(anchors)}/{len(m._stateful_spec_paths())} 个锚点"
    )
    assert len(out) == len(m._stateful_spec_paths()) + len(eps)


def test_prepend_does_not_duplicate_existing_candidates():
    eps = ["http://127.0.0.1:8090/guestbook", "http://127.0.0.1:8090/xss?q=1"]
    out = m._prepend_stateful_spec_urls(eps, "http://127.0.0.1:8090/")
    assert len(out) == len(set(out)), out
    assert out.count("http://127.0.0.1:8090/guestbook") == 1


def test_prepend_is_noop_without_http_target():
    eps = ["http://127.0.0.1:8090/xss?q=1"]
    assert m._prepend_stateful_spec_urls(eps, "") == eps
    assert m._prepend_stateful_spec_urls(eps, "not-a-url") == eps


def test_prepend_strips_query_and_trailing_slash_from_target():
    out = m._prepend_stateful_spec_urls([], "http://127.0.0.1:8090/sub/?a=1")
    assert out, "应至少补出锚点"
    assert all(u.startswith("http://127.0.0.1:8090/") for u in out), out
    assert not any("?a=1" in u for u in out), out
```

**改后**：

```python
from tests.lab import LAB_BASE, lab_url

def test_prepend_keeps_stateful_anchors_within_budget():
    budget = 10
    eps = [lab_url(f"/ep{i}") for i in range(40)]
    out = m._prepend_stateful_spec_urls(eps, lab_url("/"))
    want = set(m._stateful_spec_paths())
    anchors = {urlparse(u).path for u in out[:budget]} & want
    assert len(anchors) == len(m._stateful_spec_paths()), (
        f"预算 {budget} 内只覆盖 {len(anchors)}/{len(m._stateful_spec_paths())} 个锚点"
    )
    assert len(out) == len(m._stateful_spec_paths()) + len(eps)


def test_prepend_does_not_duplicate_existing_candidates():
    eps = [lab_url("/guestbook"), lab_url("/xss?q=1")]
    out = m._prepend_stateful_spec_urls(eps, lab_url("/"))
    assert len(out) == len(set(out)), out
    assert out.count(lab_url("/guestbook")) == 1


def test_prepend_is_noop_without_http_target():
    eps = [lab_url("/xss?q=1")]
    assert m._prepend_stateful_spec_urls(eps, "") == eps
    assert m._prepend_stateful_spec_urls(eps, "not-a-url") == eps


def test_prepend_strips_query_and_trailing_slash_from_target():
    out = m._prepend_stateful_spec_urls([], lab_url("/sub/?a=1"))
    assert out, "应至少补出锚点"
    assert all(u.startswith(LAB_BASE + "/") for u in out), out
    assert not any("?a=1" in u for u in out), out
```

**意图保持性论证**（关键，因为这个文件守的是 R17 RECALL 断点）：
- `:130` 的 `out.count(lab_url("/guestbook")) == 1` 断言的是「`_stateful_spec_paths()`
  里含 `/guestbook`，且候选池已有它时不重复补」。`lab_url("/guestbook")` 与被测函数
  内部 `_base + _path` 拼出的字符串**逐字符相同**，去重语义不变；
- `:144` 的 `startswith(LAB_BASE + "/")` 必须保留 `+"/"`——
  若写成 `startswith(LAB_BASE)`，会把 `http://127.0.0.1:80901/...` 也放过（见 §4 风险 R2）；
- `:122` 的 `len(out) == len(paths) + len(eps)` 是「不扩预算」的核心断言，**未改动**；
- **禁止**把 `:118` 的 `==` 改成 `>=` 或 `>0`——那会让断点回归重新变成静默（见 §4 风险 R1）。

---

## 4. 风险：哪些改造会让测试变「假绿」

> 按危险度排序。**R1/R2 是本轮认为最危险的一类**，因为它们不会让测试报错，
> 只会让测试**永远通过**——这正是本项目历史上「测试全绿但功能从未生效」的复发路径。

### R1（最高危）把精确断言放宽成「存在即可」

| 反例 | 后果 |
|---|---|
| `assert out == [lab_url("/idor?id=1")]` → `assert out` | 空列表以外全过，query 补错也过 |
| `assert len(anchors) == len(paths)` → `assert len(anchors) >= 1` | R17 断点（锚点排预算外）回归时静默 |
| `assert out.count(url) == 1` → `assert url in out` | 重复补锚点的 bug 复活且不报警 |
| `assert "…/index.html" not in urls` → 直接删掉 | 反向断言（防误报）整条消失 |

**防线**：改造 diff 的**唯一合法变更**是「字面量 → `lab_url()` / `LAB_BASE`」，
比较运算符、断言结构、消息文本一律不动。Review 时用
`git diff -U0 tests/ | grep '^[-+].*\(assert\|==\|!=\|in \)'` 逐条核对。

### R2（高危）`startswith` / `count` 的基址拼接漏斜杠

```python
# 危险：换基址后变成 startswith("http://127.0.0.1:8090")
assert all(u.startswith(LAB_BASE) for u in out)
# 正确：保留尾斜杠
assert all(u.startswith(LAB_BASE + "/") for u in out)
```

漏斜杠会让 `http://127.0.0.1:80901/...`（端口前缀相同）通过，
即「拼错端口」这类真实缺陷被放过。`test_noparam_dispatch.py:144` 是唯一受影响点。

### R3（中危）`LAB_HOSTPORT` 与 `LAB_BASE` 双写死导致不同步

`test_e33_pure_http_crawler.py` 同时需要「带 scheme」和「裸 host:port」两种形态。
若两处各自写死，换端口时一个改了一个没改 ⇒ 测试变红（可接受）或
**mock 与断言同源双错 ⇒ 假绿**（危险）。必须 `LAB_HOSTPORT = LAB_BASE.split("://",1)[-1]`。

### R4（中危）C 类改「相对路径」改过头

`test_identity_ladder.py:206` 的 `{"domain": "127.0.0.1:8090"}` 参与 host 归一。
若改成 `"/x"`，被测函数会拿到 `domain=""` ⇒ 分支走到「无 domain」路径，
断言仍可能通过，但**测的已经不是原语义**。这类必须保留 host（C2 档，约 38 处）。

### R5（中危）给 `test_wellknown_path_probe.py` 强加参数化

该文件 :209 用 `http://127.0.0.1:1`（刻意不可达端口）测容错。
若「统一改成 `LAB_BASE`」，容错测试会变成**真的去连 8090**
⇒ 靶场在跑时返回 200，`res["hits"]` 不再是 0，测试语义反转。
**该文件不应改**，它本来就没有 8090 耦合。

### R6（低危）D 类注释被「顺手清理」

注释里记的是实测数字（`→ 0` / `→ 17` / `RECALL 1/72=1.4%`）。
改写会丢失「当时在哪个基址上测的」这一前提，后续无法复核。**保留原样。**

### R7（低危）`tests/lab.py` 用 `assert` 做入参校验

`lab_url` 里的 `assert path.startswith("/")` 在 `python -O` 下会失效。
若 CI 用 `-O`，拼错路径不会被拦。建议改为 `raise ValueError`（非阻断，但更稳）。

---

## 5. 验收判据

### 5.1 数字目标

| 阶段 | 范围 | `grep -rn "127.0.0.1:8090" tests/ --include="*.py" \| wc -l` |
|---|---|---|
| 基线 | — | **173** |
| 阶段一：抽 `tests/lab.py` + 改 B 类（19 处） | 常量收敛 | ≤ **154** |
| 阶段二：改 A + A2（19 处） | 真耦合清零 | ≤ **135** |
| 阶段三：改 C1（约 41 处） | 可相对路径的 mock | ≤ **94** |
| 阶段四：改 C2/C3（约 81 行，可选） | 常量引用全覆盖 | **13 行 / 14 处** |
| **终态（D 类保留）** | — | **13 行 / 14 处**（全部为注释/docstring） |

> **判据不是「降到 0」**，而是「**降到 13 行 / 14 处，且全部位于注释/docstring 内**」。
> 强制降到 0 只能靠改写历史实证注释，属于自欺。
>
> 若只做 P0+P1（A+A2+B，38 处）：**173 → 135**，且**A 类真耦合归零**——
> 这是「换靶场不掉」的最小可交付门槛。

### 5.2 测试必须全绿（硬门槛）

```bash
# 1) 全量回归（项目约定：后台落盘，不阻塞会话）
pytest tests/ -q --tb=short -rfE > _runtime_cache/pytest_after_param.log 2>&1
#    要求：failed=0，且 passed 数 ≥ 改造前 passed 数（不许靠删/跳用例换绿）

# 2) 定向复跑 Top 3
pytest tests/test_detection_line1.py tests/test_e33_pure_http_crawler.py \
       tests/test_noparam_dispatch.py -q --tb=short

# 3) 换基址冒烟（证明「不掉」真的成立）—— 本判据是本轮的核心增量
VULNCLAW_TEST_LAB_BASE=http://10.0.0.5:9000 \
  pytest tests/test_detection_line1.py tests/test_noparam_dispatch.py -q --tb=short
#    要求：仍全绿 ⇒ 说明这两个文件的断言已不依赖具体基址
```

> 第 3 条是关键：**只跑默认基址全绿，不能证明参数化成功**。
> 必须用另一个基址再跑一遍，才是「换靶场不掉」的直接证据。
> 注意：C2 档（host 归一、scope 判定）换基址后语义会变，这些文件的
> 换基址冒烟**不适用于全部 45 个文件**，只对 A 类所在文件有意义。

### 5.3 防回归守卫（否则数字会涨回去）

实测证据：上一轮 291 处 / 37 文件 → 本轮 173 处 / **45 文件**。
处数降了，**文件数涨了 8**——新测试一出生就带 8090。所以必须补守卫：

```python
# tests/test_core_imports.py 追加（与既有机械化守卫同族）
def test_no_new_hardcoded_lab_base():
    """禁止新增硬编码靶场基址：只允许 tests/lab.py 与注释/docstring 出现。

    白名单 = 本文件自身 + 历史注释所在文件的注释行（D 类）。
    实测基线：173 处 / 45 文件（2026-10-25）。
    """
    import ast, pathlib, re
    needle = "127.0.0.1:8090"
    offenders = []
    for p in pathlib.Path("tests").rglob("test_*.py"):
        if p.name == "lab.py":
            continue
        src = p.read_text(encoding="utf-8", errors="replace")
        if needle not in src:
            continue
        # 注释行豁免（D 类）
        for i, line in enumerate(src.splitlines(), 1):
            s = line.strip()
            if needle in line and not s.startswith("#") and "实测" not in line:
                offenders.append(f"{p}:{i}")
    # 阶段推进时逐步收紧这个上限
    assert len(offenders) <= 135, f"硬编码基址新增 {len(offenders)} 处: {offenders[:5]}"
```

> 上限 `135` 是阶段二完成后的目标值；每推进一步就把上限下调到当前实测值，
> **只降不升**（与项目既有「死配置不得新增」守卫同一思路）。

---

## 6. 执行顺序（建议）

1. **先立守卫**（§5.3，上限先设 173）——否则边改边新增，永远收敛不了；
2. **抽 `tests/lab.py`**（§3.0）；
3. **改 B 类 19 处**（机械，低风险，建立信心）；
4. **改 A + A2 共 19 处**（真耦合，需逐条 review diff，重点看 R1/R2）；
5. 跑全量回归 + 换基址冒烟（§5.2 三条）；
6. 守卫上限下调到 135；
7. C 类按 C1 → C2 → C3 分档推进（可选，收益递减）。

---

## 7. 本轮未做的事（诚实边界）

- 未修改任何 `tests/` / `src/` / `scripts/` 文件；
- 未运行 `pytest`（改造尚未落地，跑也无意义）；
- 未启动/停止 8090；
- 未做 git commit；
- 第 2.4 节 C 类的 41 / 38 / 44 三档划分是**按被测函数语义归类**得出的，
  不是逐行执行验证的结果——落 C 类改造前需对每一处单独确认被测函数是否解析 host。

---

## 8. 本轮相对任务书的三处输入校正

| 任务书表述 | 实测 | 校正 |
|---|---|---|
| 「A 类断言靶场特定路径」是大头、必须参数化 | **仅 11 处（6.3%）** | A 类是 P0 但**不是工作量主体**；主体是 C 类 123 处 |
| Top 3 含 `test_wellknown_path_probe.py` / `test_stored_track_regression.py` | 两文件在该口径下**命中 0** | 前者用 `127.0.0.1:1`（测容错，不该改）；后者已用 `http://t/`（**现成范本**） |
| C 类「需评估是否可改成相对路径」 | 只有 **C1 约 41 处**可改相对路径 | C2/C3 共 81 行必须保留 host 或改常量引用 |
