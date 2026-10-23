# R20 引擎层能力缺口修复（2026-10-21，capgap）

R19 对账把 4 个端点记为 FN。逐条追到引擎层，三处根因各自独立；
`/ssrf` 复查结论是**本轮之前就能检出**，只补了一条防回归钉死。

| 端点 | 对账期望 | 引擎层根因 |
|---|---|---|
| `/dom-xss` | DOMXSS / High | DOM 静态分析的**绝对长度门槛** + type 不含对账别名 |
| `/cmdi-blind` | 命令注入 / Critical | 带外回环确认**静默失效**（预算闸门收到闭包函数对象） |
| `/deser-dotnet` | 反序列化,.NET / Critical | check() 只判"注入后"响应，静态错误页注入前后完全一致 |
| `/deser-pickle` | 反序列化,Pickle / Critical | 同上；passive 特征表只有 gadget 指示词，不含错误签名 |

## 1. DOM XSS：短页面被长度门槛整片挡掉

**根因** `src/vulnclaw/engines/web_xss_engines.py:619-620`

```python
if len(_html) < 200 and not _looks_like_html_document(_html):
    return None          # 太短且非完整 HTML 文档，不做 DOM 分析
```

改前是 `if len(_html) < 200: return None`。真实 DOM 注入页恰恰很短 ——
`/dom-xss` 正文只有 178 字节，却带着货真价实的
`location.hash → decodeURIComponent → innerHTML` sink，于是一律不分析。
判定"信息量不足"用绝对长度是错的判据：长度不是信息量的函数。

改后按**结构**判：带 doctype/`<html>` 骨架的短页面照常分析，孤立片段
（一段 `<script>` 文本、纯注释）仍然跳过。结构指纹与判据在
`web_xss_engines.py:26` `_HTML_DOC_RE` 与 `:29-37` `_looks_like_html_document()`。

另外 type 串必须含对账脚本只认的标记：`scripts/detect_regression.py:137-143`
的同义词表把 `domxss` 映射到 `dom_xss`，而 `XSS-DOM型` 不含该子串，
即使命中也会在对账里记成 FN。现在三个 DOM type 串
（`XSS-DOM型(dom_xss)`、`XSS-DOM型(dom_xss postMessage未校验origin)`、
`XSS-DOM型(dom_xss:{func})`）都带上了该标记，前缀保持不变。

严重度口径不变：静态特征仍降级为 Medium + confidence=low + "静态特征/需人工复核"
标注（`tests/test_ai_plan_and_dom.py:104-163` 的既有设计意图）。

## 2. 命令盲注：带外回环确认静默失效

**根因** `src/vulnclaw/engines/web_injection_engines.py:1622-1626`

`/cmdi-blind` 是典型盲打端点 —— 任何输入都回同一句 200，**无回显、无延迟差**，
带内四路判据（回显 / 时间盲注 A-B / 响应差异）必然全灭。此时唯一可用的信号是带外回环。
引擎侧新增 `_try_oob_blind_confirm()`，复用 `framework_zero_day_engines.py:42-204`
的 `_run_oob_scan`。

但第一版**从没真正跑起来**：check() 把本轮定义的闭包 `_budget_left`
**函数对象**而不是返回值传进闸门，`budget_left < _BUDGET_MIN_OOB_S` 抛
`TypeError: '<' not supported between instances of 'function' and 'float'`，
又被方法自己的 `except Exception` 吞掉 —— 静默失效，没有任何日志。
现在传的是 `_budget_left()` 调用值（见 `:1622-1623` 的注释）。

排查手法值得记录：单跑 `_run_oob_scan` 直接成功（2.4s 出 Critical），
说明驱动器本身没问题；再对 `async_get` 打桩计数，发现**一个带外请求都没发**，
才定位到调用点本身。

### 请求预算：带外与带内共用同一份额度

带外修好后触发了 pinned 守卫回归：`tests/test_engines_core.py::test_cmdi_deep_no_false_positive`
要求负例端点请求数 `<= 10`，实测 12 —— 带内在 `max_payloads=8` 跑满后**额外**追加了 4 个带外请求。

带外是一种**判定手段**，不是额外特权。因此在引擎内部显式计账
（`web_injection_engines.py:1421-1431`）：

```python
_req_budget = int(self.max_payloads) if self.max_payloads else len(payloads)
_oob_slots = 0
if _req_budget > _BUDGET_MIN_INBAND:
    _oob_slots = min(_OOB_RESERVE_SLOTS, _req_budget - _BUDGET_MIN_INBAND)
    payloads = payloads[:max(_BUDGET_MIN_INBAND, _req_budget - _oob_slots)]
```

新常量 `_OOB_RESERVE_SLOTS = 2` / `_BUDGET_MIN_INBAND = 2`（`:59-65`）。
额度不够同时容纳带内探针与带外回环时（`oob_slots <= 0`）直接放弃带外，
`_try_oob_blind_confirm()` 开头 fail-closed（`:1654-1656`），
模板也只取预留额度内的条数（`:1679-1682`，额度 `>=2` 取首尾两条 —— 分隔符风格不同，覆盖面比连取前两条宽）。

实测各档额度（带内 + 带外 == `max_payloads`）：

| max_payloads | 带内 | 带外 | 合计 | 出 finding |
|---|---|---|---|---|
| 20（默认） | 18 | 2 | 20 | 是 |
| 8（pinned 守卫用） | 6 | 2 | 8 | 是 |
| 6 | 4 | 2 | 6 | 是 |
| 4 | 2 | 2 | 4 | 是 |
| 3 | 2 | 1 | 3 | 是 |
| 2 | 2 | 0 | 2 | 否（fail-closed） |

## 3. 反序列化：静态错误页让主动注入对比法永远落空

**根因** `src/vulnclaw/engines/deserialization.py:302-340`（改前）

`/deser-dotnet` 与 `/deser-pickle` 返回的是**与入参无关的静态错误页**
（`System.Runtime.Serialization.SerializationException: TypeLoadException...` /
`UnpicklingError: invalid load key...`）。改前的 check() 只拿**注入后**的响应去比对错误签名，
注入前后完全一致 ⇒ 对比法永远落空；`scan()` 的 `_passive_check()` 又只用
`*_INDICATORS`（gadget/序列化指示词），不含错误签名 ⇒ 被动路径也看不见。

修法是给基线本身判定：新增 `BASELINE_ERROR_RULES`（`deserialization.py:450-476`），
每条规则是「技术栈错误签名 AND 异常词」两段都命中才算（避免泛匹配误报），
`_match_baseline_error_echo()`（`:478-486`）做判定，fail-closed。

- check() 开头（`:330-346`）：基线即错误页 ⇒ 直接出 `反序列化注入-基线错误回显` / High，
  evidence 明写"该接口错误页与注入无关（注入前后响应一致），判定依据为基线错误回显"。
- scan()（`:252-264`）：被动路径补同一条，出 `反序列化特征-基线错误回显({tech})` / Medium。

规则覆盖 python / dotnet / java / php / ruby / node 六栈，是通用判据，不含靶场路径或参数名。

## 验证

```
$ venv/Scripts/python.exe -m py_compile src/vulnclaw/engines/web_xss_engines.py \
      src/vulnclaw/engines/web_injection_engines.py src/vulnclaw/engines/deserialization.py \
      tests/test_r20_capability_gap.py && echo COMPILE_OK
COMPILE_OK

$ venv/Scripts/python.exe -m pytest -o addopts="" tests/test_r20_capability_gap.py -q
12 passed in 2.05s
```

靶场直连实测（`venv/Scripts/python.exe _runtime_cache/tmp/capgap/probe_final.py`，
lab `http://127.0.0.1:8090`，探针口径 `eng.check(url, param, normal_resp=(st,body,hdrs), parsed_query, session=None)`）：

```
[dom_xss]    base_len=178  -> type=XSS-DOM型(dom_xss)                | sev=Medium
[cmdi_blind] base_len=30   -> type=命令注入(本地回环实锤)            | sev=Critical
[deser_dotnet] base_len=102 -> type=反序列化注入-基线错误回显          | sev=High
[deser_pickle] base_len=53  -> type=反序列化注入-基线错误回显          | sev=High
scan(): [deser_dotnet] 1 finding; [deser_pickle] 2 findings
```

## 测试

`tests/test_r20_capability_gap.py`（12 例，全 mock 无网络）：

- DOM ×3：短完整 HTML 文档仍分析 / 孤立片段仍跳过 / 开关关闭仍优先
- CMDI ×4：带外确认真实发起且拿到浮点预算 / 预算不足 fail-closed /
  带内外共用额度（两档 max_payloads 都守 `<= max_payloads`）/ 额度太小整段跳过带外
- 反序列化 ×4：dotnet 基线 / pickle 基线 / scan 被动基线 / 普通 200 页面不误报
- SSRF ×1：防回归钉死（`/ssrf` 本轮未改代码）

## 遗留风险

1. `/deser-dotnet` 由 taskgen 映射到 `deserialization` 引擎（不是 `dotnet_deserialization`），
   本次靠基线错误回显覆盖；.NET 专用引擎的主动注入路径对该静态错误页同样无能为力，未单独处理。
2. DOM XSS 命中仍是 Medium + confidence=low —— 静态特征不是实锤，需浏览器执行证实。
   真正实锤路径在 `vulnspec/runner.py:268-318` 的 `_probe_dom_xss`，但它要求浏览器后端
   （`render_available()`）且只在自己的声明路径上生效。
3. R19→R20 的对账需要 lead 侧重跑 `scripts/detect_regression.py` 确认；本任务只保证
   引擎侧能产出可被匹配到的 finding。
4. 带外确认需要目标支持出网（`curl`/`wget`/DNS）。完全离线的目标仍会漏判，
   这是带外手段的固有边界。
