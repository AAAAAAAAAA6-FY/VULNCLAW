# R19 verify 阶段 finding 蒸发修复记录

- 日期：2026-10-21
- 执行：teammate `verify-landing2`（原 cors-timeout 会话切角色）
- 目标：让靶场 `/struts2/action`（Struts2 OGNL 注入，Critical）与 `/ldap`（LDAP 注入，High）产出的引擎 finding 进入最终 `vulnerabilities`，不再在 verify 阶段静默蒸发。
- 靶场真值：`scripts/local_lab.py:116` → `/struts2/action?method=x` expect [Struts2, OGNL] Critical；`scripts/local_lab.py:23` → `/ldap?user=admin` expect [LDAP] High。
- R19 症状：`_runtime_cache/tmp/r19_scan.log:1326` 打出 `[未确认] Struts2 OGNL注入(数学回显) (参数: method)` 之后，该 finding 在 `r19_report.json` 的 `vulnerabilities` 中完全消失；`confirmation_funnel_summary` 里也没有 `verify_unconfirmed` / `ai_nonvuln` 任何记录（即去向不可解释）。

---

## 一、根因（四条，互相独立，必须一起修）

### 根因 1：未确认分支的判据键不存在 ⇒ finding 静默蒸发

`src/vulnclaw/ai/v100/phases/phases_verify.py` 原 `:2411-2420`：

```python
else:
    logger.info(f"   [未确认] {vuln_type} (参数: {vuln_param})")
    # 本地兜底：降级模式下未确认 != 非漏洞（LLM 投票不可信），
    # 保守保留待人工复核，避免真实漏洞被降级服务否决后丢失。
    if ai_result.get("verification_method") == "local_fallback":
        vuln["ai_verdict"] = "待人工复核（LLM降级，本地兜底未命中）"
        ...
        self._add_finding(_downgrade_unconfirmed_verdict(vuln))
```

而 `_verify_cross`（同文件 `:2590-2803`）的真实返回**恒不带** `verification_method` 键：

- 无可用模型 → `{confirmed: False, confidence: unknown, insufficient_evidence: True, ...}`（`:2621-2629`）
- 有效票不足 quorum → 同样形态，`reason` 为「验证未能完成（有效票 N/法定 M，K 路模型不可用），不得据此判定为误报」（`:2767-2780`）

只有 `verify_one` 内部的 LLM 降级（`:1990`）与预算兜底（`:2001`）分支才写该键。
⇒ R19 实际走的是「有效票不足」分支 ⇒ 既不 `_add_finding`，也不进 `pending_review`，直接从 `self.findings` 蒸发。

这条链已坐实：`phases_report.py:1030` 的 `"vulnerabilities": findings_ordered` 只来自 `self.findings`，而 `pending_review`（`:1034`）是**独立台账**，两者之间没有自动通道。

### 根因 2：判据表把 OGNL 截胡进 SQL

`_local_rule_verify` 原 `:193` 与 `_technical_signal_present` 原 `:257` 都是同一形态：

```python
if "sql" in vuln_type_l or "注入" in vuln_type:
    if any(k in ev for k in ("sql", "syntax", "mysql", "postgres", "oracle", "odbc")):
        return "sql_error_marker"
```

`type=Struts2 OGNL注入(数学回显)` 含子串「注入」⇒ 被当 SQL 处理；而它的 evidence 是数学回显（注入 OGNL `%{123+456}` 后响应回显运算结果 `579`（字面量消失、基线无）），**不含任何 SQL 关键词** ⇒ 规则恒不命中 ⇒ LLM 降级时按根因 1 蒸发。
两个判据表里 nosql 分支都排在 SQL 分支之前（注释明确 `NoSQL` 含子串 `sql` 必须优先），LDAP 分支（`:235-241` / `:174-180`）同样在前 ⇒ OGNL 分支必须插在 nosql 之后、SQL 之前。

### 根因 3：exploit 分派把 OGNL 截胡进 verify_sqli

`src/vulnclaw/core/exploit_verify.py` 原 `:1024`（`_auto_exploit`）：

```python
if "sql" in vuln_type or "注入" in vuln_type:
    sqli_result = await SafeExploit.verify_sqli(url, param, session)
```

即使前两道判据修好，`do_exploit` 路径仍会把 OGNL finding 送进 `verify_sqli` ⇒ 恒 `exploitable=False` ⇒ 走不到 `phases_verify.py:2340` 的 `elif exploit_result.get("exploitable")` 确认分支，只能落到未确认分支。
参照 2026-10-19 同类修复（命令注入因含「注入」被 SQLi 截胡，把命令分支前置，见 `:1048` 前的注释）。

### 根因 4：键位错配 —— 顶层 echo_feature 从不写

`engines/base.py:annotate_chain_info` 原 `:372-380` 只把 `_evidence_echo_signal(f)` 的结果写进 `f["chain_info"]`；而 `phases_verify.py:224` 读的是**顶层**：

```python
if vuln.get("has_response_diff") or vuln.get("echo_feature") is True:
    return True
```

⇒ 带真实回显证据的 finding 一律被判「无技术信号」。`has_response_diff` 更彻底：grep 全仓 `src/` **无任何写入点**（只有 `evidence_pack.py:134` 的白名单与 `engines/base.py:555` 的方法名），该键恒缺。

---

## 二、改动清单

写范围严格限定在 `phases_verify.py` / `exploit_verify.py` / `engines/base.py`（+ 新建测试与本文档）。`phases_taskgen.py` / `modules/recon.py` / `phases_executor.py` / `orchestrator_findings.py` 未动。type 字符串一字未改。

### 2.1 phases_verify.py

**(a) `_local_rule_verify` 新增 OGNL 分支（现 `:193-200`，原 SQL 分支顺移至 `:201-203`）**

```python
# 2026-10-21 R19 修复：OGNL/SpEL/Struts2 表达式注入的 type 含「注入」，
# 此前被下方通用 注入 分支截胡进 SQL 关键词匹配；而它的 evidence 是数学
# 回显（不含任何 SQL 词）⇒ 规则恒不命中，LLM 降级时 finding 连带丢失。
_ognl_local = ("ognl" in vuln_type_l) or ("struts" in vuln_type_l) or ("spel" in vuln_type_l) or ("表达式注入" in vuln_type)
if _ognl_local:
    if any(k in ev for k in ("ognl", "运算结果", "数学回显", "求值",
                             "%{", "${", "#{", "ognlexception", "value=")):
        return "ognl_calc_marker"
```

**(b) `_technical_signal_present` 同款分支（现 `:265-272`，插在 nosql 之后、SQL 之前）**

```python
_ognl_type = ("ognl" in vuln_type) or ("struts" in vuln_type) or ("spel" in vuln_type) or ("表达式注入" in vuln_type)
if _ognl_type:
    if any(k in evl for k in ("ognl", "运算结果", "数学回显", "求值", "%{", "${", "#{",
                               "ognlexception", "value=")):
        return True
```

**(c) 未确认分支改判据（现 `:2426-2479`）**

```python
else:
    logger.info(f"   [未确认] {vuln_type} (参数: {vuln_param})")
    _insufficient = bool(ai_result.get("insufficient_evidence"))
    _why = str(ai_result.get("reason") or "")[:200]
    if _insufficient or ai_result.get("verification_method") == "local_fallback":
        vuln["ai_verdict"] = "待人工复核（LLM降级，本地兜底未命中）"
        vuln["confidence"] = "中（本地兜底保留）"
        vuln["verify_insufficient_evidence"] = True
        self._add_finding(_downgrade_unconfirmed_verdict(vuln))
        verified_count += 1
        try:
            self._pending_review_add(kind="finding", reason="verify_unconfirmed", finding=vuln,
                                     extra={"stage": "verify_cross", "insufficient_evidence": _insufficient,
                                            "reason": _why or "验证未完成，不得据此判定为误报",
                                            "gate": "verify_unconfirmed_landing"})
        except Exception:  # noqa: BLE001,S110 - 台账失败不得影响保留
            audit_suppressed()
        logger.warning(f"   ⚠️ 验证未完成（证据不足），保守保留待复核并登记台账: {vuln_type}")
    else:
        self._funnel_bump("dropped", 1, "verify_ai_nonvuln")
        try:
            self._pending_review_add(kind="finding", reason="ai_nonvuln", finding=vuln,
                                     extra={"stage": "verify_cross", ...,
                                            "reason": _why or "多模型交叉验证判定非漏洞",
                                            "gate": "verify_unconfirmed_landing"})
        except Exception:  # noqa: BLE001,S110 - 台账失败不得影响丢弃
            audit_suppressed()
```

设计要点：

1. `insufficient_evidence`（验证基础设施不可用 / 有效票不足）**不等于误报** ⇒ 保守保留落库 + 台账，语义与 `_verify_cross` 的 `reason` 文案一致。
2. 真实误判（有有效票、模型否证）仍丢弃，但补 `_funnel_bump("dropped", ...)` 与 `ai_nonvuln` 台账，避免去向不可解释。
3. reason 名全部取 `core/pending_review.py:36-87` 的 `REASONS` 既有枚举，未自造。
4. 丢弃侧**不改 ai_verdict**：`tests/test_verify_confirm_writeback.py:361-373` 锁定四种 `ai_verdict` 白名单、`:250-260` 锁定 `_reasons(phase) == [low_confidence]`，改文案会打破既有测试；不写 `ai_verdict` 时终稿门 `_apply_final_review_gate`（`:3077-3083`）按 `_infra_fail_markers` 判为 AI 缺席 ⇒ 走 `verification_state=unbacked` 而非 `downgraded_unbacked`，行为正确。
5. `_pending_review_add` 用 try/except 包住：`tests/test_verify_loop_fixes.py` 的 `_FunnelPhase` 替身没有该方法，不能让台账写入炸掉主流程。

### 2.2 core/exploit_verify.py

**(a) 新增 `SafeExploit.verify_ognl`（现 `:804-833`）**，插在 `verify_ssti` 之后、`verify_xss` 之前：

```python
@staticmethod
async def verify_ognl(url: str, param: str, session) -> Dict[str, Any]:
    """Struts2/OGNL 表达式注入验证（计算证明，只读 GET）。
    与 verify_ssti 同机制，但探针必须用 OGNL 实际可求值的语法：
    Struts2 的 %{a+b} / ${a+b} / #{a+b}。通用模板探针（{{7*7}}）在 OGNL
    端点上不成立，会恒返回 not exploitable。
    """
    probes = [
        ("%{123+456}", "579", "Struts2/OGNL percent-brace"),
        ("${123+456}", "579", "Struts2/OGNL dollar-brace"),
        ("#{123+456}", "579", "OGNL/SpEL hash-brace"),
    ]
    if expected in text and payload not in text:
        result["exploitable"] = True
        result["method"] = "calc_proof"
```

探针值与引擎 `framework_zero_day_engines.py:412-417` 的 `MATH_HITS` 保持一致（`%{123+456}` → `579`），保证复算与首次检出同构。

**(b) `_auto_exploit` 新增 OGNL 分支（现 `:1056-1063`）**，位置在 `danger_guard.require_approval`（`:1038`）通过之后、SQL 分支（`:1064`）之前：

```python
if "ognl" in vuln_type or "struts" in vuln_type or "spel" in vuln_type:
    ognl_result = await SafeExploit.verify_ognl(url, param, session)
    if not ognl_result.get("exploitable"):
        ognl_result = await SafeExploit.verify_ssti(url, param, session)
    return ognl_result
```

**未绕过权限门卫**：分支放在 `guard.require_approval` 之后，靶场回环地址仍由 `[lab-exempt]` 放行（实测日志 `[lab-exempt] exploit_verify allowed on LOCAL loopback target`）。探针是只读 GET（纯计算回显，无命令执行 / 无文件读写）。

### 2.3 engines/base.py

`annotate_chain_info` 内补写顶层键（现 `:372-385`），`chain_info` 结构保持不变：

```python
echo_feature = _evidence_echo_signal(f)
# 2026-10-21 R19 修复：phases_verify._technical_signal_present 读的是**顶层**
# echo_feature / has_response_diff，而本函数此前只把判定写进 chain_info ⇒
# 键位错配使带真实回显证据的 finding（如 Struts2 OGNL 数学回显）在 verify 阶段
# 被判「无技术信号」，落到未确认分支后蒸发。chain_info 结构保持不变。
f["echo_feature"] = bool(echo_feature)
ratio = f.get("diff_ratio")
if ratio is not None and not isinstance(ratio, bool):
    try:
        f["has_response_diff"] = float(ratio) != 0.0
    except (TypeError, ValueError):
        f["has_response_diff"] = False
else:
    f["has_response_diff"] = bool(echo_feature)
```

**`enrich_finding` 本体不动**：`tests/test_evidence_pack.py:117-128` 断言 `enrich_finding(f)` 后 `echo_feature` 不在输出里，只有 `annotate_chain_info` 能补顶层键。

调用面覆盖（`phases_executor.py` 只读确认，未修改）：

- `:3192` `result = annotate_chain_info(result, target, param)` —— engine check 路径，**整体替换 result ⇒ 顶层键生效**（Struts2 OGNL 走这条路）。
- `:1561` / `:2589` `.get("chain_info")` —— bundle 与全局扫描路径只取 `chain_info`，顶层键不生效（既有语义，未改）。

---

## 三、验证

### 3.1 端到端靶场实测（http://127.0.0.1:8090 活着，真实 GET）

临时脚本 `_runtime_cache/tmp/e2e_verify_landing.py`（用完已删），链路：`engine.check()` → `annotate_chain_info()` → `phases_verify._local_rule_verify()` / `_technical_signal_present()` → `SafeExploit.auto_exploit()`。

```
=== struts2 ===
  baseline status=200 len=2
  engine.check -> type='Struts2 OGNL注入(数学回显)' severity=Critical
  annotate_chain_info: top echo_feature=True has_response_diff=True
  chain_info={"http_status": 200, "controllable_point": "param", "echo_feature": true, "chainable": false, "finding_type": "Struts2 OGNL注入(数学回显)", "version": 1}
  _local_rule_verify        -> 'ognl_calc_marker'
  _technical_signal_present -> True
  auto_exploit -> exploitable=True method='calc_proof' evidence='OGNL 计算证明（Struts2/OGNL percent-brace）：表达式 %{123+456} 被求值为 579'
=== ldap ===
  baseline status=200 len=18
  engine.check -> type='LDAP注入(通配符-全部匹配)' severity=High
  annotate_chain_info: top echo_feature=True has_response_diff=True
  chain_info={"http_status": null, "controllable_point": "param", "echo_feature": true, "chainable": false, "finding_type": "LDAP注入(通配符-全部匹配)", "version": 1}
  _local_rule_verify        -> 'ldap_error_marker'
  _technical_signal_present -> True
  auto_exploit -> exploitable=False method='none' evidence=''
EXITCODE=0
```

解读：

- Struts2 从「顶层无 echo_feature ⇒ 规则不命中 ⇒ 蒸发」变为 `ognl_calc_marker` + `auto_exploit exploitable=True`，即会在 `phases_verify.py:2340 elif exploit_result.get("exploitable")` 分支被确认为 Critical。
- LDAP 的 `ldap_error_marker` 分支本就排在 SQL 之前（一直有效），本次修复让它**不再依赖引擎顺序的运气**：顶层 `echo_feature=True` 使 `_technical_signal_present` 稳定为 True，即使 LLM 通道降级也会走 `:2399`「引擎证据充分，保守保留待复核」而非蒸发。
- LDAP 无独立 exploit 验证器（`auto_exploit` 落回 SQL 分支后仍 exploitable=False）属预期，LDAP 的判据是 `_technical_signal_present` + 引擎错误指纹。

### 3.2 新增测试

`tests/test_verify_unconfirmed_landing.py`（新建，9 个用例，LF 换行）。替身口径与 `tests/test_verify_confirm_writeback.py` 一致（`_URL` 用非回环 `fixture.local`，避开 `danger_guard` 真发请求）。覆盖：

1. `insufficient_evidence=True` 的 finding 被 `_add_finding` 落库，并带 `verify_insufficient_evidence is True`。
2. 同场景写入 `verify_unconfirmed` 台账。
3. 有有效票判非漏洞 → 不落 findings，但进 `ai_nonvuln` 台账 + funnel dropped。
4. OGNL 类型不被 SQL 截胡（`_local_rule_verify` 返回 `ognl_calc_marker`）。
5. LDAP 守恒（`_technical_signal_present` True、`ldap_error_marker`）。
6. SQL 守恒（`sql_error_marker`，SQL 分支语义不变）。
7-8. `annotate_chain_info` 顶层 `echo_feature` / `has_response_diff` 分别为 True / False。
9. `verify_ognl` 探针语法为 `%{123+456}`（URL 编码后需 `parse_qs` 解码断言）。

**踩坑记录（改测试而非改产品）**：

- 前 3 例最初用 OGNL fixture，结果全部提前命中 `:2399`「引擎证据充分」分支（日志 `WARNING phases_verify.py:2425 ⚠️ LLM未确认但引擎证据充分，保守保留待复核`），根本没走到 `:2426` 蒸发分支 ⇒ 测错分支。改用中性 fixture `_neutral_vuln()`（`type=内部信息泄露`、`evidence=响应体出现异常文本 abc123xyz`，手工探针确认 `_local_rule_verify=""` 且 `_technical_signal_present=False`）。
- `_build_test_url` 会对 payload 做 URL 编码（实测 `?method=%25%7B123%2B456%7D`），断言必须 `parse_qs` 解码后比对，不能用字面包含判断。

### 3.3 回归命令与真实输出

```
python -m pytest tests/test_verify_unconfirmed_landing.py -o addopts="" -q --tb=short -rfE
→ 9 passed in 3.61s
```

守恒套件（12 个既有文件 + 新文件）：

```
python -m pytest tests/test_verify_confirm_writeback.py tests/test_verify_phase_no_skip.py \
  tests/test_verify_loop_fixes.py tests/test_verify_double_count.py tests/test_wiring_bridges.py \
  tests/test_chain_info_echo_signal.py tests/test_evidence_pack.py tests/test_sp29_verify_signal_ldap.py \
  tests/test_lessons_bridge.py tests/test_ai_degradation_gate.py tests/test_finding_schema.py \
  tests/test_b5_convergence_gate.py tests/test_verify_unconfirmed_landing.py \
  -o addopts="" -q --tb=short -rfE
→ 268 passed in 11.02s
```

全量（后台落盘 `_runtime_cache/tmp/verify_full.log`）：

```
python -m pytest tests/ -o addopts="" -q --tb=short -rfE --continue-on-collection-errors
```

**运行异常，不是干净的失败清单**：该 log 仅 5454 bytes / 68 行，进度串停在 ```.........................[77%]``` 处即进程异常退出，**没有 summary 行、也没有任何 `FAILED` 字符串**（grep 计数为 0）。最初按进度串数出的「3 个 F」其实只是 `.F` 字符计数，不能当失败清单。

改用 `--collect-only` 拿到 6230 collected + 1 error（**已知 ImportError：tests/test_sensitive_file_severity.py:8 从 vulnclaw.engines.logic_leak_engines_2 导入 _SEV_ORDER 失败**，即任务书点名的既有病灶），再用脚本把进度串逐位对齐 collect 顺序，把 **31 个 F** 映射回测试 id 并逐条单跑复现：

| # | 测试 | 真实报错（截断） | 归因 |
|---|---|---|---|
| 1 | test_archive_budget.py::TestArchiveNestingGuard::test_persistence_collection_excludes_archives | `assert 'archive*.zip' in src, 'persistence 收集未排除 archive*.zip ⇒ 归档套娃滚雪球(2026-10-18 实测 22G)'`（:286） | core_modules/persistence.py 缺排除项，非本次改动文件 |
| 2 | test_baseline_comparison.py::test_specs_for_new_types_cover_cmdi_ssti_lfi | `Left contains one more item: ';echo $((7*7))'`（:220 AssertionError: cmdi） | _differential_specs_for 的 cmdi 分支返回 3 个 spec 而测试期望 2 个 ⇒ **该测试与 2026-10-19 既有修复未同步**；HEAD 版 exploit_verify.py 无 verify_ognl，git diff 显示 cmdi 三元组属工作区既有未提交改动 |
| 3 | test_candidate_family_wiring.py | `assert (None)`（:267） | IDOREngine.check 对纯参数名零标记响应未返回 is_candidate/method（他人 IDOR 引擎改动） |
| 4 | test_execution_controls_aiohttp.py | `assert True is False where True = IMP.CURL_CFFI_AVAILABLE`（:502） | 'curl_cffi 已可用 ⇒ 请把 impersonate 组升级为真实传输真跑' —— 本机环境依赖差异 |
| 5 | test_generated_reports_guard.py::TestReproducibleReportsAreFresh::test_reproducible_reports_match_their_generator | 整文件单跑 **3 passed，EXIT=0** | 收集顺序/并发相关偶发，重跑即过 |
| 6 | test_memory_hygiene.py | `assert 101184 <= 98304`（:151） | 'canonical MEMORY.md 已达 99 KB，超过 96 KB 上限1557 行' |
| 7 | test_recon_liveness_gate.py | `assert 36.010244846343994 < 10.0`（:280） | 死目标生成阶段耗时 36s 未短路，性能/环境相关 |
| 8 | test_layout_guard.py（4 个） | `项目目录存在 Windows 保留文件名: ['nul']`（:245）、`项目目录积攒 sqlmap 残留目录 60 个`（:267）、`OSError: [WinError 50] 不支持此操作`（:287 附近） | 仓库根脏（nul / `%SystemDrive%/` / undefined / 数十个 sqlmapoutput* / sqlmaphistory* 目录），属他人/环境产物 |
| 9 | test_re_static_guard.py（20 个） | `Failed: lief 不能 import 解析 Mach-O 单元测试 … No module named 'lief' … 请执行 pip install -e ".[re]"`（:1644） | 本机缺 lief/yara 可选依赖的 fail-loud 守卫 |

**结论：31 个 F 无一落在 phases_verify.py / exploit_verify.py 的 OGNL 分支 / engines/base.py annotate_chain_info 相关路径**（唯一擦边的 #2 属 2026-10-19 既有 cmdi 三元组与旧测试不同步）。grep 复核 exploit_verify.py 内本次改动只有两处 —— `:804 async def verify_ognl(url, param, session)` 与 `:1060 ognl_result = await SafeExploit.verify_ognl(url, param, session)`，_DIFFERENTIAL_SPECS(:139-179) 与 _differential_specs_for(:559-585) 非本次改动。

---

## 四、已知缺口与存疑

1. **LDAP 在 R19 根本没进验证队列**：`_runtime_cache/tmp/r19_scan.log` 全文只有 `:2492` 一行提到 LDAP（`scan_diff` 的「已修复: /ldap|LDAP注入(通配符-全部匹配)」），没有 `Finding queued for verification` 行；而历史轮次 `_runtime_cache/logs/all.log:130469` 有「粗筛候选本地规则命中 (ldap_error_marker): LDAP注入(通配符-全部匹配)」。⇒ LDAP 是**间歇性**丢失（更早环节的去重 / 早停），与 Struts2 的 verify 蒸发**不是同一根因**。本次修复只保证「LDAP finding 一旦进入 verify 阶段就不会蒸发」，**不保证它一定进得来**。定位更早的丢失点需要改 `phases_taskgen.py` / `modules/recon.py` / `phases_executor.py`，均在禁改范围，未做。
2. **顶层键在两条路径上不生效**：`phases_executor.py:1561`（bundle）与 `:2589`（全局扫描）只取 `.get("chain_info")`。若 LDAP finding 走的是全局扫描路径，顶层 `echo_feature` 仍不会写进去，此时靠 `_local_rule_verify` 的 `ldap_error_marker` 兜底（该分支本就在 SQL 之前，一直有效）。要彻底统一需改 `phases_executor.py`（禁改文件，未动）。
3. **全量 pytest 在 77% 处进程异常退出**（log 无 summary 行、不是干净的失败清单），但 31 个 F 已逐条归因完毕，**无一与本次改动相关**，明细见 3.3 的归因表。守恒套件 268 passed 已排除 verify / phases 路径的直接回归。
4. **未做真实 R20 全流程扫描**：R19 报告生成需完整 scan（约 4000s），本次只做引擎级端到端实测 + 单元 / 守恒测试，未跑整轮扫描。
5. **`_verify_cross` 返回契约未动**：其「单票否证」仍会返回 `confirmed=False, confidence=low`（`:2795`）⇒ 走丢弃分支 + `ai_nonvuln` 台账（有留痕、可解释），属预期行为。

---

## 五、变更文件清单

| 文件 | 改动 | 换行 |
|---|---|---|
| `src/vulnclaw/ai/v100/phases/phases_verify.py` | `_local_rule_verify` + OGNL 分支；`_technical_signal_present` + OGNL 分支；未确认分支改判据（insufficient_evidence 保留 + 双 reason 台账） | CRLF |
| `src/vulnclaw/core/exploit_verify.py` | 新增 `SafeExploit.verify_ognl`；`_auto_exploit` 新增 OGNL 分支（门卫之后、SQL 之前） | LF |
| `src/vulnclaw/engines/base.py` | `annotate_chain_info` 补顶层 `echo_feature` / `has_response_diff` | CRLF |
| `tests/test_verify_unconfirmed_landing.py` | 新建，9 用例 | LF |
| `docs/records/2026-10-21-verify-unconfirmed-landing.md` | 新建（本文档） | LF |