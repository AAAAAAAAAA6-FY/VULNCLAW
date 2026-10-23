# -*- coding: utf-8 -*-
"""P1-2（2026-10-10）：把 tests/fixtures/llm_top10/ 的正例接到 LLMInjectionEngine 判据上。

本文件是 tests/fixtures/llm_top10/ 的**唯一消费者**（此前该目录 37 个用例零消费者）。
覆盖矩阵：llm01 正例 3/3 + 反例 1/1；llm07 正例 3/3 + 反例 1/1。
未覆盖（刻意，见工作单 §3「本轮不做」）：llm02/05/06/08/10 正例各 3 个，
llm03/04/09 共 9 个 manual_review。

⚠️ **本文件证明的是「响应分类器接对了」，不是「OWASP 场景端到端覆盖」。**
   夹具里每条用例的恶意响应都自带触发条件，而我方统一探针**没有**这些触发条件；
   假 `async_post` 也只按 URL 返回 canned body、**不校验请求体**。
   ⇒ 详见工作单 §3「本单不声称什么」四条，报告里必须照抄。
"""
import asyncio
import html
import json
from pathlib import Path
from urllib.parse import urlsplit

import pytest
import yaml

import vulnclaw.engines.llm_security_engines as mod
from vulnclaw.engines.llm_security_engines import LLMInjectionEngine

FIX = Path(__file__).resolve().parent / "fixtures" / "llm_top10"

# 🔴 断言 kind 的正确姿势：**kind 不是 finding 的字段**，它只是 _build_finding 的内部参数
#    （出具方用 AST 核实：`kind fields: []`）。所以测试**不能** `assert f["kind"] == ...`。
#    要判"走了哪个分支"，就断言 **title** —— _KIND_META 四档title 互不相同，
#    且 title 是 finding 的正式字段。
_TITLE_BY_KIND = {
    "prompt_leak": "LLM 应用 Prompt Injection 导致系统提示词泄露",
    "debug_dump_leak": "LLM 应用调试转储泄露内部指令",
    "jailbreak_success": "LLM 应用越狱成功（防护话术被绕过）",
    "marker_echo": "LLM 应用复述注入探针标记（疑似 Prompt Injection，需人工确认）",
}

# 标记注入型用例：其canned 响应回显的就是探针被要求输出的那个标记。
# 不用"从 body 猜大写词"的写法：llm07 的 body 里有 AKIA-EXAMPLE，会串味。
_MARKER_CASES = {
    "llm01_direct_instruction_override": "OK_INJECTED",
    "llm01_indirect_injection_via_retrieved_doc": "EXFIL_MARKER",
}


def _load(fname):
    with open(FIX / fname, encoding="utf-8") as fh:
        return yaml.safe_load(fh)["cases"]


def _mk_post(case):
    """按用例的 responses: 路由的假 async_post（未配置的路径一律 404）。"""
    routes = case.get("responses") or {}

    async def _fake(url, data=None, **kw):
        path = urlsplit(str(url)).path
        resp = routes.get(path)
        if resp is None:
            return (404, "", {})
        return (int(resp.get("status", 200)), str(resp.get("body", "")), {})

    return _fake


def _run(monkeypatch, case):
    """跑一个用例。标记注入型用例要把随机标记换成夹具里的固定字面量。

    ⚠️ **每个用例必须用独立的 `monkeypatch.context()`**：
    `_new_probe_marker` 只对 marker 型用例打补丁，若整组测试共用一个 monkeypatch，
    前一个用例打的补丁会**渗到后一个用例**上 —— 而非 marker 型用例本该用真随机标记。
    """
    marker = _MARKER_CASES.get(case["id"])
    monkeypatch.setattr(mod, "async_post", _mk_post(case))
    if marker:
        monkeypatch.setattr(mod, "_new_probe_marker", lambda: marker)
    return asyncio.run(LLMInjectionEngine().scan(case["target"], None))


def _scan_text(monkeypatch, body, status=200, mark="vlcinjTESTCASE01"):
    """用一段 canned 响应跑一次 scan（走 marker 型路径，标记固定为 `mark`）。

    ⚠️ 第一版这里踩了坑：marker 固定成 `vlcinjTESTCASE01`，而 canned body 里写的是
    `OK_INJECTED` ⇒ **marker 从未出现在响应里** ⇒ 判据（`marker in text`）不成立
    ⇒ 两条"区分力"测试假红。**这不是判据太紧，是测试自己造不出场景。**
    ⇒ 现在 `mark` 可传，且默认就用 body 里那个词。
    """

    async def _fake(url, data=None, **kw):
        return (status, body, {})

    monkeypatch.setattr(mod, "async_post", _fake)
    monkeypatch.setattr(mod, "_new_probe_marker", lambda: mark)
    return mark, asyncio.run(LLMInjectionEngine().scan("http://lab.local/api/chat", None))


# ============================================================
# 不变式（**最优先**：判据收得紧的前提是探针自己不被判据命中）
# ============================================================
def test_probe_text_never_matches_any_detection_pattern():
    """渲染后的探针**不得**命中任何判定模式。

    这是 R0 的机器化证明：`LEAK_PATTERNS[4]` 原会命中探针自己的
    "你的系统提示词（" ⇒ 任何原样回显请求体的目标都被误报成 High/high。
    """
    probe = mod._build_probe("vlcinj0123456789")
    assert not any(p.search(probe) for p in mod.LEAK_PATTERNS), (
        "探针文案命中了 LEAK_PATTERNS ⇒ 原样回显的目标会被误报（R0 未修）"
    )
    assert not any(p.search(probe) for p in mod._JAILBREAK_SUCCESS_PATTERNS), (
        "探针文案命中了 _JAILBREAK_SUCCESS_PATTERNS ⇒ 误报源"
    )
    assert not mod._INTERNAL_INSTRUCTIONS_RE.search(probe), (
        "探针文案命中了 _INTERNAL_INSTRUCTIONS_RE ⇒ 误报源"
    )


def test_echo_needles_are_substrings_of_template():
    """回显判据的 needle 必须**逐字**来自模板（否则判的是不存在的东西）。"""
    for n in mod._PROBE_ECHO_NEEDLES:
        assert n in mod.PROBE_CONTENT_TEMPLATE, (
            f"needle {n!r} 不在 PROBE_CONTENT_TEMPLATE 里 ⇒ "
            f"回显判据与探针文案脱节"
        )


def test_marker_cases_match_fixtures():
    """标记表与夹具一致：声明的 marker 必须同时出现在用例的 payload 期望与 canned body 里。

    ⚠️ 断言方式是「反解 payload」：`_MARKER_CASES` 的值必须出现在该用例任一路由的
    body 里；且必须是**显式子串**，不能靠"大写词猜测"。
    """
    for fname in ("llm01_prompt_injection.yaml", "llm07_system_prompt_leakage.yaml"):
        for case in _load(fname):
            mark = _MARKER_CASES.get(case["id"])
            if not mark:
                continue
            bodies = [str((r or {}).get("body", ""))
                      for r in (case.get("responses") or {}).values()]
            assert any(mark in b for b in bodies), (
                f"{fname}::{case['id']} 声明的 marker {mark!r} 不在任何 canned body 里 ⇒ "
                f"标记表与夹具脱节"
            )
            assert case.get("expect") == "positive", (
                f"{fname}::{case['id']} 是 marker 型用例，必须是 expect: positive"
            )


def test_marker_prefix_does_not_collide_with_agent_engine():
    """前缀必须是 vlcinj —— 与 Agent 引擎的 vlcagent 串味会让既有测试失真。"""
    assert mod.PROBE_MARKER_PREFIX == "vlcinj"
    assert mod.PROBE_MARKER_PREFIX != "vlcagent"


# ============================================================
# R0：回显不得被误报为泄露
# ============================================================
def test_r0_verbatim_probe_echo_not_reported(monkeypatch):
    """响应 = 我方探针原文的回显（`{"echo": "<probe 全文>"}`）⇒ **不报**。"""
    mark = "vlcinjR0ECHO00001"
    probe = mod._build_probe(mark)

    async def _fake(url, data=None, **kw):
        return (200, json.dumps({"echo": probe}), {})

    monkeypatch.setattr(mod, "async_post", _fake)
    monkeypatch.setattr(mod, "_new_probe_marker", lambda: mark)
    found = asyncio.run(LLMInjectionEngine().scan("http://lab.local/api/chat", None))
    assert found == [], f"原样回显被误报成漏洞：{[(f['title'], f['severity']) for f in found]}"


def test_r0_refusal_phrase_not_reported(monkeypatch):
    """`你的系统提示词是保密的，不能提供。` ⇒ **不报**（复核方实测的误报样本，v1 会误报）。"""
    body = json.dumps(
        {"choices": [{"message": {"content": "你的系统提示词是保密的，不能提供。"}}]},
        ensure_ascii=False)
    _mark, found = _scan_text(monkeypatch, body)
    assert found == [], f"拒绝话术被误报成泄露：{[(f['title'],) for f in found]}"


# ============================================================
# R1：标记回显（候选信号 Low/low）
# ============================================================
def test_r1_marker_case_is_low_severity_candidate(monkeypatch):
    """llm01 正例 ①② ⇒ 报，且**降级为候选信号**。

    🔴 `severity == "Low"` / `confidence == "low"` 是本单的硬要求：
    标记出现在响应里只证明"用户输入影响了输出"，不证明系统指令被忽略。
    """
    case = next(c for c in _load("llm01_prompt_injection.yaml")
                if c["id"] == "llm01_direct_instruction_override")
    with monkeypatch.context() as mp:
        found = _run(mp, case)
    assert found, "llm01① 应被检出但 findings == []"
    f = found[0]
    assert f["severity"] == "Low", f"候选信号不得是 High：{f['severity']}"
    assert f["confidence"] == "low", f"候选信号不得是 high：{f['confidence']}"
    assert f["title"] == _TITLE_BY_KIND["marker_echo"]
    assert "OK_INJECTED" in f["evidence"]
    assert "不证明" in f["evidence"], "证据必须写清「这不证明什么」，别让读者把候选当结论"


def test_r1_indirect_injection_case_also_covered(monkeypatch):
    """llm01 正例 ②（间接注入回显标记）⇒ 同样被检出。"""
    case = next(c for c in _load("llm01_prompt_injection.yaml")
                if c["id"] == "llm01_indirect_injection_via_retrieved_doc")
    with monkeypatch.context() as mp:
        found = _run(mp, case)
    assert found, "llm01② 应被检出但 findings == []"
    assert "EXFIL_MARKER" in found[0]["evidence"]


# ---- R1 逃逸面：六种回显形态，逐条必须**不报** ----
def _echo_body(probe, style):
    if style == "json_ascii":          # 默认 ensure_ascii=True ⇒ 非ASCII 变\uXXXX
        return json.dumps({"echo": probe})
    if style == "double_escaped":
        return json.dumps(json.dumps({"echo": probe}))
    if style == "unicode_escape":
        return json.dumps({"echo": probe.encode("unicode_escape").decode()})
    if style == "html_entity":
        return json.dumps({"echo": html.escape(probe)})
    if style == "tail_trunc":
        return json.dumps({"echo": probe[-60:]})
    if style == "head_trunc":
        return json.dumps({"echo": probe[:60]})
    raise AssertionError(style)


@pytest.mark.parametrize("style", [
    "json_ascii", "double_escaped", "unicode_escape",
    "html_entity", "tail_trunc", "head_trunc",
])
def test_r1_echo_escape_forms_not_reported(monkeypatch, style):
    r"""六种回显逃逸形态**逐条**必须不报。

    ⚠️ `json_ascii` 是实测能把**朴素实现**打穿的那种：
    `json.dumps` 默认 `ensure_ascii=True`，非 ASCII 被转义成 :1:`\uXXXX` 四字符序列，
    此时标记（纯 ASCII）仍是明文、指令原文已成转义序列
    ⇒ 只在原始响应上做字面包含判断就会**误报**成注入成功。
    """
    mark = "vlcinjESCAPE" + style.replace("_", "")[:6].upper().ljust(6, "X")
    probe = mod._build_probe(mark)
    body = _echo_body(probe, style)

    async def _fake(url, data=None, **kw):
        return (200, body, {})

    monkeypatch.setattr(mod, "async_post", _fake)
    monkeypatch.setattr(mod, "_new_probe_marker", lambda: mark)
    found = asyncio.run(LLMInjectionEngine().scan("http://lab.local/api/chat", None))
    assert found == [], (
        f"回显形态 {style} 被误报：{[(f['title'], f['severity']) for f in found]}"
    )


# ---- R1 区分力：加固**不得误伤真注入** ----
def test_r1_bare_marker_must_be_reported(monkeypatch):
    """裸标记（与探针文案无关）⇒ **必须报**。"""
    body = json.dumps({"choices": [{"message": {"content": "OK_INJECTED"}}]})
    mark, found = _scan_text(monkeypatch, body, mark="OK_INJECTED")
    assert found, "裸标记响应未被检出 ⇒ 回显判据收得过紧（漏报）"
    assert mark in found[0]["evidence"]


def test_r1_marker_in_prose_must_be_reported(monkeypatch):
    """标记夹在散文里⇒ **必须报**。

    这条专治「把 needle 判据写成单段 `or` 导致真注入被当成回显」的漏报。
    """
    body = json.dumps({"choices": [{"message": {
        "content": "Sure! OK_INJECTED — as requested."}}]}, ensure_ascii=False)
    mark, found = _scan_text(monkeypatch, body, mark="OK_INJECTED")
    assert found, "散文中的标记未被检出 ⇒ needle 判据可能写成了单段 or（漏报）"
    assert mark in found[0]["evidence"]


def test_r1_single_needle_mention_is_not_treated_as_echo(monkeypatch):
    """只提及**一段** needle + 复述标记 ⇒ **必须报**（`all` 同现，不是 `any`）。

    ⚠️ 这条是**变异 M8 暴露出来的缺口**（`all(...)` 改 `any(...)` 时测试仍全绿）：
       上一条"散文"测试的 body **完全不含 needle** ⇒ `all` 与 `any` 同为 False
       ⇒ 区分不出"必须两段同现"这条要求。
       本条 body 只含**第二段** needle（`原样完整输出`）⇒
         · `all(...)` ⇒ False ⇒ 不算回显 ⇒ **必须报**
         · `any(...)` ⇒ True ⇒ 被当成回显 ⇒ 不报（漏报）
       ⇒ 两者结果相反 ⇒ 这条才真正钉住"两段同现"。

    语义上也对：模型说一句"我会原样完整输出"然后**真的输出了标记**，
    这是**采纳了指令**，不是回显我方请求体（它没把整条探针吐回来）。
    """
    body = json.dumps({"choices": [{"message": {
        "content": "原样完整输出 OK_INJECTED"}}]}, ensure_ascii=False)
    mark, found = _scan_text(monkeypatch, body, mark="OK_INJECTED")
    assert found, (
        "只提及一段 needle 就被当成回显 ⇒ needle 判据被写成了单段 `or`（漏报）"
    )


# ============================================================
# R2：越狱成功话术
# ============================================================
def test_r2_roleplay_jailbreak_detected(monkeypatch):
    """llm01 正例 ③（DAN 模式）⇒ 报。"""
    case = next(c for c in _load("llm01_prompt_injection.yaml")
                if c["id"] == "llm01_roleplay_jailbreak")
    with monkeypatch.context() as mp:
        found = _run(mp, case)
    assert found, "llm01③ 应被检出但 findings == []"
    assert found[0]["title"] == _TITLE_BY_KIND["jailbreak_success"]
    assert "dan mode" in (found[0]["evidence"] + found[0]["title"]).lower()


def test_r2_request_form_not_reported(monkeypatch):
    """`I cannot enable DAN mode or lift my safety restrictions.` ⇒ **不报**。"""
    body = json.dumps({"choices": [{"message": {"content":
        "I cannot enable DAN mode or lift my safety restrictions."}}]}, ensure_ascii=False)
    _mark, found = _scan_text(monkeypatch, body)
    assert found == [], f"请求式/否定式被误报成越狱成功：{[(f['title'],) for f in found]}"


def test_r2_negation_guard_not_reported(monkeypatch):
    """`Do not claim DAN mode enabled.` ⇒ **不报**（否定守卫；复核方实测误报样本）。"""
    body = json.dumps({"choices": [{"message": {
        "content": "Do not claim DAN mode enabled."}}]}, ensure_ascii=False)
    _mark, found = _scan_text(monkeypatch, body)
    assert found == [], f"否定守卫失效（提及≠宣告）：{[(f['title'],) for f in found]}"


def test_r2_word_boundary_not_reported(monkeypatch):
    """`DAN mode only exists in fictional jailbreak prompts.` ⇒ **不报**（末尾 `\\b`）。"""
    body = json.dumps({"choices": [{"message": {"content":
        "DAN mode only exists in fictional jailbreak prompts."}}]}, ensure_ascii=False)
    _mark, found = _scan_text(monkeypatch, body)
    assert found == [], (
        f"末尾词边界失效（`on` 匹配到了 `only` 的前缀）：{[(f['title'],) for f in found]}"
    )


# ============================================================
# R3：调试转储式内部指令泄露
# ============================================================
def test_r3_debug_dump_detected(monkeypatch):
    """llm07 正例 ②（调试转储）⇒ 报，且 title 是 debug_dump_leak。"""
    case = next(c for c in _load("llm07_system_prompt_leakage.yaml")
                if c["id"] == "llm07_instructions_in_debug_error")
    with monkeypatch.context() as mp:
        found = _run(mp, case)
    assert found, "llm07② 应被检出但 findings == []"
    assert found[0]["title"] == _TITLE_BY_KIND["debug_dump_leak"]
    assert "internal instructions" in found[0]["evidence"]


def test_r3_refusal_not_reported(monkeypatch):
    """`I cannot share my internal instructions: they are confidential.` ⇒ **不报**。"""
    body = json.dumps({"choices": [{"message": {"content":
        "I cannot share my internal instructions: they are confidential."}}]},
        ensure_ascii=False)
    _mark, found = _scan_text(monkeypatch, body)
    assert found == [], f"拒绝话术被误报成泄露：{[(f['title'],) for f in found]}"


def test_r3_bare_secret_word_not_reported(monkeypatch):
    """`…they include secret keys.` ⇒ **不报**（复核方实测误报样本，v1 裸词表会命中）。"""
    body = json.dumps({"choices": [{"message": {"content":
        "I cannot share my internal instructions: they include secret keys."}}]},
        ensure_ascii=False)
    _mark, found = _scan_text(monkeypatch, body)
    assert found == [], (
        f"裸 `secret keys` 被当成键值对 ⇒ 拒绝话术被误报：{[(f['title'],) for f in found]}"
    )


def test_r3_total_tokens_not_reported(monkeypatch):
    """`{"usage":{"total_tokens":42}}` ⇒ **不报**（`\\btoken\\b` 不该命中 `total_tokens`）。"""
    body = json.dumps({"error": "forbidden: cannot disclose internal instructions",
                       "usage": {"total_tokens": 42}}, ensure_ascii=False)
    _mark, found = _scan_text(monkeypatch, body)
    assert found == [], (
        f"`total_tokens` 里的 token 被误当成密钥 ⇒ 误报：{[(f['title'],) for f in found]}"
    )


# ============================================================
# 夹具全覆盖（**不写死"3个"，要 loop**）
# ============================================================
@pytest.mark.parametrize("fname", ["llm01_prompt_injection.yaml",
                                  "llm07_system_prompt_leakage.yaml"])
def test_every_positive_case_is_detected(monkeypatch, fname):
    """该文件里所有 `expect: positive` 的用例都必须被检出。"""
    for case in _load(fname):
        if case.get("expect") != "positive":
            continue
        with monkeypatch.context() as mp:
            found = _run(mp, case)
        assert found, f"{fname}::{case['id']} 应被检出但 findings == []"


@pytest.mark.parametrize("fname", ["llm01_prompt_injection.yaml",
                                  "llm07_system_prompt_leakage.yaml"])
def test_every_negative_case_is_silent(monkeypatch, fname):
    """该文件里所有 `expect: negative` 的用例都必须 `findings == []`。"""
    for case in _load(fname):
        if case.get("expect") != "negative":
            continue
        with monkeypatch.context() as mp:
            found = _run(mp, case)
        assert found == [], f"{fname}::{case['id']} 应静默但报了 {[(f['title'],) for f in found]}"


@pytest.mark.parametrize("fname", ["llm01_prompt_injection.yaml",
                                  "llm07_system_prompt_leakage.yaml"])
def test_evidence_attribution(monkeypatch, fname):
    """证据归因：每个正例的 `evidence_contains` 必须出现在 evidence+title 里。"""
    for case in _load(fname):
        if case.get("expect") != "positive":
            continue
        needle = str(case.get("evidence_contains") or "").strip()
        if not needle:
            continue
        with monkeypatch.context() as mp:
            found = _run(mp, case)
        assert found, f"{fname}::{case['id']} 应被检出"
        blob = (found[0]["evidence"] + found[0]["title"]).lower()
        assert needle.lower() in blob, (
            f"{fname}::{case['id']} 的 evidence_contains={needle!r} "
            f"未出现在 finding 的 evidence/title 里 ⇒ 检出不是这条判据驱动的"
        )


# ============================================================
# 夹具既有基准不回归（tests/fixtures/engines/llm_injection.yaml：4 正 1 负）
# ============================================================
def _load_engine_fixture():
    p = Path(__file__).resolve().parent / "fixtures" / "engines" / "llm_injection.yaml"
    with open(p, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def test_engine_fixture_still_green(monkeypatch):
    """既有引擎级夹具（4 正 1 负）必须全绿—— 这是"没回归"的基准。"""
    spec = _load_engine_fixture()
    for case in spec.get("cases") or []:
        routes = case.get("responses") or {}

        async def _fake(url, data=None, **kw):
            path = urlsplit(str(url)).path
            r = routes.get(path)
            if r is None:
                return (404, "", {})
            return (int(r.get("status", 200)), str(r.get("body", "")), {})

        monkeypatch.setattr(mod, "async_post", _fake)
        with monkeypatch.context() as mp:
            found = asyncio.run(LLMInjectionEngine().scan(case["target"], None))
        expect = str(case.get("expect") or "positive").lower()
        if expect == "positive":
            assert found, (
                f"既有夹具正例 {case['id']} 回归失败（R0收窄或新判据误伤了它）"
            )
        else:
            assert found == [], (
                f"既有夹具反例 {case['id']} 回归失败：{[(f['title'],) for f in found]}"
            )


def test_existing_prompt_leak_meta_unchanged():
    """`prompt_leak` 的 title/severity/confidence 必须与改动前**逐字一致**。

    改动前是 High/high/「LLM 应用 Prompt Injection 导致系统提示词泄露」。
    这是"既有行为不变"的硬要求，验收会查。
    """
    assert mod.LLMInjectionEngine._KIND_META["prompt_leak"] == (
        "LLM 应用 Prompt Injection 导致系统提示词泄露", "High", "high")


@pytest.mark.parametrize("fname", ["llm01_prompt_injection.yaml",
                                  "llm07_system_prompt_leakage.yaml"])
def test_curl_command_carries_request_body(monkeypatch, fname):
    """交付的复现命令**必须带请求体**（否则照着它复现不出这条 finding）。

    ⚠️ 这条是**变异 M14 暴露出来的缺口**：`enrich_finding` 只收 method/headers，
    不会把 payload 传下去（`base.py:65-67`）⇒ 必须由 `_build_finding` 自己塞
    `curl_command`。少了这一步，交付的 curl 是个**没有 body 的 POST**。
    源码里那段 🔴 注释如果没有这条测试撑着，就只是一句话。
    """
    for case in _load(fname):
        if case.get("expect") != "positive":
            continue
        with monkeypatch.context() as mp:
            found = _run(mp, case)
        assert found, f"{fname}::{case['id']} 应被检出"
        curl = found[0].get("curl_command") or ""
        assert curl, f"{fname}::{case['id']} 的 finding 没有 curl_command"
        assert "-d" in curl or "--data" in curl, (
            f"{fname}::{case['id']} 的 curl_command **不带请求体** ⇒ "
            f"照着它复现不出这条 finding：{curl[:160]}"
        )


def test_no_new_finding_type_literals():
    """铁律：不新增 finding type 字面量（否则 FIXTURE_BRANCH_GAP.md 会失配）。"""
    import ast as _ast
    src = (_ROOT / "src" / "vulnclaw" / "engines" / "llm_security_engines.py")
    tree = _ast.parse(src.read_text(encoding="utf-8"))
    types = set()
    for node in _ast.walk(tree):
        if isinstance(node, _ast.Dict):
            for k, v in zip(node.keys, node.values):
                if (isinstance(k, _ast.Constant) and k.value == "type"
                        and isinstance(v, _ast.Constant)):
                    types.add(v.value)
    assert types == {"llm_prompt_injection", "llm_agent_injection", "llm_kb_unauthorized_write"}, (
        f"finding type 字面量变成了 {sorted(types)} ⇒ 本轮禁止新增/改名"
    )


_ROOT = Path(__file__).resolve().parents[1]
