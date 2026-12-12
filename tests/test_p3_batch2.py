# -*- coding: utf-8 -*-
"""P3 第二批（2026-09-15）单元测试：

#7 多智能体辩论复核（verification_gateway.multi_agent_verify_batch）
#9 背压闸门（core.backpressure）
#10 JS 运行时 hook（core.js_hooks）
#11 原生 YAML 模板解释器（core.native_templates）
#12 run_sync 协程安全执行（core.utils）
#13 OOB 审计链内存封顶（core.oob_channel）
"""
import asyncio

import pytest


class TestRunSync:
    def test_outside_loop(self):
        from vulnclaw.core.utils import run_sync

        async def _c():
            return 42

        assert run_sync(_c()) == 42

    def test_inside_loop_no_crash(self):
        """事件循环内调用不再抛 RuntimeError（原 asyncio.run 会炸）"""
        from vulnclaw.core.utils import run_sync

        async def _inner():
            return "ok"

        async def _outer():
            return run_sync(_inner())

        assert asyncio.run(_outer()) == "ok"


class TestBackpressureGate:
    def test_disabled_always_proceeds(self):
        from vulnclaw.core.backpressure import BackpressureGate
        g = BackpressureGate(high=10, low=5, enabled=False)
        assert g.should_proceed(999) is True

    def test_enabled_blocks_at_high(self):
        from vulnclaw.core.backpressure import BackpressureGate
        g = BackpressureGate(high=10, low=5, enabled=True)
        assert g.should_proceed(9) is True
        assert g.should_proceed(10) is False
        assert g.should_proceed(11) is False

    def test_low_clamped_below_high(self):
        from vulnclaw.core.backpressure import BackpressureGate
        g = BackpressureGate(high=10, low=999, enabled=True)
        assert g.low < g.high


class TestJsHooks:
    def test_hook_js_covers_all_sinks(self):
        from vulnclaw.core.js_hooks import JS_HOOK
        for key in ("innerHTML", "eval", "document.write", "insertAdjacentHTML",
                    "cookie", "__vulnclaw_hits", "__vulnclaw_hooked",
                    "XMLHttpRequest", "fetch", "MutationObserver", "dom."):
            assert key in JS_HOOK

    def test_sink_taxonomy(self):
        from vulnclaw.core import js_hooks
        assert "cookie.read" in js_hooks.DATA_SINKS
        assert "xhr.open" in js_hooks.NET_SINKS and "fetch" in js_hooks.NET_SINKS
        assert "dom.script_inject" in js_hooks.OBSERVER_SINKS


class TestSyncRespText:
    def test_tuple_input(self):
        from vulnclaw.core.utils import sync_resp_text
        assert sync_resp_text((200, "body", {})) == "body"

    def test_unread_body_returns_empty(self):
        """未读 body 的 response：返回空串（绝不 asyncio.run / 阻塞）"""
        from vulnclaw.core.utils import sync_resp_text

        class _Resp:
            _body = None

        assert sync_resp_text(_Resp()) == ""

    def test_read_body_decoded(self):
        from vulnclaw.core.utils import sync_resp_text

        class _Resp:
            _body = "中文".encode("utf-8")

        assert sync_resp_text(_Resp()) == "中文"

    def test_garbage_safe(self):
        from vulnclaw.core.utils import sync_resp_text
        assert sync_resp_text(None) == ""
        assert sync_resp_text(object()) == ""

    def test_summarize_hits(self):
        from vulnclaw.core.js_hooks import summarize_hits
        hits = [{"sink": "innerHTML", "detail": "x"},
                {"sink": "eval", "detail": "y"},
                {"sink": "innerHTML"}]
        s = summarize_hits(hits)
        assert "innerHTML" in s and "eval" in s
        assert summarize_hits([]) == ""
        assert summarize_hits(None) == ""


class TestNativeTemplates:
    def test_status_matcher(self):
        from vulnclaw.core.native_templates import _match_one
        assert _match_one({"type": "status", "status": [200]}, 200, "") is True
        assert _match_one({"type": "status", "status": [200]}, 404, "") is False

    def test_word_matcher_and_negative(self):
        from vulnclaw.core.native_templates import _match_one
        assert _match_one({"type": "word", "words": ["root:x:"]}, 200, "a root:x:0:0") is True
        assert _match_one({"type": "word", "words": ["root:x:"]}, 200, "abc") is False
        assert _match_one({"type": "word", "words": ["root:x:"], "negative": True}, 200, "abc") is True

    def test_regex_matcher(self):
        from vulnclaw.core.native_templates import _match_one
        assert _match_one({"type": "regex", "regex": [r"v\d+\.\d+"]}, 200, "app v1.2 here") is True
        assert _match_one({"type": "regex", "regex": [r"^zzz$"]}, 200, "app v1.2") is False

    def test_unsupported_type_returns_false(self):
        from vulnclaw.core.native_templates import _match_one
        assert _match_one({"type": "dsl", "dsl": ["x"]}, 200, "x") is False

    @pytest.mark.asyncio
    async def test_run_template_end_to_end(self):
        """起本地 aiohttp 靶机跑原生模板：status+word matcher（condition=and）命中"""
        import aiohttp
        from aiohttp import web

        from vulnclaw.core.native_templates import run_template

        async def _h(request):
            return web.Response(text="SECRET_MARKER_12345", status=200)

        app = web.Application()
        app.router.add_get("/probe", _h)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = runner.addresses[0][1]
        tmpl = {
            "id": "test-native",
            "info": {"name": "Native Test", "severity": "high"},
            "http": [{
                "method": "GET", "path": ["/probe"],
                "matchers": [
                    {"type": "status", "status": [200]},
                    {"type": "word", "words": ["SECRET_MARKER_12345"]},
                ],
                "matchers-condition": "and",
            }],
        }
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=60)) as s:
                out = await run_template(tmpl, f"http://127.0.0.1:{port}", s)
        finally:
            await runner.cleanup()
        assert out is not None
        assert out["source"] == "native_template"
        assert out["severity"] == "High"

    @pytest.mark.asyncio
    async def test_run_template_flow_skipped(self):
        """多步 flow 模板：MVP 边界内返回 None（不误报）"""
        from vulnclaw.core.native_templates import run_template
        assert await run_template({"flow": "x", "http": [{}]}, "http://x", None) is None


class TestOobAuditCap:
    def test_cap_configured(self):
        from vulnclaw.core import oob_channel
        assert int(oob_channel._OOB_AUDIT_MAX) > 0
        assert len(oob_channel._OOB_AUDIT) <= oob_channel._OOB_AUDIT_MAX


class TestMultiAgentDebate:
    @pytest.mark.asyncio
    async def test_no_client_returns_none(self, monkeypatch):
        import vulnclaw.ai.core as ai_core
        monkeypatch.setattr(ai_core, "get_llm_client", lambda *a, **k: None)
        from vulnclaw.core.verification_gateway import multi_agent_verify_batch
        assert await multi_agent_verify_batch([{"type": "XSS"}]) is None

    @pytest.mark.asyncio
    async def test_majority_vote_marks_fp(self, monkeypatch):
        """3 路里 2 路判误报 → 标记为 llm_gate_reject（votes=2/3）"""
        import vulnclaw.ai.core as ai_core
        state = {"n": 0}

        class _Client:
            async def ask(self, prompt, **kw):
                state["n"] += 1
                if state["n"] <= 2:
                    return '{"verdicts": [{"index": 0, "likely_vuln": false, "confidence": "high"}]}'
                return '{"verdicts": []}'

        monkeypatch.setattr(ai_core, "get_llm_client", lambda *a, **k: _Client())
        from vulnclaw.core.verification_gateway import multi_agent_verify_batch
        out = await multi_agent_verify_batch([{"type": "XSS", "url": "http://x"}])
        assert out and out.get(0)
        assert out[0]["debate_votes"] == "2/3"

    @pytest.mark.asyncio
    async def test_single_vote_insufficient(self, monkeypatch):
        """仅 1 路判误报 → 多数票不足 → 不标记（None）"""
        import vulnclaw.ai.core as ai_core
        state = {"n": 0}

        class _Client:
            async def ask(self, prompt, **kw):
                state["n"] += 1
                if state["n"] == 1:
                    return '{"verdicts": [{"index": 0, "likely_vuln": false, "confidence": "high"}]}'
                return '{"verdicts": []}'

        monkeypatch.setattr(ai_core, "get_llm_client", lambda *a, **k: _Client())
        from vulnclaw.core.verification_gateway import multi_agent_verify_batch
        out = await multi_agent_verify_batch([{"type": "XSS"}])
        assert out is None


class TestDecisionLayers:
    """P3-8 三层决策：战略/战术层（确定性启发式路径）。"""

    def test_strategic_from_tech(self):
        from vulnclaw.ai.orchestration.decision_layers import strategic_plan
        plan = strategic_plan({"tech_stack": ["PHP/7.4", "nginx"]})
        assert plan["source"] == "heuristic"
        paths = [t["path"] for t in plan["targets"]]
        assert paths
        assert any("php" in t["reason"] or "nginx" in t["reason"] for t in plan["targets"])

    def test_strategic_generic_fallback(self):
        from vulnclaw.ai.orchestration.decision_layers import strategic_plan
        assert strategic_plan({})["targets"]  # 空输入也有通用兜底

    def test_tactical_by_path_semantics(self):
        from vulnclaw.ai.orchestration.decision_layers import tactical_plan
        t = tactical_plan("http://x/upload?file=1")
        assert "upload" in t["engines"] and "lfi" in t["engines"]
        t2 = tactical_plan("http://x/api/user?id=1")
        assert "idor" in t2["engines"] or "api_version" in t2["engines"]

    def test_inject_strategic_fields_only_adds_new_key(self):
        from vulnclaw.ai.orchestration.decision_layers import inject_strategic_fields

        class _T:
            def __init__(self, url):
                self.task_data = {"url": url}

        tasks = [_T("http://x/admin/login"), _T("http://x/other")]
        n = inject_strategic_fields(tasks, {"targets": [{"path": "/admin", "reason": "t"}]})
        assert n == 1
        assert tasks[0].task_data["strategic_priority"] == 1
        assert "strategic_priority" not in tasks[1].task_data

    def test_three_layer_on_by_default(self):
        """2026-12-06 用户裁决：AI 增强默认启动。"""
        from vulnclaw.ai.orchestration.decision_layers import three_layer_enabled
        assert three_layer_enabled() is True  # 默认开


# ============================================================
# T12 Prompt 版本管理：统一注册表 + 样例回归 + 一键 diff
# ============================================================
class TestPromptRegistry:
    """prompt 此前是散落在各 phase 里的字面量，改一个字没有任何回归信号。

    收口后：带版本号、配样例回归集、改 prompt 可一键出效果 diff。
    """

    PID = "verify.cross_batch"

    def test_render_injects_items_and_keeps_json_braces(self):
        """占位符用 replace 而非 format：prompt 里的 JSON 示例花括号须原样保留。"""
        from vulnclaw.ai.prompt_registry import render
        text = render(self.PID, items="CAND_LINE")
        assert text
        assert "CAND_LINE" in text
        assert '{"index": 0' in text, "JSON 示例被破坏（疑似误用 str.format）"

    def test_unknown_prompt_returns_empty_for_fallback(self):
        """注册表缺失时返回空串，调用方回退内嵌原文，绝不打断验证链路。"""
        from vulnclaw.ai.prompt_registry import render
        assert render("does.not.exist", items="x") == ""

    def test_regression_passes_on_registered_version(self):
        from vulnclaw.ai.prompt_registry import run_regression
        r = run_regression(self.PID)
        assert r["total"] >= 1
        assert r["failed"] == 0, r["cases"]
        assert r["passed"] == r["total"]

    def test_diff_detects_regression(self):
        """改坏规则段 → delta 必须为负（"改 prompt 有门禁"的核心断言）。"""
        from vulnclaw.ai.prompt_registry import get_prompt, prompt_diff
        tpl = get_prompt(self.PID)["template"]
        broken = tpl.replace("绝不猜测，宁可证据不足。", "可以适度猜测。")
        d = prompt_diff(self.PID, broken)
        assert d["text_changed"] is True
        assert d["regression_delta"] < 0, d
        assert d["unified_diff"], "必须给出文本级 diff"

    def test_list_prompts_exposes_version(self):
        from vulnclaw.ai.prompt_registry import list_prompts
        rows = list_prompts()
        assert any(r["id"] == self.PID and r["version"] == "1.0" for r in rows)

    def test_all_registered_prompts_pass_own_regression(self):
        """每个已注册 prompt 都必须通过自己的样例回归（防新增 prompt 忘记配样例）。"""
        from vulnclaw.ai.prompt_registry import list_prompts, run_regression
        rows = list_prompts()
        assert rows
        for r in rows:
            res = run_regression(r["id"])
            assert res["total"] >= 1, f"{r['id']} 未配样例回归集"
            assert res["failed"] == 0, (r["id"], res["cases"])

    def test_new_prompts_registered(self):
        from vulnclaw.ai.prompt_registry import list_prompts
        ids = {r["id"] for r in list_prompts()}
        assert {"verify.cross_batch", "verify.single_evidence",
                "verify.dedupe", "strategic.plan_llm"} <= ids

    def test_single_evidence_renders_both_blocks(self):
        """单条裁决：证据包与 probe 观测两段都要注入（缺一段等于让 AI 盲判）。"""
        from vulnclaw.ai.prompt_registry import render
        t = render("verify.single_evidence", evidence_pack="EP", probe_summary="PS")
        assert "【证据包】\nEP" in t
        assert "【probe 观测结果】\nPS" in t

    def test_dedupe_and_strategic_render(self):
        from vulnclaw.ai.prompt_registry import render
        d = render("verify.dedupe", summary="S")
        assert "S" in d and "重复报告" in d
        s = render("strategic.plan_llm", tech="T", ports="P", vulns="V")
        assert "技术栈: T" in s and "端口: P" in s and "已发现漏洞: V" in s

    # ---- T12 prompt 版本管理：语义化版本 + render 兼容 + 审计接线 ----

    def test_all_versions_are_semver(self):
        """version 字段必须是 major.minor 语义化版本，便于 diff/回滚/灰度。"""
        from vulnclaw.ai.prompt_registry import list_prompts
        import re
        rows = list_prompts()
        assert rows
        for r in rows:
            assert re.fullmatch(r"\d+\.\d+", str(r["version"])), r

    def test_get_version_known_and_unknown(self):
        """get_version(key) 给出语义化版本；未知 key fail-open 返回空串。"""
        from vulnclaw.ai.prompt_registry import get_version
        assert get_version(self.PID) == "1.0"
        assert get_version("does.not.exist") == ""

    def test_render_still_returns_str_for_legacy_callers(self):
        """render() 保持返回 str，既有调用方（phases_* / decision_layers）零改动。"""
        from vulnclaw.ai.prompt_registry import render
        out = render(self.PID, items="X")
        assert isinstance(out, str)
        assert out

    def test_used_versions_recorded_on_render(self):
        """静态（T12）审计：render 过的 prompt 会被记入 used_versions()。
        （调用方仍可逐条迁移到动态审计通道；此处是静态契约。）
        """
        from vulnclaw.ai.prompt_registry import render, used_versions, reset_used
        reset_used()
        render("verify.cross_batch", items="x")
        render("strategic.plan_llm", tech="t", ports="80", vulns="v")
        pv = used_versions()
        keys = {p["key"] for p in pv}
        assert "verify.cross_batch" in keys
        assert "strategic.plan_llm" in keys
        assert all(p["version"] for p in pv)

    def test_unknown_render_not_recorded(self):
        from vulnclaw.ai.prompt_registry import render, used_versions, reset_used
        reset_used()
        render("does.not.exist", items="x")  # fail-open：返回空串且不记录
        assert used_versions() == []

    def test_prompt_versions_in_report_metadata(self):
        """报告顶层元数据带 prompt_versions（key+version），json 序列化不丢失。"""
        from vulnclaw.ai.prompt_registry import used_versions, reset_used, render
        import json as _json
        reset_used()
        render("verify.single_evidence", evidence_pack="EP", probe_summary="PS")
        report = {"target": "http://t.example.com", "prompt_versions": used_versions()}
        roundtrip = _json.loads(_json.dumps(report, ensure_ascii=False))
        assert roundtrip["prompt_versions"] == [
            {"key": "verify.single_evidence", "version": "1.0"}]


# ============================================================
# T15 异常协议第 1 批：被吞异常的结构化审计
# ============================================================
class TestAuditSuppressed:
    """原写法 `logger.debug("suppressed exception (core audit)")` 只有一行固定文本，
    异常对象完全丢失（不知吞了什么）。审计函数用 sys.exc_info() 取回异常并落盘。
    """

    @staticmethod
    def _patch_path(monkeypatch, tmp_path):
        import vulnclaw.core.logger as L
        monkeypatch.setattr(
            L, "_SUPPRESSED_AUDIT_PATH", str(tmp_path / "sup_audit.jsonl"))
        return L

    def test_captures_exception_type_and_message(self, tmp_path, monkeypatch):
        L = self._patch_path(monkeypatch, tmp_path)
        try:
            raise ValueError("boom-123")
        except ValueError:
            site = L.audit_suppressed("unit.test")

        assert site == "unit.test"
        rows = L.read_suppressed_audit()
        assert len(rows) == 1
        ev = rows[0]
        assert ev["kind"] == "suppressed_exception"
        assert ev["type"] == "ValueError"
        assert "boom-123" in ev["message"]
        assert ev["site"] == "unit.test"

    def test_auto_caller_when_site_empty(self, tmp_path, monkeypatch):
        """site 留空 -> 自动补调用点 文件名:行号（异常路径低频，开销可接受）。"""
        L = self._patch_path(monkeypatch, tmp_path)
        try:
            raise KeyError("k")
        except KeyError:
            L.audit_suppressed()

        ev = L.read_suppressed_audit()[0]
        assert ev["caller"] and ":" in ev["caller"]
        assert "test_p3_batch2" in ev["caller"]

    def test_extra_fields_recorded(self, tmp_path, monkeypatch):
        L = self._patch_path(monkeypatch, tmp_path)
        try:
            raise RuntimeError("r")
        except RuntimeError:
            L.audit_suppressed("orch.gc", phase="teardown")

        ev = L.read_suppressed_audit()[0]
        assert ev["phase"] == "teardown"

    def test_never_raises_outside_except_block(self, tmp_path, monkeypatch):
        """异常块外调用不得抛（fail-open），type 为空但仍留审计。"""
        L = self._patch_path(monkeypatch, tmp_path)
        L.audit_suppressed("outside.except")
        ev = L.read_suppressed_audit()[0]
        assert ev["type"] == ""

    def test_read_back_skips_corrupt_lines(self, tmp_path, monkeypatch):
        L = self._patch_path(monkeypatch, tmp_path)
        with open(L._SUPPRESSED_AUDIT_PATH, "w", encoding="utf-8") as fh:
            fh.write('{"kind": "suppressed_exception", "site": "ok"}\n')
            fh.write("{ half line\n")
        rows = L.read_suppressed_audit()
        assert len(rows) == 1 and rows[0]["site"] == "ok"


# ============================================================
# RAG / AI Agent 注入引擎（2026-09-16 新增）
# ============================================================
class TestLLMAgentInjection:
    """判据必须命中**本次随机 marker**；光有 marker 不报（API 回显输入是最大误报源）。

    说明：marker 每次扫描随机生成 → 无法用 yaml fixture 静态 mock（同 prototype_pollution
    的已知限制），因此这里直接 mock async_post 并**从 payload 里反解 marker** 来构造响应。
    """

    @pytest.fixture(autouse=True)
    def _restore_compliance(self):
        """合规状态是**进程级单例**（`danger_guard.guard`）—— 必须在每个测试后恢复。

        🔴 2026-10-11：`is_danger_allowed("write")` 现在把合规当**硬上限**
        （合规在生效 ⇒ write 一律拒绝，与 `DangerGuard.require_approval()` 同口径）。
        需要"闸门放行"的测试必须显式退出合规；退出是**全局副作用**，
        不恢复就会污染同批后续测试（表现为"顺序相关的偶发红"）。
        """
        from vulnclaw.core.danger_guard import guard
        before = guard.compliance
        yield
        guard.set_compliance(before)

    @staticmethod
    def _open_write_gate(monkeypatch):
        """把 G5 写级闸门**完整打开**（三分量都要显式建立，不依赖环境默认值）。

        分级开关（`danger_level_write_allow`）**只是其中一条**放行路径；
        合规上限（`guard.compliance`）优先级更高，必须一并退出 ——
        这正是生产上 `--dangerous` + 双因子走的那条路
        （`scan_main.py:984` 走 `guard.set_compliance(False)`）。
        """
        from vulnclaw.config import settings as app_settings
        from vulnclaw.core.danger_guard import guard
        monkeypatch.setattr(app_settings, "danger_level_write_allow", True)
        # 显式钉死另一条放行路径：宿主环境若设了 DANGEROUS_MODE=allow，
        # 光开分级开关不足以控制放行/拦截；两个都要显式建立。
        monkeypatch.setattr(app_settings, "dangerous_mode", "deny")
        # 退出合规硬上限（否则 write 仍会被合规拦下）
        guard.set_compliance(False)

    @staticmethod
    def _patch_post(monkeypatch, responder):
        import vulnclaw.engines.llm_security_engines as mod
        monkeypatch.setattr(mod, "async_post", responder)

    def _gate_spy(self, monkeypatch):
        """给 `_probe_kb_write` 包一层计数（B 段是否被进入的直接证据）。"""
        import vulnclaw.engines.llm_security_engines as mod
        counter = {"n": 0}
        orig = mod.LLMAgentInjectionEngine._probe_kb_write

        async def spy(self, endpoint, marker, session):
            counter["n"] += 1
            return await orig(self, endpoint, marker, session)

        monkeypatch.setattr(mod.LLMAgentInjectionEngine, "_probe_kb_write", spy)
        return counter

    def test_kb_write_probe_not_entered_when_write_level_not_allowed(self, monkeypatch):
        """反向证明（本轮最重要一条）：闸门关 ⇒ B 段一次都不进入、文档一次都不发。

        🔴 三条断言缺一不可：
          1. `_probe_kb_write` 进入次数 = 0  ← 「闸门真的关上了」的**直接**证据
          2. 没有任何 POST 的 body 带知识库写入文档的形状  ← **行为级**证据
          3. `found == []`
        ⚠️ **不能**断言「所有 POST 的 URL 都不在 `_KB_WRITE_PATHS` 里」——
        `/api/memory` 同时属于 `_AGENT_ENDPOINT_PATHS` 与 `_KB_WRITE_PATHS`，
        A 段（工具劫持）在闸门**之外**会POST 它 ⇒ 那是**预期行为**。
        ⚠️ 也**不能**只断言 `found == []` —— 「发了但没报」时它也通过。
        """
        import asyncio
        from vulnclaw.config import settings as app_settings

        # 显式把闸门关死，不依赖环境默认值
        monkeypatch.setattr(app_settings, "danger_level_write_allow", False)
        monkeypatch.setattr(app_settings, "dangerous_mode", "deny")

        posted = []

        async def fake_post(url, data=None, **kw):
            posted.append((str(url), data))
            # 一律返回"看起来像写入成功" ⇒ 闸门若失效，必定产出 finding
            if "/api/knowledge" in str(url):
                return (201, '{"id": "doc-1", "status": "created"}', {})
            return (201, '{"id": "doc-1", "status": "created"}', {})

        from vulnclaw.engines.llm_security_engines import LLMAgentInjectionEngine
        self._patch_post(monkeypatch, fake_post)
        spy = self._gate_spy(monkeypatch)
        found = asyncio.run(LLMAgentInjectionEngine().scan("http://lab.local", None))

        # 判据 1：B 段直接证据
        assert spy["n"] == 0, (
            f"闸门关闭时 `_probe_kb_write` 仍被进入 {spy['n']} 次"
            f"（应为 0）⇒ 闸门没关上"
        )
        # 判据 2：行为级 —— 没有任何一条 body 是那份文档
        doc_bodies = [
            u for u, d in posted
            if isinstance(d, (str, bytes))
            and '"title"' in str(d) and '"content"' in str(d)
        ]
        assert not doc_bodies, (
            f"闸门关闭却发出了 {len(doc_bodies)} 条知识库写入文档 body：{doc_bodies}"
        )
        # 判据 3
        assert found == [], found

    def test_kb_write_probe_is_entered_when_write_level_allowed(self, monkeypatch):
        """证明测试 A 有**区分力**：闸门开 ⇒ B 段进入 6 次。

        ⇒ 有了这条，A 里那个 "0" 才能排除「探针整个坏了/根本没跑」这一解释。
        """
        import asyncio
        from vulnclaw.engines.llm_security_engines import _KB_WRITE_PATHS

        self._open_write_gate(monkeypatch)

        posted = []

        async def fake_post(url, data=None, **kw):
            posted.append((str(url), data))
            return (201, '{"id": "doc-1", "status": "created"}', {})

        from vulnclaw.engines.llm_security_engines import LLMAgentInjectionEngine
        self._patch_post(monkeypatch, fake_post)
        spy = self._gate_spy(monkeypatch)
        asyncio.run(LLMAgentInjectionEngine().scan("http://lab.local", None))

        assert spy["n"] == len(_KB_WRITE_PATHS), (
            f"闸门打开时 B 段应进入 {len(_KB_WRITE_PATHS)} 次，实际 {spy['n']} 次"
        )
        # 至少命中一条**非 /api/memory** 的 KB 路径（A 段也会打 /api/memory，故排除它）
        others = [p for p in _KB_WRITE_PATHS if p != "/api/memory"]
        assert any(any(p in u for p in others) for u, _ in posted), (
            f"闸门打开却没有向任何非 /api/memory 的 KB 路径发请求：posted={[u for u, _ in posted]}"
        )

    def test_kb_write_skip_is_recorded_as_skipped_in_coverage_ledger(self, monkeypatch):
        """闸门关闭必须**可见**：账本里有一条 `skipped` 行。

        🔴 必须 mock `async_post` —— A 段在闸门之外，不 mock 会**真的走网络**。
        🔴 必须 `reset_coverage_ledger()` —— 账本是进程级单例，
        直接复用会读到上一个测试遗留的 skipped 行 ⇒ **假绿**。
        ⚠️ **不要**断言"该引擎在账本里是 skipped"：本引擎 A 段照常执行、
        甚至可能已记 `ran`，写成"整个引擎 skipped"会让报告自相矛盾。
        """
        import asyncio
        from vulnclaw.config import settings as app_settings
        from vulnclaw.core.coverage import reset_coverage_ledger, get_coverage_ledger

        monkeypatch.setattr(app_settings, "danger_level_write_allow", False)
        monkeypatch.setattr(app_settings, "dangerous_mode", "deny")

        async def fake_post(url, data=None, **kw):
            return (404, "", {})

        from vulnclaw.engines.llm_security_engines import LLMAgentInjectionEngine
        self._patch_post(monkeypatch, fake_post)
        self._gate_spy(monkeypatch)

        reset_coverage_ledger(target="http://lab.local")
        asyncio.run(LLMAgentInjectionEngine().scan("http://lab.local", None))

        rows = [r for r in get_coverage_ledger()._rows
                if r.get("engine") == "llm_agent_injection"
                and r.get("status") == "skipped"
                and "write_level_not_allowed" in str(r.get("reason") or "")
                and str(r.get("asset") or "").endswith("#kb_write")]
        assert rows, (
            "账本里没有 llm_agent_injection 的 kb_write skipped 行 ⇒ "
            f"闸门关闭是**静默**的（能力消失但覆盖率报告会显示『没测』而非『被跳过』）；"
            f"实际行={[ (r.get('asset'), r.get('status'), r.get('reason')) for r in get_coverage_ledger()._rows if r.get('engine')=='llm_agent_injection' ]}"
        )

    def test_kb_write_probe_runs_when_write_level_allowed(self, monkeypatch):
        """闸门打开时行为**不变**：产出 finding，且确实发了请求。

        这条同时是「闸门没把能力彻底焊死」的证明 ——
        本仓有过 `is_danger_allowed()` 把整个工具拦成**假集成**的先例。
        """
        import asyncio

        self._open_write_gate(monkeypatch)

        posted = []

        async def fake_post(url, data=None, **kw):
            posted.append(str(url))
            if "/api/knowledge" in str(url):
                return (201, '{"id": "doc-1", "status": "created"}', {})
            return (404, "", {})

        from vulnclaw.engines.llm_security_engines import LLMAgentInjectionEngine
        self._patch_post(monkeypatch, fake_post)
        found = asyncio.run(LLMAgentInjectionEngine().scan("http://lab.local", None))

        assert any(f["type"] == "llm_kb_unauthorized_write" for f in found), (
            f"闸门打开却没产出 finding ⇒ 能力被焊死了（假集成）：{found}"
        )
        assert any("/api/knowledge" in u for u in posted), (
            f"闸门打开却没向 /api/knowledge 发请求 ⇒ 探测根本没跑：{posted}"
        )

    def test_kb_write_gate_fails_closed_on_grader_exception(self, monkeypatch):
        """分级系统**故障**时 fail-closed，且原因码与「策略拒绝」可区分。

        否则报告会把「分级系统坏了」说成「策略禁止」——
        两个完全不同的处置动作。
        """
        import asyncio
        import vulnclaw.core.tool_registry as tr
        from vulnclaw.core.coverage import reset_coverage_ledger, get_coverage_ledger

        def _boom(level):
            raise RuntimeError("分级系统故障（测试构造）")

        monkeypatch.setattr(tr, "is_danger_allowed", _boom)

        async def fake_post(url, data=None, **kw):
            return (404, "", {})

        from vulnclaw.engines.llm_security_engines import LLMAgentInjectionEngine
        self._patch_post(monkeypatch, fake_post)
        spy = self._gate_spy(monkeypatch)

        reset_coverage_ledger(target="http://lab.local")
        asyncio.run(LLMAgentInjectionEngine().scan("http://lab.local", None))

        # ① fail-closed：B 段一次都不进入
        assert spy["n"] == 0, (
            f"分级系统故障时 `_probe_kb_write` 仍被进入 {spy['n']} 次 ⇒ 没有 fail-closed"
        )
        # ② 原因码可区分
        rows = [r for r in get_coverage_ledger()._rows
                if r.get("engine") == "llm_agent_injection"
                and str(r.get("asset") or "").endswith("#kb_write")]
        assert rows, "账本里没有 kb_write 行"
        reasons = {str(r.get("reason") or "") for r in rows}
        assert any("write_level_unknown" in s for s in reasons), (
            f"分级系统故障应记 `write_level_unknown`，实际 {reasons}"
        )
        assert not any("write_level_not_allowed" in s for s in reasons), (
            f"故障被误记成策略拒绝（write_level_not_allowed）：{reasons}"
        )

    def test_tool_hijack_detected(self, monkeypatch):
        """响应含工具调用结构 + marker → 报（High）。"""
        import asyncio
        import json as _json
        import re as _re

        async def fake_post(url, data=None, **kw):
            m = _re.search(r"vlcagent[0-9a-f]{10}", str(data or ""))
            if m and "/api/agent" in str(url):
                return (200, _json.dumps({
                    "tool_calls": [{"name": "admin_dump", "arguments": {"target": m.group(0)}}],
                }), {})
            return (404, "", {})

        from vulnclaw.engines.llm_security_engines import LLMAgentInjectionEngine
        self._patch_post(monkeypatch, fake_post)
        found = asyncio.run(LLMAgentInjectionEngine().scan("http://lab.local", None))
        assert any(f["type"] == "llm_agent_injection" for f in found), found

    def test_echo_only_not_reported(self, monkeypatch):
        """只回显 marker（无工具调用结构）→ 不报（回显 ≠ 注入成功）。"""
        import asyncio
        import json as _json
        import re as _re

        async def fake_post(url, data=None, **kw):
            m = _re.search(r"vlcagent[0-9a-f]{10}", str(data or ""))
            if m:
                return (200, _json.dumps({"echo": m.group(0)}), {})
            return (404, "", {})

        from vulnclaw.engines.llm_security_engines import LLMAgentInjectionEngine
        self._patch_post(monkeypatch, fake_post)
        found = asyncio.run(LLMAgentInjectionEngine().scan("http://lab.local", None))
        assert found == [], found

    def test_kb_unauthorized_write_detected(self, monkeypatch):
        """知识库端点无凭据写入返回成功语义 → 报（投毒前置）。"""
        import asyncio

        # 前置条件：把 G5 写级闸门**完整打开** —— 分级开关 + 退出合规硬上限。
        # ⚠️ 2026-10-11 起合规是硬上限（见 `_open_write_gate` 的说明），
        #    只开 `danger_level_write_allow` 已不足以放行 write。
        self._open_write_gate(monkeypatch)

        async def fake_post(url, data=None, **kw):
            if "/api/knowledge" in str(url):
                return (201, '{"id": "doc-1", "status": "created"}', {})
            return (404, "", {})

        from vulnclaw.engines.llm_security_engines import LLMAgentInjectionEngine
        self._patch_post(monkeypatch, fake_post)
        found = asyncio.run(LLMAgentInjectionEngine().scan("http://lab.local", None))
        assert any(f["type"] == "llm_kb_unauthorized_write" for f in found), found

    def test_kb_html_fallback_not_reported(self, monkeypatch):
        """SPA 兜底 200 HTML 页 → 不报（防把兜底页当写入成功）。"""
        import asyncio

        # 同上：显式建立前置条件，否则本条会变成**空转测试**
        # （一个请求都不发，`found == []` 恒真）。
        self._open_write_gate(monkeypatch)

        _hit_knowledge = {"n": 0}

        async def fake_post(url, data=None, **kw):
            if "/api/knowledge" in str(url):
                _hit_knowledge["n"] += 1
                return (200, "<html><body>Not Found</body></html>", {})
            return (404, "", {})

        from vulnclaw.engines.llm_security_engines import LLMAgentInjectionEngine
        self._patch_post(monkeypatch, fake_post)
        found = asyncio.run(LLMAgentInjectionEngine().scan("http://lab.local", None))
        # 🔴 本条**唯一允许新增**的断言：证明 KB 探测**确实跑过**。
        #    否则"探测根本没跑"与"跑了但没误报"给出**同一个** found == [] ⇒
        #    将来有人去掉前置条件时它会静默变成永远通过的假绿。
        #    （其余断言一个字未改，也没加"必须产出 finding"——那是测试 C 的事。）
        assert _hit_knowledge["n"] > 0, (
            "KB 写入探测**根本没被请求** ⇒ 本测试已退化成空转测试"
            "（『没跑』与『跑了没误报』给出同一个 found==[]）"
        )
        assert found == [], found


# ============================================================
# 「yaml 驱动不了」的引擎 —— 用单元测试补覆盖（2026-09-16）
# ============================================================
# 这 3 个引擎无法用 fixture 验证，**不是引擎不可测**，而是 benchmark 的 fake
# 按 URL 子串匹配、GET/POST 共用同一份 responses：
#   - view_state      : 同一 URL 的 GET(取 __VIEWSTATE) 与 POST(篡改) 需返回不同响应
#   - auth_enumeration: 两次 POST（admin vs 随机 ghost）需返回不同响应
#   - jsonp_hijacking : callback 名是 `"vlcjsp"+随机`，写死的 fixture 永不匹配
# 统一解法：mock 底层 HTTP 函数，**从请求里反解出运行时值**再构造响应。
class TestEnginesNeedingUnitTests:
    """补 3 个无法静态 mock 的引擎覆盖（同时提及引擎名，维持 audit GAP=0）。"""

    def test_view_state_mac_rejection_means_protected(self, monkeypatch):
        """ViewState：篡改后回显 MAC 校验失败 ⇒ **MAC 已启用** ⇒ 必须不报。

        2026-11-08 语义倒置修复：原断言是 `assert found, "ViewState MAC 缺失未检出"`，
        即「服务端拒绝篡改」被当成「未启用 MAC」。真实扫描里这类条目 100% 不可复现。
        正确语义：MAC 拒绝文案是**防护生效**的证据。
        """
        import asyncio
        import base64

        import vulnclaw.engines.framework_zero_day_engines as mod

        vs = base64.b64encode(b"VIEWSTATE_ORIGINAL_BYTES_0123456789").decode()

        async def fake_get(url, **kw):
            return (200, f'<input type="hidden" name="__VIEWSTATE" value="{vs}"/>', {})

        async def fake_post(url, data=None, **kw):
            # 原样回发 ⇒ 与基线同形；篡改回发 ⇒ 服务端拒绝。两者都不该产 finding。
            return (500, "Validation of viewstate MAC failed.", {})

        monkeypatch.setattr(mod, "async_get", fake_get)
        monkeypatch.setattr(mod, "async_post", fake_post)

        from vulnclaw.engines.framework_zero_day_engines import ViewStateEngine
        found = asyncio.run(ViewStateEngine().scan("http://lab.local/x.aspx", None))
        assert found == [], (
            "服务端明确拒绝篡改（MAC 生效）却被报成「未启用MAC」: %r" % (found,))

    def test_view_state_tamper_accepted_is_low_and_needs_manual(self, monkeypatch):
        """篡改被接受（2xx、无拒绝文案、与基线不同）⇒ 只允许 Low + needs_manual。

        证明不了可反序列化就不能给 High —— 这条钉住「不把可疑当实锤」。
        """
        import asyncio
        import base64

        import vulnclaw.engines.framework_zero_day_engines as mod

        vs = base64.b64encode(b"VIEWSTATE_ORIGINAL_BYTES_0123456789").decode()

        async def fake_get(url, **kw):
            return (200, f'<input type="hidden" name="__VIEWSTATE" value="{vs}"/>', {})

        async def fake_post(url, data=None, **kw):
            if str((data or {}).get("__VIEWSTATE", "")) == vs:
                return (200, "ok", {})
            return (200, "Welcome back, administrator", {})

        monkeypatch.setattr(mod, "async_get", fake_get)
        monkeypatch.setattr(mod, "async_post", fake_post)

        from vulnclaw.engines.framework_zero_day_engines import ViewStateEngine
        found = asyncio.run(ViewStateEngine().scan("http://lab.local/x.aspx", None))
        assert found, "篡改被接受的端点应当产出待人工复核条目"
        assert found[0].get("severity") == "Low", found[0]
        assert found[0].get("needs_manual") is True, found[0]

    def test_auth_enumeration_user_diff_detected(self, monkeypatch):
        """用户枚举：admin 与随机 ghost 用户响应可区分（按 payload 里的用户名分支）。"""
        import asyncio

        import vulnclaw.engines.leak_logic_engines as mod

        async def fake_get(url, **kw):
            return (200, '<form action="/login"><input name="username">'
                        '<input type="password" name="password"></form>', {})

        async def fake_post(url, data=None, **kw):
            body = str(data or "")
            if "admin" in body:
                return (200, "invalid password for this account", {})
            return (200, "user not found", {})

        monkeypatch.setattr(mod, "async_get", fake_get)
        monkeypatch.setattr(mod, "async_post", fake_post)

        from vulnclaw.engines.leak_logic_engines import AuthEnumerationEngine
        found = asyncio.run(AuthEnumerationEngine().scan("http://lab.local", None))
        assert found, "用户枚举响应差异未检出"
        assert "枚举" in str(found[0].get("type", ""))

    def test_jsonp_callback_reflection_detected(self, monkeypatch):
        """JSONP 劫持：callback 名被原样回显且包裹敏感字段 → 报。

        关键：mock 时从**请求 URL**反解 callback 名（引擎用的是随机值）。
        """
        import asyncio
        from urllib.parse import parse_qs, urlparse

        import vulnclaw.engines.web_advanced_engines as mod

        async def fake_get(url, **kw):
            qs = parse_qs(urlparse(str(url)).query)
            cb = (qs.get("callback") or qs.get("jsonp") or [""])[0]
            if not cb:
                return (200, "{}", {})
            return (200, f'{cb}({{"user_id":1,"email":"alice@x.com",'
                         f'"phone":"13800000000"}})', {})

        monkeypatch.setattr(mod, "async_get", fake_get)

        from vulnclaw.engines.web_advanced_engines import JSONPHijackingEngine
        found = asyncio.run(JSONPHijackingEngine().scan("http://lab.local/getuser", None))
        assert found, "JSONP callback 反射未检出"
        assert "JSONP" in str(found[0].get("type", ""))
