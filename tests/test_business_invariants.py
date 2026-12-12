"""business_invariants 不变量判定层 + business_probe 引擎层测试。

覆盖：core/business_invariants.py（9 条不变量 + 判定器 + 计划器，三态语义）
      与 engines/business_logic_engine.py（路 C check_invariants 执行器 + scan 调度）。
末尾 TestInvariantsProductionWiring 是**生产接线守卫**（2026-10-19 补）：
钉住 check_invariants 在 phase 编排里的真实调用点，防止再次「写完好却从不生效」。
"""

import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from vulnclaw.core.business_invariants import (  # noqa: E402
    STATUS_VIOLATED,
    STATUS_HELD,
    STATUS_INCONCLUSIVE,
    get_invariant,
    to_finding,
)
# ============================================================
# 生产接线守卫（2026-10-19）
#
# 事故背景：check_invariants（business_logic_engine.py 路 C）判定逻辑 + 9 条不变量
# 全部写全并有单测，但 **src/ 下零生产调用点** —— 只有 tests 调它
# => "代码写好但从未生效"。参数级调度只走 check()（边界探针），
# 永远到不了 check_invariants。
#
# 本组守卫钉住真实挂点（五处证据，缺一即红）：
#   1 AST：phases_taskgen._generate_tasks 的 global_engines 静态列表含 "business_probe"
#      （目标级调度入口；P0-3 可达性自检因此不再需要兜底它）；
#   2 源码：phases_executor._execute_global_scan 的 else 分支真的 engine.scan(..., endpoints=...)
#      （=> scan() 路 C 拿到 _global_scan_endpoints 五源，而不是裸 target）；
#   3 AST：BusinessLogicEngine.scan 体内真的调了 check_invariants
#      （=> 调度落到真执行，而不是只会 return [] 的壳）；
#   4 驱动 _generate_tasks：产出 type=="global_scan" 且 engine=="business_probe" 任务
#      （端到端证明接线在任务流里真的出现，而不是源码里躺一行没人用）；
#   5 三态语义：check_invariants 仍以 verdict.violated 为唯一产 finding 条件
#      （held/inconclusive 绝不产 finding —— 误报控制的根）。
# ============================================================

_TASKGEN_PATH = os.path.join(SRC, "vulnclaw", "ai", "orchestration", "phases", "phases_taskgen.py")
_EXECUTOR_PATH = os.path.join(SRC, "vulnclaw", "ai", "orchestration", "phases", "phases_executor.py")
_BLE_PATH = os.path.join(SRC, "vulnclaw", "engines", "business_logic_engine.py")


def _parse(path):
    import ast as _ast
    with open(path, "r", encoding="utf-8") as fh:
        return _ast.parse(fh.read()), fh


def _find_func(tree, name):
    import ast as _ast
    for node in _ast.walk(tree):
        if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)) and node.name == name:
            return node
    return None


class TestInvariantsProductionWiring:
    """钉住 business_probe / check_invariants 的真实生产挂点。"""

    def test_global_engines_registers_business_probe(self):
        """AST：global_engines 静态列表必须含 "business_probe"（目标级调度入口）。"""
        import ast as _ast

        tree, _ = _parse(_TASKGEN_PATH)
        gen = _find_func(tree, "_generate_tasks")
        assert gen is not None, "phases_taskgen._generate_tasks 不存在"
        found = False
        for node in _ast.walk(gen):
            if not isinstance(node, _ast.Assign):
                continue
            targets = [t.id for t in node.targets if isinstance(t, _ast.Name)]
            if "global_engines" not in targets:
                continue
            for elt in _ast.walk(node.value):
                if isinstance(elt, _ast.Constant) and elt.value == "business_probe":
                    found = True
        assert found, (
            "phases_taskgen._generate_tasks 的 global_engines 未登记 business_probe："
            "check_invariants 再次沦为无生产调用点的死代码"
        )

    def test_executor_global_scan_passes_endpoints_to_scan(self):
        """源码：_execute_global_scan 必须真的 engine.scan(..., endpoints=...)。

        只登记引擎名不够 —— 若 scan() 不传 endpoints，路 C 拿到的就是裸 target，
        recon 五源端点一个都跑不到。用 AST 取真实调用节点（跨行也能查），
        避免被注释里的同名文本骗到。
        """
        import ast as _ast

        tree, _ = _parse(_EXECUTOR_PATH)
        fn = _find_func(tree, "_execute_global_scan")
        assert fn is not None, "phases_executor._execute_global_scan 不存在"
        scan_calls = [
            n for n in _ast.walk(fn)
            if isinstance(n, _ast.Call)
            and isinstance(n.func, _ast.Attribute) and n.func.attr == "scan"
            and isinstance(n.func.value, _ast.Name) and n.func.value.id == "engine"
        ]
        assert scan_calls, "_execute_global_scan 内未找到 engine.scan(...) 调用"
        has_endpoints = any(
            kw.arg == "endpoints" for c in scan_calls for kw in c.keywords
        )
        assert has_endpoints, (
            "_execute_global_scan 的 engine.scan 未传 endpoints => "
            "scan() 路 C 拿不到 _global_scan_endpoints 五源，不变量层只会跑裸 target"
        )

    def test_business_probe_scan_invokes_check_invariants(self):
        """AST：BusinessLogicEngine.scan 体内必须真的调 check_invariants。"""
        import ast as _ast

        tree, _ = _parse(_BLE_PATH)
        cls = None
        for node in _ast.walk(tree):
            if isinstance(node, _ast.ClassDef) and node.name == "BusinessLogicEngine":
                cls = node
                break
        assert cls is not None, "BusinessLogicEngine 类未找到"
        scan = None
        for node in _ast.walk(cls):
            if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)) and node.name == "scan":
                scan = node
                break
        assert scan is not None, "BusinessLogicEngine.scan 未定义"
        called = {
            n.func.attr for n in _ast.walk(scan)
            if isinstance(n, _ast.Call) and isinstance(n.func, _ast.Attribute)
        } | {
            n.func.id for n in _ast.walk(scan)
            if isinstance(n, _ast.Call) and isinstance(n.func, _ast.Name)
        }
        assert "check_invariants" in called, (
            "BusinessLogicEngine.scan 未调用 check_invariants => 目标级调度只会拿到空结果"
        )

    @pytest.mark.asyncio
    async def test_generate_tasks_emits_business_probe_global_scan(self):
        """端到端：_generate_tasks 必须产出 type=global_scan / engine=business_probe 任务。

        这一步是"接线真实存在"的运行时证据：走到真实任务生成路径，从队列里取回任务。
        桩只填 _generate_tasks 需要的 orchestrator 状态（沿用 tests/test_coverage_fallback.py
        的 _FakeSelf 体型），不触网、不调 LLM。
        """
        from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue
        from vulnclaw.ai.orchestration.phases import phases_taskgen as tg

        class _StubFilter:
            def should_skip(self, *a, **kw):
                return (False, "")

        class _FakeSelf:
            def __init__(self):
                self._recon_brief = {
                    "status": 200,
                    "tech_stack": [],
                    "url_params": ["id"],
                    "forms": [],
                    "apis": [],
                    "js_endpoints": [],
                    "crawled_endpoints": [],
                    "intel": {},
                    "param_mining": [],
                }
                self.target = "http://t/"
                self.task_queue = SmartTaskQueue()
                self.local_filter = _StubFilter()
                self.batch_processor = None
                self._a32_skipped = 0
                self._rotation_offset = 0

            async def _gen_cve_task(self):
                return None

            async def _ai_tactical_assessment(self, engine_priority):
                return None

        s = _FakeSelf()
        await tg._generate_tasks(s)
        tasks = [t.task_data for t in s.task_queue._pending_tasks.values()]
        hits = [
            td for td in tasks
            if td.get("type") == "global_scan" and td.get("engine") == "business_probe"
        ]
        assert hits, (
            "_generate_tasks 未产出 business_probe 的 global_scan 任务 => "
            "目标级接线在任务流里不存在（本项目历史事故：代码写好但从不生效）"
        )

    def test_semantics_only_violated_yields_finding(self):
        """三态语义原样保留：只有 violated 产 finding；held/inconclusive 绝不出。"""
        import inspect as _inspect

        from vulnclaw.core import business_invariants as _binv
        from vulnclaw.engines import business_logic_engine as _ble

        src = _inspect.getsource(_ble.BusinessLogicEngine.check_invariants)
        assert "verdict.violated" in src, (
            "check_invariants 未以 verdict.violated 为唯一产 finding 条件"
        )
        assert STATUS_VIOLATED == "violated"
        assert STATUS_HELD == "held" and STATUS_INCONCLUSIVE == "inconclusive"
        j = _inspect.getsource(_binv.judge)
        assert "STATUS_VIOLATED" in j and "STATUS_HELD" in j and "STATUS_INCONCLUSIVE" in j


# ---- 三态语义的行为级证据（2026-10-19 补）----
class TestInvariantTriStateSemantics:
    """三态判定在**行为层**的落地：held / inconclusive 绝不出 finding。"""

    def test_held_and_inconclusive_produce_no_findings(self):
        """构造 held 与 inconclusive 的 Verdict，to_finding 不得接手。"""
        from vulnclaw.core import business_invariants as bi

        inv = get_invariant("BL-INV-001")
        assert inv is not None
        held = bi.Verdict(inv.id, STATUS_HELD, "http://t/x", "healthy evidence")
        inc = bi.Verdict(inv.id, STATUS_INCONCLUSIVE, "http://t/x", "not decidable")
        # 判定层本身：三态只有 violated 会转 finding
        assert to_finding(held) == {}
        assert to_finding(inc) == {}
        assert to_finding(bi.Verdict(inv.id, STATUS_VIOLATED, "http://t/x", "boom")) != {}

# ============================================================
# runtime 用例（2026-10-20 补回：**真跑** check_invariants）
#
# 背景：本文件原有一组 4 条真跑 runtime 用例（原盘约 731 行，其中一条在 :689 附近
# 断言 f['engine'] == 'business_probe'），后来文件被整体覆盖成只剩接线守卫，
# 原用例不可恢复（git 对象库里也没有该文件：HEAD 不含 tests/test_business_invariants.py）。
# 本组按等价语义重写，覆盖四件事：
#   ① 命中业务不变量违例 ⇒ 产出 finding 且 engine == "business_probe"；
#   ② 正常响应（服务端正确拒绝域外值）⇒ 零 finding；
#   ③ 去重/幂等：同一 URL 重复检测不产生重复 finding（但请求确实跑了两次）；
#   ④ 非候选参数 ⇒ fail-closed，一个请求都不发。
# 与守卫用例的分工：守卫看的是「有没有接线」（AST / 源码文本），本组看的是
# 「接线跑起来到底产出什么」——前者全绿而后者红，就是本项目历史上的
# 「代码写好但从未生效」事故。
#
# 不依赖 8090 靶场：HTTP 由 monkeypatch 替换 core.scanner.safe_request 的本地
# 替身提供（_install_http_stub），零外网、零靶场占用。
# ============================================================

_ORDER_URL = "http://stub.test/shop/price?amount=100"
_NO_CANDIDATE_URL = "http://stub.test/shop/price?sku=ABC&note=hello"


def _query_of(url):
    """把 URL 的 query 解析成 dict（stub 路由内部用，纯字符串处理）。"""
    from urllib.parse import parse_qsl, urlsplit

    return dict(parse_qsl(urlsplit(str(url)).query, keep_blank_values=True))


def _install_http_stub(monkeypatch, handler):
    """用本地替身替换 safe_request，返回被调用的 (method, url) 记录表。

    只替换 **core.scanner.safe_request**：check_invariants → _inv_fetch 走的就是它
    （业务引擎在 _inv_fetch 内部 `from vulnclaw.core import scanner` 后调用），
    因此替身能截住每一条探针腿，且不产生任何真实网络流量。
    """
    from vulnclaw.core import scanner as _scanner

    calls = []

    async def _stub(url, session, method="GET", timeout=None, **kwargs):
        calls.append((str(method or "GET").upper(), str(url)))
        status, body = handler(str(url))
        return (status, body, {"content-type": "application/json"})

    monkeypatch.setattr(_scanner, "safe_request", _stub)
    return calls


def _route_accepts_out_of_domain(url):
    """坏服务端：不管金额是 -1 还是 101/102，都回同构成功语义并**原样采纳**该值。"""
    import json as _json

    val = _query_of(url).get("amount", "100")
    try:
        echoed = int(val)
    except (TypeError, ValueError):
        echoed = -1
    return 200, _json.dumps({"success": True, "amount": echoed, "order_id": "A1"})


def _route_rejects_out_of_domain(url):
    """好服务端：只接受 100，其余一律 400 + 明确拒绝措辞。"""
    import json as _json

    val = _query_of(url).get("amount", "100")
    if val != "100":
        return 400, _json.dumps(
            {"success": False, "error": "invalid amount", "code": "E_INVALID"})
    return 200, _json.dumps({"success": True, "amount": 100, "order_id": "A1"})


class TestEngineCheckInvariantsRuntime:
    """真跑 BusinessLogicEngine.check_invariants 的 4 条 runtime 用例。"""

    @pytest.mark.asyncio
    async def test_violated_invariant_yields_finding_tagged_business_probe(self, monkeypatch):
        """① 域外金额被原样采纳 ⇒ 出 finding，且 finding['engine'] == 'business_probe'。

        这是原 :689 那条断言（f['engine'] == 'business_probe'）的等价重写：
        直接下标取 f['engine']（缺失即 KeyError ⇒ 严格红），而不是 .get() 软化。
        """
        from vulnclaw.engines.business_logic_engine import BusinessLogicEngine

        calls = _install_http_stub(monkeypatch, _route_accepts_out_of_domain)
        engine = BusinessLogicEngine()
        findings = await engine.check_invariants(_ORDER_URL, session=object())

        hits = [f for f in findings
                if str(f.get("type") or "").startswith("业务逻辑-不变量违反")]
        assert hits, (
            "域外金额 -1 被服务端以同构成功语义采纳，check_invariants 未产出 finding；"
            "已发请求：%r" % (calls,))
        finding = hits[0]
        assert finding["engine"] == "business_probe"
        assert finding["url"] == "http://stub.test/shop/price"
        assert finding["parameter"] == "amount"
        # 证据必须成形（否则 finding 过不了 build_evidence_package）
        assert finding["payload_or_poc"]
        assert "BL-INV-001" in str(finding["observed_evidence"])
        assert finding["baseline_comparison"]["probe"]["status"] == 200
        assert finding["reproduce_command"].startswith("curl")
        # 真跑了 A/B 两腿：基线 amount=100 与域外 amount=-1 各一次
        assert ("GET", "http://stub.test/shop/price?amount=100") in calls
        assert ("GET", "http://stub.test/shop/price?amount=-1") in calls

    @pytest.mark.asyncio
    async def test_normal_response_yields_no_finding(self, monkeypatch):
        """② 服务端正确拒绝域外值 ⇒ 零 finding（held/inconclusive 绝不产 finding）。"""
        from vulnclaw.engines.business_logic_engine import BusinessLogicEngine

        calls = _install_http_stub(monkeypatch, _route_rejects_out_of_domain)
        engine = BusinessLogicEngine()
        findings = await engine.check_invariants(_ORDER_URL, session=object())

        assert findings == [], (
            "服务端已正确拒绝域外值，check_invariants 仍产出 %d 条 finding（误报）" % len(findings))
        # 零 finding 必须是「判过之后零」，不是「压根没发请求」蒙对的
        assert ("GET", "http://stub.test/shop/price?amount=-1") in calls, (
            "未发域外值探针腿，零 finding 不能证明判定正确；已发请求：%r" % (calls,))

    @pytest.mark.asyncio
    async def test_scan_dedups_same_endpoint_findings(self, monkeypatch):
        """③ 去重/幂等：同一端点重复检测 ⇒ 请求真跑两次，finding 只留一条。

        scan() 内部按 (type, url) 去重（business_logic_engine.py:350-355）。
        用 [url, url] 双端点驱动：发现两条 ⇒ 去重失效；域外腿只跑一次 ⇒ 其实是
        「第二次没跑」，零重复是假的。
        """
        from vulnclaw.engines.business_logic_engine import BusinessLogicEngine

        calls = _install_http_stub(monkeypatch, _route_accepts_out_of_domain)
        engine = BusinessLogicEngine()
        findings = await engine.scan(
            "http://stub.test/shop/price", object(),
            endpoints=[_ORDER_URL, _ORDER_URL])

        invariant_findings = [f for f in findings
                              if str(f.get("type") or "").startswith("业务逻辑-不变量违反")]
        # 同一端点可能同时命中多条不变量（本例 BL-INV-001 与 BL-INV-009），
        # scan() 的去重键是 (type, url) ⇒ 去重要求的是「同 type 同 url 只留一条」，
        # 而不是「整轮只有一条 finding」。
        assert invariant_findings, "两个端点都没产出 finding，去重无从谈起"
        types = [str(f.get("type") or "") for f in invariant_findings]
        assert len(types) == len(set(types)), (
            "同一 URL 重复检测产生了重复 finding（去重失效）：%r" % (types,))
        assert len(invariant_findings) < 4, (
            "2 个端点各自产出的 finding 全量保留（4 条），scan() 的 (type,url) 去重未生效")
        # 去重必须建立在「真的跑了两遍」之上，否则零重复只是「第二次没跑」
        probe_legs = [u for _m, u in calls if u.endswith("amount=-1")]
        assert len(probe_legs) == 2, (
            "域外值探针腿应随两个端点各跑一次，实际 %d 次：去重是「没跑」而不是「去重成功」"
            % len(probe_legs))
        write_a_legs = [u for _m, u in calls if u.endswith("amount=101")]
        assert len(write_a_legs) == 2, (
            "并发写 A 腿应随两个端点各跑一次，实际 %d 次" % len(write_a_legs))

    @pytest.mark.asyncio
    async def test_non_candidate_params_send_no_request(self, monkeypatch):
        """④ fail-closed：无 AMOUNT/QUANTITY/状态/幂等/归属… 候选参数 ⇒ 一个请求都不发。"""
        from vulnclaw.engines.business_logic_engine import BusinessLogicEngine

        def _forbidden(url):  # pragma: no cover - 被调用即失败
            raise AssertionError("非候选参数端点不应发任何请求，却发了：%s" % url)

        calls = _install_http_stub(monkeypatch, _forbidden)
        engine = BusinessLogicEngine()
        findings = await engine.check_invariants(_NO_CANDIDATE_URL, session=object())

        assert findings == []
        assert calls == [], "非候选参数端点仍发出 %d 条请求（fail-closed 被破坏）" % len(calls)

class TestSchemeGateGlobalEngines:
    """scheme 门守卫（2026-12-11 R10.7）：redis:// 目标裁掉 HTTP 全局引擎。

    背景：vulhub-redis e2e 实测 HTTP 引擎对 6379 空转把墙钟烧到 300s 超时。
    门逻辑提取为纯函数 _scheme_gate_global_engines（phases_taskgen）。
    """

    def test_redis_target_drops_http_engines(self):
        from vulnclaw.ai.orchestration.phases.phases_taskgen import _scheme_gate_global_engines
        kept, dropped = _scheme_gate_global_engines(
            "redis://127.0.0.1:6379/", ["redis_unauth", "info_leak", "backup_file_leak"])
        assert kept == ["redis_unauth"], "redis:// 目标应只保留协议匹配引擎，实际 kept=%r" % kept
        assert dropped == ["backup_file_leak", "info_leak"], "HTTP 引擎应被裁掉并排序，实际 dropped=%r" % dropped

    def test_http_target_pool_unchanged(self):
        from vulnclaw.ai.orchestration.phases.phases_taskgen import _scheme_gate_global_engines
        pool = ["info_leak", "backup_file_leak", "redis_unauth"]
        for t in ("http://x.example.com/", "https://x.example.com/", "", None, "ftp://odd/"):
            kept, dropped = _scheme_gate_global_engines(t, pool)
            assert kept == pool and dropped == [], "非 redis:// 目标池必须原样返回（target=%r）" % (t,)

    def test_generate_tasks_calls_scheme_gate(self):
        """AST：_generate_tasks 必须真的调用 _scheme_gate_global_engines（防死代码复发）。"""
        import ast as _ast
        tree, _ = _parse(_TASKGEN_PATH)
        gen = _find_func(tree, "_generate_tasks")
        assert gen is not None, "phases_taskgen._generate_tasks 不存在"
        calls = [
            n for n in _ast.walk(gen)
            if isinstance(n, _ast.Call)
            and isinstance(n.func, _ast.Name) and n.func.id == "_scheme_gate_global_engines"
        ]
        assert calls, "_generate_tasks 未调用 _scheme_gate_global_engines：scheme 门沦为死代码"



class TestDeepReconSchemeGate:
    """recon 侧 scheme 门守卫（2026-12-11 R10.10）：非 http(s) 目标裁掉深度侦察 HTTP 步骤。

    背景：vulhub-redis e2e 实测 FFUF 对 redis:// 烧 435s 零结果、同源爬虫 3 次重试失败。
    门逻辑提取为纯函数 _deep_recon_scheme_gate（phases_recon）。
    """

    def test_redis_target_drops_http_steps(self):
        from vulnclaw.ai.orchestration.phases.phases_recon import _deep_recon_scheme_gate
        flags = _deep_recon_scheme_gate("redis://127.0.0.1:6379/")
        assert flags == {"nuclei": False, "ffuf": False, "js": False,
                         "ports": False, "http_like": False}, flags

    def test_http_target_all_steps_pass(self):
        from vulnclaw.ai.orchestration.phases.phases_recon import _deep_recon_scheme_gate
        for t in ("http://x.example.com/", "https://x.example.com/", "x.example.com"):
            flags = _deep_recon_scheme_gate(t)
            assert all(flags[k] for k in ("nuclei", "ffuf", "js", "ports", "http_like")), (t, flags)

    def test_deep_recon_internal_calls_scheme_gate(self):
        """AST：_deep_recon_internal 必须真的调用 _deep_recon_scheme_gate（防死代码复发）。"""
        import ast as _ast
        recon_path = os.path.join(SRC, "vulnclaw", "ai", "orchestration", "phases", "phases_recon.py")
        with open(recon_path, "r", encoding="utf-8") as fh:
            tree = _ast.parse(fh.read())
        fn = None
        for node in _ast.walk(tree):
            if isinstance(node, _ast.AsyncFunctionDef) and node.name == "_deep_recon_internal":
                fn = node
                break
        assert fn is not None, "phases_recon._deep_recon_internal 不存在"
        calls = [
            n for n in _ast.walk(fn)
            if isinstance(n, _ast.Call)
            and isinstance(n.func, _ast.Name) and n.func.id == "_deep_recon_scheme_gate"
        ]
        assert calls, "_deep_recon_internal 未调用 _deep_recon_scheme_gate：scheme 门沦为死代码"
