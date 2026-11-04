# -*- coding: utf-8 -*-
"""T6 执行见证（execution witness）：证明「共享判据层真的被引擎调用过」。

为什么需要这个文件（背景，勿删）：
  既有测试（test_engine_adversarial.py 的语义真值表 + AST 单一入口守卫）只能证明
  「判据语义正确」和「全仓没有第二份实现」，但断言不了「引擎运行时真的走到了
  共享层调用点」——差异样本只证明判得不同，没证明执行路径经过了共享函数。
  历史上 `_looks_like_upstream_error_page` 就发生过 ImportError 被静默吞掉、
  fallback 旧字符串表、测试照样全绿的「假接线」事故（见 http_engines.py:814-831
  的血泪注释）。本文件用 unittest.mock.patch 打 spy 包一层计数 wrapper，
  驱动引擎后断言 calls >= 1，把「接线假象」变成会炸红的测试。

见证对象（4 组）：
  1. HostHeaderEngine._test_cache_poisoning → is_shared_cacheable（经由静态委托
     `_is_shared_cacheable`，http_engines.py:922 判据行）
  2. CachePoisonEngine._analyze_cache_headers → is_shared_cacheable
     （http_engines.py:1839 / :1848，纯函数单测级驱动）
  3. WebCacheDeceptionEngine._cache_evidence → is_shared_cacheable
     （http_advanced_engines.py:250；该文件顶层已 `from ... import` 进自己命名空间，
     patch 必须打 `vulnclaw.engines.http_advanced_engines.is_shared_cacheable`）
  4. classify_origin 双接入：HostHeaderEngine._looks_like_upstream_error_page
     （http_engines.py:836）与 CachePoisonEngine._classify_response_origin
     （http_engines.py:1811）。两处都是**函数内延迟 import** ⇒ 每次调用都重新
     `from vulnclaw.core.response_origin import classify_origin` ⇒ patch 必须打
     源头属性 `vulnclaw.core.response_origin.classify_origin`。

负向对照（test_witness_counts_zero_for_bypassing_caller，强制）：
  一个刻意不调用共享层的旁路实现跑同一个见证 wrapper，断言 calls == 0 ——
  证明见证机制真的在数调用，而不是恒绿。

红线：全部 mock/本地构造；唯一 IO 是 aiohttp TestServer（127.0.0.1 回环，与
test_engine_adversarial.py 同款）——零外网、零真实 LLM、零浏览器（不起 playwright、
不启 OOB 监听器）。
"""

from unittest import mock

import pytest
import pytest_asyncio
from aiohttp import ClientSession, ClientTimeout, web
from aiohttp.test_utils import TestServer

# ---------------------------------------------------------------------------
# 共享 fixture（与 test_engine_adversarial.py 同款，不发明第四种驱动方式）
# ---------------------------------------------------------------------------


@pytest_asyncio.fixture
async def session():
    async with ClientSession(timeout=ClientTimeout(total=20)) as s:
        yield s


def _build_witness_app():
    """最小回环靶场：一个带 public/max-age=60 缓存头的 200 页 + 一个 CF 风格边缘错误页。

    - /witness/cacheable：Cache-Control: public, max-age=60 ⇒ is_shared_cacheable
      判 True ⇒ `_test_cache_poisoning` 走到 http_engines.py:922 的判据行并产
      Medium 'Host 头缓存投毒（潜在）' finding；
    - /witness/edge-error：409 + Cloudflare 边缘错误页措辞 ⇒ classify_origin 判
      edge（探针实测 source='edge'）⇒ `_looks_like_upstream_error_page` 走到
      共享来源层。
    """

    async def _cacheable(request):
        return web.Response(
            text="<html><body><h1>OK</h1><p>cacheable</p></body></html>",
            headers={"Cache-Control": "public, max-age=60"},
        )

    async def _edge_error(request):
        host = str(request.headers.get("Host", ""))
        return web.Response(
            status=409,
            text=(
                "<html><head><title>Error | " + host + " | Cloudflare</title></head>"
                "<body><h1>Bad request syntax</h1>"
                "<p>Cloudflare Ray ID: 8a1b2c3d4e5f</p></body></html>"
            ),
        )

    app = web.Application()
    app.router.add_get("/witness/cacheable", _cacheable)
    app.router.add_get("/witness/edge-error", _edge_error)
    return app


@pytest_asyncio.fixture
async def witness_base():
    server = TestServer(_build_witness_app())
    await server.start_server()
    base = f"http://127.0.0.1:{server.port}"
    try:
        yield base
    finally:
        await server.close()


# ---------------------------------------------------------------------------
# 1) HostHeaderEngine._test_cache_poisoning 见证 is_shared_cacheable
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_host_header_engine_calls_is_shared_cacheable(witness_base, session):
    """patch http_engines.is_shared_cacheable 打计数 spy，驱动 scan，断言 calls >= 1。

    驱动采用真实站点级（scan → _test_cache_poisoning → 判据行 http_engines.py:922），
    与 test_engine_adversarial.py::test_host_header_no_fp_on_no_store_cache 同款：
    HostHeaderEngine 直接实例化，收缩探测面（MALICIOUS_HOSTS/VIRTUAL_HOSTS 置空），
    避免 scan 里其它探测分支拖慢用例。
    """
    from vulnclaw.engines import http_engines
    from vulnclaw.engines.http_engines import HostHeaderEngine

    eng = HostHeaderEngine()
    eng.MALICIOUS_HOSTS = []
    eng.VIRTUAL_HOSTS = []

    real = http_engines.is_shared_cacheable
    calls: list = []

    def _spy(cache_control):
        calls.append(cache_control)
        return real(cache_control)  # 语义保持：判据行为不变，只旁路记录

    with mock.patch.object(http_engines, "is_shared_cacheable", side_effect=_spy):
        findings = await eng.scan(f"{witness_base}/witness/cacheable", session)

    # 见证断言：共享判据在真实引擎执行路径上至少被调用一次
    assert calls, (
        "HostHeaderEngine.scan 未经过共享判据 is_shared_cacheable —— "
        "疑似本地复刻判据或接线假象（历史事故：ImportError 被静默吞掉走 fallback）"
    )
    # 语义断言：回环靶场带 public, max-age=60 ⇒ 判 True ⇒ 应产出缓存投毒 finding
    assert any(f.get("type") == "Host 头缓存投毒（潜在）" for f in findings), (
        f"public/max-age=60 端点未产出 Host 头缓存投毒 finding: {findings}"
    )
    # 传入值断言：spy 看到的必须是响应里真实的 Cache-Control 值
    assert any("max-age=60" in str(c) for c in calls), (
        f"spy 收到的 cache_control 不含靶场响应头实际值: {calls}"
    )


# ---------------------------------------------------------------------------
# 2) CachePoisonEngine._analyze_cache_headers 见证 is_shared_cacheable
# ---------------------------------------------------------------------------


def test_cache_poisoning_engine_calls_shared_judge():
    """patch 后调 _analyze_cache_headers，断言共享判据被调且 public/可缓存分支命中。

    纯函数单测级驱动：_analyze_cache_headers(headers) 不做 IO，
    内部 L1839 与 L1848 两处直接调模块级 is_shared_cacheable。
    """
    from vulnclaw.engines import http_engines
    from vulnclaw.engines.http_engines import CachePoisonEngine

    eng = CachePoisonEngine()

    real = http_engines.is_shared_cacheable
    calls: list = []

    def _spy(cache_control):
        calls.append(cache_control)
        return real(cache_control)

    # CachePoisonEngine 与 is_shared_cacheable 同模块（http_engines.py）⇒
    # 函数体里的名字查找走模块全局 ⇒ patch http_engines 命名空间即可命中。
    with mock.patch.object(http_engines, "is_shared_cacheable", side_effect=_spy):
        public_hit = eng._analyze_cache_headers({"Cache-Control": "public, max-age=60"})
        max_age_hit = eng._analyze_cache_headers({"Cache-Control": "max-age=3600"})
        denied = eng._analyze_cache_headers({
            "Cache-Control": "private, max-age=0, no-store, no-cache, must-revalidate"
        })

    assert calls, (
        "CachePoisonEngine._analyze_cache_headers 未经过共享判据 is_shared_cacheable"
    )
    # L1839 public 分支：public + 语义可缓存 ⇒ Medium finding
    assert public_hit is not None and "public" in str(public_hit.get("type")), (
        f"public/max-age=60 未命中 L1839 public 分支: {public_hit}"
    )
    # L1848 兜底分支：无 public 但语义可缓存 ⇒ 仍产 finding
    assert max_age_hit is not None, (
        f"max-age=3600 未命中 L1848 兜底分支: {max_age_hit}"
    )
    # 否决词语义：no-store/private/max-age=0 判 False ⇒ 不产缓存投毒 finding
    assert denied is None, f"no-store/private 响应被误判为可缓存: {denied}"
    # 传入值断言
    assert any("public, max-age=60" in str(c) for c in calls)
    assert any("must-revalidate" in str(c) for c in calls)


# ---------------------------------------------------------------------------
# 3) WebCacheDeceptionEngine._cache_evidence 见证 is_shared_cacheable
# ---------------------------------------------------------------------------


def test_web_cache_deception_calls_shared_judge():
    """patch http_advanced_engines 命名空间的 is_shared_cacheable（该文件顶层已
    from-import 进自己的模块全局 ⇒ patch http_engines 处对它无效），驱动
    _cache_evidence，断言 spy 被调且 cache-control 证据按共享判据语义进出。
    """
    from vulnclaw.engines import http_advanced_engines
    from vulnclaw.engines.base import CaseInsensitiveDict
    from vulnclaw.engines.http_advanced_engines import WebCacheDeceptionEngine

    eng = WebCacheDeceptionEngine()

    real = http_advanced_engines.is_shared_cacheable
    calls: list = []

    def _spy(cache_control):
        calls.append(cache_control)
        return real(cache_control)

    with mock.patch.object(
        http_advanced_engines, "is_shared_cacheable", side_effect=_spy
    ):
        denied = eng._cache_evidence(CaseInsensitiveDict({
            "cache-control": "private, max-age=0, no-store, no-cache, must-revalidate"
        }))
        allowed = eng._cache_evidence(CaseInsensitiveDict({
            "cache-control": "public, max-age=60"
        }))

    assert calls, (
        "WebCacheDeceptionEngine._cache_evidence 未经过共享判据 is_shared_cacheable"
    )
    assert not any("cache-control" in e for e in denied), (
        f"private/no-store 响应被当成可缓存证据（共享判据语义未生效）: {denied}"
    )
    assert any("cache-control" in e for e in allowed), (
        f"public/max-age=60 未被识别为可缓存证据: {allowed}"
    )


# ---------------------------------------------------------------------------
# 4) classify_origin 双接入见证
# ---------------------------------------------------------------------------


def test_response_origin_witness():
    """patch 源头 `vulnclaw.core.response_origin.classify_origin` 打计数 spy，
    分别驱动两个已接入引擎的判据方法，断言每次都真的拿到了共享来源层。

    为什么 patch 源头属性：两处消费都是**函数内延迟 import**
    （http_engines.py:832 与 :1808 的 `from vulnclaw.core.response_origin import
    SOURCES, classify_origin`）⇒ 每次调用重新绑定 ⇒ 打源头属性才被每次 import
    拿到；打 `vulnclaw.engines.http_engines.classify_origin` 是无效 patch。
    """
    from vulnclaw.core import response_origin
    from vulnclaw.core.response_origin import SOURCES
    from vulnclaw.engines.http_engines import CachePoisonEngine, HostHeaderEngine

    _APPLICATION, _EDGE, _GENERIC_ERROR, _UNKNOWN = SOURCES

    real = response_origin.classify_origin
    calls: list = []

    def _spy(status, text, headers=None, template_id=""):
        # 截断到 200：cf_body 里 "Bad request syntax" 位于 ~90 字符处，
        # 80 截断会让「传入值断言」永远找不到锚点（实测踩坑）
        calls.append((status, str(text)[:200], template_id))
        return real(status, text, headers, template_id)

    cf_body = (
        "<html><head><title>Error | cache-test-1.com | Cloudflare</title></head>"
        "<body><h1>Bad request syntax</h1>"
        "<p>Cloudflare Ray ID: 8a1b2c3d4e5f</p></body></html>"
    )

    with mock.patch.object(
        response_origin, "classify_origin", side_effect=_spy
    ):
        # 接入①：HostHeaderEngine._looks_like_upstream_error_page（http_engines.py:836）
        edge_page = HostHeaderEngine._looks_like_upstream_error_page(
            409, cf_body, None
        )
        # 接入②：CachePoisonEngine._classify_response_origin（http_engines.py:1811）
        origin = CachePoisonEngine._classify_response_origin(409, cf_body, None)

    assert calls, (
        "两个引擎判据方法均未经过共享来源层 classify_origin —— 疑似 fallback "
        "旧字符串表（历史事故：ImportError 静默降级 ⇒ 测试照样全绿的假接线）"
    )
    assert len(calls) >= 2, (
        f"两个接入点应各触发至少一次共享层调用，实际 {len(calls)} 次: {calls}"
    )
    # 语义断言：CF 边缘错误页必须被共享层判为 edge（探针实测 source='edge'）
    assert edge_page is True, (
        f"CF 409 边缘错误页未被 _looks_like_upstream_error_page 判为边缘页: {edge_page}"
    )
    assert origin is not None and origin.source == _EDGE, (
        f"_classify_response_origin 未返回 edge 来源: {origin}"
    )
    # 传入值断言：spy 看到的就是引擎传给共享层的响应事实
    assert any(status == 409 and "Bad request syntax" in body for status, body, _ in calls), (
        f"spy 收到的 (status, text) 不含靶场 409 边缘页事实: {calls}"
    )


# ---------------------------------------------------------------------------
# 5) 负向对照：见证机制必须能抓到「0 次调用」——不许恒绿
# ---------------------------------------------------------------------------


def test_witness_counts_zero_for_bypassing_caller():
    """刻意写一个**不调用共享层**的旁路判据，用与上面完全相同的 spy wrapper 驱动，
    断言 calls == 0 —— 证明见证机制真的在数调用（若 spy 接线错了，这里会恒绿）。

    纯测试内自检，不改源码：http_engines 模块名的 patch 范围只在 with 块内，
    旁路类根本不引用它。
    """
    from vulnclaw.engines import http_engines

    real = http_engines.is_shared_cacheable
    calls: list = []

    def _spy(cache_control):
        calls.append(cache_control)
        return real(cache_control)

    class _BypassCacheJudge:
        """负向样本：本地复刻旧子串判据（判据守卫禁止出现在 src/，测试目录不在
        AST 扫描范围），模拟「引擎没走共享层」的世界线。"""

        def analyze(self, cache_control: str):
            # 旧子串判据（共享层上线前的世界线）——故意不调 is_shared_cacheable
            lowered = (cache_control or "").lower()
            return "public" in lowered or "max-age" in lowered

    bypass = _BypassCacheJudge()

    with mock.patch.object(http_engines, "is_shared_cacheable", side_effect=_spy):
        # 旁路实现自由运行：它的子串判据会「判出结果」，但共享层一次都没被调
        r1 = bypass.analyze("public, max-age=60")
        r2 = bypass.analyze("private, max-age=0, no-store")

    # 旁路实现自己产出了判定（说明它真的跑了）
    assert r1 is True and r2 is True, (
        f"负向样本自身判定异常（子串判据应双 True）: {r1}, {r2}"
    )
    # 见证计数为 0：同样的 patch 对不调用共享层者抓到零调用 —— 机制有效
    assert calls == [], (
        f"负向对照失败：旁路实现竟触发了共享层调用 {calls} —— witness 接线有误，"
        "本文件的见证断言不可信"
    )
