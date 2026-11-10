"""APISecurityEngine 速率限制前置门守卫（2026-11-09）。

事故：check() 有 _has_rate_limit_header 前置门，scan() 却对任意 API 端点
无条件调 _test_rate_limit_bypass —— 根本未启用限流的普通端点 30 并发全 200，
判据 success_rate > 0.7 and 429 not in status_codes 恒真 ⇒ 凭空产 Medium。

本守卫钉住：scan() 与 check() 口径统一；无限流头端点零 bypass 调用；
有限流头端点仍检测；fixture 正例走 check() 且带限流头，契约不破。
"""
import asyncio
import ast
import inspect
from pathlib import Path
from unittest.mock import AsyncMock, patch

from vulnclaw.engines.api_security_engines import APISecurityEngine


TARGET = "http://t/"
API_URLS = ["http://t/api/user", "http://t/api/me"]


def _run(coro):
    return asyncio.run(coro)


def _scan(header_result, bypass_result=None):
    eng = APISecurityEngine()
    with patch.object(APISecurityEngine, "_discover_graphql_endpoints", new_callable=AsyncMock, return_value=[]), \
         patch.object(APISecurityEngine, "_test_graphql_alias_dos", new_callable=AsyncMock, return_value=None), \
         patch.object(APISecurityEngine, "_discover_api_endpoints", new_callable=AsyncMock, return_value=API_URLS), \
         patch.object(APISecurityEngine, "_has_rate_limit_header", new_callable=AsyncMock, return_value=header_result) as gate, \
         patch.object(APISecurityEngine, "_test_rate_limit_bypass", new_callable=AsyncMock, return_value=bypass_result) as bypass:
        got = _run(eng.scan(TARGET, object()))
    return got, gate, bypass


class TestRateLimitScanGate:
    def test_scan_skips_bypass_when_no_rate_limit_header(self):
        got, gate, bypass = _scan(False)
        assert gate.await_count == len(API_URLS)
        assert bypass.await_count == 0, bypass.await_args_list
        assert got == [], got

    def test_scan_runs_bypass_when_rate_limit_header_present(self):
        finding = {"type": "速率限制绕过风险", "severity": "Medium"}
        got, gate, bypass = _scan(True, finding)
        assert gate.await_count == len(API_URLS)
        assert bypass.await_count == len(API_URLS)
        assert len(got) == len(API_URLS), got

    def test_scan_gate_is_per_endpoint(self):
        eng = APISecurityEngine()
        with patch.object(APISecurityEngine, "_discover_graphql_endpoints", new_callable=AsyncMock, return_value=[]), \
             patch.object(APISecurityEngine, "_test_graphql_alias_dos", new_callable=AsyncMock, return_value=None), \
             patch.object(APISecurityEngine, "_discover_api_endpoints", new_callable=AsyncMock, return_value=API_URLS), \
             patch.object(APISecurityEngine, "_has_rate_limit_header", new_callable=AsyncMock, side_effect=[False, True]) as gate, \
             patch.object(APISecurityEngine, "_test_rate_limit_bypass", new_callable=AsyncMock, return_value=None) as bypass:
            got = _run(eng.scan(TARGET, object()))
        assert gate.await_count == 2
        assert bypass.await_count == 1
        assert bypass.await_args_list[0].args[0] == API_URLS[1]
        assert got == []


def _class_method_source(name):
    path = Path(inspect.getfile(APISecurityEngine))
    src = path.read_text(encoding="utf-8")
    tree = ast.parse(src)
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == "APISecurityEngine":
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == name:
                    return src, ast.get_source_segment(src, item)
    raise AssertionError("method not found: " + name)


class TestGateSourceInvariants:
    def test_scan_gate_precedes_bypass_call(self):
        _, seg = _class_method_source("scan")
        assert "_has_rate_limit_header" in seg
        assert "_test_rate_limit_bypass" in seg
        assert seg.index("_has_rate_limit_header") < seg.index("_test_rate_limit_bypass")
        assert "if not await self._has_rate_limit_header(url, session):" in seg

    def test_check_uses_same_gate(self):
        _, seg = _class_method_source("check")
        assert "if await self._has_rate_limit_header(url, session):" in seg

    def test_fixture_positive_still_uses_check_with_rate_limit_header(self):
        fixture = Path(__file__).parent / "fixtures" / "engines" / "api_security.yaml"
        text = fixture.read_text(encoding="utf-8")
        assert "rate_limit_bypass_no_429" in text
        assert "X-RateLimit-Limit" in text
        assert "method: check" in text