"""XSS 反射闸门 fail-closed 守卫（2026-11-09）。

事故：_is_param_reflected 的 except Exception 分支曾 return True，
把"探针请求失败/解析异常"当成"反射已证明"，任何网络抖动都会让 XSS 主链凭空启动。
本守卫钉住：异常 => False；正常真反射 => True；无回显 => False。
"""
import asyncio
from unittest.mock import AsyncMock, patch

import pytest

from vulnclaw.engines.web_xss_engines import XSSEngine


def _run(coro):
    return asyncio.run(coro)


class TestIsParamReflectedFailClosed:
    def test_network_exception_returns_false_not_true(self):
        eng = XSSEngine()
        with patch("vulnclaw.engines.web_xss_engines.async_get", new=AsyncMock(side_effect=OSError("network down"))):
            got = _run(eng._is_param_reflected("http://t/p", "q", (200, "hello", {}), "q=1", object()))
        assert got is False

    def test_parser_exception_returns_false(self):
        eng = XSSEngine()
        with patch("vulnclaw.engines.web_xss_engines.async_get", new=AsyncMock(return_value=object())):
            got = _run(eng._is_param_reflected("http://t/p", "q", (200, "hello", {}), "q=1", object()))
        assert got is False

    def test_missing_marker_returns_false(self):
        eng = XSSEngine()
        with patch("vulnclaw.engines.web_xss_engines.async_get", new=AsyncMock(return_value=(200, "no marker here", {}))):
            got = _run(eng._is_param_reflected("http://t/p", "q", (200, "hello", {}), "q=1", object()))
        assert got is False

    def test_real_reflection_still_returns_true(self):
        eng = XSSEngine()
        async def _echo(url, **kwargs):
            import re
            m = re.search(r"test_reflect_(\d+)", url)
            return (200, "reflected test_reflect_" + (m.group(1) if m else "0000"), {})
        with patch("vulnclaw.engines.web_xss_engines.async_get", side_effect=_echo):
            got = _run(eng._is_param_reflected("http://t/p", "q", (200, "hello", {}), "q=1", object()))
        assert got is True

    def test_source_is_fail_closed_by_ast(self):
        import inspect
        src = inspect.getsource(XSSEngine._is_param_reflected)
        assert "return False" in src
        assert "except Exception as _ref_err" in src
