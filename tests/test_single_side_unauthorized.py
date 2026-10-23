# -*- coding: utf-8 -*-
"""单侧未授权证明（IDOR/BOLA）测试：2026-10-19。

覆盖：① 匿名命中私有标记产出 finding ② 无私有标记 fail-closed ③ 非 ID 候选参数 fail-closed
④ 网络失败 fail-closed ⑤ diagnose() 在 id_a=None 时走单侧分支 ⑥ 双身份路径行为不变。
"""
from typing import Any, Dict
import pytest

from vulnclaw.engines.biz_oracle_engines import DualSessionOracleEngine


class _StubIdent:
    """最小替身：只提供 anon 与 request。"""

    def __init__(self, status: int = 200, body: str = ""):
        self.anon = True
        self._status = status
        self._body = body
        self.calls = []

    async def request(self, identity, method, url, timeout=10, **kwargs):
        self.calls.append((identity, method, url))
        return self._status, self._body, {}

    @property
    def identity_a(self):
        return None

    @property
    def identity_b(self):
        return "oracle_anon"


def _eng():
    return DualSessionOracleEngine()


@pytest.mark.asyncio
async def test_positive_anonymous_read_private_marks():
    ident = _StubIdent(200, "<pre>admin: admin@corp.local / role=owner</pre>")
    f = await _eng()._single_side_unauthorized(
        "http://t.example/idor?id=1", "id", ident.identity_b, ident)
    assert f is not None
    assert f["type"].startswith("IDOR/BOLA-未授权访问")
    assert f["severity"] in ("Low", "Medium", "High", "Critical")
    assert "email" in f["evidence"]
    assert f["verification_method"] == "single_side_unauthorized_probe"
    assert "单侧" in f["evidence"]


@pytest.mark.asyncio
async def test_negative_public_shell_no_marks():
    ident = _StubIdent(200, "<html>hello public page</html>")
    f = await _eng()._single_side_unauthorized(
        "http://t.example/idor?id=1", "id", ident.identity_b, ident)
    assert f is None  # 公开壳绝不产出


@pytest.mark.asyncio
async def test_negative_non_id_param():
    ident = _StubIdent(200, "admin@corp.local")
    f = await _eng()._single_side_unauthorized(
        "http://t.example/search", "q", ident.identity_b, ident)
    assert f is None and not ident.calls  # 非 ID 候选连请求都不发


@pytest.mark.asyncio
async def test_negative_http_error():
    ident = _StubIdent(403, "denied admin@corp.local")
    f = await _eng()._single_side_unauthorized(
        "http://t.example/idor?id=1", "id", ident.identity_b, ident)
    assert f is None


@pytest.mark.asyncio
async def test_diagnose_routes_single_side_when_no_identity_a():
    ident = _StubIdent(200, "admin: admin@corp.local")
    f = await _eng().diagnose(
        "http://t.example/idor?id=1", "id", "1", ident)
    assert f is not None
    assert f["verification_method"] == "single_side_unauthorized_probe"


@pytest.mark.asyncio
async def test_diagnose_dual_path_unchanged_when_both_identities(monkeypatch):
    """双身份齐备时仍走差分路径：替身 probe 返回 held ⇒ fail-closed（行为不变）。"""
    import vulnclaw.engines.biz_oracle_engines as be

    async def _fake_probe(url, method="GET", a=None, b=None, idents=None, timeout=10):
        return {"ok": True, "url": url, "a_status": 200, "b_status": 200,
                "b_private": None, "body_sim": 0.99}

    monkeypatch.setattr(be, "dual_session_probe", _fake_probe)
    ident = _StubIdent(200, "whatever")
    ident.__class__.identity_a = property(lambda self: "role_a")
    f = await _eng().diagnose("http://t.example/idor?id=1", "id", "1", ident)
    assert f is None  # 公开壳差分 held ⇒ fail-closed，与单侧无关