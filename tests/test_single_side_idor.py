"""未授权型 IDOR 单侧证明分支测试（2026-10-19）。

用例：
① 匿名响应含私有标记 ⇒ 单侧 finding 产出（type/severity/evidence 口径）
② 匿名响应无私有标记 ⇒ fail-closed 返回 None
③ 有双身份时走原差分路径，行为不变
④ 确认漏斗：单侧 confirmed 契约真实计数（record_confirmation_transition）
⑤ 红测：摘掉单侧分支（模拟 _single_side_ok 恒 False）⇒ ① 红
"""
import asyncio
import importlib
import json
import os
import sys

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "src"))

from vulnclaw.engines.biz_oracle_engines import DualSessionOracleEngine  # noqa: E402
from vulnclaw.core import exploit_verify  # noqa: E402

SINGLE_TYPE = "IDOR/BOLA-未授权访问（匿名可读，单侧证明）"


# ── 测试桩 ──────────────────────────────────────────────────────────────
class _Resp:
    def __init__(self, status, text, headers=None):
        self.status = status
        self._text = text
        self.headers = headers or {}

    async def text(self):
        return self._text

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class _AnonHit:
    """匿名会话：命中私有标记（email）。返回 (status,text,headers) 元组口径。"""

    async def request(self, method, url, timeout=10, **kwargs):
        return (200, "contact: admin@corp.local / role=owner", {})


class _AnonClean:
    """匿名会话：无私有标记。"""

    async def request(self, method, url, timeout=10, **kwargs):
        return (200, "welcome to public homepage", {})


class _IMSingle:
    """单侧模式：无主身份、匿名探测可用。"""

    def __init__(self, anon):
        self._anon = anon
        self.identity_a = None
        self.identity_b = None
        self.anon = True
        self.can_single_side_probe = True

    async def request(self, identity, method, url, timeout=10, **kwargs):
        return await self._anon.request(method, url, timeout=timeout, **kwargs)


class _IMDual:
    """双身份模式：role_a/role_b 可用，匿名不兜底。"""

    def __init__(self, router):
        self._router = router  # fn(role, method, url) -> _Resp
        self.identity_a = "role_a"
        self.identity_b = "role_b"
        self.anon = False
        self.can_single_side_probe = False

    async def request(self, identity, method, url, timeout=10, **kwargs):
        return self._router(identity, url)


def _dual_router(identity, url):
    # 属主(role_a)可见敏感数据；身份 B 访问被 401 拦截 ⇒ auth_enforced（非 leak）
    # 元组口径 (status, text, headers) 与 diff_oracle.dual_session_probe 契约一致
    if identity == "role_a":
        return (200, "secret: admin@corp.local", {})
    return (401, "unauthorized", {})


# ── ① 匿名响应含私有标记 ⇒ 单侧 finding 产出 ────────────────────────────
def test_single_side_hit_produces_finding():
    im = _IMSingle(_AnonHit())
    f = asyncio.run(
        DualSessionOracleEngine().diagnose(
            "http://127.0.0.1:8090/idor?id=1", "id", "1", im, None))
    assert f is not None, "命中私有标记必须产出 finding"
    assert f["type"] == SINGLE_TYPE
    assert f["severity"] == "High"
    assert f["cvss"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    assert "匿名" in f["evidence"] and "无双身份差分" in f["evidence"]
    ssp = f.get("single_side_probe") or {}
    assert ssp.get("mode") == "unauthorized_anonymous"
    assert ssp.get("markers"), "观测必须带私有标记"


# ── ② 匿名响应无私有标记 ⇒ fail-closed 返回 None ────────────────────────
def test_single_side_no_marker_fail_closed():
    im = _IMSingle(_AnonClean())
    f = asyncio.run(
        DualSessionOracleEngine().diagnose(
            "http://127.0.0.1:8090/home?id=1", "id", "1", im, None))
    assert f is None, "公开资源绝不转正（fail-closed）"


# ── ③ 有双身份时走原差分路径，行为不变 ──────────────────────────────────
def test_dual_identity_path_unchanged():
    im = _IMDual(_dual_router)
    f = asyncio.run(
        DualSessionOracleEngine().diagnose(
            "http://127.0.0.1:8090/idor?id=1", "id", "1", im, None))
    # role_b 被 401 拦截 ⇒ auth_enforced ⇒ 非 horizontal_leak ⇒ 诊断返回 None
    assert f is None, "双身份下 auth_enforced 应保持原差分路径行为（None）"

    # 换成 b 可读属主数据的 router ⇒ 原 horizontal_leak 路径产出既有 type
    def leak_router(identity, url):
        if identity == "role_a":
            return (200, "nothing sensitive here", {})
        return (200, "secret: admin@corp.local", {})

    im2 = _IMDual(leak_router)
    f2 = asyncio.run(
        DualSessionOracleEngine().diagnose(
            "http://127.0.0.1:8090/idor?id=1", "id", "1", im2, None))
    assert f2 is not None
    assert f2["type"] != SINGLE_TYPE, "双身份命中必须走既有差分 finding 类型"
    assert f2["type"] == "IDOR/BOLA-水平越权（双会话差分证实）"


# ── ④ 确认漏斗：单侧 confirmed 契约真实计数 ─────────────────────────────
def test_funnel_confirmed_counts(tmp_path, monkeypatch):
    funnel_path = tmp_path / "confirmation_funnel.jsonl"
    monkeypatch.setattr(
        "vulnclaw.core.coverage.CONFIRMATION_FUNNEL_PATH", str(funnel_path))
    from vulnclaw.core import coverage
    importlib.reload(coverage)
    monkeypatch.setattr(
        "vulnclaw.core.coverage.CONFIRMATION_FUNNEL_PATH", str(funnel_path))

    # exploit_verify 单侧 confirmed 契约（ctx 携带 taskgen 单侧观测）
    contract = asyncio.run(exploit_verify.verify_cross_identity(
        "http://127.0.0.1:8090/idor", "id", None,
        context={"role_sessions": [],
                 "single_side_probe": {"mode": "unauthorized_anonymous",
                                       "status": 200,
                                       "markers": {"email": "admin@corp.local"}}}))
    assert contract["verdict"] == "confirmed", contract
    assert contract["execution_state"] == "attempted"

    # 走既有 confirmed 事件管线记漏斗
    assert coverage.record_confirmation_transition(
        "case-single-1", "candidate", "attempted", reason="",
        family="cross_identity", target="http://127.0.0.1:8090/idor",
        exchange_cost=1)
    assert coverage.record_confirmation_transition(
        "case-single-1", "attempted", "confirmed", reason="",
        family="cross_identity", target="http://127.0.0.1:8090/idor",
        exchange_cost=1)

    summary = coverage.confirmation_funnel_summary()
    assert summary["confirmed_cases"] >= 1, summary
    assert summary["state_counts"].get("confirmed", 0) >= 1, summary
    assert summary["candidates"] >= 1


# ── ⑤ 红测：摘掉单侧分支 ⇒ ① 红 ────────────────────────────────────────
def test_red_without_single_side_branch():
    """把引擎单侧闸强制失效（模拟摘掉分支），①的场景必须回落 None（旧世界行为）。"""
    im = _IMSingle(_AnonHit())

    class _NoSingle(DualSessionOracleEngine):
        async def _single_side_unauthorized(self, *a, **k):
            return None  # 分支被摘除

    f = asyncio.run(
        _NoSingle().diagnose(
            "http://127.0.0.1:8090/idor?id=1", "id", "1", im, None))
    assert f is None, "摘掉单侧分支后，无主身份场景应回到 fail-closed None（① 红）"
