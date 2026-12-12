# -*- coding: utf-8 -*-
"""IDOR/BOLA 多账号 E2E 闭环（离线，无 LLM 依赖）。

覆盖：
  1. 越权 mock（不校验属主）：跨账号访问必须被引擎检出（正例）
  2. 正确 mock（跨号 403）：必须不误报（负例）
  3. build_multi_role_sessions 多角色会话装载 → scan_with_roles ≥2 角色链路可跑
  4. _init_multi_role 单会话默认行为不因新增 helper 而回归（helper 只做装载）
"""
import asyncio
import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
SCRIPTS = PROJECT / "scripts"
for _p in (str(PROJECT / "src"), str(SCRIPTS)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import aiohttp  # noqa: E402
import idor_multirole_e2e as mod  # noqa: E402
from vulnclaw.engines.auth_engines import IDOREngine  # noqa: E402


def _ctx(correct: bool, port: int = 0):
    """启动 mock，返回 (base_url, server)。"""
    server, used = mod.start_mock_server(correct=correct, port=port)
    return mod.mock_base_url(used), server


async def _scan(base: str, token: str, engine=None) -> list:
    engine = engine or IDOREngine()
    async with aiohttp.ClientSession(
        headers={"Authorization": f"Bearer {token}"},
        timeout=aiohttp.ClientTimeout(total=30),
    ) as sess:
        return await engine.scan(base, sess)


async def _fake_verify_true(url, roles, responses, diff_score, sensitive_data, role_privilege=None):
    """离线假验证器：差异大或含敏感数据即判真。"""
    if diff_score > 0.4 or sensitive_data:
        return {"is_idor": True, "confidence": "高", "severity": "High",
                "evidence": "测试假验证器：差异或敏感字段", "privilege_violation": "水平越权",
                "recommendation": "服务端校验属主关系"}
    return {"is_idor": False, "confidence": "低", "evidence": "未确认", "privilege_violation": "无"}


def _scan_detect(base: str, token: str) -> list:
    return asyncio.run(_scan(base, token))


def test_detect_vulnerable_multirole():
    """越权 mock：alice 会话访问 id=2（bob）资源 → 必须检出 IDOR/BOLA。"""
    base, server = _ctx(correct=False)
    try:
        findings = _scan_detect(base, mod.TOKENS["alice"])
        assert findings, "越权 mock 应产生 IDOR/BOLA finding"
        assert any("IDOR" in f.get("type", "") or "BOLA" in f.get("type", "")
                   or "越权" in f.get("type", "") for f in findings)
        assert any("profile/2" in f.get("url", "") for f in findings)
    finally:
        server.shutdown(); server.server_close()  # noqa: E702 - 保持单行紧凑写法


def test_correct_mode_no_false_positive():
    """正确 mock：跨号返回 403 → 不得误报。"""
    base, server = _ctx(correct=True)
    try:
        findings = _scan_detect(base, mod.TOKENS["alice"])
        assert findings == [], f"正确版不应误报，实际检出: {findings}"
    finally:
        server.shutdown(); server.server_close()  # noqa: E702 - 保持单行紧凑写法


def test_build_multi_role_sessions_closes_gap():
    """build_multi_role_sessions 装载 ≥2 个独立会话（closure 于 _init_multi_role 的缺口）。"""
    from vulnclaw.core.auth.session_manager import SessionManager
    from vulnclaw.ai.orchestration.orchestrator import build_multi_role_sessions
    sm = SessionManager()
    n = build_multi_role_sessions(sm, {
        "alice": {"authorization": mod.TOKENS["alice"]},
        "bob": {"authorization": mod.TOKENS["bob"]},
    }, domain="127.0.0.1")
    assert n == 2
    roles = sm.get_roles()
    assert "alice" in roles and "bob" in roles
    # 会话默认头必须真的带上 Authorization（add_session 的 token dict 更新晚于
    # aiohttp 快照，靠 extra_headers 保证），否则 scan_with_roles 会因 401 失效。
    assert sm.sessions["alice"]._default_headers.get("Authorization", "").startswith("Bearer ")
    assert sm.sessions["bob"]._default_headers.get("Authorization", "").startswith("Bearer ")


def test_scan_with_roles_runs_and_detects_with_verifier():
    """scan_with_roles 多角色链路：≥2 角色可跑，配验证器可产 finding。"""
    from vulnclaw.core.auth.session_manager import SessionManager
    from vulnclaw.ai.orchestration.orchestrator import build_multi_role_sessions
    base, server = _ctx(correct=False)
    try:

        async def _run():
            sm = SessionManager()   # 会话须在运行中的事件循环内构造
            sm._enabled_reload = False
            sm.set_auto_refresh(False)
            build_multi_role_sessions(sm, {
                "alice": {"authorization": mod.TOKENS["alice"]},
                "bob": {"authorization": mod.TOKENS["bob"]},
            }, domain="127.0.0.1")
            try:
                from vulnclaw.engines.auth_engines import IDOREngine
                roles = sm.get_roles()
                assert len(roles) >= 2
                engine = IDOREngine()
                engine._ai_verify_idor = _fake_verify_true  # 离线假验证器
                return await engine.scan_with_roles(base, roles, sm)
            finally:
                await sm.close_all()

        findings = asyncio.run(_run())
        assert isinstance(findings, list)
        assert any("IDOR" in f.get("type", "") or "越权" in f.get("type", "")
                   for f in findings), "多角色链路配验证器应能产出越权 finding"
    finally:
        server.shutdown(); server.server_close()  # noqa: E702 - 保持单行紧凑写法


def test_scan_with_roles_needs_two_roles():
    """少角色守卫：单角色应直接返回空列出而不崩。"""
    from vulnclaw.core.auth.session_manager import SessionManager
    engine = IDOREngine()

    def _run():
        sm = SessionManager()
        sm._enabled_reload = False
        sm.set_auto_refresh(False)
        sm.add_session("alice", token_dict={"Authorization": "Bearer x"})
        try:
            return asyncio.run(engine.scan_with_roles(
                "http://127.0.0.1:1/api/profile/1", ["alice"], sm))
        finally:
            asyncio.run(sm.close_all())

    assert _run() == []


def test_init_multi_role_single_session_semantics_unchanged():
    """验证新增 helper 不改动 _init_multi_role 单会话默认行为（方法仍存在且未改签名）。"""
    from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator
    assert hasattr(V100Orchestrator, "_init_multi_role")
    # 单角色参数只装载 1 个会话
    from vulnclaw.core.auth.session_manager import SessionManager
    from vulnclaw.ai.orchestration.orchestrator import build_multi_role_sessions
    sm = SessionManager()
    n = build_multi_role_sessions(sm, {"alice": {"authorization": mod.TOKENS["alice"]}})
    assert n == 1
    assert sm.get_roles() == ["alice"]
    asyncio.run(sm.close_all())


# ============================================================================
# P0-② 守卫（2026-10-15）：`_init_multi_role` 必须真的消费 @role Cookie 文件
# ============================================================================
def test_init_multi_role_loads_role_cookie_files(tmp_path, monkeypatch):
    """把 cookies 目录指向 tmp，放 2 个 @role 文件，断言真被装载成独立会话。

    病灶：`instruction_auth._save_cookie` 会把第 2..N 个账号落盘成
    `{domain}@<role>.json`，但**全仓没有读取方** ⇒ 只写不读；用户按文档手工放
    文件也完全不生效。本守卫钉住这条链路真的通了。
    """
    import json

    import vulnclaw.core.auth.instruction_auth as ia

    monkeypatch.setattr(ia, "COOKIE_DIR", tmp_path)
    domain = "idor-guard.local"
    (tmp_path / f"{domain}@admin.json").write_text(
        json.dumps({domain: {"sid": "admin-sid"}}), encoding="utf-8")
    (tmp_path / f"{domain}@auditor.json").write_text(
        json.dumps({domain: {"sid": "auditor-sid"}}), encoding="utf-8")
    # 主账号文件（无 @）必须被跳过
    (tmp_path / f"{domain}.json").write_text(
        json.dumps({domain: {"sid": "main-sid"}}), encoding="utf-8")

    from vulnclaw.core.auth.session_manager import SessionManager
    from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator

    class _Orch:
        target = f"http://{domain}/"
        _load_role_cookie_files = V100Orchestrator._load_role_cookie_files

    sm = SessionManager()
    sm.set_auto_refresh(False)
    try:
        n = _Orch()._load_role_cookie_files(sm)
        assert n == 2, f"应装载 2 个角色，实际 {n}"
        roles = sm.get_roles()
        assert set(roles) == {"admin", "auditor"}, roles
        # 主账号文件不得被当角色
        assert domain not in roles
        # Cookie 必须真进会话（否则多角色扫描会因未认证而失效）
        assert sm.cookies["admin"]["sid"] == "admin-sid"
        assert sm.cookies["auditor"]["sid"] == "auditor-sid"
    finally:
        asyncio.run(sm.close_all())


def test_init_multi_role_no_role_files_is_noop(tmp_path, monkeypatch):
    """目录里没有 @role 文件 ⇒ 返回 0，单会话默认语义不变（纯增量）。"""
    import vulnclaw.core.auth.instruction_auth as ia

    monkeypatch.setattr(ia, "COOKIE_DIR", tmp_path)
    from vulnclaw.core.auth.session_manager import SessionManager
    from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator

    class _Orch:
        target = "http://idor-empty.local/"
        _load_role_cookie_files = V100Orchestrator._load_role_cookie_files

    sm = SessionManager()
    sm.set_auto_refresh(False)
    try:
        assert _Orch()._load_role_cookie_files(sm) == 0
        assert sm.get_roles() == []
    finally:
        asyncio.run(sm.close_all())


def test_init_multi_role_tolerates_broken_cookie_file(tmp_path, monkeypatch):
    """坏 JSON 文件必须被跳过且不抛异常（多角色是增强项，不得中断扫描）。"""
    import vulnclaw.core.auth.instruction_auth as ia

    monkeypatch.setattr(ia, "COOKIE_DIR", tmp_path)
    domain = "idor-broken.local"
    (tmp_path / f"{domain}@good.json").write_text(
        '{"idor-broken.local": {"sid": "ok"}}', encoding="utf-8")
    (tmp_path / f"{domain}@bad.json").write_text("{ not json", encoding="utf-8")

    from vulnclaw.core.auth.session_manager import SessionManager
    from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator

    class _Orch:
        target = f"http://{domain}/"
        _load_role_cookie_files = V100Orchestrator._load_role_cookie_files

    sm = SessionManager()
    sm.set_auto_refresh(False)
    try:
        n = _Orch()._load_role_cookie_files(sm)
        assert n == 1, f"坏文件应被跳过、好文件仍装载，实际 {n}"
        assert sm.get_roles() == ["good"]
    finally:
        asyncio.run(sm.close_all())


def test_init_multi_role_calls_role_loader_before_browser_branch():
    """AST 守卫：`_load_role_cookie_files` 调用必须在浏览器 Cookie 分支**之前**。

    为什么承重：该分支命中即 `return`，若把角色装载放在其后，
    「有浏览器 Cookie 的环境」会让角色文件被整段跳过 —— 静默失效。
    """
    import inspect
    import ast as _ast
    import textwrap

    from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator

    # inspect.getsource 返回的是**带方法体缩进**的源码，直接 parse 会
    # IndentationError；必须先 dedent。
    src = textwrap.dedent(inspect.getsource(V100Orchestrator._init_multi_role))
    tree = _ast.parse(src)
    lines: dict[str, int] = {}
    _want = ("_load_role_cookie_files", "get_browser_cookies")
    for node in _ast.walk(tree):
        if not isinstance(node, _ast.Call):
            continue
        # 必须同时接受两种调用形态：`self.f()` 是 Attribute，
        # 而 `get_browser_cookies()` 是 from-import 后的裸名调用（Name）。
        _f = node.func
        nm = getattr(_f, "attr", None) or getattr(_f, "id", None)
        if nm in _want:
            lines.setdefault(nm, node.lineno)
    assert "_load_role_cookie_files" in lines, "角色装载调用缺失（接线被移除？）"
    assert "get_browser_cookies" in lines, "浏览器分支不见了（测试前提失效）"
    assert lines["_load_role_cookie_files"] < lines["get_browser_cookies"], (
        "角色装载必须在浏览器 Cookie 分支之前"
    )

def test_idor_url_semantic_alias_replaces_path_segment():
    """t25 同步守卫：语义别名（uid/order_id 等）必须能替换路径段，不得掉进 query 分支。"""
    from vulnclaw.engines.auth_idor_engines import IDOREngine
    eng = IDOREngine()
    ep = "http://h/api/profile/1"
    # 语义别名 → 路径替换（t25 修复前 fallback 到 query 分支 = 替换失效）
    assert eng._idor_url(ep, "uid", "2") == "http://h/api/profile/2"
    assert eng._idor_url(ep, "order_id", "9") == "http://h/api/profile/9"
    # 经典 id → 路径替换（原语义不变）
    assert eng._idor_url(ep, "id", "3") == "http://h/api/profile/3"
    # query 已含该 param → query 替换优先（原语义不变）
    ep_q = "http://h/api/profile/1?uid=1"
    assert "uid=2" in eng._idor_url(ep_q, "uid", "2") and eng._idor_url(ep_q, "uid", "2").endswith("/1?uid=2")

