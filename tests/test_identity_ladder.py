"""第二身份自动获取阶梯（L1-L5）回归测试（2026-10-18）。

背景：真扫确认漏斗 conversion_rate_candidate_to_confirmed=0.0%，failure_reasons 全是
missing_prerequisite —— 19/19 候选均为「IDOR候选参数」→ family=cross_identity，而该族
前置条件就是第二身份。此前第二身份只有三个**外部**来源，无任何自动获取路径。

本文件锁死的核心不变量是「不误判」：宁可 0 confirmed，也不得拿半个凭据 / 匿名兜底 /
同一主体去凑双会话差分。每条成功判据都必须是「拿到认证材料」，不是「看到端点」。
"""
from tests.lab import LOOPBACK_BASE, LOOPBACK_HOSTPORT  # noqa: E402  靶场基址单一事实源（P2-1）
# -*- coding: utf-8 -*-
import base64
import json
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from vulnclaw.core.biz_oracle import identity_matrix as IM


def _jwt(payload: dict) -> str:
    """构造真实可被 LADDER_JWT_RE 匹配的 JWT：三段各自至少 4 个 base64 字符。"""
    def seg(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return "eyJ" + seg({"alg": "HS256", "typ": "JWT"}) + "." + seg(payload) + ".sig1"


def _lad_norm(key: str) -> str:
    return IM._lad_norm_key(key)


class TestPureHelpers:
    def test_slug_is_alnum_only(self):
        assert IM._lad_slug("Example.COM/x") == "examplecom"
        assert IM._lad_slug("") == "x"

    def test_clean_domain_strips_www(self):
        assert IM._lad_clean_domain(".WWW.Example.com ") == "example.com"
        assert IM._lad_clean_domain(None) == ""

    def test_norm_key_ignores_separators(self):
        assert IM._lad_norm_key("User_Name-Id") == "usernameid"

    def test_identity_claim_reads_subject(self):
        assert IM._lad_identity_claim({"sub": "alice"}) == "alice"
        assert IM._lad_identity_claim({"userId": 7}) == "7"
        assert IM._lad_identity_claim({"iat": 1}) == ""
        assert IM._lad_identity_claim({}) == ""

    def test_identity_tokens_drop_claimless_jwt(self):
        keep = _jwt({"sub": "bob"})
        drop = _jwt({"iat": 1, "exp": 2})
        got = IM._lad_identity_tokens(keep + "\n" + drop)
        assert keep in got
        assert drop not in got

    def test_auth_cookies_only_accept_session_keys(self):
        hdr = {"Set-Cookie": "session=abc; theme=dark; jsessionid=xyz; _ga=1"}
        got = IM._lad_auth_cookies(hdr)
        assert got.get("session") == "abc"
        assert got.get("jsessionid") == "xyz"
        assert "theme" not in got and "_ga" not in got

    def test_session_material_own_action_ignores_body_token(self):
        """own_action=True 时正文里的 token 不算「我们刚登录成功」的证据。"""
        body = "access_token=" + _jwt({"sub": "x"})
        c, t = IM._lad_session_material(body, {}, own_action=True)
        assert (c, t) == ({}, {})
        c2, t2 = IM._lad_session_material(body, {"Set-Cookie": "session=s1"},
                                         own_action=True)
        assert c2.get("session") == "s1" and t2 == {}

    def test_session_material_scraped_mode_reads_identity_jwt(self):
        tok = _jwt({"sub": "carol"})
        c, t = IM._lad_session_material("here " + tok, {})
        assert t.get("Authorization") == "Bearer " + tok

    def test_cred_pairs_require_both_sides(self):
        """孤零零的口令（靶场 /.env 只给 DB_PASSWORD）不构成身份。"""
        env_only = "DB_PASSWORD=s3cr3tvalue\nAPP_KEY=abcdefghij\n"
        assert IM._lad_cred_pairs(env_only) == []
        both = "TEST_USERNAME=alice\nTEST_PASSWORD=alicepw\n"
        pairs = IM._lad_cred_pairs(both)
        assert ("testusername", "alice", "testpassword", "alicepw") in pairs

    def test_cred_pairs_cover_prefixed_username_keys(self):
        """README/.env 常见的 TEST_USERNAME / TEST_USER 等「修饰词+user」写法必须能抽出身份。"""
        for raw_user in ("TEST_USERNAME", "TEST_USER", "ADMIN_USER", "DEMO_LOGIN"):
            body = raw_user + "=alice\nTEST_PASSWORD=alicepw\n"
            pairs = IM._lad_cred_pairs(body)
            assert pairs == [(_lad_norm(raw_user), "alice",
                              "testpassword", "alicepw")], raw_user

    def test_cred_pairs_skip_identical_user_and_password(self):
        assert IM._lad_cred_pairs("username=admin\npassword=admin\n") == []

    def test_form_fields_prefers_declared_names(self):
        body = ("<form action='/login'><input name='user'>"
                "<input name='userpwd' type='password'></form>")
        assert IM._lad_form_fields(body) == ("user", "userpwd")

    def test_has_password_field(self):
        assert IM._lad_has_password_field("<input type='password'>")
        assert not IM._lad_has_password_field("<input name='q'>")

    def test_dict_pairs_are_capped(self):
        pairs = IM._lad_dict_pairs()
        assert 0 < len(pairs) <= IM.LADDER_MAX_DICT_PAIRS


class TestAdoptNeverFabricates:
    def _matrix(self):
        mgr = types.SimpleNamespace(add_session=lambda **kw: None)
        m = IM.IdentityMatrix(mgr)
        m._discovery = {"probes": 0}
        return m

    def test_empty_credentials_are_refused(self):
        m = self._matrix()
        assert m._lad_adopt("ladder_reg", {}, {}, "example.com", "note") is None
        assert m._role_b is None

    def test_cookie_only_credentials_register(self):
        m = self._matrix()
        assert m._lad_adopt("ladder_reg", {"session": "s"}, {}, "example.com",
                           "note") == "ladder_reg"
        assert m._role_b == "ladder_reg" and m._anon is False

    def test_manager_failure_is_swallowed(self):
        def boom(**kw):
            raise RuntimeError("mgr down")
        m = IM.IdentityMatrix(types.SimpleNamespace(add_session=boom))
        m._discovery = {"probes": 0}
        assert m._lad_adopt("ladder_reg", {"session": "s"}, {}, "e.com", "n") is None


class TestProbeGates:
    def test_probe_budget_blocks_further_requests(self):
        """探测上限到点 ⇒ 立刻返回 (0,"",{}) 并记 probe_cap，绝不再发请求。"""
        import asyncio
        m = IM.IdentityMatrix(types.SimpleNamespace(add_session=lambda **kw: None))
        m._discovery = {"probes": 99999}
        prev = IM.settings.idor_ladder_max_probes
        try:
            IM.settings.idor_ladder_max_probes = 48
            got = asyncio.run(m._lad_probe("http://127.0.0.1:9/x"))
        finally:
            IM.settings.idor_ladder_max_probes = prev
        assert got == (0, "", {})
        assert m._discovery["blocked"] == "probe_cap"

    def test_discovery_disabled_returns_none(self):
        import asyncio
        m = IM.IdentityMatrix(types.SimpleNamespace(add_session=lambda **kw: None))
        prev = IM.settings.idor_ladder_enabled
        try:
            IM.settings.idor_ladder_enabled = False
            assert asyncio.run(m._discover_second_identity("example.com")) is None
        finally:
            IM.settings.idor_ladder_enabled = prev


class TestLadderWiring:
    def test_five_levels_present_and_ordered(self):
        assert IM.LADDER_LEVELS == ("L1_register", "L2_login_form",
                                     "L3_credential_hints", "L4_session_reuse",
                                     "L5_config_docs")

    def test_every_level_has_a_toggle_and_a_method(self):
        mapping = {
            "L1_register": "idor_ladder_register",
            "L2_login_form": "idor_ladder_login",
            "L3_credential_hints": "idor_ladder_hints",
            "L4_session_reuse": "idor_ladder_reuse",
            "L5_config_docs": "idor_ladder_docs",
        }
        assert set(mapping) == set(IM.LADDER_LEVELS)
        for field in mapping.values():
            assert hasattr(IM.settings, field), field
        for meth in ("_lad_register", "_lad_login", "_lad_clue_scan",
                     "_lad_reuse", "_lad_adopt"):
            assert hasattr(IM.IdentityMatrix, meth), meth

    def test_settings_hard_caps_are_conservative(self):
        assert IM.settings.idor_ladder_max_login_tries <= 3
        assert IM.settings.idor_ladder_login_per_min <= 10


# ===== 每级 1 正向 + 1 负向（2026-10-18）：把「成功判据=拿到认证材料」钉死 =====


def _rec_mgr(roles=("ins_user",), tokens=None, cookies=None):
    """假会话管理器：记录 add_session，验证阶梯是否真的注册了第二身份。"""
    rec = {"added": []}

    def _add(**kw):
        rec["added"].append(kw)

    return types.SimpleNamespace(
        add_session=_add,
        tokens=dict(tokens or {}),
        cookies=dict(cookies or {}),
        stats={r: {"domain": LOOPBACK_HOSTPORT + ""} for r in roles},
        get_roles=lambda: list(roles),
    ), rec


def _stub_probe(routes):
    """假 _lad_probe：按 (路径, 方法) 查表；返回 (假探测器, 调用记录)。"""
    calls = []

    async def _p(url, method="GET", data=None):
        tail = str(url).split("://", 1)[-1]
        key = ("/" + tail.split("/", 1)[1], method) if "/" in tail else ("/", method)
        calls.append((key, data))
        return routes.get(key, (404, "", {}))

    return _p, calls


def _dead_probe():
    """假探测器：连接层失败（code=0），模拟目标不可达。"""
    async def _p(url, method="GET", data=None):
        return (0, "", {})
    return _p


def _mx(mgr):
    m = IM.IdentityMatrix(mgr)
    m._discovery = {"domain": LOOPBACK_HOSTPORT + "", "levels": [], "obtained": None,
                    "level": None, "blocked": None, "probes": 0,
                    "login_attempts": 0}
    return m


def _run(coro):
    import asyncio
    return asyncio.run(coro)


REG_FORM = ("<html><form action=\"/register\" method=\"post\">"
            "<input name=\"username\"><input name=\"passwd\" type=\"password\">"
            "</form></html>")
LOGIN_FORM = ("<html><form action=\"/login\" method=\"post\">"
              "<input name=\"user\"><input name=\"pwd\" type=\"password\">"
              "</form></html>")
OK_SESSION = (200, "welcome", {"Set-Cookie": "session=ladder1; theme=dark"})
LAB = LOOPBACK_BASE + ""
CLEAN = LOOPBACK_HOSTPORT + ""


class TestL1Register:
    """L1：注册端点存在 ≠ 拿到身份；必须换回认证材料才算成功。"""

    def test_positive_registers_real_second_identity(self):
        mgr, rec = _rec_mgr()
        m = _mx(mgr)
        probe, _calls = _stub_probe({
            ("/register", "GET"): (200, REG_FORM, {}),
            ("/register", "POST"): OK_SESSION,
        })
        m._lad_probe = probe
        role = _run(m._lad_register(LAB, CLEAN))
        assert role == "ladder_reg"
        assert m._role_b == "ladder_reg" and m._anon is False
        assert len(rec["added"]) == 1
        assert rec["added"][0]["domain"] == CLEAN
        assert rec["added"][0]["cookie_dict"].get("session") == "ladder1"

    def test_negative_no_cookie_means_no_identity(self):
        """注册返回 200 但没下发任何凭据 ⇒ 不注册空角色（不误判）。"""
        mgr, rec = _rec_mgr()
        m = _mx(mgr)
        probe, _calls = _stub_probe({
            ("/register", "GET"): (200, REG_FORM, {}),
            ("/register", "POST"): (200, "registered", {}),
        })
        m._lad_probe = probe
        assert _run(m._lad_register(LAB, CLEAN)) is None
        assert rec["added"] == []
        assert m._role_b is None

    def test_negative_endpoint_absent(self):
        mgr, rec = _rec_mgr()
        m = _mx(mgr)
        probe, _calls = _stub_probe({})
        m._lad_probe = probe
        assert _run(m._lad_register(LAB, CLEAN)) is None
        assert rec["added"] == []


class TestL2LoginForm:

    def test_positive_dict_login_registers_second_identity(self):
        mgr, rec = _rec_mgr()
        m = _mx(mgr)
        probe, _calls = _stub_probe({
            ("/login", "GET"): (200, LOGIN_FORM, {}),
            ("/login", "POST"): (200, "welcome",
                                 {"Set-Cookie": "JSESSIONID=xyz123; path=/"}),
        })
        m._lad_probe = probe
        role = _run(m._lad_login(LAB, CLEAN))
        assert role == "ladder_login"
        assert rec["added"][0]["cookie_dict"].get("JSESSIONID") == "xyz123"
        assert m._discovery["login_attempts"] == 1

    def test_negative_all_dict_miss_registers_nothing(self):
        mgr, rec = _rec_mgr()
        m = _mx(mgr)
        probe, _calls = _stub_probe({
            ("/login", "GET"): (200, LOGIN_FORM, {}),
            ("/login", "POST"): (401, "bad credentials", {}),
        })
        m._lad_probe = probe
        assert _run(m._lad_login(LAB, CLEAN)) is None
        assert rec["added"] == [] and m._role_b is None
        n = m._discovery["login_attempts"]
        assert 0 < n <= len(IM.LADDER_DEFAULT_PAIRS)
        assert n <= IM.settings.idor_ladder_login_per_min

    def test_negative_same_principal_cookie_is_refused(self):
        """登录 200 但换回的仍是身份 A 的主体 ⇒ 冒充不了第二身份。"""
        mgr, rec = _rec_mgr()
        m = _mx(mgr)
        probe, _calls = _stub_probe({
            ("/login", "GET"): (200, LOGIN_FORM, {}),
            ("/login", "POST"): (200, "welcome",
                                 {"Set-Cookie": "session=" + _jwt({"sub": "ins_user"})}),
        })
        m._lad_probe = probe
        assert _run(m._lad_login(LAB, CLEAN)) is None
        assert rec["added"] == []


class TestL3CredentialHints:

    def test_positive_identity_jwt_from_response_adopted(self):
        tok = _jwt({"sub": "bob"})
        mgr, rec = _rec_mgr()
        m = _mx(mgr)
        probe, _calls = _stub_probe({("/", "GET"): (200, "token=" + tok, {})})
        m._lad_probe = probe
        role = _run(m._lad_clue_scan(LAB, CLEAN, IM.LADDER_HINT_PATHS,
                                    "L3_credential_hints"))
        assert role and role.startswith("ladder_l3")
        assert rec["added"][0]["token_dict"]["Authorization"] == "Bearer " + tok
        assert m._role_b == role

    def test_negative_orphan_password_is_not_an_identity(self):
        """靶场 /.env 真情形：只给 DB_PASSWORD ⇒ 无身份，不许注册。"""
        mgr, rec = _rec_mgr()
        m = _mx(mgr)
        probe, _calls = _stub_probe({
            ("/", "GET"): (200, "DB_PASSWORD=s3cr3tvalue\nAPP_KEY=abcdefgh\n", {}),
        })
        m._lad_probe = probe
        assert _run(m._lad_clue_scan(LAB, CLEAN, IM.LADDER_HINT_PATHS,
                                    "L3_credential_hints")) is None
        assert rec["added"] == [] and m._role_b is None


class TestL4SessionReuse:

    def test_positive_reuses_second_principal_token(self):
        tok = _jwt({"sub": "bob"})
        mgr, rec = _rec_mgr(tokens={"ins_user": {"Authorization": "Bearer " + tok}})
        m = _mx(mgr)
        assert _run(m._lad_reuse(CLEAN)) == "ladder_jwt_bob"
        assert rec["added"][0]["token_dict"]["Authorization"] == "Bearer " + tok

    def test_negative_identity_a_token_is_not_a_second_identity(self):
        tok = _jwt({"sub": "ins_user"})
        mgr, rec = _rec_mgr(tokens={"ins_user": {"Authorization": "Bearer " + tok}})
        m = _mx(mgr)
        assert _run(m._lad_reuse(CLEAN)) is None
        assert rec["added"] == [] and m._role_b is None


class TestL5ConfigDocs:

    def test_positive_documented_account_logs_in(self):
        mgr, rec = _rec_mgr()
        m = _mx(mgr)
        probe, calls = _stub_probe({
            ("/.env", "GET"): (200, "TEST_USERNAME=alice\nTEST_PASSWORD=alicepw\n", {}),
            ("/login", "GET"): (200, LOGIN_FORM, {}),
            ("/login", "POST"): (200, "welcome", {"Set-Cookie": "session=doc1"}),
        })
        m._lad_probe = probe
        role = _run(m._lad_clue_scan(LAB, CLEAN, IM.LADDER_DOC_PATHS,
                                    "L5_config_docs"))
        assert role == "ladder_doc"
        posts = [d for k, d in calls if k == ("/login", "POST")]
        assert posts and "alice" in posts[0] and "alicepw" in posts[0]

    def test_negative_env_without_account_pair_stays_blocked(self):
        mgr, rec = _rec_mgr()
        m = _mx(mgr)
        probe, calls = _stub_probe({
            ("/.env", "GET"): (200, "DB_PASSWORD=secret123\nAPI_KEY=ak-xxxx\n", {}),
        })
        m._lad_probe = probe
        assert _run(m._lad_clue_scan(LAB, CLEAN, IM.LADDER_DOC_PATHS,
                                    "L5_config_docs")) is None
        assert rec["added"] == [] and m._role_b is None
        assert ("/login", "POST") not in [k for k, _d in calls]


class TestDiscoverSecondIdentity:

    def test_positive_level_recorded_in_discovery(self):
        mgr, rec = _rec_mgr()
        m = _mx(mgr)
        probe, _calls = _stub_probe({
            ("/", "GET"): (200, "hello", {}),
            ("/register", "GET"): (200, REG_FORM, {}),
            ("/register", "POST"): OK_SESSION,
        })
        m._lad_probe = probe
        role = _run(m._discover_second_identity(CLEAN))
        assert role == "ladder_reg"
        assert m._discovery["level"] == "L1_register"
        assert m._discovery["obtained"] == role
        assert m._discovery["blocked"] is None

    def test_negative_all_levels_fail_keeps_fail_closed(self):
        """L1-L5 全灭 ⇒ 返回 None 且不落任何角色，fail-closed 语义不被削弱。"""
        mgr, rec = _rec_mgr()
        m = _mx(mgr)
        probe, _calls = _stub_probe({("/", "GET"): (200, "hello world", {})})
        m._lad_probe = probe
        assert _run(m._discover_second_identity(CLEAN)) is None
        assert m._role_b is None and m._anon is False
        assert rec["added"] == []
        assert m._discovery["levels"] == list(IM.LADDER_LEVELS)
        assert m._discovery["obtained"] is None

    def test_negative_unreachable_target_records_blocked(self):
        mgr, rec = _rec_mgr()
        m = _mx(mgr)
        m._lad_probe = _dead_probe()
        assert _run(m._discover_second_identity(CLEAN)) is None
        assert m._discovery["blocked"] == "unreachable"
        assert rec["added"] == []


class TestEnsureSecondIdentityWiring:
    """端到端接线：必须经 ensure_second_identity 公开入口（摘掉接线即红）。"""

    def test_positive_ladder_reached_through_public_entry(self):
        mgr, rec = _rec_mgr()
        m = IM.IdentityMatrix(mgr)
        m._discovery = {"probes": 0}
        probe, _calls = _stub_probe({
            ("/", "GET"): (200, "hello", {}),
            ("/register", "GET"): (200, REG_FORM, {}),
            ("/register", "POST"): OK_SESSION,
        })
        m._lad_probe = probe
        role = _run(m.ensure_second_identity(CLEAN))
        assert role == "ladder_reg"
        assert m._role_a == "ins_user" and m._anon is False
        assert rec["added"] and rec["added"][0]["domain"] == CLEAN

    def test_negative_public_entry_stays_fail_closed(self):
        """阶梯全灭 + 匿名兜底关闭 ⇒ None（宁可 blocked，不造假）。"""
        mgr, rec = _rec_mgr()
        m = IM.IdentityMatrix(mgr)
        m._discovery = {"probes": 0}
        m._lad_probe = _dead_probe()
        prev = IM.settings.idor_anon_pair
        try:
            IM.settings.idor_anon_pair = False
            assert _run(m.ensure_second_identity(CLEAN)) is None
        finally:
            IM.settings.idor_anon_pair = prev
        assert rec["added"] == []
        assert m._role_b is None and m._anon is False
