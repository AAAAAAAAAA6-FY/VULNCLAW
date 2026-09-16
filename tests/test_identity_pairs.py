# -*- coding: utf-8 -*-
"""多角色 IDOR 身份枚举测试（2026-09-17）。

背景
----
用户诉求："用 --instruction 传入的多个账号，自动切换 session 做越权对比"。

查证结论：**大部分已存在** —— `core/instructions.py` 已能从指令里抽多账号（带 role）、
`core/auth/instruction_auth.try_instruction_login` 已逐个登录并 `_register_role_sessions`
注册成 `ins:<role>` 角色、`SessionManager` 已支持多套 Cookie jar 与按 role 切换、
`dual_session_probe`/`oracle_verdict` 已有机器可判的差分内核。

**真实缺口只有一处**：`IdentityMatrix` 只会挑"第 1 个当 A、第 2 个当 B"（且靠顺序猜），
无法枚举 N 个账号的两两组合，也无法指定"用账号 X 对比账号 Y"。

本轮补 `list_identities` / `get_identity` / `identity_pairs` / `set_pair` 四个纯读方法。

本测试钉死的不变量
------------------
1. 组合正确：N 个真实角色 → C(N,2) 对；`ins:*`（显式配置的账号）排最前；
2. **fail-closed**：无真实角色 → `[]`（绝不降级为单身份猜测）；
3. **上限保护**：身份对数平方增长，必须可截断（否则多账号会把目标打爆）；
4. **无副作用**：枚举不得注册会话 / 建匿名连接（只有 `ensure_second_identity` 才做）；
5. **`set_pair` 校验失败时不留下半截状态**（原 A/B 保持不变）。
"""
from vulnclaw.core.biz_oracle.identity_matrix import IdentityMatrix


class _FakeMgr:
    """最小 SessionManager 桩：只提供 get_roles()。"""

    def __init__(self, roles):
        self._roles = list(roles)
        self.default_headers = {}
        self.add_session_calls = 0

    def get_roles(self):
        return list(self._roles)

    def add_session(self, **kwargs):
        self.add_session_calls += 1


def _im(roles, **kw):
    return IdentityMatrix(_FakeMgr(roles), **kw)


class TestListIdentities:
    def test_ins_roles_first(self):
        """`ins:*` 是用户显式给的账号 → 价值最高，必须排最前。"""
        im = _im(["default", "ins:admin", "burp_x"])
        ids = im.list_identities()
        assert ids[0] == "ins:admin"
        assert set(ids) == {"ins:admin", "default", "burp_x"}

    def test_dedup_and_strip(self):
        im = _im([" default ", "default", "", "ins:a"])
        ids = im.list_identities()
        assert sorted(ids) == ["default", "ins:a"]

    def test_anon_opt_in(self, monkeypatch):
        monkeypatch.setattr(
            "vulnclaw.core.biz_oracle.identity_matrix.settings.idor_anon_pair", True,
            raising=False,
        )
        assert "oracle_anon" not in _im(["default"]).list_identities()
        assert "oracle_anon" in _im(["default"]).list_identities(include_anon=True)

    def test_no_side_effects(self, monkeypatch):
        """枚举必须纯读：不得注册会话（那是 ensure_second_identity 的职责）。"""
        monkeypatch.setattr(
            "vulnclaw.core.biz_oracle.identity_matrix.settings.idor_anon_pair", True,
            raising=False,
        )
        im = _im(["default", "ins:a"])
        im.list_identities(include_anon=True)
        im.identity_pairs()
        assert im._mgr.add_session_calls == 0
        assert im._anon_session is None

    def test_manager_exception_is_fail_closed(self):
        class _Boom(_FakeMgr):
            def get_roles(self):
                raise RuntimeError("boom")

        assert IdentityMatrix(_Boom(["x"])).list_identities() == []


class TestGetIdentity:
    def test_existing_returns_role(self):
        assert _im(["default"]).get_identity("default") == "default"

    def test_missing_returns_none(self):
        assert _im(["default"]).get_identity("ghost") is None
        assert _im(["default"]).get_identity("") is None

    def test_anon_respects_switch(self, monkeypatch):
        monkeypatch.setattr(
            "vulnclaw.core.biz_oracle.identity_matrix.settings.idor_anon_pair", False,
            raising=False,
        )
        assert _im(["default"]).get_identity("oracle_anon") is None
        monkeypatch.setattr(
            "vulnclaw.core.biz_oracle.identity_matrix.settings.idor_anon_pair", True,
            raising=False,
        )
        assert _im(["default"]).get_identity("oracle_anon") == "oracle_anon"


class TestIdentityPairs:
    def test_three_roles_yield_three_pairs(self):
        """核心：N 个真实角色 → C(N,2) 对（改造前只能拿到 1 对）。"""
        pairs = _im(["default", "ins:admin", "ins:user"]).identity_pairs()
        assert len(pairs) == 3
        assert ("ins:admin", "ins:user") in pairs

    def test_four_roles_yield_six_pairs(self):
        pairs = _im(["default", "ins:a", "ins:b", "ins:c"]).identity_pairs()
        assert len(pairs) == 6

    def test_single_role_falls_back_to_anon(self, monkeypatch):
        monkeypatch.setattr(
            "vulnclaw.core.biz_oracle.identity_matrix.settings.idor_anon_pair", True,
            raising=False,
        )
        assert _im(["default"]).identity_pairs() == [("default", "oracle_anon")]

    def test_single_role_without_anon_returns_empty(self, monkeypatch):
        monkeypatch.setattr(
            "vulnclaw.core.biz_oracle.identity_matrix.settings.idor_anon_pair", False,
            raising=False,
        )
        assert _im(["default"]).identity_pairs() == []

    def test_no_roles_is_fail_closed(self):
        """无任何真实身份 → []，绝不降级为单身份猜测。"""
        assert _im([]).identity_pairs() == []

    def test_max_pairs_truncates(self, monkeypatch):
        monkeypatch.setattr(
            "vulnclaw.core.biz_oracle.identity_matrix.settings.idor_max_identity_pairs", 3,
            raising=False,
        )
        pairs = _im(["a", "b", "c", "d", "e"]).identity_pairs()
        assert len(pairs) == 3, "必须按上限截断（防请求量爆炸）"

    def test_explicit_max_pairs_arg_wins(self):
        assert len(_im(["a", "b", "c", "d"]).identity_pairs(max_pairs=2)) == 2

    def test_zero_limit_means_unlimited(self, monkeypatch):
        monkeypatch.setattr(
            "vulnclaw.core.biz_oracle.identity_matrix.settings.idor_max_identity_pairs", 0,
            raising=False,
        )
        assert len(_im(["a", "b", "c", "d"]).identity_pairs()) == 6


class TestSetPair:
    def test_sets_explicit_pair(self):
        im = _im(["default", "ins:admin", "ins:user"])
        assert im.set_pair("ins:admin", "ins:user") is True
        assert im.identity_a == "ins:admin" and im.identity_b == "ins:user"
        assert im.anon is False

    def test_anon_pair_marks_anon_true(self, monkeypatch):
        monkeypatch.setattr(
            "vulnclaw.core.biz_oracle.identity_matrix.settings.idor_anon_pair", True,
            raising=False,
        )
        im = _im(["default"])
        assert im.set_pair("default", "oracle_anon") is True
        assert im.anon is True

    def test_unknown_role_keeps_previous_state(self):
        """校验失败 → 不改变当前 A/B（不留半截状态）。"""
        im = _im(["default", "ins:a"])
        assert im.set_pair("default", "ins:a") is True
        assert im.set_pair("default", "ghost") is False
        assert (im.identity_a, im.identity_b) == ("default", "ins:a")

    def test_same_role_rejected(self):
        im = _im(["default"])
        assert im.set_pair("default", "default") is False
        assert im.identity_a is None

    def test_pairs_drive_engine_without_signature_change(self):
        """设计验证：逐对 set_pair 即可复用既有 diagnose（引擎无需改签名）。"""
        im = _im(["a", "b", "c"])
        seen = []
        for a, b in im.identity_pairs():
            assert im.set_pair(a, b)
            seen.append((im.identity_a, im.identity_b))
        assert len(seen) == 3
        assert all(x != y for x, y in seen)
