# -*- coding: utf-8 -*-
"""tests/test_identity_value_resolution.py —— 身份值解析（BL-INV-002 的生产前提）。

背景：对象级越权写（BL-INV-002）要构造「用受害者身份做属主参数」的请求，
需要的是身份的**值**（alice / alice@x.com），不是会话键名（ins:user:alice 或 default）。
矩阵以前只给 role 名 ⇒ 引擎 `_resolve_identities` 拿不到值 ⇒ 该判据在生产里
恒定 fail-closed（只有 fixture 手工塞值才命中）。本测例钉住三条：
  ① 有显式访问器就用它；② 没有就从 role 名取最后一段；③ 取不到一律 None（绝不猜）。
"""

import pytest

from vulnclaw.core.biz_oracle.identity_matrix import IdentityMatrix


class _Mgr:
    def __init__(self, roles=None, **accessors):
        self._roles = roles or []
        for k, v in accessors.items():
            setattr(self, k, v)

    def get_roles(self):
        return list(self._roles)


def test_explicit_accessor_wins():
    m = IdentityMatrix(_Mgr(['ins:user:alice'], get_user_id=lambda r: 'alice-42'))
    assert m.identity_value('ins:user:alice') == 'alice-42'


def test_accessor_exception_falls_through_to_role_tail():
    def _boom(_r):
        raise RuntimeError('session store down')

    m = IdentityMatrix(_Mgr(['user:bob@corp.local'], get_username=_boom))
    assert m.identity_value('user:bob@corp.local') == 'bob@corp.local'


def test_anon_and_session_like_roles_never_resolve():
    m = IdentityMatrix(_Mgr(['oracle_anon', 'default', 'sess:3f2a9c7d1b8e4f60']))
    assert m.identity_value('oracle_anon') is None, '匿名兜底不是可写入身份'
    assert m.identity_value('default') is None, 'default 是会话键名，不是主体标识'
    assert m.identity_value('sess:3f2a9c7d1b8e4f60') is None, '十六进制会话 id 不得被当身份值'
    assert m.identity_value('token:abc') is None


def test_unknown_role_is_fail_closed():
    m = IdentityMatrix(_Mgr([]))
    assert m.identity_value('') is None
    assert m.identity_value('ins:') is None or m.identity_value('ins:') == '', '空标识段不得产出值'


def test_engine_contract_shape_is_flat():
    """引擎 `_resolve_identities` 读的是 flat dict；矩阵提供值后它才可能不返回 {}。"""
    import inspect

    from vulnclaw.engines.business_logic_engine import BusinessLogicEngine

    src = inspect.getsource(BusinessLogicEngine._resolve_identities)
    assert 'identity_value' in src, '引擎必须从矩阵取值，否则 002 在生产里仍是死代码'
    assert '"role_owner"' in src or "'role_owner'" in src, '形状必须是扁平键（derive_facts 口径）'