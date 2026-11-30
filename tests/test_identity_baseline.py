# -*- coding: utf-8 -*-
"""tests/test_identity_baseline.py —— 双身份基线判定口径（holdout identity_missing）

缺陷背景（2026-11-07）
---------------------
`core/biz_oracle/identity_matrix.py` 的双身份基建早已存在，
`_run_idor_dual_session_line` 也真的调了 `ensure_second_identity`，
但「身份是否真的建立」**全仓零落报告** ⇒ 下游无法区分
「跨身份测了没问题」与「根本没建立起第二身份」。

本文件钉住判定口径的**每一条分支**，尤其是「匿名兜底 ≠ 真实跨角色基线」：
把 anon 当成第二身份，等于用"未登录 vs 登录"冒充"角色 A vs 角色 B"，
而 holdout `astra-holdout-04` 是**对照面**，明确要求给出"绑定成立"的对照证据。
"""

from types import SimpleNamespace

import pytest

from vulnclaw.ai.orchestration.phases.phases_taskgen import resolve_identity_baseline


def _im(a=None, b=None, anon=False):
    return SimpleNamespace(identity_a=a, identity_b=b, anon=anon)


def test_real_dual_identity_is_established():
    """(a 有, b 有, 非匿名) ⇒ 真实双身份基线。"""
    est, ev = resolve_identity_baseline(_im("alice", "bob", anon=False))
    assert est is True
    assert ev == {"identity_a": True, "identity_b": True, "second_is_anonymous": False}


def test_anonymous_fallback_is_not_established():
    """**核心口径**：(a 有, b 有, 但 anon=True) ⇒ **未**建立跨角色基线。

    ！这条是本文件最重要的断言：匿名兜底能证明"未授权访问私有资源"，
    但**证明不了**"角色 A 越权到角色 B"——两者是不同的漏洞族，不能混。
    """
    est, ev = resolve_identity_baseline(_im("alice", "bob", anon=True))
    assert est is False, "匿名兜底绝不能算作真实的跨角色基线"
    assert ev["second_is_anonymous"] is True
    # 但同时要如实记录"确实拿到了一个第二身份对象"（供复核者区分原因）
    assert ev["identity_b"] is True


def test_no_primary_identity_is_not_established():
    """(无 a, 有 b) ⇒ 未建立（无主身份时差分线本身 fail-closed）。"""
    est, ev = resolve_identity_baseline(_im(None, "bob", anon=False))
    assert est is False
    assert ev["identity_a"] is False
    assert ev["identity_b"] is True


def test_no_second_identity_is_not_established():
    """(有 a, 无 b) ⇒ 未建立（单身份无法做差分）。"""
    est, _ = resolve_identity_baseline(_im("alice", None, anon=False))
    assert est is False


def test_none_object_is_not_established():
    """拿不到 IdentityMatrix ⇒ 未建立，不猜。"""
    est, ev = resolve_identity_baseline(None)
    assert est is False
    assert ev == {"identity_a": False, "identity_b": False,
                  "second_is_anonymous": False}


def test_missing_attributes_default_to_false():
    """属性缺失（老版本对象/桩）不得抛，按未建立处理。"""
    est, _ = resolve_identity_baseline(SimpleNamespace())
    assert est is False


def test_bothempty_is_not_established():
    """空字符串身份不算建立（truthiness 必须真的为真）。"""
    assert resolve_identity_baseline(_im("", "", anon=False))[0] is False


def test_evidence_shape_is_stable():
    """evidence 必须恒定三键 —— 报告消费方按这三键读（契约稳定）。"""
    for obj in (_im("a", "b", False), _im(None, None, True), None, SimpleNamespace()):
        _, ev = resolve_identity_baseline(obj)
        assert set(ev) == {"identity_a", "identity_b", "second_is_anonymous"}
        assert all(isinstance(v, bool) for v in ev.values())
