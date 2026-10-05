# -*- coding: utf-8 -*-
"""`auto_login` 的 Session 释放守卫（2026-10-04）。

背景：`core/auth/auth_helper.py::auto_login` 里 `session = requests.Session()` 建在
`try` 内，而函数有 **4 条 return 路径**（无法访问登录页 / 登录失败 / 无 Cookie / 成功）
且从不 `close()`、也没走 `with` ⇒ **每调用一次自动登录就泄漏一个连接池**
（含 keep-alive socket）。多目标批量扫描时线性累积，Windows 上句柄/socket 逐步耗尽。

本文件用**假 Session 计数器**验证"每条返回路径都恰好关闭一次"，不碰网络。
关键：不只测"成功路径会关"，而是**逐条路径**都断言——泄漏通常就藏在
"早期 return"这种没人测到的分支里。

直接传 `login_url` 跳过登录页探测阶段（那段用模块级 requests.get，与 Session 无关），
让 mock 精确对准被测对象。
"""

from unittest.mock import MagicMock, patch

import pytest

from vulnclaw.core.auth import auth_helper


class FakeSession:
    """记录 close 次数的假 Session。"""

    def __init__(self, status=200, text="<html><form></form></html>",
                 cookies=None, raise_on_get=False):
        self.status = status
        self.text = text
        self._cookies = cookies if cookies is not None else {"sid": "1"}
        self._raise_on_get = raise_on_get
        self.closed = 0
        self.cookies = MagicMock()
        self.cookies.get_dict.return_value = self._cookies

    def _resp(self):
        r = MagicMock()
        r.status_code = self.status
        r.text = self.text
        r.headers = {}
        return r

    def get(self, *a, **k):
        if self._raise_on_get:
            raise RuntimeError("boom")
        return self._resp()

    def post(self, *a, **k):
        return self._resp()

    def close(self):
        self.closed += 1


def _run(sess, close_raises=False):
    """以指定假 Session 调用 auto_login（显式 login_url，跳过探测阶段）。"""
    if close_raises:
        def _boom():
            sess.closed += 1
            raise RuntimeError("close failed")
        sess.close = _boom
    with patch.object(auth_helper.requests, "Session", return_value=sess), \
         patch.object(auth_helper.tempfile, "mkstemp",
                      return_value=(5, "__fake_cookie_path__")), \
         patch.object(auth_helper.os, "fdopen", MagicMock()):
        return auth_helper.auto_login("https://t.com", "u", "p",
                                      login_url="https://t.com/login")


class TestSessionAlwaysClosed:
    def test_success_path_closes(self):
        sess = FakeSession()
        r = _run(sess)
        assert r == "__fake_cookie_path__", f"应走成功路径，实际 {r!r}"
        assert sess.closed == 1, "成功路径必须关闭 Session"

    def test_non_200_closes(self):
        """无法访问登录页（早期 return）—— 最容易漏掉关闭的分支。"""
        sess = FakeSession(status=500)
        r = _run(sess)
        assert r is None
        assert sess.closed == 1, "非 200 早期返回也必须关闭 Session"

    def test_no_cookies_closes(self):
        """无 Cookie 分支同样要关。"""
        sess = FakeSession(cookies={})
        r = _run(sess)
        assert r is None
        assert sess.closed == 1, "无 Cookie 分支必须关闭 Session"

    def test_exception_path_closes(self):
        """Session 自身抛异常时也必须关（否则异常路径泄漏）。"""
        sess = FakeSession(raise_on_get=True)
        r = _run(sess)
        assert r is None
        assert sess.closed == 1, "异常路径必须关闭 Session"

    def test_close_failure_does_not_mask_result(self):
        """close 抛异常**不能**盖掉真实返回值（清理失败不该影响主流程）。"""
        sess = FakeSession()
        r = _run(sess, close_raises=True)
        assert r == "__fake_cookie_path__", "close 失败不应改变返回值"
        assert sess.closed == 1, "close 被调用过"

    def test_session_not_created_leaves_no_error(self):
        """Session 都没建成（构造即抛）时，finally 不能因 None 抛 AttributeError。"""
        with patch.object(auth_helper.requests, "Session",
                          side_effect=RuntimeError("cannot create")):
            r = auth_helper.auto_login("https://t.com", "u", "p",
                                       login_url="https://t.com/login")
        assert r is None

    def test_missing_credentials_returns_before_session(self):
        """参数校验失败时压根不该建 Session（也不该泄漏）。"""
        with patch.object(auth_helper.requests, "Session") as m:
            r = auth_helper.auto_login("https://t.com", "", "", login_url="https://t/x")
        assert r is None
        assert m.call_count == 0, "参数无效时不应创建 Session"


@pytest.mark.parametrize("status", [200, 302, 500, 404])
def test_closed_exactly_once_on_any_status(status):
    """任何状态码下都**恰好关闭一次**（既不能漏，也不能重复关）。"""
    sess = FakeSession(status=status)
    _run(sess)
    assert sess.closed == 1, f"status={status} 时closed={sess.closed}，应为 1"
