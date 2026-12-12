"""自我熔断守卫（2026-11-04 真实靶场跑批 P1 事故的守卫）。

**事故链**（三个靶场独立复现：demo.testfire.net 06:52:34 / testasp.vulnweb.com
06:44:44 / public-firing-range.appspot.com 06:42:24）：

    core/utils.py `shared_session_lease` 租约归零 ⇒ 共享会话被 `_close_if_unleased` 关掉
        → 调用方仍拿旧引用发请求 ⇒ aiohttp 抛 `RuntimeError("Session is closed")`
        → `_http_request` 的 `except Exception` **无差别** `note_target_fail(url)`
        → 0.5s 内连发 27 条全失败 ⇒ 打到 `settings.http_breaker_fail_threshold`(25)
        → 熔断 60s
        → `phases_executor.py:3287-3315` 判 `evidence_starved:breaker` 并 `return None`
        → sqli / xss / cmdi / weak_credential / idor 全部 `ran=0 skipped=2`
          （Altoro coverage rows=69 里 47 行 reason=`evidence_starved:breaker`）

归责：这是**扫描器自己关掉了自己的会话**，不是「目标不合作」。用无法修复的自身
噪声去触发本该保护目标侧的闸门，被惩罚的却是自己的检出率。

**为什么这些断言长这样**
- 「源码里有 `_is_self_inflicted_error`」只证明它被提到过。真正要断言的是
  **`except Exception` 分支里的 `note_target_fail` 处于守卫之下**，而
  **`except asyncio.TimeoutError` 分支仍然无条件计数** —— 判据落在 AST 结构上。
- 只写「自我错误不计数」这一半，等于允许「把 `note_target_fail` 整段删掉」也通过；
  所以必须有反向一半：目标侧错误（连接被拒 / 超时 / 连接重置）判据必须为 False。
- 不判 `_SELF_INFLICTED_MARKERS` 的字面内容：那是实现细节，会把守卫变成
  「改文案就红」的橡皮章。
"""
from __future__ import annotations

import ast
import asyncio
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
UTILS = REPO_ROOT / "src" / "vulnclaw" / "core" / "utils.py"

_GUARD_FN = "_is_self_inflicted_error"
_COUNT_FN = "note_target_fail"


def _parse() -> ast.Module:
    return ast.parse(UTILS.read_text(encoding="utf-8"))


def _find_func(tree: ast.Module, name: str):
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
    raise AssertionError(f"没找到函数 {name}（守卫依赖它的存在）")


def _handler_types(handler: ast.ExceptHandler) -> str:
    return ast.unparse(handler.type) if handler.type is not None else ""


def _calls_note_target_fail(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id == _COUNT_FN:
            return True
    return False


def _guarded_by_self_inflicted(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.If):
            test_src = ast.unparse(sub.test)
            if _GUARD_FN in test_src and _calls_note_target_fail(sub):
                return True
    return False


# ---------------------------------------------------------------- 结构层


def test_generic_except_guards_the_failure_counter():
    """`except Exception` 分支里的 `note_target_fail` 必须在守卫之下。

    事故原形态是这一支**裸调** `note_target_fail(url)`，把 `Session is closed`
    这类自我错误计成目标失败。
    """
    func = _find_func(_parse(), "_http_request")
    generic = [
        h
        for h in ast.walk(func)
        if isinstance(h, ast.ExceptHandler) and "Exception" in _handler_types(h)
    ]
    assert generic, "`_http_request` 里找不到 `except Exception` 分支（结构变了，守卫要跟着改）"

    for h in generic:
        for stmt in h.body:
            if isinstance(stmt, ast.Expr) and _calls_note_target_fail(stmt):
                raise AssertionError(
                    "`except Exception` 里仍在**裸调** note_target_fail ⇒ "
                    "`Session is closed` 会再次被计成目标失败，触发自我熔断：\n  "
                    + ast.unparse(stmt)
                )

    # 只约束**真正会调用** note_target_fail 的 handler。`_http_request` 里另有
    # 一个 `except Exception: pass`（429 反馈块的嵌套 try），它不计数，不该被这条判据管。
    # 判据如果写成「所有 except Exception 都必须带守卫」，那条 pass 会永远红 ——
    # 那不是守卫发现了缺陷，是守卫把无关代码也算进来了。
    counting = [h for h in generic if _calls_note_target_fail(h)]
    assert counting, (
        "`_http_request` 的 except Exception 分支里一次都没调用 note_target_fail ⇒ "
        "目标真故障不再熔断（反向失效）"
    )
    for h in counting:
        assert _guarded_by_self_inflicted(h), (
            f"`except Exception` 分支里找不到 `if not {_GUARD_FN}(...): note_target_fail(...)` "
            "形态的守卫——要么守卫被删了，要么写法变了而守卫没跟上：\n  "
            + "\n  ".join(ast.unparse(s) for s in h.body[:6])
        )


def test_timeout_still_counts_as_target_failure():
    """反向一半：`except asyncio.TimeoutError` 必须**仍然无条件**计数。

    超时是真·目标不合作，正是熔断该管的事。只测「自我错误不计数」的话，
    把 note_target_fail 全删掉也能通过。
    """
    func = _find_func(_parse(), "_http_request")
    tos = [
        h
        for h in ast.walk(func)
        if isinstance(h, ast.ExceptHandler) and "TimeoutError" in _handler_types(h)
    ]
    assert tos, "`_http_request` 里找不到 TimeoutError 分支"

    ok = False
    for h in tos:
        for stmt in h.body:
            if isinstance(stmt, ast.Expr) and _calls_note_target_fail(stmt):
                ok = True
    assert ok, (
        "TimeoutError 分支不再无条件调用 note_target_fail ⇒ 目标真超时也不熔断了"
        "（这会反向失效：拿「不计数」冒充「修好了」）"
    )


# ---------------------------------------------------------------- 行为层


def test_self_inflicted_error_is_recognised():
    """行为层：会话/连接被自己关掉的异常判 True。"""
    from vulnclaw.core.utils import _is_self_inflicted_error as f  # noqa: PLC0415

    assert f(RuntimeError("Session is closed")) is True
    assert f(RuntimeError("Connector is closed.")) is True
    assert f(RuntimeError("Cannot connect to host None ssl:default")) is True


def test_target_side_errors_are_not_swallowed():
    """行为层：目标侧错误判 False（否则真故障不再熔断，反向失效）。"""
    from vulnclaw.core.utils import _is_self_inflicted_error as f  # noqa: PLC0415

    assert f(asyncio.TimeoutError()) is False
    assert f(ConnectionRefusedError(111, "Connection refused")) is False
    assert f(ConnectionResetError(10054, "Connection reset by peer")) is False
    assert f(RuntimeError("Bad status line: Expected dot")) is False
    assert f(RuntimeError("403 Forbidden")) is False


@pytest.mark.asyncio
async def test_closed_session_does_not_increment_target_failure():
    """行为层（离线确定性）：用已关闭的 session 走真实 `_http_request`，fails 不涨。

    地址用 RFC 5737 TEST-NET-1 `192.0.2.1`，保证不可路由、不会真的打到别人；
    不用 `127.0.0.1` 是因为 `_is_loopback_host` 对回环**豁免熔断**，fails 恒 0，
    这个断言就永远为真（假绿）。
    """
    aiohttp = pytest.importorskip("aiohttp")
    import vulnclaw.core.utils as U  # noqa: PLC0415

    url = "http://192.0.2.1:80/probe-selfinflicted-guard"
    host = U._target_host(url)
    U._TARGET_FAIL.pop(host, None)

    sess = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30))
    await sess.close()
    try:
        res = await U._http_request("GET", url, session=sess, timeout=3, no_retry=True)
    finally:
        pass

    fails = float(U._TARGET_FAIL.get(host, {}).get("fails", 0.0))
    assert res[0] == 0, f"期望拿不到响应（status 0），实测 {res[0]}"
    assert "Session is closed" in (res[1] or ""), f"期望错误文本含 Session is closed，实测 {res[1]!r}"
    assert fails == 0.0, (
        f"`Session is closed` 仍然让目标失败计数涨到 {fails} ⇒ 自我熔断会再次发生"
        "（27 条连发就打到阈值 25，之后 47 行 coverage 记 evidence_starved:breaker）"
    )
    U._TARGET_FAIL.pop(host, None)


# ---------------------------------------------------------------- 牙齿对照


def test_guard_detects_the_original_defect_shape():
    """反向对照：把事故原形态塞进合成源码，结构判据必须命中。

    没有这条，「守卫是绿的」可能只是「守卫根本没在看」。
    """
    src = (
        "async def _http_request():\n"
        "    try:\n"
        "        pass\n"
        "    except Exception as e:\n"
        "        note_target_fail(url)\n"
    )
    func = _find_func(ast.parse(src), "_http_request")
    generic = [
        h
        for h in ast.walk(func)
        if isinstance(h, ast.ExceptHandler) and "Exception" in _handler_types(h)
    ]
    bare = any(
        isinstance(stmt, ast.Expr) and _calls_note_target_fail(stmt)
        for h in generic
        for stmt in h.body
    )
    assert bare, "结构判据没识别出「裸调 note_target_fail」这一事故原形态"

    guarded = any(_guarded_by_self_inflicted(h) for h in generic)
    assert not guarded, "结构判据把裸调形态误判成「有守卫」⇒ 判据本身失效"


# ============================================================
# R12-③ 目标失联快速检测 —— 传输层连击登记（loopback 也覆盖）
# ============================================================
class TestTransportFailStreak:
    """熔断豁免 ≠ 观测豁免：127.0.0.1 容器死亡必须能从快照读出。"""

    def setup_method(self):
        from vulnclaw.core import utils as U
        U._TRANSPORT_FAILS.clear()

    def teardown_method(self):
        from vulnclaw.core import utils as U
        U._TRANSPORT_FAILS.clear()

    def test_loopback_failures_are_recorded(self):
        """127.0.0.1 连续失败照常登记（熔断豁免目标的观测盲区补齐）。"""
        from vulnclaw.core import utils as U
        for _ in range(9):
            U.note_transport_observation("http://127.0.0.1:9091/x", False)
        snap = U.transport_health_snapshot()
        assert "127.0.0.1" in snap, snap
        assert snap["127.0.0.1"]["streak"] == 9.0
        assert snap["127.0.0.1"]["tier"] == 1.0

    def test_success_resets_streak(self):
        """任一成功观测 ⇒ 连击清零（快照不再报 tier）。"""
        from vulnclaw.core import utils as U
        for _ in range(10):
            U.note_transport_observation("http://127.0.0.1:9091/x", False)
        U.note_transport_observation("http://127.0.0.1:9091/x", True)
        snap = U.transport_health_snapshot()
        assert snap.get("127.0.0.1") is None, snap

    def test_critical_tier_threshold(self):
        """连击达 critical 阈值 ⇒ tier=2（心跳按重档告警）。"""
        from vulnclaw.core import utils as U
        for _ in range(U._TRANSPORT_FAIL_CRITICAL):
            U.note_transport_observation("http://10.9.9.9:8080/x", False)
        snap = U.transport_health_snapshot()
        assert snap["10.9.9.9"]["tier"] == 2.0

    def test_snapshot_never_raises_and_fifos(self):
        """快照永不抛错；登记表 FIFO 限幅不膨胀。"""
        from vulnclaw.core import utils as U
        for i in range(U._TRANSPORT_FAILS_MAX + 10):
            U.note_transport_observation(f"http://host{i}:80/", False)
        assert len(U._TRANSPORT_FAILS) <= U._TRANSPORT_FAILS_MAX
        snap = U.transport_health_snapshot()
        assert isinstance(snap, dict)
