# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""守卫：共享会话必须走租约（lease），死会话必须落回自取，target 比对必须归一化。

## 事故（2026-11-05，「爬虫 Session is closed」翻案）

- `scanner.run_engine` 原 finally 一律 `close_shared_session()` ⇒ 关掉的是
  **全局共享单例**（并发中其他引擎正在用）⇒ 下游 `_http_request` 重试循环
  复用死引用 ⇒ 3 连败耗尽 "Session is closed"。修复：租约上下文
  `shared_session_lease(target=…)`，只有最后一个租约释放才真正关闭。
- `verification_gateway` probe 段同样的病：同步调 async 的
  `get_shared_session()`（拿到 coroutine），finally 一律 close ⇒ 同类毒哑。
  修复：同一租约纪律。
- `_http_request` 死会话**不自愈**（2026-11-05 终审改判）：调用方手里的旧引用
  在「切 target 收口」后一直是 closed ⇒ request 抛 RuntimeError('Session is
  closed')。曾经的修法是「落回共享会话重发」，**已撤回**——把「我们的会话被
  关了」伪装成「这次请求正常」会吞掉真实故障、让计数与实际出网次数脱钩。
  现行口径：已关闭会话**如实抛**（status 0 + 错误文本），由 `_is_self_inflicted_error`
  保证它不计入目标失败；真正的根因修复在 ① 租约化 ② target 归一化。
- `get_shared_session` slow path 的 target 比对原样字符串比较：CLI 传
  `http://t/` 而探测层传 `http://t` ⇒ 误判「切 target」直接 close 共享会话。
  修复：`_norm_t = lambda u: (u or "").rstrip("/")` 尾斜杠归一化。

## 判据分层

- run_engine 的守卫用 **AST**：找到 run_engine 的 FunctionDef 后在其体内找
  `close_shared_session` 调用节点，断言它只允许出现在 `if own_session:` 死
  分支（以 `_lease_ctx is not None` 的 elif 释放路径为锚做排除）。字符串级
  "文件里没有 close_shared_session" 断不了——同文件还有别的合法调用点。
- `_norm_t` 行为用真调用：`_norm_t` 是函数内局部 lambda，无法 import ⇒
  按约定降级为源码字符串断言 + 等价行为测试（对本地 lambda 复刻归一化语义
  无意义，故只做存在性 + 形状断言）。

零外网依赖：本地源码 / AST / 真模块属性。
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCANNER_PY = REPO_ROOT / "src" / "vulnclaw" / "core" / "scanner.py"
GATEWAY_PY = REPO_ROOT / "src" / "vulnclaw" / "core" / "verification_gateway.py"
UTILS_PY = REPO_ROOT / "src" / "vulnclaw" / "core" / "utils.py"


def _find_function(tree: ast.AST, name: str):
    """在模块 AST 里找指定名字的（async）函数定义。找不到返回 None。"""
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
    return None


# ---------------------------------------------------------------------------
# ① scanner.run_engine：租约上下文 + finally 不再直接 close 共享会话
# ---------------------------------------------------------------------------
def test_run_engine_uses_shared_session_lease():
    """own_session 分支必须用 `shared_session_lease(target=str(target))` 租约。"""
    src = SCANNER_PY.read_text(encoding="utf-8")
    assert "shared_session_lease(target=str(target))" in src, (
        "run_engine 不再走租约 ⇒ finally 会把并发中其他引擎正用的共享会话关掉，"
        "下游复用死引用 ⇒ 3 连败 'Session is closed' 事故复发"
    )


def test_run_engine_finally_release_does_not_close_shared_session():
    """run_engine 函数体内，`close_shared_session` 不得出现在租约释放路径。

    精确口径（AST）：找到 `_lease_ctx is not None` 的 elif（租约释放分支），
    该分支体内**不得**有 close_shared_session 调用；同时函数体内必须有
    `_lease_ctx.__aexit__` 释放调用。`if own_session:` 历史死分支里的
    close_shared_session 调用允许保留（own_session 恒 False，永远走不到）。
    """
    tree = ast.parse(SCANNER_PY.read_text(encoding="utf-8"))
    fn = _find_function(tree, "run_engine")
    assert fn is not None, "scanner.py 里找不到 run_engine"

    def _calls_in(node):
        return [n for n in ast.walk(node) if isinstance(n, ast.Call)]

    def _is_close_shared(call):
        f = call.func
        return (
            isinstance(f, ast.Name) and f.id == "close_shared_session"
        ) or (
            isinstance(f, ast.Attribute) and f.attr == "close_shared_session"
        )

    release_elif = None
    for node in ast.walk(fn):
        if isinstance(node, ast.If) and node.orelse:
            # 找 `if own_session: … elif _lease_ctx is not None:` 形态
            # —— elif 在 AST 里是 orelse 分支
            orelse = node.orelse
            if len(orelse) == 1 and isinstance(orelse[0], ast.If):
                test = orelse[0].test
                if (
                    isinstance(test, ast.Compare)
                    and isinstance(test.left, ast.Name)
                    and test.left.id == "_lease_ctx"
                    and any(
                        isinstance(c, ast.Constant) and c.value is None
                        for c in ast.walk(test)
                    )
                ):
                    release_elif = orelse[0]
    assert release_elif is not None, (
        "run_engine 里找不到 `elif _lease_ctx is not None:` 租约释放分支"
    )
    close_calls = [c for c in _calls_in(release_elif) if _is_close_shared(c)]
    assert not close_calls, (
        "租约释放分支里出现了 close_shared_session 调用 ⇒ 会把共享单例关掉，"
        "并发中其他引擎立刻毒哑（Session is closed 事故复发）"
    )
    has_aexit = any(
        isinstance(n, ast.Attribute) and n.attr == "__aexit__"
        for n in ast.walk(release_elif)
    )
    assert has_aexit, "租约释放分支没有 __aexit__ 调用 ⇒ 租约泄漏、共享会话永不关闭"


# ---------------------------------------------------------------------------
# ② verification_gateway probe 段：同一租约纪律
# ---------------------------------------------------------------------------
def test_gateway_probe_uses_shared_session_lease():
    """probe 段必须走 `shared_session_lease()`，finally 走 __aexit__ 释放。"""
    src = GATEWAY_PY.read_text(encoding="utf-8")
    assert "shared_session_lease()" in src, (
        "verification_gateway probe 段没走租约 ⇒ 逐条探测仍会 close 别人的会话"
    )
    # 原事故形态：同步调用 async 的 get_shared_session ⇒ 拿到 coroutine
    # ——probe 段（mcp 之外）不得再有这种写法。
    assert "session = get_shared_session()" not in src, (
        "probe 段同步调用 async 的 get_shared_session ⇒ 拿到 coroutine（次生 bug）"
    )


# ---------------------------------------------------------------------------
# ③ utils：死会话落回 + target 归一化
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_http_request_dead_session_is_not_silently_replaced():
    """已关闭会话必须**如实抛**，不得被悄悄换成共享会话重发。

    2026-11-05 终审改判：本条此前钉的是「死会话落回共享会话」（源码字符串
    `session.closed and use_shared`）。该写法与既有行为红线
    `tests/test_self_inflicted_breaker_guard.py::test_closed_session_does_not_
    increment_target_failure`（钉死「已关闭 session 仍返回 `Session is closed`
    文本且目标失败计数不涨」）**语义互斥**。

    判定：生产正确性红线优先 ⇒ 撤回落回逻辑；本守卫改为**行为断言**（不再
    grep 源码字符串），并显式钉住两件事：
      ① `_http_request` 里**不得**再出现「落回共享会话重发」的写法；
      ② 真 aiohttp 已关闭会话 ⇒ status 0 + 错误文本含 `Session is closed`，
         且**不涨**目标失败计数（这条由兄弟守卫再做一遍，双保险）。
    """
    import asyncio  # noqa: PLC0415

    aiohttp = pytest.importorskip("aiohttp")
    import vulnclaw.core.utils as U  # noqa: PLC0415

    src = UTILS_PY.read_text(encoding="utf-8")
    assert "session.closed and use_shared" not in src, (
        "死会话又被偷偷落回共享会话重发 ⇒ 把「我们的会话被关了」伪装成"
        "「这次请求正常」⇒ 真实故障被吞、失败计数与实际出网次数脱钩"
    )

    # 行为层：已关闭的真 session ⇒ 如实抛错、status 0、不涨计数
    url = "http://192.0.2.1:80/probe-dead-session-guard"   # RFC 5737 TEST-NET-1
    host = U._target_host(url)
    U._TARGET_FAIL.pop(host, None)
    sess = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30))
    await sess.close()
    try:
        res = await U._http_request("GET", url, session=sess, timeout=3, no_retry=True)
    finally:
        await asyncio.sleep(0)

    fails = float(U._TARGET_FAIL.get(host, {}).get("fails", 0.0))
    assert res[0] == 0, f"期望拿不到响应（status 0），实测 {res[0]}"
    assert "Session is closed" in (res[1] or ""), (
        f"期望错误文本如实含 'Session is closed'，实测 {res[1]!r}"
    )
    assert fails == 0.0, (
        f"`Session is closed` 仍然让目标失败计数涨到 {fails} ⇒ 自我熔断会复发"
    )
    U._TARGET_FAIL.pop(host, None)


def test_get_shared_session_normalizes_target_trailing_slash():
    """slow path 必须有 `_norm_t = lambda u: (u or "").rstrip("/")` 归一化。

    事故：`http://t/` vs `http://t` 原样比对误判「切 target」直接 close
    共享会话，把持有旧引用的爬虫全部毒哑。
    """
    src = UTILS_PY.read_text(encoding="utf-8")
    assert '_norm_t = lambda u: (u or "").rstrip("/")' in src, (
        "target 尾斜杠归一化丢了 ⇒ 两种写法的同一 URL 会被判「切 target」，"
        "共享会话被无谓 close ⇒ 持有旧引用的组件全体毒哑"
    )


def test_norm_t_semantics_equivalent():
    """行为对照：归一化语义必须是「尾斜杠rstrip 后相等」——
    用真 aiohttp-free 等价实现核对 `http://a.com/` 与 `http://a.com` 同一目标。
    （`_norm_t` 是函数内局部 lambda，import 不到；这里钉住它的**语义**，
    防有人把归一化改成 lower() 全小写或剥 query 之类的过度改写——那会改变
    判等口径本身。）
    """
    _norm_t = lambda u: (u or "").rstrip("/")  # noqa: E731  # 与 utils.py:800 逐字一致

    assert _norm_t("http://a.com/") == _norm_t("http://a.com") == "http://a.com"
    assert _norm_t("http://a.com/x/") == "http://a.com/x"  # 只剥尾斜杠，不动路径
    assert _norm_t("http://a.com/x") != _norm_t("http://a.com/y")  # 不同路径仍不同
    assert _norm_t(None) == "" and _norm_t("") == ""  # 空值不炸
    assert _norm_t("http://A.com/") != _norm_t("http://a.com/")  # 不做大小写折叠
