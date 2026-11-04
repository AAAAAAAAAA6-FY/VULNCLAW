"""P0（体检报告复核的追加发现）—— `safe_request` 的 `no_retry` / `allow_redirects` 撞车。

病灶
----
`safe_request` 是 22 个调用方的统一 HTTP 出口，它**自己**决定传输策略：

    src/vulnclaw/core/scanner.py:486
        resp = await async_get(url, session=session, timeout=timeout,
                               no_retry=True, **kwargs, allow_redirects=False)
    src/vulnclaw/core/scanner.py:495
        resp = await async_post(url, session=session, timeout=timeout,
                                no_retry=True, **kwargs)

`no_retry=True` 是**写死的位置参数式关键字**，而 `**kwargs` 又会把调用方传进来的
同名 kwarg 原样转发 ⇒ 调用方一旦传 `no_retry=True`：

    TypeError: async_get() got multiple values for keyword argument 'no_retry'

这个 TypeError 在请求**发出前**就抛，被 `safe_request` 的 `except` 兜成
`warning + 重试 + 最终 return None`。上游读到的就是「没命中」= 「目标无此漏洞」。

实测受影响调用点（4 处，全在 `BaseEngine` 的公共能力里）：
    src/vulnclaw/engines/base.py:1119
    src/vulnclaw/engines/base.py:1158
    src/vulnclaw/engines/base.py:1216
    src/vulnclaw/engines/base.py:1281

与体检 P0-1（`re_static_engine.py:488` 的 NameError 把已收集 finding 清零）同族：
**静默把「没测」说成「没漏洞」**，但覆盖面更大——不是某个引擎，是公共基类。

本守卫钉住
----------
1. `safe_request(..., no_retry=True)` 不得抛 TypeError（三个变体：no_retry /
   allow_redirects / 两者同时）；
2. 传输策略仍由 `safe_request` 自己决定 —— GET 分支传给 `async_get` 的
   `allow_redirects` 必须仍是 `False`（调用方传 True 也不得改变它，那是另一个改动）；
3. `_build_cache_key` 不得把 `no_retry` / `allow_redirects` 算进缓存 key
   （否则同 URL 两种重试策略会撞成一条缓存）；
4. RED 对照：把入口处的 `kwargs.pop("no_retry", None)` 去掉，测试必须红。
"""
from __future__ import annotations

import ast
import pathlib
import sys

import pytest

_SRC = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

_SCANNER = _SRC / "vulnclaw" / "core" / "scanner.py"
_BASE = _SRC / "vulnclaw" / "engines" / "base.py"


def _fn_source(path: pathlib.Path, name: str) -> str:
    """取模块级函数的源码段（不 import，纯静态，避免拉起重依赖）。"""
    text = path.read_text(encoding="utf-8")
    tree = ast.parse(text)
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return ast.get_source_segment(text, node) or ""
    raise AssertionError(f"{path.name} 里找不到函数 {name}")


# ---------------------------------------------------------------------------
# 1. 行为：三种 kwarg 变体都不得抛 TypeError
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_safe_request_accepts_caller_no_retry(monkeypatch):
    """调用方传 no_retry=True ⇒ 不得 TypeError（原缺陷的正面复现）。"""
    from vulnclaw.core import scanner

    async def _fake_get(url, *a, **kw):
        # 断言本函数拿到的 no_retry 是**唯一一份**（Python 层面已经保证不撞车才走到这里）
        return 200, "ok", {}

    monkeypatch.setattr(scanner, "async_get", _fake_get)
    monkeypatch.setattr(scanner, "is_transport_sentinel", lambda *a, **k: False)
    monkeypatch.setattr(scanner.cache, "get", lambda *a, **k: None)
    monkeypatch.setattr(scanner.cache, "set", lambda *a, **k: None)

    out = await scanner.safe_request(
        "http://127.0.0.1:9/probe", None, method="GET", timeout=1, no_retry=True
    )
    assert out is not None, "no_retry 撞车 ⇒ 请求在发出前就 TypeError ⇒ 最终 None"
    assert out[0] == 200


@pytest.mark.asyncio
async def test_safe_request_accepts_caller_allow_redirects(monkeypatch):
    """调用方传 allow_redirects ⇒ 同样不得 TypeError。"""
    from vulnclaw.core import scanner

    async def _fake_get(url, *a, **kw):
        return 200, "ok", {}

    monkeypatch.setattr(scanner, "async_get", _fake_get)
    monkeypatch.setattr(scanner, "is_transport_sentinel", lambda *a, **k: False)
    monkeypatch.setattr(scanner.cache, "get", lambda *a, **k: None)
    monkeypatch.setattr(scanner.cache, "set", lambda *a, **k: None)

    out = await scanner.safe_request(
        "http://127.0.0.1:9/probe", None, method="GET", timeout=1,
        allow_redirects=False, no_retry=True,
    )
    assert out is not None and out[0] == 200


# ---------------------------------------------------------------------------
# 2. 语义：重定向策略仍由 safe_request 决定（调用方无权改变）
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_redirect_policy_still_owned_by_safe_request(monkeypatch):
    """GET 分支传给 async_get 的 allow_redirects 必须仍是 False。

    这是本 P0 的**边界**：修的是"撞车"，不是"把决定权交给调用方"。
    若有人图省事写成 `**kwargs, allow_redirects=_caller_value`，本测试会红。
    """
    from vulnclaw.core import scanner

    seen = {}

    async def _fake_get(url, *a, **kw):
        seen.update(kw)
        return 200, "ok", {}

    monkeypatch.setattr(scanner, "async_get", _fake_get)
    monkeypatch.setattr(scanner, "is_transport_sentinel", lambda *a, **k: False)
    monkeypatch.setattr(scanner.cache, "get", lambda *a, **k: None)
    monkeypatch.setattr(scanner.cache, "set", lambda *a, **k: None)

    await scanner.safe_request(
        "http://127.0.0.1:9/probe", None, method="GET", timeout=1,
        allow_redirects=True,   # 调用方想要 True
    )
    assert seen.get("allow_redirects") is False, (
        "GET 分支的 allow_redirects 必须恒为 False（由 safe_request 决定）；"
        f"实际拿到 {seen.get('allow_redirects')!r}"
    )
    assert seen.get("no_retry") is True, "no_retry 必须恒为 True（重试由本函数自己管）"


# ---------------------------------------------------------------------------
# 3. 缓存 key 不得把这两个传输策略算进去
# ---------------------------------------------------------------------------
def test_cache_key_ignores_transport_policy():
    from vulnclaw.core.scanner import _build_cache_key

    a = _build_cache_key("http://x/y", "GET", no_retry=True, allow_redirects=False)
    b = _build_cache_key("http://x/y", "GET", no_retry=False, allow_redirects=True)
    assert a == b, "同 URL 的两种重试/重定向策略不得撞成两条缓存 key"
    assert "no_retry" not in a and "allow_redirects" not in a


# ---------------------------------------------------------------------------
# 4. 结构性：4 个真实调用点仍带着 no_retry=True（不能靠删调用点"修好"）
# ---------------------------------------------------------------------------
def test_base_engine_callers_still_pass_no_retry():
    """BaseEngine 的 4 处 no_retry=True 是**故意的**（内层不再重试，由 safe_request 管）。

    如果这个测试红了，说明有人把调用点的 no_retry 删掉来"修" TypeError —— 那是
    把缺陷藏起来而不是修掉：删掉之后 safe_request 会认为"调用方没意见"，而真正
    需要验的是它能不能**同时**容纳这个 kwarg。
    """
    src = _BASE.read_text(encoding="utf-8")
    hits = [ln for ln in src.splitlines() if "safe_request(" in ln and "no_retry=True" in ln]
    assert len(hits) >= 4, (
        f"BaseEngine 里应至少有 4 处 safe_request(..., no_retry=True)，实际 {len(hits)} 处；"
        "如果这是靠删调用点修 TypeError，那是掩盖而非修复"
    )


# ---------------------------------------------------------------------------
# 5. RED 对照锚点：入口处必须显式丢弃这两个 kwarg
# ---------------------------------------------------------------------------
def test_safe_request_pops_colliding_kwargs():
    """`safe_request` 入口必须显式 `kwargs.pop("no_retry", None)`。

    RED 控制：删掉这一行 ⇒ 上面的行为测试全红（TypeError 复现）。此处再用静态
    断言兜一层，因为行为测试需要 monkeypatch 才跑得起来，静态这层零依赖。
    """
    body = _fn_source(_SCANNER, "safe_request")
    assert 'kwargs.pop("no_retry", None)' in body, (
        "safe_request 入口缺少 `kwargs.pop(\"no_retry\", None)` ⇒ "
        "调用方传 no_retry 会与 :486/:495 的硬编码撞成 TypeError"
    )
    assert 'kwargs.pop("allow_redirects", None)' in body, (
        "safe_request 入口缺少 `kwargs.pop(\"allow_redirects\", None)` ⇒ "
        "调用方传 allow_redirects 会与 :486 的硬编码撞成 TypeError"
    )
