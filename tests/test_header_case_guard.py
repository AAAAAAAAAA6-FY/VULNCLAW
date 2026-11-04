"""header 大小写守卫（2026-11-04 真实靶场跑批 P0 事故的守卫）。

事故：`src/vulnclaw/core/utils.py::_read_response` 用 `dict(resp.headers)` 把
aiohttp 的 ``CIMultiDict``（大小写不敏感）降级成普通 dict。服务端按 HTTP/1.1
惯例发**小写** ``location:`` 时，``headers.get('Location')`` 恒空 ⇒
`OpenRedirectEngine.check` 拿到真 302 却读不到 Location，只能落进
``severity='Low'``、``evidence='响应状态码 302，但 Location 头为空'`` 的兜底分支。

实测证据（``_runtime_cache/tmp/ffr_header_case.json``，Google firing range 三个真实
302，curl 侧确认响应头原文就是小写）：
    header_keys = ["Alt-Svc","Content-Length","content-type","date",
                   "location","server","x-cloud-trace-context"]
    Location_exact = null            # 修前
    location_lower = "http://evil.com"

**为什么这些断言长这样**
- 判「源码里有没有 `_CIHeaders`」只能证明它被提到过，不能证明每个返回点都用了它
  ⇒ 判据落在 AST 结构上：逐个 `Return` 节点看它返回的三元组第 3 项是不是
  `_CIHeaders(...)` 调用（而不是裸 `dict(...)`）。
- `_CIHeaders` 必须是 `dict` 的**子类**：下游 80 处 `isinstance(resp[2], dict)`，
  含 ``tests/test_vulnspec.py:88`` 的硬断言与 ``core/vulnspec/runner.py:956`` 的显式
  报错分支。``UserDict`` 是 ``MutableMapping`` 包装、**不是** ``dict`` 子类。
- 不能覆写 ``__eq__``：``tests/test_http_dedup_replay.py:230`` 断言
  ``_dedup_replay(...) == (200, "b4", {})``，靠 ``dict.__eq__`` 按内容比较。
"""
from __future__ import annotations

import ast
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
UTILS = REPO_ROOT / "src" / "vulnclaw" / "core" / "utils.py"

_CI_CLASS = "_CIHeaders"
_GUARDED_FUNCS = ("_read_response", "_dedup_replay")


def _parse() -> ast.Module:
    return ast.parse(UTILS.read_text(encoding="utf-8"))


def _find_func(tree: ast.Module, name: str) -> ast.FunctionDef | ast.AsyncFunctionDef:
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
    raise AssertionError(f"没找到函数 {name}（守卫依赖它的存在）")


def _third_element_is_ci_headers(ret: ast.Return) -> bool:
    """判断 `return a, b, X(...)` 里的第三个元素 X 是否为 `_CIHeaders`。"""
    value = ret.value
    if isinstance(value, ast.Tuple) and len(value.elts) >= 3:
        elt = value.elts[2]
        if isinstance(elt, ast.Call) and isinstance(elt.func, ast.Name):
            return elt.func.id == _CI_CLASS
    return False


def _returns_bare_dict(ret: ast.Return) -> bool:
    """判断 third element 是不是裸 `dict(...)`（事故原形态）。"""
    value = ret.value
    if isinstance(value, ast.Tuple) and len(value.elts) >= 3:
        elt = value.elts[2]
        if isinstance(elt, ast.Call) and isinstance(elt.func, ast.Name):
            return elt.func.id == "dict"
    return False


# ---------------------------------------------------------------- 结构层


def test_read_response_returns_ci_headers_not_bare_dict():
    """`_read_response` 的每个 3 元组 return 都必须构造 `_CIHeaders`。

    两个 return 点：Content-Length 超限截断分支与主分支。**只改一个等于没改**，
    因为超限分支同样会把 header 降级。
    """
    func = _find_func(_parse(), "_read_response")
    rets = [n for n in ast.walk(func) if isinstance(n, ast.Return)]
    triple = [r for r in rets if isinstance(r.value, ast.Tuple) and len(r.value.elts) >= 3]
    assert len(triple) >= 2, f"期望至少 2 个三元组 return（超限分支 + 主分支），实测 {len(triple)}"

    bare = [ast.unparse(r)[:120] for r in triple if _returns_bare_dict(r)]
    assert not bare, (
        "`_read_response` 仍有裸 dict(...) 返回 ⇒ 小写 `location:` 会再次被降级：\n"
        + "\n".join(f"  - {b}" for b in bare)
    )
    ci = [r for r in triple if _third_element_is_ci_headers(r)]
    assert len(ci) == len(triple), (
        f"只有 {len(ci)}/{len(triple)} 个 return 用了 {_CI_CLASS}"
        "（每个返回点都要用；漏一个就等于漏一条通道）"
    )


def test_dedup_replay_does_not_downgrade_headers_again():
    """`_dedup_replay` 回放时若再 `dict(hdrs)` 一次，会把上游刚修好的类型丢掉。"""
    func = _find_func(_parse(), "_dedup_replay")
    bad = [
        ast.unparse(n)[:120]
        for n in ast.walk(func)
        if isinstance(n, ast.Return) and _returns_bare_dict(n)
    ]
    assert not bad, "`_dedup_replay` 仍在返回裸 dict ⇒ 回放路径丢失大小写不敏感：\n" + "\n".join(
        f"  - {b}" for b in bad
    )


def test_ci_headers_is_a_dict_subclass_and_keeps_eq():
    """`_CIHeaders` 必须继承 `dict`，且**不得**覆写 `__eq__`。

    - 继承 `dict`：下游 80 处 `isinstance(resp[2], dict)` 与 `tests/test_vulnspec.py:88`。
    - 不覆写 `__eq__`：`tests/test_http_dedup_replay.py:230` 断言 `== (200,"b4",{})`。
    """
    tree = _parse()
    cls = None
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == _CI_CLASS:
            cls = node
            break
    assert cls is not None, f"`{_CI_CLASS}` 不存在于 {UTILS}"

    bases = [ast.unparse(b) for b in cls.bases]
    assert "dict" in bases, f"`{_CI_CLASS}` 的基类必须含 dict，实测 {bases}"

    dunders = [n.name for n in cls.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    assert "__eq__" not in dunders, (
        "`_CIHeaders` 覆写了 __eq__ ⇒ tests/test_http_dedup_replay.py:230 的 "
        "`_dedup_replay(...) == (200, \"b4\", {})` 会坏"
    )
    assert "__hash__" not in dunders, "`_CIHeaders` 覆写 __hash__ 会让 dict 子类行为偏离预期"


# ---------------------------------------------------------------- 行为层


def test_ci_headers_reads_lowercase_location():
    """行为层：小写键存入、首字母大写键读出，且仍是 dict 实例。"""
    from vulnclaw.core.utils import _CIHeaders  # noqa: PLC0415 - 局部导入避免采集期副作用

    h = _CIHeaders({"content-type": "text/html", "location": "http://evil.com"})
    assert isinstance(h, dict)
    assert h.get("Location") == "http://evil.com"
    assert h.get("LOCATION") == "http://evil.com"
    assert "Location" in h
    assert h["Location"] == "http://evil.com"
    # 原始键视图不变 ⇒ 归档 `_archive_sanitize_headers` 输出形态零变化
    assert sorted(h.keys()) == ["content-type", "location"]
    # 不覆写 __eq__ ⇒ 与普通 dict 内容相等
    assert h == {"content-type": "text/html", "location": "http://evil.com"}


# ---------------------------------------------------------------- 牙齿对照


def test_guard_detects_the_original_defect_shape():
    """反向对照：把事故原形态塞进合成源码，守卫的两个判据都必须命中。

    没有这条，「守卫是绿的」可能只是「守卫根本没在看」。
    """
    src = (
        "def _read_response(resp):\n"
        "    return resp.status, text, dict(resp.headers)\n"
        "\n"
        "def _dedup_replay():\n"
        "    return 200, 'b4', dict(hdrs or {})\n"
    )
    tree = ast.parse(src)
    rr = _find_func(tree, "_read_response")
    rets = [n for n in ast.walk(rr) if isinstance(n, ast.Return)]
    assert any(_returns_bare_dict(r) for r in rets), "守卫没识别出裸 dict 返回形态"

    dd = _find_func(tree, "_dedup_replay")
    assert any(
        isinstance(n, ast.Return) and _returns_bare_dict(n) for n in ast.walk(dd)
    ), "守卫没识别出 `_dedup_replay` 的裸 dict 返回形态"
