"""Set-Cookie 解析守卫。

事故（2026-11-04，真实靶场对照暴露）：
`Set-Cookie` 是**逗号既作分隔符又作日期分隔符**的头。三处消费点原先都用
`header.split(',')` 解析多 cookie：

    SID=abc; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; Secure; HttpOnly; SameSite=Lax

被切成两段：
    段一 `SID=abc; Expires=Wed`                                  —— 看不到 Secure/HttpOnly ⇒ 三条误报
    段二 `21 Oct 2026 07:28:00 GMT; Path=/; Secure; HttpOnly; SameSite=Lax`
                                                                —— 被当成名为 `21 Oct …` 的 cookie

后果链：带完整安全标志的会话 cookie 被判成「缺 Secure/HttpOnly/SameSite」⇒ 用户看到的
是一堆假的高危项，而真正缺标志的站点混在同一批 finding 里，无法区分。AltoroMutual 的
JSESSIONID 一旦带上 Expires 就会命中。

本守卫要证明三件事：
1. 共享解析器 `core.utils.parse_set_cookie_header` 的**行为**正确（含 Expires 撕裂场景）；
2. 三处消费点**都真的经过共享实现**（AST 结构断言，不是「文件里出现过这个词」）；
3. 反向对照：真缺标志的 cookie 仍须报满三项（防止「修成一律不报」）。
"""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

from vulnclaw.core.utils import parse_set_cookie_header

ROOT = Path(__file__).resolve().parents[1]

FULL_WITH_EXPIRES = (
    "SID=abc123; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; Secure; HttpOnly; SameSite=Lax"
)
MISSING_ALL = "SID=abc123; Path=/"
TWO_COOKIES = (
    "a=1; Path=/; Secure; HttpOnly; SameSite=Lax, b=2; Path=/; Secure; HttpOnly; SameSite=Lax"
)
TWO_WITH_EXPIRES = (
    "a=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Secure, "
    "b=2; Expires=Thu, 22 Oct 2026 07:28:00 GMT; Secure"
)

# RFC 7230 token 字符集：合法 cookie 名必须完全落在这个集合里
_TOKEN_CHARS = set("!#$%&'*+-.^_`|~0123456789"
                   "abcdefghijklmnopqrstuvwxyz"
                   "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
_ATTR_NAMES = {
    "expires", "max-age", "domain", "path", "secure", "httponly",
    "samesite", "priority", "partitioned",
}


def _cookie_names(header: str) -> list[str]:
    return [c.split("=", 1)[0].strip() for c in parse_set_cookie_header(header)]


def _is_token(name: str) -> bool:
    return bool(name) and set(name) <= _TOKEN_CHARS


# --------------------------------------------------------------- 行为层
def test_expires_comma_does_not_split_one_cookie():
    got = parse_set_cookie_header(FULL_WITH_EXPIRES)
    assert len(got) == 1, f"Expires 的日期逗号把一条 cookie 切成了 {len(got)} 段：{got}"


def test_surviving_cookie_keeps_every_attribute():
    got = parse_set_cookie_header(FULL_WITH_EXPIRES)
    assert got, "解析结果为空 ⇒ 后面的判据会变空过"
    low = got[0].lower()
    for attr in ("secure", "httponly", "samesite"):
        assert attr in low, f"属性 `{attr}` 在切分时丢了 ⇒ 消费方会误报缺失：{got[0]!r}"


def test_missing_flags_cookie_is_still_reported():
    """反向对照：真缺标志的必须仍被判出缺失（防止修成「一律不报」）。"""
    got = parse_set_cookie_header(MISSING_ALL)
    assert len(got) == 1
    low = got[0].lower()
    assert "secure" not in low
    assert "httponly" not in low
    assert "samesite" not in low


def test_two_cookies_are_still_split():
    got = parse_set_cookie_header(TWO_COOKIES)
    assert len(got) == 2, f"两条独立 cookie 应当各成一条：{got}"


def test_two_cookies_each_with_expires():
    got = parse_set_cookie_header(TWO_WITH_EXPIRES)
    assert len(got) == 2, f"两条都带 Expires 时应仍是两条：{got}"
    assert [c.split("=", 1)[0].strip() for c in got] == ["a", "b"]


def test_no_pseudo_cookie_names():
    """伪 cookie 名（日期片段、属性名）不得作为 cookie 名出现。

    判据必须是「**是合法 token 且不是属性名**」——只判「不在属性名集合里」会漏掉
    `21 Oct 2026 07:28:00 GMT; Path` 这类日期片段（它本来就不在属性名集合里）。
    """
    names = _cookie_names(FULL_WITH_EXPIRES) + _cookie_names(TWO_WITH_EXPIRES)
    assert names, "解析结果为空 ⇒ 本判据会空过"
    for name in names:
        assert _is_token(name), f"伪 cookie 名（不是合法 token）：{name!r}"
        assert name.lower() not in _ATTR_NAMES, f"属性名被当成了 cookie 名：{name!r}"


@pytest.mark.parametrize("header", ["", "   ", None])
def test_empty_header_yields_nothing(header):
    assert parse_set_cookie_header(header) == []


# ------------------------------------------------- 行为层：三个真实消费点
# 为什么必须测消费点、不能只测共享解析器：
# 首版把负向对照的 guard 指向 `test_expires_comma_does_not_split_one_cookie`（测 utils），
# 而变异改的是 `http_engines._parse_set_cookie`。变异后 utils 照常正确 ⇒ 守卫**照样绿**
# ⇒ 实弹层报「这个守卫在变异后没有真正失败」。**守卫必须测「被变异的那段代码」**，
# 否则它保的是另一个东西。
from vulnclaw.engines.http_engines import SecurityHeadersEngine  # noqa: E402
from vulnclaw.engines.auth_token_engines import SessionEngine  # noqa: E402


def test_engine_parse_set_cookie_keeps_expires_cookie_intact():
    engine = SecurityHeadersEngine()
    got = engine._parse_set_cookie(FULL_WITH_EXPIRES)
    assert len(got) == 1, f"SecurityHeadersEngine 把一条 cookie 切成了 {len(got)} 段：{got}"
    assert "secure" in got[0].lower() and "httponly" in got[0].lower()


def test_engine_reports_no_false_positive_on_full_cookie():
    engine = SecurityHeadersEngine()
    findings = engine._check_cookie_security({"Set-Cookie": FULL_WITH_EXPIRES})
    assert findings == [], (
        "带全 Secure+HttpOnly+SameSite 的 cookie 被判成缺标志 ⇒ 这是误报本体，"
        f"实际报出：{[f.get('type') for f in findings]}"
    )


def test_engine_still_reports_missing_flags():
    """反向对照：真缺标志的必须仍报满三项（防止修成「一律不报」）。"""
    engine = SecurityHeadersEngine()
    findings = engine._check_cookie_security({"Set-Cookie": MISSING_ALL})
    types = {f.get("type") for f in findings}
    for expect in ("Cookie 缺乏 Secure 标志", "Cookie 缺乏 HttpOnly 标志",
                   "Cookie 缺乏 SameSite 标志"):
        assert expect in types, f"真缺标志的 cookie 漏报了 `{expect}`：{types}"


def test_session_engine_extract_cookies_has_no_pseudo_name():
    engine = SessionEngine()
    cookies = engine._extract_cookies(FULL_WITH_EXPIRES)
    assert list(cookies) == ["SID"], f"出现伪 cookie 名：{sorted(cookies)}"


def test_session_engine_analyze_has_no_false_positive():
    engine = SessionEngine()
    findings = engine._analyze_cookie_security(FULL_WITH_EXPIRES, "http://example.test/")
    assert findings == [], (
        f"SessionEngine 对带全标志的 cookie 报出 {len(findings)} 条误报："
        f"{[f.get('type') for f in findings]}"
    )


def test_session_engine_analyze_still_reports_missing_flags():
    engine = SessionEngine()
    findings = engine._analyze_cookie_security(MISSING_ALL, "http://example.test/")
    assert len(findings) == 3, f"真缺三项标志却只报 {len(findings)} 条：{findings}"


# --------------------------------------------------------------- 结构层
_SITES = [
    ("src/vulnclaw/engines/http_engines.py", "_parse_set_cookie"),
    ("src/vulnclaw/engines/auth_token_engines.py", "_extract_cookies"),
    ("src/vulnclaw/engines/auth_token_engines.py", "_analyze_cookie_security"),
]


def _func_node(path: Path, name: str) -> ast.FunctionDef:
    tree = ast.parse(path.read_bytes().decode("utf-8"))
    hits = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == name]
    assert len(hits) == 1, f"{path.name}::{name} 命中 {len(hits)} 个定义，判据无法定位"
    return hits[0]


def _executable_src(fn: ast.FunctionDef) -> str:
    """去掉 docstring 后的函数源码。

    为什么必须去掉：修好的实现里，docstring **原文引用了旧实现的 `set_cookie.split(',')`**
    来解释病因。`ast.unparse` 会把 docstring 一起吐出来，于是「不得再按逗号切分」的判据
    会找到自己——这是本轮第三次踩同一个坑（字符串只证明提到过，不证明真的这样写）。
    """
    body = fn.body
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
            and isinstance(body[0].value.value, str):
        body = body[1:]
    return ast.unparse(ast.Module(body=body, type_ignores=[]))


@pytest.mark.parametrize("rel,func", _SITES)
def test_site_goes_through_shared_parser(rel: str, func: str):
    node = _func_node(ROOT / rel, func)
    calls = [
        sub for sub in ast.walk(node)
        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name)
        and sub.func.id == "parse_set_cookie_header"
    ]
    assert calls, f"{rel}::{func} 没有经过共享解析器 ⇒ 下次分叉从这里开始"


@pytest.mark.parametrize("rel,func", _SITES)
def test_site_no_longer_splits_on_comma(rel: str, func: str):
    src = _executable_src(_func_node(ROOT / rel, func))
    assert 'split(",")' not in src, f"{rel}::{func} 仍在按逗号切分：\n{src}"
    assert "split(',')" not in src, f"{rel}::{func} 仍在按逗号切分：\n{src}"


def test_structure_guard_has_teeth():
    """牙齿对照：把旧实现塞进合成 AST，两个结构判据都必须命中。"""
    old = ast.parse(
        "def _parse_set_cookie(self, set_cookie):\n"
        "    cookies = []\n"
        "    for cookie in set_cookie.split(','):\n"
        "        if '=' in cookie:\n"
        "            cookies.append(cookie)\n"
        "    return cookies\n"
    )
    fn = old.body[0]
    assert isinstance(fn, ast.FunctionDef)
    assert "split(',')" in _executable_src(fn), "反逗号判据打不中旧实现 ⇒ 它是装饰"
    assert not [
        sub for sub in ast.walk(fn)
        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name)
        and sub.func.id == "parse_set_cookie_header"
    ], "共享解析器判据打不中旧实现 ⇒ 它是装饰"


def test_docstring_stripping_actually_works():
    """`_executable_src` 的降噪行为本身也要有对照：docstring 里提到旧写法不算违规。"""
    node = ast.parse(
        'def f(x):\n'
        '    """旧实现是 x.split(",")，这里是解释不是代码。"""\n'
        '    return parse_set_cookie_header(x)\n'
    ).body[0]
    assert isinstance(node, ast.FunctionDef)
    src = _executable_src(node)
    assert 'split(",")' not in src, "docstring 没被剥掉 ⇒ 结构判据会误报自己"
    assert "parse_set_cookie_header" in src
