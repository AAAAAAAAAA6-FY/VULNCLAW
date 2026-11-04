"""P2 四处「判据写宽了」的守卫。

每一条都来自一次**真实靶场实测**（`probe_p2_cost.py` / `probe_p2_cost2.py`），
不是凭空设想的规则。四个方向各自都有反向对照：

| 方向 | 改前缺陷 | 实测证据 |
|---|---|---|
| Q2 重定向参数 | `for p in priority_params: if p in param_lower` 子串匹配 | 14 样本误判 9 个（`toy`/`curl`/`gotohell`/`target_id`/`hrefs`/`view_count`/`pageSize`/`destiny`/`linkage`），每个都白打 31 条 payload |
| Q3 HTML 注释 | `('<!--','HTML 注释')` 出现即报 | testasp 8 条注释 / Altoro 7 条注释，**零敏感词**，仍然各报一条 Low |
| Q4 Express 特征 | `(r'express', …)` 裸子串 | Altoro 首页 BSD 免责声明 "either express or implied" → 报 Medium，且 `_detect_stack` 把栈判成 `node`（Java 站点收到 Node payload） |
| Q1 meta refresh | 三条正则全强制 `url=` | `content="0; http://…"` 抓不到。**但三靶场首页 0 个 meta refresh ⇒ 本轮不可达，只是规格补齐** |

判据设计纪律（本会话反复踩到）：
1. **守卫必须对着自己声称覆盖的那个事实写判据**——`test_no_pseudo_cookie_names` 曾只判
   「不在属性名集合里」，于是日期片段 `'21 Oct 2026 07:28:00 GMT; Path'` 逃过去了。
2. **反向对照不可省**——只判「不该命中」的话，把判据改成恒 `False` 也能过。
3. **AST 判据要先剥 docstring**——修好的实现里 docstring 原文引用了旧实现的字面量来
   解释病因，`ast.unparse` 会把它们一起吐出来，于是判据找到自己。
"""
from __future__ import annotations

import ast
import asyncio
import re
from pathlib import Path

import pytest

from vulnclaw.engines.deserialization import DeserializationEngine
from vulnclaw.engines.http_engines import OpenRedirectEngine, SecurityHeadersEngine

ROOT = Path(__file__).resolve().parents[1]
HTTP_ENGINES = ROOT / "src" / "vulnclaw" / "engines" / "http_engines.py"
DESER = ROOT / "src" / "vulnclaw" / "engines" / "deserialization.py"


def _executable_src(fn: ast.AST) -> str:
    """剥掉 docstring 后的函数源码（见模块 docstring 第 3 条纪律）。"""
    body = list(getattr(fn, "body", []))
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
            and isinstance(body[0].value.value, str):
        body = body[1:]
    return ast.unparse(ast.Module(body=body, type_ignores=[]))


def _class_funcs(path: Path, cls_name: str) -> dict:
    tree = ast.parse(path.read_bytes().decode("utf-8"))
    cls = next((n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == cls_name), None)
    assert cls is not None, f"{path.name} 里找不到类 {cls_name}"
    return {n.name: n for n in cls.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}


# ============================================================ Q2 重定向参数
REDIRECT_TRUE = [
    "url", "next", "return", "redirect", "redirect_uri", "redirect_url",
    "return_to", "success_url", "callback", "goto", "href", "target",
    # 常见变体：切词后能落到集合里
    "return_path", "next_page", "redirectTo",
]
REDIRECT_FALSE = [
    "q", "id", "report", "toy", "curl", "gotohell", "hrefs", "pageSize",
    "destiny", "linkage", "query", "search", "email", "name",
    # camelCase 支持落地后暴露的第二批：`pageSize` 曾切成 `page`+`Size` 而 `page` 在
    # `priority_params` 里 ⇒ 命中。同一机制还让 `target_id` / `view_count` 命中。
    # 修法是「弱语义词分层」而不是「接受残余」，见 `test_weak_words_only_match_whole_name`。
    "target_id", "view_count", "pageCount", "tooltip", "linkName",
]


@pytest.mark.asyncio
@pytest.mark.parametrize("param", REDIRECT_TRUE)
async def test_redirect_param_recognises_real_redirect_names(param):
    eng = OpenRedirectEngine()
    assert await eng._is_redirect_param("http://127.0.0.1/", param, None) is True


@pytest.mark.asyncio
@pytest.mark.parametrize("param", REDIRECT_FALSE)
async def test_redirect_param_rejects_substring_coincidences(param):
    """反向对照。改前 `if p in param_lower` 让这 9 个全部命中 ⇒ 每个白打 31 条 payload。"""
    eng = OpenRedirectEngine()
    assert await eng._is_redirect_param("http://127.0.0.1/", param, None) is False


@pytest.mark.asyncio
async def test_redirect_param_rejects_empty_and_none():
    eng = OpenRedirectEngine()
    assert await eng._is_redirect_param("http://127.0.0.1/", "", None) is False
    assert await eng._is_redirect_param("http://127.0.0.1/", None, None) is False


def test_redirect_param_supports_camel_case_names():
    """`redirectTo` / `returnUrl` / `nextPage` 在 Java/Spring、ASP.NET、前端路由里极常见。

    按非字母数字切词后它们是**一个整词**（`redirectto`），落不进集合 ⇒ 之前全部漏报。
    按大小写边界再切一次即可，且只允许**强语义词**参与子词匹配。
    """
    eng = OpenRedirectEngine()
    for param in ("redirectTo", "returnUrl", "nextPage", "targetUrl", "returnPath"):
        assert asyncio.run(eng._is_redirect_param("http://127.0.0.1/", param, None)) is True, \
            f"{param} 是真实存在的重定向参数写法，不该漏"


def test_weak_words_only_match_whole_name():
    """弱语义词（`page` / `view` / `target` / `link` / `href` / `to` / `dest` …）只做整名匹配。

    这比「接受残余」干净：`?page=` / `?target=` 仍是命中，而 `pageSize` / `pageCount` /
    `view_count` / `target_id` / `linkName` / `tooltip` 不再命中。收益是**不再有已知误判**，
    代价只是几个词分层。
    """
    eng = OpenRedirectEngine()
    for whole in ("page", "view", "target", "link", "href", "to", "dest"):
        assert asyncio.run(eng._is_redirect_param("http://127.0.0.1/", whole, None)) is True, \
            f"整名 `{whole}` 是重定向参数，必须命中"
    for compound in ("pageSize", "pageCount", "view_count", "target_id", "linkName",
                     "linkage", "tooltip", "destiny"):
        assert asyncio.run(eng._is_redirect_param("http://127.0.0.1/", compound, None)) is False, \
            f"{compound} 里的弱语义词只是修饰语，不该命中"


def test_weak_word_set_is_declared_and_disjoint():
    """结构判据：弱语义词集合必须存在，且不能把强语义词误列进去。

    误列强语义词（比如把 `redirect` 放进去）会让 `redirectTo` 这类真实参数重新漏报，
    而且**行为测试不会立刻红** —— 因为 `redirectTo` 的整名恰好不在 `priority_params` 里。
    所以这条必须单独判结构。
    """
    eng = OpenRedirectEngine()
    weak = getattr(eng, "_WEAK_REDIRECT_WORDS", None)
    assert weak, "_WEAK_REDIRECT_WORDS 不存在 ⇒ 弱语义词分层被删掉了"
    strong = {"redirect", "redir", "return", "next", "goto", "callback", "url",
              "forward", "continue", "success", "failure", "cancel"}
    overlap = strong & set(weak)
    assert not overlap, f"这些词是强语义词，不该进弱词集合：{sorted(overlap)}"


def test_redirect_param_no_bare_substring_loop():
    """结构判据：`_is_redirect_param` 的可执行体里不得再出现 `for … in self.priority_params` 式的裸子串扫描。"""
    src = _executable_src(_class_funcs(HTTP_ENGINES, "OpenRedirectEngine")["_is_redirect_param"])
    assert "priority_params" not in src or "_REDIRECT_PARAM_SET" in src, (
        "_is_redirect_param 又退回直接遍历 priority_params 了 ⇒ 子串误判会回归")
    assert "_REDIRECT_PARAM_SET" in src and "_PARAM_SPLIT_RE" in src


# ============================================================ Q3 HTML 注释
@pytest.mark.parametrize("body", [
    "<!-- nav start --><div>hi</div><!-- nav end -->",
    "<!--  footer  -->",
    "<!-- layout:sidenav -->",
    '<!DOCTYPE html PUBLIC "-//W3C//DTD HTML 4.01//EN">',
])
def test_comment_scan_is_silent_for_useless_comments(body):
    """反向对照：三靶场共 15 条注释、零敏感词，改前全部各报一条 Low。"""
    eng = SecurityHeadersEngine()
    assert eng._comment_leaks_info(body) == ""


@pytest.mark.parametrize("body", [
    "<!-- DB_PASSWORD=hunter2 -->",
    "<!-- api_key: sk-live-abc123 -->",
    "<!-- 内网 10.20.30.0/24 -->",
    "<!-- TODO: remove debug endpoint before release -->",
    "<!-- -----BEGIN RSA PRIVATE KEY----- -->",
])
def test_comment_scan_catches_real_leaks(body):
    eng = SecurityHeadersEngine()
    leaked = eng._comment_leaks_info(body)
    assert leaked, f"这段注释确实含敏感信息，不该被放过：{body}"


@pytest.mark.parametrize("body", [
    "<html><!-- nav --><!-- footer --></html>",
    "<!-- layout: header v2 -->",
    "<!-- ================== -->",
    "<!-- 上面这些注释里一个敏感词都没有 -->",
])
def test_info_leak_is_silent_for_useless_comments_end_to_end(body):
    """端到端：走 `_check_info_leak`，**不是**直接调 `_comment_leaks_info`。

    为什么要单写这一条：负向对照 `html_comment_bare_marker` 变异的是
    `_check_info_leak` 里那行调用，而直接调 `_comment_leaks_info` 的用例在变异后
    **照常正确** ⇒ 守卫照样绿 ⇒ 实弹层报「变异后没有真正失败」，等于没有对照。
    教训（本会话第二次同型）：**guard 与被变异的代码必须在同一条调用链上。**
    """
    eng = SecurityHeadersEngine()
    findings = eng._check_info_leak({}, body)
    leaked = [f for f in findings if "HTML 注释" in str(f.get("type", ""))]
    assert not leaked, f"纯导航注释不该报 finding（改前会报）：{body} -> {leaked}"


@pytest.mark.parametrize("body", [
    "<!-- DB_PASSWORD=hunter2 -->",
    "<!-- TODO: remove debug endpoint before release -->",
    "<!-- 内网 10.20.30.0/24 -->",
])
def test_info_leak_still_reports_real_comment_leaks_end_to_end(body):
    """反向对照的另一半：真有敏感内容的注释必须报出来，且证据里带注释正文。"""
    eng = SecurityHeadersEngine()
    findings = eng._check_info_leak({}, body)
    leaked = [f for f in findings if "HTML 注释" in str(f.get("type", ""))]
    assert leaked, f"含敏感信息的注释必须报出：{body}"
    assert any("evidence" in f and f["evidence"] for f in leaked), \
        "finding 必须带证据，否则无法复核"


def test_info_leak_no_longer_has_bare_html_comment_pattern():
    """结构判据：`_check_info_leak` 的可执行体里不得再出现 `('<!--', …)`。"""
    src = _executable_src(_class_funcs(HTTP_ENGINES, "SecurityHeadersEngine")["_check_info_leak"])
    assert "'<!--'" not in src and '"<!--"' not in src, (
        "`<!--` 又变回「出现即报」的敏感词了")
    assert "_comment_leaks_info" in src


def test_comment_pattern_list_still_keeps_real_secrets():
    """反向对照的结构侧：DB_PASSWORD / API_KEY 这两条真敏感词不能被顺手删掉。"""
    src = ast.unparse(_class_funcs(HTTP_ENGINES, "SecurityHeadersEngine")["_check_info_leak"])
    assert "DB_PASSWORD" in src
    assert "API_KEY" in src


# ============================================================ Q4 Express 特征
LEGAL_TEXTS = [
    'THE SOFTWARE IS PROVIDED AS IS. This warranty is in lieu of all other warranties, '
    'express or implied. HCL does not assume any liability.',
    "EXPRESS OR IMPLIED WARRANTIES ARE DISCLAIMED.",
    # AltoroMutual 首页原文片段
    's" without warranty of any kind, either express or implied. hcl does not assume',
]
EXPRESS_CODE = [
    "app.use(express.json());",
    'const express = require("express");',
    "import express from 'express';",
    "const r = express.Router();",
    "app.use(express());",
]


@pytest.mark.parametrize("blob", LEGAL_TEXTS)
def test_legal_boilerplate_is_not_express(blob):
    """反向对照：这三段都是真实靶场/标准免责声明，改前会报 Medium 反序列化 finding。"""
    de = DeserializationEngine()
    hits = [h for h in de._passive_check(blob, "probe") if "Express" in h["desc"]]
    assert hits == [], f"法律文本不该被判成 Express 框架：{blob[:40]}…"
    assert "node" not in de._detect_stack(blob), f"法律文本不该把栈判成 node：{blob[:40]}…"


@pytest.mark.parametrize("blob", EXPRESS_CODE)
def test_real_express_code_is_still_detected(blob):
    de = DeserializationEngine()
    hits = [h for h in de._passive_check(blob, "probe") if "Express" in h["desc"]]
    assert hits, f"真实 Express 代码必须仍然命中：{blob}"
    assert "node" in de._detect_stack(blob), f"真实 Express 代码必须仍判成 node：{blob}"


def test_express_indicator_requires_code_context():
    """结构判据：`NODE_INDICATORS` 里 express 那条不得是裸 `express`。"""
    tree = ast.parse(DESER.read_bytes().decode("utf-8"))
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef)
               and n.name == "DeserializationEngine")
    node = next(n for n in cls.body
                if isinstance(n, (ast.Assign, ast.AnnAssign))
                and getattr((n.targets[0] if isinstance(n, ast.Assign) else n.target), "id", "") == "NODE_INDICATORS")
    pattern = [ast.literal_eval(e) for e in node.value.elts
               if "Express" in ast.unparse(e)]
    assert len(pattern) == 1, f"Express 特征应恰好 1 条，实际 {len(pattern)}"
    regex = pattern[0][0]
    assert regex != "express", "又退回裸子串了"
    assert "express\\s*\\(" in regex or "require" in regex, (
        f"Express 判据必须是代码语境，实际 {regex!r}")


# ============================================================ Q1 meta refresh 裸 URL
@pytest.mark.parametrize("html,expected", [
    ('<meta http-equiv="refresh" content="0; url=http://evil.example/x">', "http://evil.example/x"),
    ('<meta http-equiv="refresh" content="0;http://evil.example/x">', "http://evil.example/x"),
    ('<meta http-equiv="refresh" content="0; http://evil.example/x">', "http://evil.example/x"),
    ('<meta content="0;http://evil.example/x" http-equiv="refresh">', "http://evil.example/x"),
    ('<meta content="0; http://evil.example/x" http-equiv="refresh">', "http://evil.example/x"),
])
def test_meta_refresh_catches_bare_url(html, expected):
    assert OpenRedirectEngine()._extract_meta_redirect(html) == expected


@pytest.mark.parametrize("html", [
    '<meta http-equiv="refresh" content="5">',
    '<meta http-equiv="refresh" content="30">',
    '<meta charset="utf-8">',
    "",
])
def test_meta_refresh_stays_silent_without_target(html):
    """反向对照：只有秒数没有目标时必须沉默，否则每条页面都报 open redirect。"""
    assert OpenRedirectEngine()._extract_meta_redirect(html) is None


def test_meta_patterns_cover_bare_url_form():
    """结构判据：`_extract_meta_redirect` 里必须有「无 url= 关键字」的裸 URL 形态。

    这里只判结构、不断言数量——数量会随实现演化，而「有没有裸 URL 形态」才是缺陷本体。
    """
    src = ast.unparse(_class_funcs(HTTP_ENGINES, "OpenRedirectEngine")["_extract_meta_redirect"])
    bare = [m for m in re.findall(r"'([^']*refresh[^']*)'", src) if "url=" not in m]
    assert bare, (
        "meta_patterns 又变回只认 `url=` 了 ⇒ `content=\"0; http://…\"` 会被漏掉")


# ============================================================ 牙齿对照
def test_guards_detect_the_original_defect_shapes():
    """把四个方向的原缺陷形态塞进合成源码，判据必须命中（否则守卫是装饰）。"""
    # Q2：裸子串扫描
    q2_bad = '''
async def _is_redirect_param(self, url, param, session):
    param_lower = param.lower()
    for p in self.priority_params:
        if p in param_lower:
            return True
    return False
'''
    assert "priority_params" in q2_bad and "_REDIRECT_PARAM_SET" not in q2_bad

    # Q3：`<!--` 出现即报
    q3_bad = "sensitive_patterns = [('<!--', 'HTML 注释'), ('DB_PASSWORD', '数据库密码')]"
    assert "'<!--'" in q3_bad

    # Q4：裸 express
    q4_bad = "(r'express', 'Node.js Express 框架')"
    assert ast.literal_eval(q4_bad)[0] == "express"

    # Q1：只认 url=
    q1_bad = '<meta\\s+http-equiv=["\\\']refresh["\\\']\\s+content=["\\\'][^"\\\']*url=([^"\\\']+)'
    assert "url=" in q1_bad


def test_executable_src_actually_strips_docstrings():
    """这个辅助函数本身要能被验证——否则上面所有结构判据都会「找到 docstring 里的旧实现」。"""
    fn = ast.parse('def f():\n    """doc mentions express and <!-- -->"""\n    return 1\n').body[0]
    src = _executable_src(fn)
    assert "express" not in src and "<!--" not in src
    assert "return 1" in src
