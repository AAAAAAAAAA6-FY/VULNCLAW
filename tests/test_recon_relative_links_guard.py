"""`crawl_same_origin` 相对链接守卫（2026-11-04 真实靶场 P1 事故）。

事故：`src/vulnclaw/modules/recon.py` 的 BFS 只认 `h.startswith('/')` 与
`h.startswith('http')` 两种 href，**纯相对链接（`disclaimer.htm?url=…` /
`Login.asp?RetURL=…` / `parameter/body?q=a`）直接 `continue` 丢弃**。

后果链（实测，不是推断）：
  1. 首页只用相对链接组织时，端点池只剩 seed 自身；
  2. `phases_recon.py:193-196` 又只从**启动 URL 的 query** 取参数、不解析页面
     `<a href>` ⇒ 日志 `📋 参数: 0 URL, 0 表单`；
  3. `phases_taskgen.py:2657-2658` 兜底参数表 × `:3048-3056` `target` 恒为根路径
     ⇒ 全部任务打在根路径；
  4. `phases_executor.py:2526-2527` 无 query 就 `continue` ⇒ **XSS 引擎 0 次 check**。

实测收益（`_runtime_cache/tmp/probe_recon_relurl.py`，三个真实靶场首页，唯一变量 =
这一个 else 分支）：
    testasp.vulnweb.com   端点 1 → 24，带参 0 → 22
    demo.testfire.net     端点 12 → 36，带参 11 → 33
    public-firing-range   端点 125 → 125，带参 112 → 112（首页全是根绝对路径，零收益）

**判据为什么长这样**
- 主判据必须是「相对链接**真的进了端点池且带上了参数**」，而不是「URL 变多了」：
  多收一堆不回显的 URL 不叫修复。
- 必须同时验证**跨域仍被拒**：`//other.host/x` 经 `urljoin` 会变成跨域绝对地址，
  放宽 else 分支很容易顺手把同源限制也放宽 —— 那才是真放水。
"""
from __future__ import annotations

import ast
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
RECON = REPO_ROOT / "src" / "vulnclaw" / "modules" / "recon.py"

# 跨源目标必须是**真实可达的第二个源**。
#
# 2026-11-04 实弹复跑暴露的守卫缺陷（`recon_origin_gate_removed` 负向对照判定 GREEN）：
# 原实现写的是 `//evil.example.com/steal` 与 `https://other.example.com/x`，
# 而这两台主机在测试环境里**根本连不上**（且 `evil.example.com` 落在 ALLOWED_SCOPE 之外，
# `_http_request` 直接抛 ScopeGuardError）⇒ 无论同源闸门在不在，它们都走不到
# `results[url] = params` 那一行 ⇒ `"evil.example.com" not in joined` 恒真 ⇒ **守卫没有牙齿**。
#
# 现在改成「两个 127.0.0.1 不同端口」：`netloc` 含端口，所以它们是**真跨源**；
# 而回环地址被 scope 守卫豁免（`core/utils.py` 的 `_is_loopback_host` 两处早退），
# 所以它们**都能真的取到 200**。判据随之从「字符串不在 keys 里」升级为
# 「跨源服务器收到的请求数必须为 0」—— 闸门一旦被删，爬虫会真的把跨源页抓回来。
_CROSS_MARK = "cross-host-marker-9f3a"


class _CrossHandler(BaseHTTPRequestHandler):
    """第二个源：能正常响应，并记录自己被请求了几次。"""

    hits = 0

    def do_GET(self):  # noqa: N802
        type(self).hits += 1
        body = f"<html><body>{_CROSS_MARK}</body></html>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        return


_CROSS: dict[str, str] = {"authority": ""}


def _index_html() -> bytes:
    """首页 HTML —— 跨源链接指向**当前这次测试**启动的第二个源。"""
    cross = _CROSS["authority"] or "127.0.0.1:1"
    return f"""<!doctype html><html><body>
<a href="/absolute/page?q=1">abs</a>
<a href="relative/page?q=2">rel-with-query</a>
<a href="relative/nested/deep?item=3">rel-nested</a>
<a href="plain.html">rel-plain</a>
<a href="//{cross}/steal">protocol-relative-cross-host</a>
<a href="http://{cross}/x">absolute-cross-host</a>
<a href="#frag">frag</a>
<a href="mailto:a@b.c">mail</a>
<a href="javascript:alert(1)">js</a>
<a href="style.css">static</a>
</body></html>""".encode()


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = _index_html() if self.path in ("/", "") else b"<html><body>ok</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        return


@pytest.fixture()
def site():
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    cross = HTTPServer(("127.0.0.1", 0), _CrossHandler)
    port = srv.server_address[1]
    _CROSS["authority"] = f"127.0.0.1:{cross.server_address[1]}"
    _CrossHandler.hits = 0
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    threading.Thread(target=cross.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        srv.shutdown()
        cross.shutdown()
        _CROSS["authority"] = ""


# ---------------------------------------------------------------- 行为层


def test_relative_links_enter_endpoint_pool_with_their_params(site):
    """纯相对链接必须进池，且其 query 参数要被抽出来（这是修这条 bug 的全部理由）。"""
    import asyncio

    from vulnclaw.modules.recon import crawl_same_origin

    crawled = asyncio.run(crawl_same_origin(site + "/", max_depth=2, max_urls=80, render=False))
    joined = " ".join(crawled.keys())

    assert "/relative/page" in joined, (
        "纯相对链接 `relative/page?q=2` 没进端点池 ⇒ 又退回了 `else: continue`"
    )
    assert "/relative/nested/deep" in joined, "多级相对链接没进池"
    assert "/plain.html" in joined, "无参相对链接没进池"

    rel_q = [v for k, v in crawled.items() if "/relative/page" in k]
    assert rel_q and "q" in rel_q[0], f"相对链接的 query 参数没抽出来：{rel_q}"
    nested = [v for k, v in crawled.items() if "/relative/nested/deep" in k]
    assert nested and "item" in nested[0], f"多级相对链接的参数没抽出来：{nested}"


def test_cross_host_is_still_rejected(site):
    """放宽 else 分支**不得**顺手放宽同源限制。

    跨源目标是**当前这次测试启动的第二个源**（`127.0.0.1:<另一个端口>`）：
    `netloc` 含端口 ⇒ 真跨源；回环地址被 scope 守卫豁免 ⇒ **真的能取到 200**。

    判据从「字符串不在 keys 里」升级为「跨源服务器收到的请求数必须为 0」——
    旧判据在跨源目标不可达时恒真（2026-11-04 `recon_origin_gate_removed` 实弹揭穿）。
    """
    import asyncio

    from vulnclaw.modules.recon import crawl_same_origin

    crawled = asyncio.run(crawl_same_origin(site + "/", max_depth=2, max_urls=80, render=False))
    joined = " ".join(crawled.keys())
    authority = _CROSS["authority"]

    assert authority and authority not in joined, (
        "协议相对链接 `//<cross-host>/steal` 被收进池 ⇒ 同源限制被放宽了（这是真放水）"
    )
    assert _CROSS_MARK not in joined, "跨源页面正文的标记出现在结果里 ⇒ 跨源页面真的被抓了"
    assert _CrossHandler.hits == 0, (
        f"跨源服务器被请求了 {_CrossHandler.hits} 次 ⇒ 同源闸门没挡住。"
        "注意：这条断言才是本用例的牙齿 —— 目标不可达时它也会绿，所以跨源目标必须是可达的。"
    )


def test_cross_host_target_is_actually_reachable():
    """反向对照：证明上面那条断言的跨源目标**真的可达**。

    跨源目标不可达时，`hits == 0` 会因为「请求根本没成功」而恒真 —— 守卫就退化成装饰品。
    这条用例把「可达」本身也钉住，任何把它们换成不可达域名（`evil.example.com`）的改动
    都会在这里立刻红。
    """
    import urllib.request

    srv = HTTPServer(("127.0.0.1", 0), _CrossHandler)
    authority = f"127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        _CrossHandler.hits = 0
        with urllib.request.urlopen(f"http://{authority}/steal", timeout=10) as resp:
            body = resp.read().decode("utf-8", "replace")
        assert resp.status == 200, "跨源目标的本地对照服务器没返回 200"
        assert _CROSS_MARK in body, "跨源目标返回的不是预期页面"
        assert _CrossHandler.hits == 1, "对照服务器没有真的被请求到（判据基线不成立）"
    finally:
        srv.shutdown()


def test_static_and_special_schemes_rejected(site):
    import asyncio

    from vulnclaw.modules.recon import crawl_same_origin

    crawled = asyncio.run(crawl_same_origin(site + "/", max_depth=2, max_urls=80, render=False))
    joined = " ".join(crawled.keys())
    assert ".css" not in joined, "静态后缀没被过滤"
    assert "mailto:" not in joined
    assert "javascript:" not in joined
    assert "#frag" not in joined


# ---------------------------------------------------------------- 结构层


def _crawl_func() -> ast.AsyncFunctionDef:
    tree = ast.parse(RECON.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.AsyncFunctionDef) and node.name == "crawl_same_origin":
            return node
    raise AssertionError("没找到 `crawl_same_origin`（守卫依赖它的存在）")


def test_else_branch_is_not_a_bare_continue():
    """结构层：href 三分类的 else 分支不得只剩 `continue`。

    行为层用例已经能咬住这个缺陷，但行为层依赖本地 http server；这条结构断言让
    「有人把 else 改回 continue」在**不联网、不起服务**时也能立刻红。
    """
    func = _crawl_func()
    offenders: list[str] = []
    for node in ast.walk(func):
        if not isinstance(node, ast.If):
            continue
        # 找 `if h.startswith('/') ... elif h.startswith('http') ... else: ...`
        test_src = ast.unparse(node.test)
        if "startswith" not in test_src:
            continue
        if len(node.orelse) == 1 and isinstance(node.orelse[0], ast.Continue):
            # 只针对 href 分类链（else 里只有一个裸 continue 就是事故原形态）
            if "'/'" in test_src or "\"/\"" in test_src:
                offenders.append(ast.unparse(node)[:160])
    assert not offenders, (
        "href 分类链的 else 分支又变回裸 `continue` ⇒ 纯相对链接会被丢弃：\n"
        + "\n".join(f"  - {o}" for o in offenders)
    )


def test_structure_guard_has_teeth():
    """反向对照：把事故原形态塞进合成源码，结构判据必须命中。"""
    src = (
        "async def crawl_same_origin():\n"
        "    for h in hs:\n"
        "        if h.startswith('/'):\n"
        "            full = urljoin(origin, h)\n"
        "        elif h.startswith('http'):\n"
        "            full = h\n"
        "        else:\n"
        "            continue\n"
    )
    tree = ast.parse(src)
    fn = tree.body[0]
    hit = False
    for node in ast.walk(fn):
        if isinstance(node, ast.If) and "startswith" in ast.unparse(node.test):
            if len(node.orelse) == 1 and isinstance(node.orelse[0], ast.Continue):
                hit = True
    assert hit, "结构判据没能识别出「else: continue」这一事故形态（守卫是假的）"


# ============================================================
# 2026-11-18 真实扫描：GET 表单的 action 从来没有变成端点
# ============================================================
# 事故（demo.testfire.net，实扫 + curl 双向自证）：
#   首页搜索表单 method=get action=/search.jsp，而端点池里只有「当前页 + query」
#   （index.jsp?content=.. 顺带 query）⇒ /search.jsp 一次都没被请求 ⇒ 该页 query
#   参数从未被任何引擎测过。而 GET /search.jsp?query=<script>alert(1)</script>
#   是 curl 复现的真反射型 XSS ⇒ GT 漏报。旧实现只把 action 喂给「表单 POST 引擎」
#   当 form_pages，GET 表单的 action 永远停在 form_actions 里、不进端点池。
_TF_HOME = (
    '<html><body>'
    '<form id="frmSearch" method="get" action="/search.jsp">'
    '  <input type="text" name="query" id="query" />'
    '  <input type="submit" name="btnSubmit" value="Go" />'
    '</form></body></html>'
)

_LOGIN_PAGE = (
    '<form action="doLogin" method="post" name="login">'
    '<input id="uid" name="uid" type="text" />'
    '<input id="password" name="passw" type="password" />'
    '<input type="submit" name="btnSubmit" value="Login" />'
    '</form>'
)


def _brief():
    return {
        "crawled_endpoints": [{"url": "http://demo.testfire.net/", "params": ["query"]}],
        "form_specs": [],
        "form_actions": [],
    }


def test_get_form_action_becomes_endpoint_with_its_inputs():
    """GET 表单的 action 必须**进端点池且带上自己的输入名**（不是只进 form_pages）。"""
    from vulnclaw.ai.orchestration.phases import phases_recon as pr

    specs = pr._extract_form_specs(_TF_HOME, "http://demo.testfire.net")
    assert specs == [{
        "action": "http://demo.testfire.net/search.jsp",
        "method": "get",
        "inputs": ["query"],
    }], specs

    brief = _brief()
    assert pr._merge_form_specs(brief, specs) == 1
    pool = {e["url"]: e["params"] for e in brief["crawled_endpoints"]}
    assert pool["http://demo.testfire.net/search.jsp"] == ["query"], pool
    # 重复并入必须去重（否则每轮都往池里加一条同样的端点）
    assert pr._merge_form_specs(brief, specs) == 0


def test_relative_post_action_resolves_to_form_pages_but_not_param_pool():
    """相对 action（altoro 的 action=doLogin）要 urljoin 成绝对地址；

    但 **POST 不进参数池** —— 挖参会往里拼 query 参数，对 POST-only 端点只是空转。
    它只作为 form_pages 交给表单 POST 引擎（这样 /doLogin 才有可能被测）。
    """
    from vulnclaw.ai.orchestration.phases import phases_recon as pr

    specs = pr._extract_form_specs(_LOGIN_PAGE, "http://demo.testfire.net/login.jsp")
    assert specs and specs[0]["action"] == "http://demo.testfire.net/doLogin", specs
    assert specs[0]["method"] == "post", specs
    # submit 按钮不是参数，必须剔掉
    assert specs[0]["inputs"] == ["uid", "passw"], specs

    brief = _brief()
    assert pr._merge_form_specs(brief, specs) == 0
    assert "http://demo.testfire.net/doLogin" in brief["form_actions"], brief
    urls = {e["url"] for e in brief["crawled_endpoints"]}
    assert "http://demo.testfire.net/doLogin" not in urls, urls


def test_javascript_form_action_is_skipped():
    """action=javascript:... 不是端点（历史上这类假 URL 会污染端点池）。"""
    from vulnclaw.ai.orchestration.phases import phases_recon as pr

    html = '<form action="javascript:void(0)" method="get"><input name="q" /></form>'
    assert pr._extract_form_specs(html, "http://x.test/") == []

