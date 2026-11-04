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

INDEX_HTML = b"""<!doctype html><html><body>
<a href="/absolute/page?q=1">abs</a>
<a href="relative/page?q=2">rel-with-query</a>
<a href="relative/nested/deep?item=3">rel-nested</a>
<a href="plain.html">rel-plain</a>
<a href="//evil.example.com/steal">protocol-relative-cross-host</a>
<a href="https://other.example.com/x">absolute-cross-host</a>
<a href="#frag">frag</a>
<a href="mailto:a@b.c">mail</a>
<a href="javascript:alert(1)">js</a>
<a href="style.css">static</a>
</body></html>"""


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = INDEX_HTML if self.path in ("/", "") else b"<html><body>ok</body></html>"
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
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        srv.shutdown()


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

    `//evil.example.com/steal` 经 `urljoin` 变成 `http://evil.example.com/steal`
    （跨域）、`https://other.example.com/x` 是显式跨域 —— 两条都必须被拒。
    """
    import asyncio

    from vulnclaw.modules.recon import crawl_same_origin

    crawled = asyncio.run(crawl_same_origin(site + "/", max_depth=2, max_urls=80, render=False))
    joined = " ".join(crawled.keys())
    assert "evil.example.com" not in joined, (
        "协议相对链接 `//evil.example.com/steal` 被收进池 ⇒ 同源限制被放宽了（这是真放水）"
    )
    assert "other.example.com" not in joined, "显式跨域绝对链接被收进池"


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
