# -*- coding: utf-8 -*-
"""HTTP 去重命中必须回放"已记录的真实响应"，而不是吞成控制面哨兵（2026-10-20）。

病灶（file:line）：src/vulnclaw/core/utils.py:2548-2549 —— 去重命中只
    return 0, "[REQUEST-DEDUPLICATED] 与近期请求完全相同，已跳过", {}
**不返回任何已记录的响应**；而登记侧 src/vulnclaw/core/utils.py:1505-1524 的 _dedup_mark
只往 _DEDUP_SEEN（utils.py:1453）写**时间戳**，从未存过 status/正文/响应头
⇒ 命中去重时世上根本没有可回放的东西。

后果链（证据饥饿）：core/scanner.py:533-561 用 engines/base.py:54 的 is_transport_sentinel
（status<=0 即判真）判"传输层未完成" ⇒ 按 scan_max_retries 重试（重试路径**不**自动带
no_dedup ⇒ 每次都命中同一去重）⇒ 最终 return None。于是引擎拿到的是"**没有证据**"，
而不是"和刚才一样的证据"。同一 URL + 同样 payload 在靶场里被不同引擎/不同判据反复发
是常态（裸 GET 首页基线、爬虫种子、版本探测…），后发者一律饿死 ⇒ 工具间接证据饥饿、
RECALL 抖动。

本文件锁的契约（**只改返回值，不改是否出网**）：
  ① 同键第 2 次请求不再返回哨兵，而是拿到第 1 次记录到的真实 status/正文/响应头；
  ② 底层网络发送次数**仍为 1 次**（去重原意：同键不重复出网）保持不变；
  ③ no_dedup=True 仍然绕过（照常真发），不受回放影响；
  ④ 记录缺失 / 已过期 / 记录本身是控制面哨兵 ⇒ 一律**不重放、不编造**，退回原哨兵语义；
  ⑤ 记录必须有界（条数 <= 512；超单条上限或超总预算不记录）。

为什么建这个新文件（唯一新增文件；其余临时脚本走 _runtime_cache/tmp 且用完即删）：
现有 tests/test_endpoint_discovery_dedup.py 只做**源码文本**守卫（断言调用点/绕过仍在），
tests/test_execution_controls_aiohttp.py::TestDedupEvidenceWhitelist 只锁"证据请求必须真发"，
两者都没有"第 2 次拿回放"这条**行为**契约；而它正是本次修复的核心，
故必须新增一个能以**真实本地服务端**计数出网次数的用例文件。
"""
import ast
import asyncio
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from vulnclaw.core import utils as U
from vulnclaw.core.utils import async_get
from vulnclaw.engines.base import is_transport_sentinel

ROOT = Path(__file__).resolve().parents[1]

REAL_BODY = b"alive"


# ============================================================ 本地真服务端（计数出网）

class _Handler(BaseHTTPRequestHandler):
    """只回固定正文，并**真实计数**收到的请求笔数（出网次数的唯一真源）。"""

    protocol_version = "HTTP/1.1"

    def _respond(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        with self.server.lock:                      # type: ignore[attr-defined]
            self.server.hits += 1                   # type: ignore[attr-defined]
            self.server.paths.append(self.path)     # type: ignore[attr-defined]
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(REAL_BODY)))
        self.end_headers()
        self.wfile.write(REAL_BODY)

    do_GET = _respond
    do_POST = _respond

    def log_message(self, *args):                   # 静音
        pass


@pytest.fixture()
def lab():
    """真实本地 HTTP 服务端（线程内 serve_forever），返回 (base_url, httpd)。"""
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    httpd.lock = threading.Lock()                   # type: ignore[attr-defined]
    httpd.hits = 0                                  # type: ignore[attr-defined]
    httpd.paths = []                                # type: ignore[attr-defined]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    base = "http://127.0.0.1:%d" % httpd.server_address[1]
    try:
        yield base, httpd
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def _hits(httpd) -> int:
    with httpd.lock:
        return int(httpd.hits)


def _hdr(headers, name: str):
    for k, v in (headers or {}).items():
        if str(k).lower() == name:
            return v
    return None


def _enable_dedup(monkeypatch, ttl: float = 600.0) -> None:
    """打开去重（tests/conftest.py:111-116 默认置 HTTP_DEDUP_ENABLED=0）并清进程级状态。

    tests/conftest.py:143-148 的 autouse fixture 只重置熔断/预算，**不重置** _DEDUP_SEEN
    与本次新增的响应记录表，故此处自行清理；对新表一律 getattr 容错 —— 红阶段该表还不存在，
    容错可避免把"断言失败"退化成"AttributeError 报错"。
    """
    monkeypatch.setattr(U.settings, "http_dedup_enabled", True, raising=True)
    monkeypatch.setattr(U.settings, "http_dedup_ttl_s", ttl, raising=True)
    U._DEDUP_SEEN.clear()
    _resp = getattr(U, "_DEDUP_RESP", None)
    if _resp is not None:
        _resp.clear()
    if hasattr(U, "_DEDUP_RESP_CHARS"):
        U._DEDUP_RESP_CHARS = 0


# ============================================================ ① 回放本体（红测核心）

def test_second_identical_get_replays_recorded_response(lab, monkeypatch):
    """同键第 2 次：不再返回哨兵，拿到第 1 次的真实响应；出网次数仍为 1。"""
    base, httpd = lab
    _enable_dedup(monkeypatch)
    url = base + "/replay-bare"     # 无 query、无 body 的裸 GET = 唯一进入去重的形态

    async def _twice():
        return await async_get(url, no_retry=True), await async_get(url, no_retry=True)

    (st1, t1, h1), (st2, t2, h2) = asyncio.run(_twice())

    assert st1 == 200 and t1 == "alive"
    assert _hits(httpd) == 1, "第 2 次仍不得出网（去重原意：同键不重复发送）"
    assert (st2, t2) == (st1, t1), (
        "第 2 次必须回放第 1 次记录到的真实响应，实际拿到 status=%r body=%r"
        % (st2, (t2 or "")[:80])
    )
    assert not is_transport_sentinel(st2, t2), "回放结果不得再是控制面哨兵"
    assert _hdr(h2, "content-type") == _hdr(h1, "content-type"), "响应头应回放同一份"


def test_replay_does_not_suppress_no_dedup_bypass(lab, monkeypatch):
    """③ 回放不得改变出网决策：no_dedup=True 必须照常真发。"""
    base, httpd = lab
    _enable_dedup(monkeypatch)
    url = base + "/replay-bypass"

    async def _three():
        return (
            await async_get(url, no_retry=True),
            await async_get(url, no_retry=True),
            await async_get(url, no_retry=True, no_dedup=True),
        )

    (st1, t1, _), (st2, t2, _), (st3, t3, _) = asyncio.run(_three())
    assert (st1, t1) == (200, "alive")
    assert (st2, t2) == (200, "alive"), "第 2 次应回放（而非哨兵）"
    assert (st3, t3) == (200, "alive"), "no_dedup=True 必须照常真发"
    assert _hits(httpd) == 2, "1 次真实发送 + 1 次回放 + 1 次 no_dedup 真发 ⇒ 出网 2 次"


def test_expired_record_is_never_replayed(lab, monkeypatch):
    """④ 记录过期（> 去重窗口）后必须真发，绝不回放陈旧响应。"""
    base, httpd = lab
    _enable_dedup(monkeypatch, ttl=0.05)
    url = base + "/replay-ttl"

    async def _two():
        first = await async_get(url, no_retry=True)
        await asyncio.sleep(0.2)
        return first, await async_get(url, no_retry=True)

    (st1, t1, _), (st2, t2, _) = asyncio.run(_two())
    assert (st1, t1) == (200, "alive")
    assert _hits(httpd) == 2, "过期后去重闸门本身已放行 ⇒ 必须真发"
    assert (st2, t2) == (200, "alive")


def test_missing_record_falls_back_to_sentinel_without_wire_send(lab, monkeypatch):
    """④ 只有时间戳、没有响应记录（历史条目/被 LRU 淘汰）时不得编造，退回原哨兵语义。"""
    base, httpd = lab
    _enable_dedup(monkeypatch)
    url = base + "/replay-missing"
    U._dedup_mark("GET", url)      # 只登记时间戳 —— 模拟"无记录可回放"

    st, text, _h = asyncio.run(async_get(url, no_retry=True))
    assert st == 0 and str(text).startswith("[REQUEST-DEDUPLICATED]"), (
        "无记录可回放时行为必须与改动前一致（不重放、不编造）"
    )
    assert _hits(httpd) == 0, "去重命中仍然不出网"


# ============================================================ ② 记录器的拒绝面

def test_recorder_refuses_sentinel_oversize_and_ineligible(monkeypatch):
    """④⑤ 哨兵不记录；超单条上限不记录（宁缺勿截断）；非白名单形态不记录。"""
    _enable_dedup(monkeypatch)
    url = "http://127.0.0.1:9/replay-unit"      # 纯单元：全程不出网

    U._dedup_resp_record("GET", url, None, {}, (0, "[REQUEST-FAILED] Timeout after 1s", {}))
    assert U._dedup_replay("GET", url) is None, "控制面哨兵绝不可被记录/回放"

    U._dedup_resp_record("GET", url, None, {},
                         (200, "x" * (int(U._DEDUP_RESP_MAX_CHARS) + 1), {}))
    assert U._dedup_replay("GET", url) is None, "超单条上限的正文不记录（不截断伪造证据）"

    U._dedup_resp_record("POST", url, "a=1", {}, (200, "alive", {}))
    assert U._dedup_replay("POST", url, "a=1") is None, "非去重白名单请求不参与回放"

    U._dedup_resp_record("GET", url, None, {}, (200, "alive", {"Content-Type": "text/plain"}))
    got = U._dedup_replay("GET", url)
    assert got == (200, "alive", {"Content-Type": "text/plain"})
    got[2]["X-Injected"] = "1"
    assert "X-Injected" not in (U._dedup_replay("GET", url) or (0, "", {}))[2], (
        "回放必须返回 headers 拷贝，不得让调用方改写缓存条目"
    )


def test_response_record_is_bounded_lru(monkeypatch):
    """⑤ 条数有界且按 LRU 淘汰最旧。"""
    _enable_dedup(monkeypatch)
    monkeypatch.setattr(U, "_DEDUP_RESP_MAX", 3, raising=True)
    for i in range(5):
        U._dedup_resp_record("GET", "http://127.0.0.1:9/lru%d" % i, None, {}, (200, "b%d" % i, {}))

    assert len(U._DEDUP_RESP) == 3, "条数必须受 _DEDUP_RESP_MAX 限制"
    assert U._dedup_replay("GET", "http://127.0.0.1:9/lru0") is None, "最旧的先淘汰"
    assert U._dedup_replay("GET", "http://127.0.0.1:9/lru4") == (200, "b4", {})
    assert int(U._DEDUP_RESP_CHARS) >= 0, "字符账不得为负"


# ============================================================ ③ 契约常量（防漂移）

def test_caps_and_ttl_source_contract():
    """上限与 TTL 来源的契约：条数 <= 512；TTL 必须复用去重窗口设置（不得第二套 TTL）。"""
    assert int(U._DEDUP_RESP_MAX) <= 512, "响应记录条数上限不得超过 512（内存评估基线）"
    assert int(U._DEDUP_RESP_MAX_CHARS) <= 262144
    assert int(U._DEDUP_RESP_CHAR_BUDGET) <= 32 * 1024 * 1024

    src = (ROOT / "src" / "vulnclaw" / "core" / "utils.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    fns = [n for n in ast.walk(tree)
           if isinstance(n, ast.FunctionDef) and n.name == "_dedup_replay"]
    assert fns, "必须存在 _dedup_replay"
    seg = ast.get_source_segment(src, fns[0]) or ""
    assert "http_dedup_ttl_s" in seg, "回放 TTL 必须取自 settings.http_dedup_ttl_s（= 去重窗口）"
