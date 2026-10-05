# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""Burp 集成回归测试（两块砖的防线）：

砖1 _verify_with_burp_repeater：基线 vs 载荷的重放对比验证
    （回显信号 / 5xx 突变信号 / Burp 历史基线 / 守卫与异常安全）。
砖2 fetch_burp_issues 可执行工具（TOOL_REGISTRY 注册 + Burp 可用性分支）
    + MCP burp.scan 接线。

全部离线：假 burp_client + monkeypatch async_get / execute_tool，不碰网络。
"""
import json
import types

import pytest

import vulnclaw.core.utils as core_utils
from vulnclaw.ai.v100.phases.phases_verify import _verify_with_burp_repeater


# ============================================================
# 砖 1：Repeater 重放对比验证
# ============================================================
class _FakeBurpClient:
    def __init__(self, history=None, fail_history=False):
        self.history = history or []
        self.fail_history = fail_history

    async def get_history_since(self, timestamp, limit=50):
        if self.fail_history:
            raise RuntimeError("bridge down")
        return self.history


def _orch(burp_available=True, client=None):
    orch = types.SimpleNamespace()
    orch.burp_available = burp_available
    orch.burp_client = client if client is not None else _FakeBurpClient()
    orch.session = object()
    return orch


def _vuln(payload="<script>alert(1)</script>", param="q", url="http://t/search"):
    return {"type": "XSS", "url": url, "parameter": param,
            "payload": payload, "severity": "High"}


@pytest.mark.asyncio
async def test_repeater_confirms_on_payload_reflection(monkeypatch):
    """攻击响应回显载荷而基线没有 → 确认（payload_reflected），基线+攻击共 2 次请求。"""
    calls = []

    async def fake_async_get(url, **kw):
        calls.append(url)
        if "q=" in url:  # build_attack_url 注入参数后的攻击请求
            return 200, "<div>echo <script>alert(1)</script></div>", {}
        return 200, "<div>normal page</div>", {}

    monkeypatch.setattr(core_utils, "async_get", fake_async_get)
    res = await _verify_with_burp_repeater(
        _orch(client=_FakeBurpClient(history=[])), _vuln())
    assert res["confirmed"] is True
    assert "payload_reflected" in res["signals"]
    assert res["verification_method"] == "burp_replay_diff"
    assert len(calls) == 2  # 基线 + 攻击


@pytest.mark.asyncio
async def test_repeater_confirms_on_status_shift(monkeypatch):
    """基线 200 → 攻击 500（报错型注入特征）→ 确认（status_shift_5xx）。"""

    async def fake_async_get(url, **kw):
        if "q=" in url:
            return 500, "SQL syntax error near", {}
        return 200, "normal page", {}

    monkeypatch.setattr(core_utils, "async_get", fake_async_get)
    res = await _verify_with_burp_repeater(
        _orch(), _vuln(payload="' AND 1=1--"))
    assert res["confirmed"] is True
    assert "status_shift_5xx" in res["signals"]


@pytest.mark.asyncio
async def test_repeater_uses_burp_history_baseline(monkeypatch):
    """Burp 历史里有该 URL → 用它当基线，不再直连（只发 1 次攻击请求）。"""
    hist = [{"url": "http://t/search", "status": 200, "body": "cached normal"}]
    seen = []

    async def fake_async_get(url, **kw):
        seen.append(url)
        return 500, "error page", {}

    monkeypatch.setattr(core_utils, "async_get", fake_async_get)
    res = await _verify_with_burp_repeater(
        _orch(client=_FakeBurpClient(history=hist)), _vuln(payload="' AND 1=1--"))
    assert len(seen) == 1
    assert res["baseline_status"] == 200
    assert res["confirmed"] is True  # 基线 200 → 攻击 500


@pytest.mark.asyncio
async def test_repeater_burp_unavailable():
    res = await _verify_with_burp_repeater(_orch(burp_available=False), _vuln())
    assert res == {"confirmed": False, "reason": "burp_unavailable"}


@pytest.mark.asyncio
async def test_repeater_missing_payload_returns_insufficient():
    v = _vuln()
    v["payload"] = ""
    res = await _verify_with_burp_repeater(_orch(), v)
    assert res["confirmed"] is False
    assert res["reason"] == "insufficient_param_payload"


@pytest.mark.asyncio
async def test_repeater_never_raises(monkeypatch):
    """历史桥挂了 + 网络也挂了 → 返回未确认而不是抛异常（绝不影响验证主流程）。"""
    client = _FakeBurpClient(fail_history=True)

    async def boom(url, **kw):
        raise RuntimeError("net down")

    monkeypatch.setattr(core_utils, "async_get", boom)
    res = await _verify_with_burp_repeater(_orch(client=client), _vuln())
    assert res["confirmed"] is False


# ============================================================
# 砖 2：fetch_burp_issues 可执行工具 + MCP burp.scan
# ============================================================
@pytest.mark.asyncio
async def test_fetch_burp_issues_registered():
    from vulnclaw.ai.tools import TOOL_REGISTRY

    assert "fetch_burp_issues" in TOOL_REGISTRY  # 幽灵 metadata 名已成为真工具


@pytest.mark.asyncio
async def test_fetch_burp_issues_unavailable(monkeypatch):
    import vulnclaw.ai.burp as burp_mod

    monkeypatch.setattr(burp_mod, "get_burp_client", lambda: None)
    from vulnclaw.ai.tools import execute_tool

    res = await execute_tool("fetch_burp_issues", url="http://t/")
    assert res["success"] is False
    assert res["burp_available"] is False


@pytest.mark.asyncio
async def test_fetch_burp_issues_burp_not_running(monkeypatch):
    import vulnclaw.ai.burp as burp_mod

    class _C:
        async def get_status(self):
            return False

    monkeypatch.setattr(burp_mod, "get_burp_client", lambda: _C())
    from vulnclaw.ai.tools import execute_tool

    res = await execute_tool("fetch_burp_issues", url="http://t/")
    assert res["success"] is False
    assert "REST API" in res["error"]


@pytest.mark.asyncio
async def test_fetch_burp_issues_collects(monkeypatch):
    import vulnclaw.ai.burp as burp_mod

    class _C:
        async def get_status(self):
            return True

        async def scan_and_collect(self, urls=None, wait_timeout=120):
            assert urls == ["http://t/"]
            return [{"type": "SQL injection", "severity": "High", "url": "http://t/"}]

    monkeypatch.setattr(burp_mod, "get_burp_client", lambda: _C())
    from vulnclaw.ai.tools import execute_tool

    res = await execute_tool("fetch_burp_issues", url="http://t/")
    assert res["success"] is True
    assert res["count"] == 1


@pytest.mark.asyncio
async def test_mcp_burp_scan_routes_and_normalizes_url(monkeypatch):
    """MCP burp.scan → execute_tool('fetch_burp_issues')；无协议 URL 自动补全。"""
    import vulnclaw.ai.tools as tools_mod

    seen = {}

    async def fake_execute(name, **kw):
        seen["name"] = name
        seen["url"] = kw.get("url")
        return {"tool": name, "success": True, "count": 2, "issues": []}

    monkeypatch.setattr(tools_mod, "execute_tool", fake_execute)
    from vulnclaw.core.mcp_server import MCPJsonRpcHandler

    res = await MCPJsonRpcHandler._tool_burp_scan(
        types.SimpleNamespace(), {"url": "t/"})
    assert seen["name"] == "fetch_burp_issues"
    assert seen["url"] == "https://t/"
    payload = json.loads(res["content"][0]["text"])
    assert payload["count"] == 2


# ============================================================
# 砖 3：真 Intruder（扩展桥 1.1.0+/vulnclaw/intruder + 工具 + MCP 接线）
# ============================================================
class _FakeResp:
    def __init__(self, status=200, body=None):
        self.status = status
        self._body = body if body is not None else {"status": "ok", "count": 2, "ok": 2,
                                                    "results": [{"ok": True, "payload": "a",
                                                                 "status": 200, "length": 10, "ms": 5}]}

    async def json(self, content_type=None):
        return self._body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class _FakeSession:
    def __init__(self, resp):
        self.resp = resp
        self.posts = []

    def post(self, url, data=None, headers=None, timeout=None):
        self.posts.append({"url": url, "data": data})
        return self.resp


def _client():
    from vulnclaw.ai.burp import BurpClient

    return BurpClient()


@pytest.mark.asyncio
async def test_burp_intruder_registered():
    from vulnclaw.ai.tools import TOOL_REGISTRY

    assert "burp_intruder" in TOOL_REGISTRY


@pytest.mark.asyncio
async def test_run_intruder_posts_to_bridge(monkeypatch):
    import vulnclaw.ai.burp as burp_mod

    sess = _FakeSession(_FakeResp(200))
    async def fake_shared():
        return sess
    monkeypatch.setattr(burp_mod, "get_shared_session", fake_shared)
    res = await _client().run_intruder(
        "http://t/?q=FUZZ", ["a", "b", " ", "c"], marker="FUZZ")
    assert res is not None and res["count"] == 2
    assert sess.posts[0]["url"].endswith("/vulnclaw/intruder")
    body = json.loads(sess.posts[0]["data"].decode("utf-8"))
    assert body["payloads"] == ["a", "b", "c"]  # 空白 payload 剔除
    assert body["marker"] == "FUZZ" and body["method"] == "GET"


@pytest.mark.asyncio
async def test_run_intruder_bridge_down_returns_none(monkeypatch):
    import vulnclaw.ai.burp as burp_mod

    sess = _FakeSession(_FakeResp(404))
    async def fake_shared():
        return sess
    monkeypatch.setattr(burp_mod, "get_shared_session", fake_shared)
    assert await _client().run_intruder("http://t/?q=FUZZ", ["a"]) is None


@pytest.mark.asyncio
async def test_burp_intruder_tool_executes(monkeypatch):
    import vulnclaw.ai.burp as burp_mod
    import vulnclaw.core.danger_guard as dg_mod

    monkeypatch.setattr(
        dg_mod.guard, "require_tool_approval", lambda *a, **k: True)

    class _C:
        async def run_intruder(self, url, payloads, **kw):
            assert url == "http://t/?q=FUZZ"
            assert payloads == ["a", "b"]
            return {"status": "ok", "count": 2, "ok": 2,
                    "results": [{"ok": True, "payload": "a", "status": 200,
                                 "length": 5, "ms": 3}]}
    monkeypatch.setattr(burp_mod, "get_burp_client", lambda: _C())
    from vulnclaw.ai.tools import execute_tool

    res = await execute_tool(
        "burp_intruder", url="http://t/?q=FUZZ", payloads="a,b")
    assert res["success"] is True and res["count"] == 2
    assert res["results"][0]["status"] == 200


@pytest.mark.asyncio
async def test_burp_intruder_tool_guard_denied(monkeypatch):
    import vulnclaw.core.danger_guard as dg_mod

    monkeypatch.setattr(
        dg_mod.guard, "require_tool_approval", lambda *a, **k: False)
    from vulnclaw.ai.tools import execute_tool

    res = await execute_tool("burp_intruder", url="http://t/?q=FUZZ", payloads="a")
    assert res["success"] is False and res.get("guard_denied") is True


@pytest.mark.asyncio
async def test_burp_intruder_tool_bridge_unavailable(monkeypatch):
    import vulnclaw.ai.burp as burp_mod
    import vulnclaw.core.danger_guard as dg_mod

    monkeypatch.setattr(dg_mod.guard, "require_tool_approval", lambda *a, **k: True)

    class _C:
        async def run_intruder(self, url, payloads, **kw):
            return None  # 桥未运行
    monkeypatch.setattr(burp_mod, "get_burp_client", lambda: _C())
    from vulnclaw.ai.tools import execute_tool

    res = await execute_tool("burp_intruder", url="http://t/?q=FUZZ", payloads="a")
    assert res["success"] is False and res["burp_available"] is False
    assert "fallback_hint" in res


@pytest.mark.asyncio
async def test_mcp_burp_intruder_routes(monkeypatch):
    """MCP burp.intruder → execute_tool('burp_intruder')；URL 自动补协议。"""
    import vulnclaw.ai.tools as tools_mod

    seen = {}

    async def fake_execute(name, **kw):
        seen["name"] = name
        seen["url"] = kw.get("url")
        seen["payloads"] = kw.get("payloads")
        return {"tool": name, "success": True, "count": 2, "ok": 2, "results": []}

    monkeypatch.setattr(tools_mod, "execute_tool", fake_execute)
    from vulnclaw.core.mcp_server import MCPJsonRpcHandler

    res = await MCPJsonRpcHandler._tool_burp_intruder(
        types.SimpleNamespace(), {"url": "t/?q=FUZZ", "payloads": "a,b"})
    assert seen["name"] == "burp_intruder"
    assert seen["url"] == "https://t/?q=FUZZ"
    assert seen["payloads"] == "a,b"
    payload = json.loads(res["content"][0]["text"])
    assert payload["ok"] == 2


# ============================================================
# 砖 4：扫描收尾「取消未到终态的 Burp 扫描」（BURP_CANCEL_ON_FINISH）
#   现象：VULNCLAW 扫描已结束，Burp 端 crawl+audit 仍在后台跑。
#   全部离线：桩掉网络方法，只跑真实 cancel_unfinished / scan_and_collect 逻辑。
# ============================================================
def _burp_stub(statuses, bridge_issues=None, cancel_raises=False):
    """最小 BurpClient 桩：绕过 __init__（不读缓存、不连 Burp），只桩掉网络方法。"""
    from vulnclaw.ai.burp import BurpClient

    c = object.__new__(BurpClient)
    c._scan_ids = []
    c.cancelled = []

    async def _get_status(force_refresh=False):
        return True

    async def _scan_status(scan_id):
        return statuses.get(scan_id)

    async def _cancel_scan(scan_id):
        if cancel_raises:
            raise RuntimeError("cancel endpoint down")
        c.cancelled.append(scan_id)
        return True

    def _bridge(since_epoch=0):  # 真实 get_issues_from_bridge 是**同步**方法（无 await）
        return list(bridge_issues or [])

    async def _no_issues(scan_id):
        return []

    c.get_status = _get_status
    c.get_scan_status = _scan_status
    c.cancel_scan = _cancel_scan
    c.get_issues_from_bridge = _bridge
    c.get_scan_issues = _no_issues
    return c


@pytest.mark.asyncio
async def test_cancel_unfinished_cancels_only_unfinished():
    """① 未到终态的 scan_id 会被取消；查不到状态的不取消。"""
    from vulnclaw.ai.burp import BurpClient

    c = _burp_stub({
        "1": {"scan_status": "crawling_and_auditing"},
        "2": {"status": "Running"},
        "3": None,             # 查不到状态 → 保守跳过
        "4": {},               # 状态字段缺失 → 保守跳过
    })
    n = await BurpClient.cancel_unfinished(c, ["1", "2", "3", "4"])
    assert n == 2
    assert c.cancelled == ["1", "2"]


@pytest.mark.asyncio
async def test_cancel_unfinished_skips_terminal_states():
    """② 已到终态（completed/succeeded/failed/cancelled）一律不取消。"""
    from vulnclaw.ai.burp import BurpClient

    c = _burp_stub({
        "1": {"scan_status": "completed"},
        "2": {"scan_status": "succeeded"},
        "3": {"scan_status": "failed"},
        "4": {"scan_status": "cancelled"},
        "5": {"scan_status": "aborted"},
    })
    n = await BurpClient.cancel_unfinished(c, ["1", "2", "3", "4", "5"])
    assert n == 0
    assert c.cancelled == []


@pytest.mark.asyncio
async def test_scan_and_collect_cancels_unfinished_scan(monkeypatch):
    """③ 端到端接线：轮询超时（未到终态）的 scan 在收割后被取消，issue 照常返回。"""
    from vulnclaw.ai.burp import BurpClient
    from vulnclaw.config.settings import settings

    monkeypatch.setattr(settings, "burp_cancel_on_finish", True)
    issue = {"issue_name": "SQL injection", "severity": "High",
             "url": "http://t/x?id=1"}
    c = _burp_stub({"9": {"scan_status": "crawling_and_auditing"}},
                   bridge_issues=[issue])
    c._scan_ids = ["9"]

    findings = await BurpClient.scan_and_collect(
        c, urls=[], wait_timeout=0)  # timeout=0 → 立即超时，不睡眠
    assert c.cancelled == ["9"]
    assert len(findings) == 1
    assert findings[0]["url"] == "http://t/x?id=1"


@pytest.mark.asyncio
async def test_scan_and_collect_does_not_cancel_finished_scan(monkeypatch):
    """④ 已到终态（wait_for_scan 拿到终态）的 scan 不进取消流程。"""
    from vulnclaw.ai.burp import BurpClient
    from vulnclaw.config.settings import settings

    monkeypatch.setattr(settings, "burp_cancel_on_finish", True)
    c = _burp_stub({"9": {"scan_status": "succeeded"}},
                   bridge_issues=[{"issue_name": "XSS", "severity": "High",
                                   "url": "http://t/x"}])
    c._scan_ids = ["9"]

    findings = await BurpClient.scan_and_collect(c, urls=[], wait_timeout=1)
    assert c.cancelled == []      # 已完成的绝不取消
    assert len(findings) == 1     # 但 issue 照收


@pytest.mark.asyncio
async def test_scan_and_collect_cancel_failure_keeps_findings(monkeypatch):
    """⑤ 取消失败（异常）不得抛出、不得丢已收集 findings。"""
    from vulnclaw.ai.burp import BurpClient
    from vulnclaw.config.settings import settings

    monkeypatch.setattr(settings, "burp_cancel_on_finish", True)
    c = _burp_stub({"9": {"scan_status": "crawling_and_auditing"}},
                   bridge_issues=[{"issue_name": "Open redirect",
                                   "severity": "Medium", "url": "http://t/r"}],
                   cancel_raises=True)
    c._scan_ids = ["9"]

    findings = await BurpClient.scan_and_collect(c, urls=[], wait_timeout=0)
    assert c.cancelled == []
    assert len(findings) == 1
    assert findings[0]["url"] == "http://t/r"


@pytest.mark.asyncio
async def test_cancel_unfinished_exception_is_silent():
    """⑤b 单方法层：取消接口异常时 cancel_unfinished 静默返回 0，不抛异常。"""
    from vulnclaw.ai.burp import BurpClient

    c = _burp_stub({"1": {"scan_status": "crawling"}}, cancel_raises=True)
    assert await BurpClient.cancel_unfinished(c, ["1"]) == 0


@pytest.mark.asyncio
async def test_scan_and_collect_cancel_disabled_by_setting(monkeypatch):
    """⑥ 开关 BURP_CANCEL_ON_FINISH=False 时必须真读且不取消（保留旧行为）。"""
    from vulnclaw.ai.burp import BurpClient
    from vulnclaw.config.settings import settings

    monkeypatch.setattr(settings, "burp_cancel_on_finish", False)
    c = _burp_stub({"9": {"scan_status": "crawling_and_auditing"}},
                   bridge_issues=[{"issue_name": "X", "severity": "High",
                                   "url": "http://t/x"}])
    c._scan_ids = ["9"]

    findings = await BurpClient.scan_and_collect(c, urls=[], wait_timeout=0)
    assert c.cancelled == []      # 关 → 完全不碰取消接口
    assert len(findings) == 1


# ============================================================
# 砖 5：「取消」必须如实（2026-09-19 实测翻车后的修复）
#   事故：Burp 2026.7.3 的 `/scan/{id}/cancel` **恒 HTTP 500**（cancel/pause/stop ×
#   POST/PUT 六种组合全覆盖；桥也只有 ping/scan/status 三路由、无取消通道），而
#   `cancel_scan` 用 `result is not None` 判成功 ⇒ 打"🛑 已取消"假日志，12 分钟后
#   复查该 scan 仍在 auditing。等价于"按路径存在性验收"的老毛病。
# ============================================================
def test_request_ok_rejects_http_errors():
    """真成功判据：`_request` 对 4xx/5xx 返回 dict（不是 None），不能当成功。"""
    from vulnclaw.ai.burp import BurpClient

    ok = BurpClient._request_ok
    assert ok(None) is False
    assert ok({"status": "http_500", "code": 500,
               "body": '{"error":"Internal server error"}'}) is False
    assert ok({"status": "http_404", "code": 404}) is False
    assert ok({"status": "http_200", "code": 200}) is True
    assert ok({"scan_id": "3"}) is True     # 200 解析出的正常体
    assert ok([]) is True                   # GET /scan/{id}/issues 的列表体


@pytest.mark.asyncio
async def test_cancel_unfinished_reports_leftovers_honestly(monkeypatch):
    """取消失败：不得计入"已取消"，且必须把仍在跑的 scan_id 报出来（供 GUI 手动清理）。"""
    from vulnclaw.ai import burp as burp_mod
    from vulnclaw.ai.burp import BurpClient

    msgs = []

    class _RecLogger:
        def warning(self, m, *a, **k):
            msgs.append((str(m) % a) if a else str(m))

        def info(self, m, *a, **k):
            msgs.append((str(m) % a) if a else str(m))

        def debug(self, *a, **k):
            pass

    monkeypatch.setattr(burp_mod, "logger", _RecLogger())
    c = _burp_stub({"7": {"scan_status": "crawling_and_auditing"}})

    async def _cancel_false(scan_id):
        return False

    c.cancel_scan = _cancel_false
    n = await BurpClient.cancel_unfinished(c, ["7"])
    assert n == 0, "取消失败不得计入已取消（原实现会谎报成功）"
    assert c.cancelled == []
    assert any("仍在 Burp 端运行" in m and "7" in m for m in msgs), \
        f"未如实报告遗留扫描: {msgs[:3]}"


# ============================================================
# 砖 6：提交给 Burp 的候选必须过 scope（2026-09-20 合规红线）
#   事故：`_collect_burp_candidates` 原样接受页面/JS 里的**外域绝对 URL** ⇒ 把
#   `https://www.google.com/robots.txt`、`https://hwnds.ddfstatic.com/...` 提交给
#   Burp Scanner，Burp 随即审计了 scope 外资产（本轮 SARIF 里实见 google.com 的 issue）。
# ============================================================
def test_burp_candidates_filter_out_of_scope(monkeypatch):
    from types import SimpleNamespace

    from vulnclaw.ai.v100.phases import phases_executor as pe
    from vulnclaw.config.settings import settings

    # conftest 会把 ALLOWED_SCOPE 清空 ⇒ 退化判据=「主域/子域」；这里显式置空保证确定性
    monkeypatch.setattr(settings, "allowed_scope", "", raising=False)
    monkeypatch.setattr(settings, "engine_target_scope_enforce", True, raising=False)
    orch = SimpleNamespace(
        target="https://www.pornbox.com/",
        findings=[],
        _recon_brief={
            "js_endpoints": ["https://www.pornbox.com/a", "/b",
                             "https://www.google.com/robots.txt",
                             "https://cdn.example.org/lib.js"],
            "apis": ["https://hwnds.ddfstatic.com/x.webm"],
        },
    )
    out = pe._collect_burp_candidates(orch)
    assert "https://www.pornbox.com/a" in out, f"站内端点被误杀: {out}"
    assert "https://www.pornbox.com/b" in out, f"相对端点未归一化入队: {out}"
    assert not any(("google.com" in u or "ddfstatic.com" in u or "example.org" in u)
                   for u in out), f"越界候选被提交给 Burp Scanner（合规红线）: {out}"


# ============================================================
# 砖 7：**收割侧** scope 过滤（2026-09-20）
#   事故：桥是整个 Burp 实例的 issue 流；用户手动浏览别的站点产生的 issue 也被
#   按时间窗收割进本轮报告（ddfcontent 21 条里 13 条如此，含 google.com）。
# ============================================================
def test_issue_in_scope_judgement():
    from vulnclaw.ai.burp import BurpClient

    ok = BurpClient._issue_in_scope
    hint = "https://www.ddfcontent.com/"
    assert ok("https://www.ddfcontent.com/", hint) is True
    assert ok("https://ddfcontent.com/x", hint) is True          # 目标父域（同一站点）
    assert ok("https://api.www.ddfcontent.com/x", hint) is True  # 目标子域
    # 兄弟主机（cdn.<父域>）**不是** www.<父域> 的子域，且 HackerOne 声明范围只列 www.*
    # ⇒ 按"严格 scope"丢弃（宁可少报，不可对范围外资产出结论）
    assert ok("https://cdn.ddfcontent.com/a.js", hint) is False
    assert ok("https://www.google.com/robots.txt", hint) is False
    assert ok("https://fonts.googleapis.com/css", hint) is False
    assert ok("https://hwnds.ddfstatic.com/a.webm", hint) is False
    assert ok("jquery.min.map", hint) is True, "无 host（相对 URL）无法判定，保守保留"


@pytest.mark.asyncio
async def test_scan_and_collect_drops_out_of_scope_bridge_issues(monkeypatch):
    """桥收割必须剔除 scope 外 issue（否则用户自己浏览的站点会混进我们的报告）。"""
    from vulnclaw.ai.burp import BurpClient
    from vulnclaw.config.settings import settings

    monkeypatch.setattr(settings, "burp_cancel_on_finish", False)
    monkeypatch.setattr(settings, "allowed_scope", "", raising=False)
    c = _burp_stub(
        {"9": {"scan_status": "succeeded"}},
        bridge_issues=[
            {"issue_name": "Robots.txt file", "severity": "Information",
             "url": "https://www.google.com/robots.txt"},
            {"issue_name": "TLS certificate", "severity": "Information",
             "url": "https://www.ddfcontent.com/"},
        ],
    )
    c._scan_ids = ["9"]
    findings = await BurpClient.scan_and_collect(
        c, urls=[], wait_timeout=1, scope_hint="https://www.ddfcontent.com/")
    urls = [str(f.get("url")) for f in findings]
    assert any("ddfcontent.com" in u for u in urls), f"目标域 issue 被误杀: {urls}"
    assert not any("google.com" in u for u in urls), f"scope 外 issue 未剔除: {urls}"
