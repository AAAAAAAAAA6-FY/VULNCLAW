# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT (sub-license of the VULNCLAW AGPL-3.0 project)
"""MCP agent 原语工具守卫测试：http.probe / hypothesis.create。

覆盖（任务书 T1/T2 守卫清单）：
- http.probe：disabled ⇒ 结构化未启用；enabled + 本地 http.server ⇒ 真发请求返回 200；
  scope 外 ⇒ 被拦；kill switch ⇒ 被拦；scheme 白名单；响应体截断；台账落痕。
- hypothesis.create：合法输入 ⇒ JSONL 多一行 + 受理 id；disabled ⇒ 结构化未启用且
  JSONL 不变；恶意 scan_id ⇒ 拒绝；超长 payload ⇒ 截断不是拒绝。
- 工具表：tools/list 条目数 19 → 21，既有 19 个工具的注册条目零改动。
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from vulnclaw.config.settings import settings
from vulnclaw.core.mcp_server import (
    AGENT_HYPOTHESES_NAME,
    MCPJsonRpcHandler,
    ScanEventBus,
    _agent_hypotheses_path,
)


def _rpc(method: str, params=None, req_id=1) -> dict:
    req = {"jsonrpc": "2.0", "method": method, "id": req_id}
    if params is not None:
        req["params"] = params
    return req


def _call_tool(name: str, arguments: dict, req_id=1) -> dict:
    return _rpc("tools/call", {"name": name, "arguments": arguments}, req_id)


@pytest.fixture
def handler():
    return MCPJsonRpcHandler(ScanEventBus())


# ---------------------------------------------------------------------------
# 本地 HTTP 靶机：真发请求用（不依赖外网）
# ---------------------------------------------------------------------------


class _EchoHandler(BaseHTTPRequestHandler):
    """回显请求信息；/big 返回 64KB 超过 16KB 截断阈值的响应体。"""

    def do_GET(self):
        if self.path == "/big":
            body = b"X" * (64 * 1024)
        else:
            body = json.dumps({"path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Probe-Target", "1")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        recv = self.rfile.read(length)
        body = json.dumps({"method": "POST", "echo": recv.decode("utf-8", "replace")}).encode()
        self.send_response(201)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):  # 静默访问日志
        pass


@pytest.fixture(scope="module")
def local_target():
    server = HTTPServer(("127.0.0.1", 0), _EchoHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{port}"
    server.shutdown()


def _json_text(resp: dict) -> dict:
    return json.loads(resp["result"]["content"][0]["text"])


# ---------------------------------------------------------------------------
# T1: http.probe
# ---------------------------------------------------------------------------


class TestHttpProbeDisabled:
    @pytest.mark.asyncio
    async def test_disabled_returns_structured_notice(self, handler, monkeypatch):
        monkeypatch.setattr(settings, "http_probe_enabled", False)
        resp = await handler.handle_request(_call_tool(
            "http.probe", {"url": "http://127.0.0.1:1/"}))
        data = _json_text(resp)
        assert data["enabled"] is False
        assert data["sent"] is False
        assert data["error"] == "http_probe_disabled"
        assert "HTTP_PROBE_ENABLED" in data["how_to_enable"]

    @pytest.mark.asyncio
    async def test_disabled_no_exception_frame(self, handler, monkeypatch):
        """未启用是结构化回执，绝不能变成 JSON-RPC error（不抛错、不崩）。"""
        monkeypatch.setattr(settings, "http_probe_enabled", False)
        resp = await handler.handle_request(_call_tool(
            "http.probe", {"url": "http://127.0.0.1:1/"}))
        assert "error" not in resp, "disabled 必须走 result 通道，不是 -32602/-32603"


class TestHttpProbeEnabled:
    @pytest.mark.asyncio
    async def test_probe_real_request_get_200(self, handler, monkeypatch, local_target):
        monkeypatch.setattr(settings, "http_probe_enabled", True)
        monkeypatch.setattr(settings, "allowed_scope", "")
        monkeypatch.setattr(settings, "engine_target_scope_enforce", False)
        resp = await handler.handle_request(_call_tool(
            "http.probe", {"url": f"{local_target}/hypo"}))
        data = _json_text(resp)
        assert data["enabled"] is True and data["sent"] is True
        assert data["status"] == 200
        assert data["truncated"] is False
        assert "x-probe-target" in {k.lower() for k in data["response_headers"]}
        assert data["elapsed_ms"] >= 0

    @pytest.mark.asyncio
    async def test_probe_post_body(self, handler, monkeypatch, local_target):
        monkeypatch.setattr(settings, "http_probe_enabled", True)
        monkeypatch.setattr(settings, "allowed_scope", "")
        monkeypatch.setattr(settings, "engine_target_scope_enforce", False)
        resp = await handler.handle_request(_call_tool(
            "http.probe", {"url": f"{local_target}/post", "method": "POST",
                           "body": "' OR 1=1 --"}))
        data = _json_text(resp)
        assert data["status"] == 201
        assert "' OR 1=1 --" in data["body"], "agent 亲手写的 payload 必须真的到达目标"

    @pytest.mark.asyncio
    async def test_probe_truncates_large_body(self, handler, monkeypatch, local_target):
        from vulnclaw.core.mcp_server import _HTTP_PROBE_BODY_LIMIT

        monkeypatch.setattr(settings, "http_probe_enabled", True)
        monkeypatch.setattr(settings, "allowed_scope", "")
        monkeypatch.setattr(settings, "engine_target_scope_enforce", False)
        resp = await handler.handle_request(_call_tool(
            "http.probe", {"url": f"{local_target}/big"}))
        data = _json_text(resp)
        assert data["truncated"] is True
        assert data["body_bytes"] > _HTTP_PROBE_BODY_LIMIT
        assert len(data["body"]) == _HTTP_PROBE_BODY_LIMIT

    @pytest.mark.asyncio
    async def test_probe_out_of_scope_blocked(self, handler, monkeypatch):
        """ALLOWED_SCOPE 白名单外 ⇒ 被拦，且不发出任何请求。"""
        monkeypatch.setattr(settings, "http_probe_enabled", True)
        monkeypatch.setattr(settings, "allowed_scope", "example.com")
        monkeypatch.setattr(settings, "engine_target_scope_enforce", True)
        resp = await handler.handle_request(_call_tool(
            "http.probe", {"url": "https://evil.net/x"}))
        assert resp.get("error", {}).get("code") == -32602
        assert "授权域" in resp["error"]["message"]

    @pytest.mark.asyncio
    async def test_probe_kill_switch_blocks(self, handler, monkeypatch, tmp_path):
        """kill switch 文件存在 ⇒ 五道闸第一道拦截，请求不发出。"""
        from vulnclaw.core import http_client

        kill_file = tmp_path / "killswitch"
        kill_file.write_text("stop", encoding="utf-8")
        monkeypatch.setattr(settings, "http_probe_enabled", True)
        monkeypatch.setattr(settings, "kill_switch_file", str(kill_file))
        # 清 TTL 缓存，保证 kill_switch_active 真去 stat
        monkeypatch.setattr(http_client, "_kill_cache", {"path": "", "checked_at": 0.0, "exists": False})
        resp = await handler.handle_request(_call_tool(
            "http.probe", {"url": "https://example.com/x"}))
        data = _json_text(resp)
        assert data["sent"] is False
        assert data["blocked_by"] == "kill_switch"

    @pytest.mark.asyncio
    async def test_probe_egress_allowlist_blocks(self, handler, monkeypatch):
        monkeypatch.setattr(settings, "http_probe_enabled", True)
        monkeypatch.setattr(settings, "egress_allowlist", "allowed.example")
        resp = await handler.handle_request(_call_tool(
            "http.probe", {"url": "https://blocked.example/x"}))
        data = _json_text(resp)
        assert data["sent"] is False
        assert data["blocked_by"] == "egress"

    @pytest.mark.asyncio
    async def test_probe_rejects_bad_scheme(self, handler, monkeypatch):
        monkeypatch.setattr(settings, "http_probe_enabled", True)
        resp = await handler.handle_request(_call_tool(
            "http.probe", {"url": "file:///etc/passwd"}))
        assert resp.get("error", {}).get("code") == -32602

    @pytest.mark.asyncio
    async def test_probe_rejects_bad_method(self, handler, monkeypatch):
        monkeypatch.setattr(settings, "http_probe_enabled", True)
        resp = await handler.handle_request(_call_tool(
            "http.probe", {"url": "http://127.0.0.1:1/", "method": "TRACE"}))
        assert resp.get("error", {}).get("code") == -32602

    @pytest.mark.asyncio
    async def test_probe_redacts_secret_headers(self, handler, monkeypatch, local_target):
        """请求头里的凭据必须脱敏后才进返回（日志/台账同源）。"""
        monkeypatch.setattr(settings, "http_probe_enabled", True)
        monkeypatch.setattr(settings, "allowed_scope", "")
        monkeypatch.setattr(settings, "engine_target_scope_enforce", False)
        resp = await handler.handle_request(_call_tool(
            "http.probe", {"url": f"{local_target}/auth",
                           "headers": {"Authorization": "Bearer sk-secret-123"}}))
        data = _json_text(resp)
        assert "sk-secret-123" not in json.dumps(data)

    @pytest.mark.asyncio
    async def test_probe_ledger_records_decision(self, handler, monkeypatch, tmp_path):
        """(f) 每次调用落 policy_ledger（kind=danger，mode=http_probe）。"""
        from vulnclaw.core import policy_ledger

        ledger = tmp_path / "policy_ledger.jsonl"
        monkeypatch.setattr(policy_ledger, "ledger_path", lambda path=None: ledger)
        monkeypatch.setattr(settings, "http_probe_enabled", False)
        await handler.handle_request(_call_tool(
            "http.probe", {"url": "http://127.0.0.1:1/"}))
        rows = [json.loads(line) for line in ledger.read_text(encoding="utf-8").splitlines() if line]
        probe_rows = [r for r in rows if r.get("mode") == "http_probe"]
        assert probe_rows, "disabled 拦截也必须留痕"
        assert probe_rows[-1]["kind"] == "danger"
        assert "http_probe" in str(probe_rows[-1].get("reason", ""))


class TestHttpProbeGatesWiring:
    """守卫：http.probe 必须真的调用既有五道闸（变异验证的静态面）。"""

    def test_tool_handler_references_all_five_gates(self):
        import inspect

        from vulnclaw.core import mcp_server

        src = inspect.getsource(mcp_server.MCPJsonRpcHandler._tool_http_probe)
        for gate in ("check_kill_switch", "check_egress", "check_ssrf",
                     "check_request_budget", "verify_ssrf_resolution_pin"):
            assert gate in src, f"五道出站闸缺 {gate}（出站收口不可绕过）"
        # 顺序必须与 http_client._http2_request 一致（http_client.py:789-793）
        order = [src.index(g) for g in (
            "check_kill_switch", "check_egress", "check_ssrf",
            "check_request_budget", "verify_ssrf_resolution_pin")]
        assert order == sorted(order), "五道闸调用顺序与既有收口不一致"

    def test_annotations_marked_destructive(self, handler):
        tool = handler._tools["http.probe"]
        assert tool["annotations"]["destructiveHint"] is True
        assert tool["annotations"]["readOnlyHint"] is False

    def test_description_states_defaults_and_gates(self, handler):
        desc = handler._tools["http.probe"]["description"]
        assert "HTTP_PROBE_ENABLED" in desc
        assert "五道出站闸" in desc
        assert "scope" in desc


# ---------------------------------------------------------------------------
# T2: hypothesis.create
# ---------------------------------------------------------------------------


@pytest.fixture
def hypotheses_file(tmp_path, monkeypatch):
    target = tmp_path / AGENT_HYPOTHESES_NAME
    monkeypatch.setattr("vulnclaw.core.mcp_server._agent_hypotheses_path", lambda: target)
    return target


def _read_lines(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


class TestHypothesisCreate:
    @pytest.mark.asyncio
    async def test_valid_input_appends_jsonl_and_returns_id(
            self, handler, monkeypatch, hypotheses_file):
        monkeypatch.setattr(settings, "mcp_hypothesis_enabled", True)
        resp = await handler.handle_request(_call_tool(
            "hypothesis.create",
            {"url": "https://target.example.com/item?id=1",
             "vuln_type": "sqli",
             "param": "id",
             "payload": "' OR '1'='1",
             "rationale": "报错回显异常",
             "confidence": 0.6,
             "scan_id": "scan1234"}))
        data = _json_text(resp)
        assert data["accepted"] is True
        assert data["hypothesis_id"]
        lines = _read_lines(hypotheses_file)
        assert len(lines) == 1, "JSONL 应恰好多一行"
        e = lines[0]
        assert e["kind"] == "finding"
        assert e["reason"] == "agent_hypothesis"
        assert e["extra"]["source"] == "mcp_agent"
        assert e["extra"]["payload"] == "' OR '1'='1"
        assert e["scan_id"] == "scan1234"
        assert e["hypothesis_id"] == data["hypothesis_id"]

    @pytest.mark.asyncio
    async def test_disabled_structured_and_file_untouched(
            self, handler, monkeypatch, hypotheses_file):
        hypotheses_file.write_text("", encoding="utf-8")
        monkeypatch.setattr(settings, "mcp_hypothesis_enabled", False)
        resp = await handler.handle_request(_call_tool(
            "hypothesis.create",
            {"url": "https://target.example.com/", "vuln_type": "xss"}))
        data = _json_text(resp)
        assert data["enabled"] is False
        assert data["accepted"] is False
        assert "error" not in resp, "disabled 走 result 通道，不是 JSON-RPC error"
        assert _read_lines(hypotheses_file) == [], "disabled 时台账不得被改写"

    @pytest.mark.asyncio
    async def test_malicious_scan_id_rejected(self, handler, monkeypatch, hypotheses_file):
        """路径穿越（../../pwned）⇒ 拒绝，与 finding.review 的 P0-4 修法同口径。"""
        monkeypatch.setattr(settings, "mcp_hypothesis_enabled", True)
        resp = await handler.handle_request(_call_tool(
            "hypothesis.create",
            {"url": "https://target.example.com/", "vuln_type": "xss",
             "scan_id": "../../pwned"}))
        assert resp.get("error", {}).get("code") == -32602
        assert _read_lines(hypotheses_file) == [], "被拒的假设绝不能进台账"

    @pytest.mark.asyncio
    async def test_oversized_payload_truncated_not_rejected(
            self, handler, monkeypatch, hypotheses_file):
        from vulnclaw.core.mcp_server import _HYPOTHESIS_TEXT_LIMIT

        monkeypatch.setattr(settings, "mcp_hypothesis_enabled", True)
        big = "A" * (_HYPOTHESIS_TEXT_LIMIT * 4)
        resp = await handler.handle_request(_call_tool(
            "hypothesis.create",
            {"url": "https://target.example.com/", "vuln_type": "xss",
             "payload": big, "rationale": big}))
        data = _json_text(resp)
        assert data["accepted"] is True, "超长 payload 截断，不拒绝"
        e = _read_lines(hypotheses_file)[0]
        assert len(e["payload"]) == _HYPOTHESIS_TEXT_LIMIT
        assert len(e["rationale"]) == _HYPOTHESIS_TEXT_LIMIT

    @pytest.mark.asyncio
    async def test_empty_vuln_type_rejected(self, handler, monkeypatch, hypotheses_file):
        monkeypatch.setattr(settings, "mcp_hypothesis_enabled", True)
        resp = await handler.handle_request(_call_tool(
            "hypothesis.create", {"url": "https://target.example.com/", "vuln_type": ""}))
        assert resp.get("error", {}).get("code") == -32602

    @pytest.mark.asyncio
    async def test_bad_scheme_rejected(self, handler, monkeypatch, hypotheses_file):
        monkeypatch.setattr(settings, "mcp_hypothesis_enabled", True)
        resp = await handler.handle_request(_call_tool(
            "hypothesis.create", {"url": "ftp://x", "vuln_type": "xss"}))
        assert resp.get("error", {}).get("code") == -32602

    @pytest.mark.asyncio
    async def test_entry_not_marked_verified(self, handler, monkeypatch, hypotheses_file):
        """铁律：落台账前不验证 —— 条目里不得出现 verified/confirmed 类字段。"""
        monkeypatch.setattr(settings, "mcp_hypothesis_enabled", True)
        await handler.handle_request(_call_tool(
            "hypothesis.create",
            {"url": "https://target.example.com/", "vuln_type": "ssrf"}))
        e = _read_lines(hypotheses_file)[0]
        assert "verdict" not in e and "verified" not in e


class TestHypothesisRegistration:
    def test_description_states_queue_semantics(self, handler):
        desc = handler._tools["hypothesis.create"]["description"]
        assert "待复核队列" in desc
        assert "MCP_HYPOTHESIS_ENABLED" in desc

    def test_agent_hypotheses_path_is_in_audit_dir(self):
        p = _agent_hypotheses_path()
        assert p.name == AGENT_HYPOTHESES_NAME
        assert p.parent.name == "audit"


# ---------------------------------------------------------------------------
# 工具表守卫：19 → 21，既有工具零改动
# ---------------------------------------------------------------------------


LEGACY_TOOL_NAMES = (
    "scan.start", "scan.status", "scan.findings", "scan.stop", "scan.api_audit",
    "scan.danger_guard_status", "browser.explore", "verify.gateway",
    "exploit.verify", "code.audit", "scan.deep", "scan.deep_remote",
    "intel.lookup", "engine.list", "engine.run", "report.get",
    "finding.review",
    # 2026-11-19：深挖线（deep_dive.*）与 agent 查询线真实存在于工具表，
    # 之前未登记 ⇒ 总数断言 19 与实测 27 脱钩。这里是**登记既有能力**，
    # 不是放宽额度：每个名字都由 handler._tools 实测存在（见 test_legacy_tools_untouched）。
    "deep_dive.start", "deep_dive.submit", "deep_dive.progress", "deep_dive.finish",
    "deep_dive.brief", "deep_dive.feedback", "agent.list", "agent.status",
)


class TestToolTable:
    def test_tools_list_21(self, handler):
        """工具总数必须与「实际提供的能力」一致 —— 不是钉死一个数字。

        2026-10-27 更新：原断言 `== 21`（19 既有 + http.probe + hypothesis.create）。
        Burp 融合移除后，`burp.intruder` / `burp.scan` 两个工具已从工具表删除
        （实测 diff：HEAD 有、当前无），实际总数 = **19**。

        这里刻意**不**再写死数字，而是断言「基线 + 两个原语」这个**构成**：
        既保住"不得无故丢工具"的防护，又不会因为能力增删而假红。
        """
        base = len(LEGACY_TOOL_NAMES)
        expected = base + 2  # + http.probe + hypothesis.create
        assert len(handler._tools) == expected, (
            f"工具总数 {len(handler._tools)} != 基线 {base} + 2 个原语 = {expected}"
            "（若确有增删，请同步更新 LEGACY_TOOL_NAMES）")
        assert "http.probe" in handler._tools
        assert "hypothesis.create" in handler._tools

    def test_burp_tools_are_gone(self, handler):
        """Burp 融合已移除 ⇒ 不得再暴露 burp.* 工具（避免卖不存在的能力）。"""
        burp_tools = [k for k in handler._tools if k.startswith("burp.")]
        assert not burp_tools, (
            f"工具表仍暴露 {burp_tools}，但 Burp 融合已移除、"
            f"ai/burp.py 已删除 ⇒ 这些工具调用必然失败")

    def test_legacy_tools_untouched(self, handler):
        for name in LEGACY_TOOL_NAMES:
            assert name in handler._tools, f"既有工具 {name} 丢失"
        # 既有工具的 annotations 不得被连带改动（抽查三个）
        assert handler._tools["scan.start"]["annotations"]["destructiveHint"] is True
        assert handler._tools["scan.status"]["annotations"]["readOnlyHint"] is True
        assert handler._tools["engine.list"]["annotations"]["readOnlyHint"] is True

    @pytest.mark.asyncio
    async def test_default_settings_keep_legacy_behavior(self, handler):
        """默认配置：http.probe 关（settings 默认 False）⇒ 既有行为逐字节不变。"""
        assert bool(settings.http_probe_enabled) is False
        resp = await handler.handle_request(_call_tool(
            "http.probe", {"url": "http://127.0.0.1:1/"}))
        data = _json_text(resp)
        assert data["sent"] is False, "默认配置下绝不能真的发请求"

    @pytest.mark.asyncio
    async def test_dispatch_wired(self, handler, monkeypatch, hypotheses_file):
        """两个新工具都必须接进 tools/call 分发（不是只注册不实现）。"""
        monkeypatch.setattr(settings, "mcp_hypothesis_enabled", True)
        resp = await handler.handle_request(_call_tool(
            "hypothesis.create",
            {"url": "https://target.example.com/", "vuln_type": "xss"}))
        assert resp["result"]["content"][0]["type"] == "text"
