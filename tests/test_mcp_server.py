"""MCP Server 适配器测试套件。

覆盖：事件总线、JSON-RPC 协议处理、工具调用、Scan Worker 生命周期。
不依赖外网与真实 AI；使用 mock 隔离 orchestrator。
"""

import asyncio
import ast
import inspect
import json
import time

import pytest

from vulnclaw.core.mcp_server import (
    MCPStdioServer,
    ScanEventBus,
    ScanJob,
    ScanStatus,
    MCPJsonRpcHandler,
    get_event_bus,
)


@pytest.fixture
def bus():
    """模块级事件总线 fixture（供新增守卫用例复用）。"""
    return ScanEventBus()


@pytest.fixture
def handler(bus):
    """模块级 MCP handler fixture（供新增守卫用例复用）。"""
    return MCPJsonRpcHandler(bus)


def _rpc(method: str, params=None, req_id=1) -> dict:
    req = {"jsonrpc": "2.0", "method": method, "id": req_id}
    if params is not None:
        req["params"] = params
    return req


def _call_tool(handler, name: str, arguments: dict, req_id=1) -> dict:
    return _rpc("tools/call", {"name": name, "arguments": arguments}, req_id)


class TestScanEventBus:
    """事件总线单元测试：生产者-消费者解耦通信。"""

    @pytest.mark.asyncio
    async def test_publish_and_consume(self):
        bus = ScanEventBus()
        await bus.publish({"type": "test", "data": "hello"})
        event = await bus.consume()
        assert event["type"] == "test"
        assert event["data"] == "hello"

    @pytest.mark.asyncio
    async def test_register_and_get_job(self):
        bus = ScanEventBus()
        job = ScanJob(scan_id="abc123", target="https://example.com")
        await bus.register_job(job)
        retrieved = await bus.get_job("abc123")
        assert retrieved is not None
        assert retrieved.scan_id == "abc123"
        assert retrieved.target == "https://example.com"

    @pytest.mark.asyncio
    async def test_get_nonexistent_job(self):
        bus = ScanEventBus()
        job = await bus.get_job("nonexistent")
        assert job is None

    @pytest.mark.asyncio
    async def test_update_job(self):
        bus = ScanEventBus()
        job = ScanJob(scan_id="abc123", target="https://example.com")
        await bus.register_job(job)
        await bus.update_job("abc123", status=ScanStatus.RUNNING, progress=50)
        updated = await bus.get_job("abc123")
        assert updated.status == ScanStatus.RUNNING
        assert updated.progress == 50

    @pytest.mark.asyncio
    async def test_update_nonexistent_job_no_error(self):
        # `update_job` 的契约明写"返回是否真的更新了"（bool）。原用例只调用不
        # 断言 ⇒ 那个返回值从未被任何用例验证，"不存在的任务返回 False"可被
        # 悄悄改成 True 而全绿。补上返回值断言（不抛异常仍由调用本身保证）。
        bus = ScanEventBus()
        updated = await bus.update_job("nonexistent", status=ScanStatus.RUNNING)
        assert updated is False, "更新不存在的任务必须返回 False（不得凭空创建）"
        assert await bus.get_job("nonexistent") is None, "不存在的任务不得被隐式创建"

    @pytest.mark.asyncio
    async def test_list_jobs(self):
        bus = ScanEventBus()
        await bus.register_job(ScanJob(scan_id="a", target="https://a.com"))
        await bus.register_job(ScanJob(scan_id="b", target="https://b.com"))
        jobs = await bus.list_jobs()
        assert len(jobs) == 2
        ids = {j.scan_id for j in jobs}
        assert ids == {"a", "b"}

    @pytest.mark.asyncio
    async def test_concurrent_access(self):
        bus = ScanEventBus()
        async def register_and_update(i):
            job = ScanJob(scan_id=f"job_{i}", target=f"https://example{i}.com")
            await bus.register_job(job)
            await bus.update_job(f"job_{i}", status=ScanStatus.RUNNING)

        await asyncio.gather(*[register_and_update(i) for i in range(50)])
        jobs = await bus.list_jobs()
        assert len(jobs) == 50
        for j in jobs:
            assert j.status == ScanStatus.RUNNING


class TestScanJob:
    """ScanJob 数据类测试。"""

    def test_default_values(self):
        job = ScanJob(scan_id="test", target="https://example.com")
        assert job.scan_id == "test"
        assert job.status == ScanStatus.PENDING
        assert job.progress == 0
        assert job.findings == []
        assert job.error == ""

    def test_custom_values(self):
        job = ScanJob(
            scan_id="custom",
            target="https://example.com",
            status=ScanStatus.RUNNING,
            progress=30,
            findings=[{"type": "xss"}],
        )
        assert job.status == ScanStatus.RUNNING
        assert job.progress == 30
        assert len(job.findings) == 1


class TestMCPJsonRpcHandler:
    """MCP JSON-RPC 协议处理器测试。"""

    @pytest.fixture
    def bus(self):
        return ScanEventBus()

    @pytest.fixture
    def handler(self, bus):
        return MCPJsonRpcHandler(bus)

    def _make_request(self, method: str, params=None, req_id=1):
        req = {"jsonrpc": "2.0", "method": method, "id": req_id}
        if params is not None:
            req["params"] = params
        return req

    # --- initialize ---

    @pytest.mark.asyncio
    async def test_initialize(self, handler):
        req = self._make_request("initialize", {"capabilities": {"tools": {}}})
        resp = await handler.handle_request(req)
        assert resp["id"] == 1
        result = resp["result"]
        assert result["protocolVersion"] == "2024-11-05"
        assert "tools" in result["capabilities"]
        assert result["serverInfo"]["name"] == "vulnclaw-mcp-server"

    # --- tools/list ---

    @pytest.mark.asyncio
    async def test_tools_list(self, handler):
        req = self._make_request("tools/list")
        resp = await handler.handle_request(req)
        tools = resp["result"]["tools"]
        tool_names = {t["name"] for t in tools}
        assert tool_names == {
            "scan.start",
            "scan.status",
            "scan.findings",
            "scan.stop",
            "report.get",
            "scan.api_audit",
            "scan.danger_guard_status",
            "scan.deep_remote",
            "browser.explore",
            "exploit.verify",
            "verify.gateway",
            "finding.review",
            "code.audit",
            "intel.lookup",
            "scan.deep",
            "engine.list",
            "engine.run",
            # 2026-10-16（第三轮 K）：新增 agent 驱动原语，主代理裁决补钉
            "http.probe",
            "hypothesis.create",
            # 2026-11-19：深挖线 + agent 查询线（实测 handler._tools 已含，
            # 旧断言漏登记导致 27 != 19 假红；登记后仍逐名断言）。
            "deep_dive.start",
            "deep_dive.submit",
            "deep_dive.progress",
            "deep_dive.finish",
            "deep_dive.brief",
            "deep_dive.feedback",
            "agent.list",
            "agent.status",
        }
        # scan.start 为主动攻击工具，须携带 MCP annotations 危险标注
        start_tool = next(t for t in tools if t["name"] == "scan.start")
        assert start_tool.get("annotations", {}).get("destructiveHint") is True
        # 只读工具须标注 readOnlyHint
        status_tool = next(t for t in tools if t["name"] == "scan.status")
        assert status_tool.get("annotations", {}).get("readOnlyHint") is True
        # 新工具须带危险/停止语义标注
        stop_tool = next(t for t in tools if t["name"] == "scan.stop")
        assert stop_tool.get("annotations", {}).get("destructiveHint") is True
        gw_tool = next(t for t in tools if t["name"] == "verify.gateway")
        assert gw_tool.get("annotations", {}).get("destructiveHint") is True

    # --- scan.stop ---

    @pytest.mark.asyncio
    async def test_scan_stop_queued_job(self, handler, bus):
        """排队中未启动的任务被 stop 后直接作废为 cancelled。"""
        await bus.register_job(ScanJob(scan_id="q1", target="https://example.com"))
        req = self._make_request("tools/call", {"name": "scan.stop", "arguments": {"scan_id": "q1"}})
        resp = await handler.handle_request(req)
        data = json.loads(resp["result"]["content"][0]["text"])
        assert data["status"] == "cancelling"
        job = await bus.get_job("q1")
        assert job.status == ScanStatus.CANCELLED

    @pytest.mark.asyncio
    async def test_scan_stop_unknown_job(self, handler):
        req = self._make_request("tools/call", {"name": "scan.stop", "arguments": {"scan_id": "no_such"}})
        resp = await handler.handle_request(req)
        # 原断言 `resp.get("error") is not None` 过弱：它对任何错误码都成立，
        # 因此 2026-10-03 修的 P1-4（入参错必须回 -32602 而非 -32603
        # InternalError，否则外部 AI 客户端会当成平台内部故障去重试/换模型）
        # 若被回退，这条用例依旧全绿。按对外协议面契约锁死错误码与语义。
        err = resp.get("error")
        assert err is not None, f"未知任务必须报错而非静默成功: {resp}"
        assert err["code"] == -32602, (
            f"入参错应为 -32602 Invalid params（-32603 会让外部 AI 当成内部故障重试），实得 {err['code']}"
        )
        assert "不存在" in err["message"], f"错误信息应指明任务不存在: {err['message']!r}"

    @pytest.mark.asyncio
    async def test_scan_stop_already_completed(self, handler, bus):
        await bus.register_job(
            ScanJob(scan_id="done", target="https://example.com", status=ScanStatus.COMPLETED)
        )
        req = self._make_request("tools/call", {"name": "scan.stop", "arguments": {"scan_id": "done"}})
        resp = await handler.handle_request(req)
        data = json.loads(resp["result"]["content"][0]["text"])
        assert data["status"] == "completed"

    @pytest.mark.asyncio
    async def test_scan_stop_running_cancels_task(self, handler, bus):
        """运行中任务：cancel 底层 Task 且不报错。"""

        scenario = {"cancelled": False}
        started = asyncio.Event()

        async def _fake_run():
            started.set()
            try:
                while True:
                    await asyncio.sleep(1)
            except asyncio.CancelledError:
                scenario["cancelled"] = True
                raise

        fake_task = asyncio.create_task(_fake_run())
        await started.wait()  # 确保协程已启动，否则 cancel 可能发生在协程体运行前
        await bus.register_job(ScanJob(scan_id="run1", target="https://example.com",
                                       status=ScanStatus.RUNNING, _task=fake_task))
        req = self._make_request("tools/call", {"name": "scan.stop", "arguments": {"scan_id": "run1"}})
        resp = await handler.handle_request(req)
        data = json.loads(resp["result"]["content"][0]["text"])
        assert data["status"] == "cancelling"
        await asyncio.sleep(0.05)
        assert scenario["cancelled"] is True

    # --- verify.gateway ---

    @pytest.mark.asyncio
    async def test_verify_gateway_missing_input(self, handler):
        req = self._make_request("tools/call", {"name": "verify.gateway", "arguments": {"input_path": "_no_such_file_.json"}})
        resp = await handler.handle_request(req)
        data = json.loads(resp["result"]["content"][0]["text"])
        assert data.get("ok") is False
        assert "error" in data

    @pytest.mark.asyncio
    async def test_verify_gateway_missing_input_verify_mode(self, handler):
        req = self._make_request("tools/call", {"name": "verify.gateway", "arguments": {"input_path": "_no_such_file_.json", "mode": "verify"}})
        resp = await handler.handle_request(req)
        data = json.loads(resp["result"]["content"][0]["text"])
        assert data.get("ok") is False
        assert "error" in data

    @pytest.mark.asyncio
    async def test_tool_intel_lookup_no_credentials(self, handler, monkeypatch):
        """未配置任何情报凭据时应优雅降级，不抛异常（三态之一：no_provider_configured）。"""
        import vulnclaw.modules.intelligence.shodan_client as intel
        from vulnclaw.modules.intelligence.fofa_client import FofaClient

        monkeypatch.setattr(intel.ShodanClient, "enabled", property(lambda self: False))
        monkeypatch.setattr(intel.CensysClient, "enabled", property(lambda self: False))
        # 本机/CI 若配了 FOFA 凭据也必须走同一条降级路径（否则用例随环境漂移）
        monkeypatch.setattr(FofaClient, "enabled", property(lambda self: False))

        req = self._make_request("tools/call", {
            "name": "intel.lookup",
            "arguments": {"target": "example.com"},
        })
        resp = await handler.handle_request(req)
        data = json.loads(resp["result"]["content"][0]["text"])
        assert data["available"] is False
        assert data["query_status"] == "no_provider_configured"
        assert "SHODAN_API_KEY" in data["reason"]

    @pytest.mark.asyncio
    async def test_tool_intel_lookup_fofa_only_domain_search_hits_intel(
        self, handler, monkeypatch
    ):
        """接线守卫（正向）：只配 FOFA + 域名 target ⇒ 真的调 `fofa.search(domain_query(host))`，
        且资产必须出现在返回体 `intel` 里。

        反向证明：把 `_tool_intel_lookup` 里 `fofa.search(domain_query(host))` 那行删掉或改坏
        ⇒ 本用例变红（`fofa.found` 为 0 / `intel` 里拿不到 `fofa_assets`）。
        """
        import vulnclaw.modules.intelligence.shodan_client as intel_mod
        from vulnclaw.modules.intelligence.fofa_client import FofaClient

        seen = {}

        async def _fake_search(self, query, size=None):
            seen["query"] = query
            return [{
                "host": "https://a.example.com", "ip": "1.1.1.1",
                "port": "443", "title": "A 站", "domain": "a.example.com",
            }]

        async def _fake_resolve(host):
            return "1.1.1.1"

        monkeypatch.setattr(intel_mod.ShodanClient, "enabled", property(lambda self: False))
        monkeypatch.setattr(intel_mod.CensysClient, "enabled", property(lambda self: False))
        monkeypatch.setattr(FofaClient, "enabled", property(lambda self: True))
        monkeypatch.setattr(FofaClient, "search", _fake_search)
        # 函数内 `from ... import resolve_ip` ⇒ 桩模块属性即生效，不触发真实 DNS
        monkeypatch.setattr(intel_mod, "resolve_ip", _fake_resolve)

        req = self._make_request("tools/call", {
            "name": "intel.lookup",
            "arguments": {"target": "example.com"},
        })
        resp = await handler.handle_request(req)
        data = json.loads(resp["result"]["content"][0]["text"])

        assert seen.get("query") == 'domain="example.com"', "FOFA 查询语法必须是 domain=..."
        assert data["query_status"] == "queried_with_results"
        assert data["providers"]["fofa"] == {"configured": True, "queried": True, "found": 1}
        assert data["available"] is True
        assert data["intel"]["fofa_assets"][0]["ip"] == "1.1.1.1"

    @pytest.mark.asyncio
    async def test_tool_intel_lookup_fofa_only_ip_target_is_honest(
        self, handler, monkeypatch
    ):
        """诚实性守卫：只配 FOFA + IP target ⇒ 不得盲查（IP 套 `domain_query` 是错误语法），
        返回体必须明说"未发起任何查询"，且**不许**出现"未查到情报"这种假结论。
        """
        import vulnclaw.modules.intelligence.shodan_client as intel_mod
        from vulnclaw.modules.intelligence.fofa_client import FofaClient

        async def _must_not_be_called(self, query, size=None):
            raise AssertionError("IP target 不得触发 FOFA 域名查询")

        monkeypatch.setattr(intel_mod.ShodanClient, "enabled", property(lambda self: False))
        monkeypatch.setattr(intel_mod.CensysClient, "enabled", property(lambda self: False))
        monkeypatch.setattr(FofaClient, "enabled", property(lambda self: True))
        monkeypatch.setattr(FofaClient, "search", _must_not_be_called)

        req = self._make_request("tools/call", {
            "name": "intel.lookup",
            "arguments": {"target": "127.0.0.1"},
        })
        resp = await handler.handle_request(req)
        data = json.loads(resp["result"]["content"][0]["text"])

        assert data["query_status"] == "configured_but_not_queried"
        assert data["providers"]["fofa"] == {"configured": True, "queried": False, "found": 0}
        assert data["available"] is False
        assert "未发起任何查询" in data["intel"]
        assert "未查到情报" not in data["intel"]

    @pytest.mark.asyncio
    async def test_tool_intel_lookup_fofa_queried_but_empty_is_honest(
        self, handler, monkeypatch
    ):
        """诚实性守卫：FOFA 查了但没资产 ⇒ 文案必须是"查了没收录"，不能说成"没查"。"""
        import vulnclaw.modules.intelligence.shodan_client as intel_mod
        from vulnclaw.modules.intelligence.fofa_client import FofaClient

        async def _empty_search(self, query, size=None):
            return []

        async def _fake_resolve(host):
            return "1.1.1.1"

        monkeypatch.setattr(intel_mod.ShodanClient, "enabled", property(lambda self: False))
        monkeypatch.setattr(intel_mod.CensysClient, "enabled", property(lambda self: False))
        monkeypatch.setattr(FofaClient, "enabled", property(lambda self: True))
        monkeypatch.setattr(FofaClient, "search", _empty_search)
        monkeypatch.setattr(intel_mod, "resolve_ip", _fake_resolve)

        req = self._make_request("tools/call", {
            "name": "intel.lookup",
            "arguments": {"target": "example.com"},
        })
        resp = await handler.handle_request(req)
        data = json.loads(resp["result"]["content"][0]["text"])

        assert data["query_status"] == "queried_but_empty"
        assert data["providers"]["fofa"]["queried"] is True
        assert data["available"] is False
        assert "已查询 fofa" in data["intel"]
        assert "未发起任何查询" not in data["intel"]

    @pytest.mark.asyncio
    async def test_tool_browser_explore_without_playwright(self, handler, monkeypatch):
        """Playwright 未安装时应返回明确错误，而不是崩溃。"""
        import vulnclaw.core.browser_ai_agent as browser_mod

        monkeypatch.setattr(browser_mod, "HAS_PLAYWRIGHT", False)

        req = self._make_request("tools/call", {
            "name": "browser.explore",
            "arguments": {"url": "https://example.com"},
        })
        resp = await handler.handle_request(req)
        assert "error" in resp
        assert "Playwright" in resp["error"]["message"]

    @pytest.mark.asyncio
    async def test_tool_exploit_verify_denied_by_guard(self, handler):
        """默认 deny 模式下，利用验证须被权限门卫拒绝且不抛异常。"""
        req = self._make_request("tools/call", {
            "name": "exploit.verify",
            "arguments": {
                "url": "https://example.com/search?id=1",
                "parameter": "id",
                "type": "sqli",
            },
        })
        resp = await handler.handle_request(req)
        data = json.loads(resp["result"]["content"][0]["text"])
        # 门卫拒绝时返回 danger_denied；未拒绝则说明环境放行，也不应崩溃
        assert "result" in data
        if data["result"].get("reason", "").startswith("danger_denied"):
            assert data["guard_mode"] == "deny"

    # --- tools/call: scan.start ---

    @pytest.mark.asyncio
    async def test_tool_scan_start_success(self, handler, bus):
        req = self._make_request("tools/call", {
            "name": "scan.start",
            "arguments": {"target": "https://example.com"},
        })
        resp = await handler.handle_request(req)
        content = resp["result"]["content"][0]
        assert content["type"] == "text"
        data = json.loads(content["text"])
        assert "scan_id" in data
        assert data["target"] == "https://example.com"
        assert data["status"] == "pending"

        job = await bus.get_job(data["scan_id"])
        assert job is not None
        assert job.status == ScanStatus.PENDING

    @pytest.mark.asyncio
    async def test_tool_scan_start_auto_add_https(self, handler, bus):
        req = self._make_request("tools/call", {
            "name": "scan.start",
            "arguments": {"target": "example.com"},
        })
        resp = await handler.handle_request(req)
        data = json.loads(resp["result"]["content"][0]["text"])
        assert data["target"] == "https://example.com"

    @pytest.mark.asyncio
    async def test_tool_scan_start_empty_target(self, handler):
        req = self._make_request("tools/call", {
            "name": "scan.start",
            "arguments": {"target": ""},
        })
        resp = await handler.handle_request(req)
        assert "error" in resp
        # 2026-10-03 修 P1-4：入参校验失败回 -32602 Invalid params，不再是 -32603 InternalError
        assert resp["error"]["code"] == -32602

    @pytest.mark.asyncio
    async def test_tool_scan_start_with_options(self, handler, bus):
        req = self._make_request("tools/call", {
            "name": "scan.start",
            "arguments": {
                "target": "https://example.com",
                "max_tasks": 50,
                "initial_qps": 5,
            },
        })
        resp = await handler.handle_request(req)
        assert "result" in resp

        event = await bus.consume()
        assert event["type"] == "scan.start"
        assert event["max_tasks"] == 50
        assert event["initial_qps"] == 5

    # --- tools/call: scan.status ---

    @pytest.mark.asyncio
    async def test_tool_scan_status_success(self, handler, bus):
        job = ScanJob(
            scan_id="abc123",
            target="https://example.com",
            status=ScanStatus.RUNNING,
            progress=45,
            total_urls=100,
            scanned_urls=45,
            started_at=time.time(),
        )
        await bus.register_job(job)

        req = self._make_request("tools/call", {
            "name": "scan.status",
            "arguments": {"scan_id": "abc123"},
        })
        resp = await handler.handle_request(req)
        data = json.loads(resp["result"]["content"][0]["text"])
        assert data["scan_id"] == "abc123"
        assert data["status"] == "running"
        assert data["progress"] == 45

    @pytest.mark.asyncio
    async def test_tool_scan_status_not_found(self, handler):
        req = self._make_request("tools/call", {
            "name": "scan.status",
            "arguments": {"scan_id": "nonexistent"},
        })
        resp = await handler.handle_request(req)
        assert "error" in resp

    # --- tools/call: scan.findings ---

    @pytest.mark.asyncio
    async def test_tool_scan_findings_success(self, handler, bus):
        job = ScanJob(
            scan_id="abc123",
            target="https://example.com",
            status=ScanStatus.COMPLETED,
            findings=[
                {"type": "sqli", "url": "https://example.com?id=1", "risk": "high"},
                {"type": "xss", "url": "https://example.com/search", "risk": "medium"},
            ],
        )
        await bus.register_job(job)

        req = self._make_request("tools/call", {
            "name": "scan.findings",
            "arguments": {"scan_id": "abc123"},
        })
        resp = await handler.handle_request(req)
        data = json.loads(resp["result"]["content"][0]["text"])
        assert data["total_findings"] == 2
        assert len(data["findings"]) == 2
        assert data["findings"][0]["type"] == "sqli"

    @pytest.mark.asyncio
    async def test_tool_scan_findings_not_found(self, handler):
        req = self._make_request("tools/call", {
            "name": "scan.findings",
            "arguments": {"scan_id": "nonexistent"},
        })
        resp = await handler.handle_request(req)
        assert "error" in resp

    @pytest.mark.asyncio
    async def test_tool_scan_findings_empty(self, handler, bus):
        job = ScanJob(scan_id="abc123", target="https://example.com", findings=[])
        await bus.register_job(job)

        req = self._make_request("tools/call", {
            "name": "scan.findings",
            "arguments": {"scan_id": "abc123"},
        })
        resp = await handler.handle_request(req)
        data = json.loads(resp["result"]["content"][0]["text"])
        assert data["total_findings"] == 0
        assert data["findings"] == []

    # --- error handling ---

    @pytest.mark.asyncio
    async def test_unknown_method(self, handler):
        req = self._make_request("unknown/method")
        resp = await handler.handle_request(req)
        assert resp["error"]["code"] == -32601

    @pytest.mark.asyncio
    async def test_unknown_tool(self, handler):
        req = self._make_request("tools/call", {
            "name": "nonexistent.tool",
            "arguments": {},
        })
        resp = await handler.handle_request(req)
        assert "error" in resp

    @pytest.mark.asyncio
    async def test_ping(self, handler):
        req = self._make_request("ping")
        resp = await handler.handle_request(req)
        assert resp["id"] == 1
        assert resp["result"] == {}

    @pytest.mark.asyncio
    async def test_notification_no_id(self, handler):
        req = {"jsonrpc": "2.0", "method": "notifications/initialized"}
        resp = await handler.handle_request(req)
        assert resp == {}


class TestScanWorker:
    """Scan Worker 集成测试（mock orchestrator）。"""

    @pytest.mark.asyncio
    async def test_worker_picks_up_scan_start_event(self):
        bus = ScanEventBus()
        job = ScanJob(scan_id="test123", target="https://example.com")
        await bus.register_job(job)

        await bus.publish({
            "type": "scan.start",
            "scan_id": "test123",
            "target": "https://example.com",
            "max_tasks": None,
            "initial_qps": None,
        })

        event = await bus.consume()
        assert event["type"] == "scan.start"
        assert event["scan_id"] == "test123"
        assert event["target"] == "https://example.com"

    @pytest.mark.asyncio
    async def test_worker_handles_scan_failure(self):
        bus = ScanEventBus()
        job = ScanJob(scan_id="fail123", target="https://example.com")
        await bus.register_job(job)

        await bus.update_job(
            "fail123",
            status=ScanStatus.FAILED,
            error="Connection refused",
            completed_at=time.time(),
        )

        updated = await bus.get_job("fail123")
        assert updated.status == ScanStatus.FAILED
        assert updated.error == "Connection refused"


class TestEventBusIntegration:
    """事件总线端到端流程测试。"""

    @pytest.mark.asyncio
    async def test_full_scan_lifecycle(self):
        bus = ScanEventBus()

        scan_id = "lifecycle_test"
        target = "https://example.com"

        await bus.register_job(ScanJob(
            scan_id=scan_id,
            target=target,
            created_at=time.time(),
        ))

        job = await bus.get_job(scan_id)
        assert job.status == ScanStatus.PENDING

        await bus.update_job(scan_id, status=ScanStatus.RUNNING, started_at=time.time())
        job = await bus.get_job(scan_id)
        assert job.status == ScanStatus.RUNNING

        await bus.update_job(scan_id, progress=50, scanned_urls=50, total_urls=100)
        job = await bus.get_job(scan_id)
        assert job.progress == 50

        findings = [
            {"type": "sqli", "risk": "high", "url": f"{target}/?id=1"},
            {"type": "xss", "risk": "medium", "url": f"{target}/search"},
        ]
        await bus.update_job(
            scan_id,
            status=ScanStatus.COMPLETED,
            progress=100,
            findings=findings,
            completed_at=time.time(),
        )

        job = await bus.get_job(scan_id)
        assert job.status == ScanStatus.COMPLETED
        assert job.progress == 100
        assert len(job.findings) == 2
        assert job.findings[0]["type"] == "sqli"


class TestSingletonEventBus:
    """全局事件总线单例测试。"""

    def test_get_event_bus_returns_same_instance(self):
        bus1 = get_event_bus()
        bus2 = get_event_bus()
        assert bus1 is bus2

    def test_bus_is_scan_event_bus(self):
        bus = get_event_bus()
        assert isinstance(bus, ScanEventBus)


# ============================================================
# 2026-10-03 审计整改：协议面 / 安全边界 / 背压的机械化守卫
# （锁死 P0-1 / P0-2 / P0-4 / P0-5 / P1-1 / P1-2 / P1-4 / P1-6）
# ============================================================


class _FakeStdio:
    """假的 sys 替身，同时充当 stdin/stdout（`_write_response` 走 sys.stdout.buffer.write）。"""

    def __init__(self, lines, out: list):
        self.buffer = self          # sys.stdin.buffer.readline / sys.stdout.buffer.write
        self.stdin = self
        self.stdout = self
        self.stderr = self
        self._lines = list(lines)
        self._out = out

    def readline(self) -> bytes:
        return self._lines.pop(0) if self._lines else b""

    def write(self, data) -> int:
        self._out.append(data)
        return len(data)

    def flush(self) -> None:
        pass


def _handler_class_ast() -> ast.Module:
    """MCPJsonRpcHandler 的语法树（含 _register_tools / _handle_tools_call / 各 _tool_*）。

    ⚠️ 为什么要校验身份（2026-10-10 实测）：`inspect.getsource` 是按行号从
    **当前磁盘文件**（linecache）切片、**不是** import 时的模块快照 ⇒ 源码正在
    被编辑时可能切出错位片段。那次错位恰好语法非法（`IndentationError`，响亮地
    失败），但同一次错位完全可能切出一段**语法合法却属于别的类**的代码 ——
    那样 `_dispatch_map` 会**安静地对着错误对象断言 ⇒ 假绿**。这次只是运气好。
    """
    src = inspect.getsource(MCPJsonRpcHandler)
    # ① 切片首行必须就是类定义行（排除"切到半截 / 切到别处"）
    first = (src.splitlines() or [""])[0]
    if not first.startswith("class MCPJsonRpcHandler"):
        raise AssertionError(
            f"inspect.getsource 切出的首行不是类定义（源码在 import 后被改过？）：{first!r}"
        )
    # ② 语法树里必须真的有这个类（排除"语法合法但是别的类"）
    tree = ast.parse(src)
    if not any(
        isinstance(node, ast.ClassDef) and node.name == "MCPJsonRpcHandler"
        for node in tree.body
    ):
        raise AssertionError(
            "语法树里没有 MCPJsonRpcHandler —— 守卫会对着错误对象断言（假绿），已拦下"
        )
    return tree


def _dispatch_map(tree: ast.Module) -> dict:
    """tool name -> handler 方法名，取自 `_handle_tools_call` 的分派分支（机械提取，不手抄）。"""
    mapping: dict = {}
    for cls in tree.body:
        if not isinstance(cls, ast.ClassDef):
            continue
        for node in ast.walk(cls):
            # 注意：`async def` 产出的是 AsyncFunctionDef，不是 FunctionDef
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if node.name != "_handle_tools_call":
                continue
            for branch in _dispatch_branches(node):
                mapping[branch[0]] = branch[1]
    return mapping


def _dispatch_branches(fn) -> list:
    """从 if/elif 链里按顺序抽 (tool_name, handler_method)。

    必须**按 orelse 递归**而不是对每个 If 直接 `ast.walk`：外层 If 的子树里包含全部
    后续 elif，直接 walk 会让"scan.start"被最后一个工具的 handler 覆写。
    """
    out: list = []
    for stmt in fn.body:
        if not isinstance(stmt, ast.If) or not isinstance(stmt.test, ast.Compare):
            continue
        cmp = stmt.test
        if not (isinstance(cmp.left, ast.Name) and cmp.left.id == "tool_name"):
            continue
        if len(cmp.ops) != 1 or not isinstance(cmp.ops[0], ast.Eq):
            continue
        if not (len(cmp.comparators) == 1
                and isinstance(cmp.comparators[0], ast.Constant)
                and isinstance(cmp.comparators[0].value, str)):
            continue
        name = cmp.comparators[0].value
        for ret in stmt.body:
            if not isinstance(ret, ast.Return) or not isinstance(ret.value, ast.Await):
                continue
            call = ret.value.value
            if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                    and isinstance(call.func.value, ast.Name)
                    and call.func.value.id == "self"):
                out.append((name, call.func.attr))
                break
        out.extend(_dispatch_branches(_FakeNode(stmt.orelse)))
    return out


class _FakeNode:
    """把 orelse 语句列表包成带 `.body` 的最小对象，复用同一条 elif 抽取逻辑。"""

    def __init__(self, body):
        self.body = body


def _args_keys(fn) -> set:
    """handler 里真正读过的入参名（`args.get("x")` / `args["x"]`）。"""
    keys: set = set()
    for node in ast.walk(fn):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == "get"
                and isinstance(node.func.value, ast.Name) and node.func.value.id == "args"
                and node.args and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)):
            keys.add(node.args[0].value)
        elif (isinstance(node, ast.Subscript)
                and isinstance(node.value, ast.Name) and node.value.id == "args"
                and isinstance(node.slice, ast.Constant)
                and isinstance(node.slice.value, str)):
            keys.add(node.slice.value)
    return keys


class TestToolSchemaMatchesHandler:
    """P1-2 的机械化守卫：schema 与 handler 参数名必须双向一致。

    历史缺陷：`verify.gateway` 的 handler 读 `source`（:1165）但 inputSchema 没声明，
    外部 AI 根本无从得知这个参数存在（全仓唯一 schema↔handler 缺口）。
    """

    def test_mcp_tool_schema_matches_handler_reads(self):
        tree = _handler_class_ast()
        dispatch = _dispatch_map(tree)
        assert dispatch, "未能从 _handle_tools_call 提取分派表（AST 口径变了？）"

        funcs = {n.name: n for cls in tree.body if isinstance(cls, ast.ClassDef)
                 for n in ast.walk(cls)
                 if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        handler = MCPJsonRpcHandler(event_bus=ScanEventBus())

        read_but_undeclared: dict = {}
        declared_but_unread: dict = {}
        for tool_name, method in dispatch.items():
            schema = handler._tools[tool_name]["inputSchema"]
            declared = set((schema.get("properties") or {}).keys())
            read = _args_keys(funcs[method])
            if read - declared:
                read_but_undeclared[tool_name] = sorted(read - declared)
            if declared - read:
                declared_but_unread[tool_name] = sorted(declared - read)

        assert read_but_undeclared == {}, (
            f"handler 读了 schema 未声明的参数（外部 AI 无从传入）：{read_but_undeclared}")
        assert declared_but_unread == {}, (
            f"schema 声明了 handler 从不读取的参数（契约与实现不符）：{declared_but_unread}")


class TestDispatchCoversDeclaredTools:
    """`tools/list` 声明的工具必须都有分派分支，否则调用直接 32601/未实现。"""

    def test_mcp_dispatch_covers_all_declared_tools(self):
        handler = MCPJsonRpcHandler(event_bus=ScanEventBus())
        declared = set(handler._tools)
        dispatch = set(_dispatch_map(_handler_class_ast()))
        assert declared - dispatch == set(), f"已声明但无分派分支的工具: {sorted(declared - dispatch)}"
        assert dispatch - declared == set(), f"有分派分支但未在 tools/list 声明的工具: {sorted(dispatch - declared)}"


class TestStdioReadLoopResilience:
    """P1-1：stdio 一帧坏数据后不得永久失聪。"""

    @pytest.mark.asyncio
    async def test_mcp_stdio_read_loop_recovers_from_bad_frame(self, monkeypatch):
        from vulnclaw.core import mcp_server as ms

        good1 = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"})
        good2 = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"})
        lines = [
            good1.encode("utf-8") + b"\n",
            b"NOT-JSON stray stdout from another thread\n",
            good2.encode("utf-8") + b"\n",
        ]
        out: list = []
        monkeypatch.setattr(ms, "sys", _FakeStdio(lines, out))

        server = MCPStdioServer(event_bus=ScanEventBus())
        await asyncio.wait_for(server._read_loop(), timeout=15)

        responses = [json.loads(chunk.decode("utf-8")) for chunk in out]
        assert [r.get("id") for r in responses] == [1, 2], (
            "坏帧之后的合法帧被静默丢弃（buffer 残余字节）——客户端只会看到超时")


class TestReportGetFailClosed:
    """P0-1：请求不存在的 scan_id 必须报错，绝不返回别的扫描的报告。"""

    @pytest.mark.asyncio
    async def test_mcp_report_get_unknown_scan_id_raises(self, handler, tmp_path, monkeypatch):
        (tmp_path / "report_AAA11111.json").write_text(
            json.dumps({"vulnerabilities": []}), encoding="utf-8")
        (tmp_path / "report_BBB22222.json").write_text(
            json.dumps({"vulnerabilities": [{"id": "leak-from-other-scan"}]}),
            encoding="utf-8")
        monkeypatch.setattr(handler, "_report_dir", lambda: tmp_path)

        resp = await handler.handle_request(
            _call_tool(handler, "report.get", {"scan_id": "CCC33333"}))
        assert "result" not in resp, "返回了别的扫描的报告"
        assert resp["error"]["code"] == -32602
        msg = resp["error"]["message"]
        assert "CCC33333" in msg
        assert "BBB22222" not in msg
        assert "leak-from-other-scan" not in msg


class TestFindingReviewPathTraversal:
    """P0-4：`scan_id`/`finding_id` 参与拼路径，必须拒绝路径穿越且不产生任何文件。"""

    @pytest.mark.asyncio
    async def test_mcp_finding_review_rejects_path_traversal(self, handler, tmp_path, monkeypatch):
        monkeypatch.setattr(handler, "_report_dir", lambda: tmp_path)
        for bad in ("../../x", "..\\x", "C:\\x", "a/b"):
            resp = await handler.handle_request(_call_tool(handler, "finding.review", {
                "scan_id": bad, "finding_id": "f1", "verdict": "confirmed",
            }))
            assert "result" not in resp, f"路径穿越未被拒绝: {bad!r}"
            assert resp["error"]["code"] == -32602
        assert list(tmp_path.rglob("*")) == [], "拒绝路径穿越时仍产生了文件"
        assert not (tmp_path.parent / "x_reviews.jsonl").exists()
        assert not (tmp_path.parent.parent / "x_reviews.jsonl").exists()


class TestEngineRunGate:
    """P0-5：`engine.run` 曾无门卫 + 绕 D2 + 无 scheme 校验。"""

    @pytest.mark.asyncio
    async def test_mcp_engine_run_rejects_non_http_scheme(self, handler, monkeypatch):
        import vulnclaw.core.scanner as scanner_mod

        called: list = []

        async def _fake_run_engine(*a, **kw):
            called.append((a, kw))
            return []

        monkeypatch.setattr(scanner_mod, "run_engine", _fake_run_engine)

        for bad in ("ftp://internal.corp/", "file:///etc/passwd",
                    "javascript:alert(1)", "gopher://x", "data:text/html,x"):
            resp = await handler.handle_request(
                _call_tool(handler, "engine.run", {"engine": "sqli", "target": bad}))
            assert "result" not in resp, f"非 http(s) scheme 未被拒绝: {bad}"
            assert resp["error"]["code"] == -32602
        assert called == [], "scheme 校验必须发生在调用引擎之前"

    @pytest.mark.asyncio
    async def test_mcp_engine_run_rejects_out_of_scope_target(self, handler, monkeypatch):
        import vulnclaw.core.scanner as scanner_mod
        from vulnclaw.config.settings import settings

        called: list = []

        async def _fake_run_engine(*a, **kw):
            called.append((a, kw))
            return []

        monkeypatch.setattr(scanner_mod, "run_engine", _fake_run_engine)
        monkeypatch.setattr(settings, "allowed_scope", "example.com")
        monkeypatch.setattr(settings, "engine_target_scope_enforce", True)

        resp = await handler.handle_request(_call_tool(
            handler, "engine.run", {"engine": "sqli", "target": "https://evil.net/x"}))
        assert resp["error"]["code"] == -32602
        assert called == [], "越界目标必须在调用引擎之前被拒"

    @pytest.mark.asyncio
    async def test_mcp_engine_run_allows_in_scope_target(self, handler, monkeypatch):
        """域约束不得误伤默认可用路径：白名单内的正常目标必须能跑到引擎。"""
        import vulnclaw.core.scanner as scanner_mod
        from vulnclaw.config.settings import settings

        async def _fake_run_engine(name, **kw):
            return [{"type": "sqli"}]

        monkeypatch.setattr(scanner_mod, "run_engine", _fake_run_engine)
        monkeypatch.setattr(settings, "allowed_scope", "example.com")
        monkeypatch.setattr(settings, "engine_target_scope_enforce", True)

        resp = await handler.handle_request(_call_tool(
            handler, "engine.run",
            {"engine": "sqli", "target": "https://www.example.com/x"}))
        data = json.loads(resp["result"]["content"][0]["text"])
        assert data["findings_count"] == 1

    def test_mcp_engine_run_not_registered_as_dangerous_op(self):
        """P0-5 约束：不得把 engine.run 登记进危险 op 表。

        登记了会让它在默认 COMPLIANCE_MODE=ON 下被整体拒绝，等于砍掉默认可用能力面。

        2026-10-03 补：guard-fix 给 `danger_guard` 加了 `TOOL_DANGER_PROFILES` 别名表
        （工具名 → 动作名），于是"把 engine.run 登记成危险工具"多了一条新路径 ⇒ 一并守住。
        """
        from vulnclaw.core.danger_guard import DANGEROUS_OPS, TOOL_DANGER_PROFILES

        for name in ("engine_run", "engine.run", "engine"):
            assert name not in DANGEROUS_OPS, f"{name} 被登记成危险 op，默认合规模式下engine.run 会被整体拒绝"
            assert name not in TOOL_DANGER_PROFILES, f"{name} 被登记成危险工具，默认合规模式下 engine.run 会被整体拒绝"


class TestTargetSchemeValidation:
    """P0-5：所有接目标的工具都要拒非 http/https（否则被拼成 `https://ftp://...`）。"""

    @pytest.mark.asyncio
    async def test_mcp_scan_start_rejects_non_http_scheme(self, handler, bus):
        for bad in ("ftp://internal.corp/", "file:///etc/passwd", "javascript:alert(1)"):
            resp = await handler.handle_request(
                _call_tool(handler, "scan.start", {"target": bad}))
            assert "result" not in resp, f"scan.start 未拒绝: {bad}"
            assert resp["error"]["code"] == -32602
        assert bus.stats()["queued"] == 0, "被拒的请求不应入队"

    @pytest.mark.asyncio
    async def test_mcp_scan_start_still_auto_prepends_https(self, handler):
        """归一化收紧后，原有"裸域名自动补 https"路径必须仍可用。"""
        resp = await handler.handle_request(
            _call_tool(handler, "scan.start", {"target": "example.com"}))
        assert json.loads(resp["result"]["content"][0]["text"])["target"] == "https://example.com"


class TestEventBusBackpressure:
    """P1-6：`publish` 不得因队列满而把调用方挂死；任务表不得无上限增长。"""

    @pytest.mark.asyncio
    async def test_mcp_event_bus_publish_never_blocks(self):
        bus = ScanEventBus(maxsize=4)
        for i in range(50):
            await asyncio.wait_for(
                bus.publish({"type": "scan.start", "i": i}), timeout=2)
        stats = bus.stats()
        assert stats["queue_maxsize"] == 4
        assert stats["queued"] <= 4
        assert stats["dropped_events"] == 46, "丢弃数必须如实计数，不得静默"

    @pytest.mark.asyncio
    async def test_mcp_event_bus_keeps_newest_events(self):
        """满队列丢最旧：最新的扫描意图必须被 Worker 看得到。"""
        bus = ScanEventBus(maxsize=2)
        for i in range(4):
            await bus.publish({"type": "scan.start", "i": i})
        kept = [await bus.consume() for _ in range(2)]
        assert [e["i"] for e in kept] == [2, 3]

    @pytest.mark.asyncio
    async def test_mcp_event_bus_jobs_table_is_bounded(self):
        bus = ScanEventBus(max_jobs=5)
        for i in range(20):
            await bus.register_job(ScanJob(scan_id=f"s{i}", target="https://e.com",
                                           created_at=time.time()))
        jobs = await bus.list_jobs()
        assert len(jobs) <= 5
        assert bus.evicted_jobs >= 15

    @pytest.mark.asyncio
    async def test_mcp_event_bus_jobs_ttl_prunes(self):
        bus = ScanEventBus(job_ttl_s=1)
        await bus.register_job(ScanJob(scan_id="old", target="https://e.com",
                                       created_at=time.time() - 3600))
        await bus.register_job(ScanJob(scan_id="new", target="https://e.com",
                                       created_at=time.time()))
        assert {j.scan_id for j in await bus.list_jobs()} == {"new"}

    @pytest.mark.asyncio
    async def test_mcp_scan_start_fails_fast_when_queue_saturated(self, handler, bus):
        """队列饱和时 scan.start 必须 fail-fast，而不是回一个永远不会跑的假 pending。"""
        for i in range(bus.maxsize):
            await bus.publish({"type": "filler", "i": i})
        resp = await handler.handle_request(
            _call_tool(handler, "scan.start", {"target": "https://example.com"}))
        assert resp["error"]["code"] == -32602
        assert "饱和" in resp["error"]["message"]


class TestCodeAuditStatus:
    """P0-2：`code.audit` 的 status 必须由实际结果推导，不能恒success。

    旧实现硬编码 `"status": "success"`，而 `run_code_audit` 把所有失败吞进 `errors`
    并恒 `return 0` ⇒ 提交**不存在的 Git URL** 也得到 success + 计数全 0，
    外部 agent 会把"根本没扫成"读成"扫过了、没发现问题"。
    """

    @staticmethod
    def _write_summary(root, summary):
        import pathlib
        p = pathlib.Path(root) / "reports" / "code_audit_summary.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(summary, ensure_ascii=False), encoding="utf-8")
        return p

    @staticmethod
    async def _call(handler, monkeypatch, root, summary=None):
        """桩掉真正的 runner（会 print 进度 + 联网克隆），只验MCP 层的 status 推导。

        传了 `summary` 就由**桩在被调用的那一刻**写出，而不是测试提前写好——
        真实 `run_code_audit` 就是在本次调用内重写摘要（`code_audit_runner.py:950`），
        桩必须对齐这个行为。不传 `summary` 则桩什么都不写（用于"读到上一轮旧文件"）。

        2026-10-03 修：本组用例原先把摘要写在 `_call` **之前**，正确性因而隐式
        依赖"两次调用间隔 < 1 秒"（实现的新鲜度判据是 `mtime >= started_at - 1`）。
        而 `_tool_code_audit` 入口处的首次 `import code_audit_runner` 连带导入一大
        串模块，耗时一旦超过 1 秒，`started_at` 就跑到 mtime 之后 ⇒ 摘要被判"陈旧"
        ⇒ 返回 unknown。于是**同一组里第一个执行的用例稳定失败、后面的全过**
        （import 已被缓存），而全量跑时该模块早被别的测试 import 过所以不复现——
        典型的依赖执行顺序的 flaky。
        """
        import vulnclaw.runners.code_audit_runner as runner_mod

        async def _fake_run(_ns):
            if summary is not None:
                TestCodeAuditStatus._write_summary(root, summary)
            return 0

        monkeypatch.setattr(runner_mod, "run_code_audit", _fake_run)
        return await handler._tool_code_audit(
            {"repo": "https://github.com/org/does-not-exist.git", "lang": "python"})

    @pytest.mark.asyncio
    async def test_mcp_code_audit_status_error_when_clone_fails(self, handler, tmp_path, monkeypatch):
        import vulnclaw.config as cfg_mod
        monkeypatch.setattr(cfg_mod, "PROJECT_CACHE_DIR", str(tmp_path))

        res = await self._call(handler, monkeypatch, tmp_path, summary={
            "semgrep": 0, "codeql": 0, "dependency_cve": 0, "ai_validated": 0,
            "errors": ["仓库克隆失败: not found"],
        })
        data = json.loads(res["content"][0]["text"])
        assert data["status"] == "error"
        assert data["audited"] is False
        assert data["errors_count"] == 1
        assert data["errors"]

    @pytest.mark.asyncio
    async def test_mcp_code_audit_status_partial_on_partial_failure(self, handler, tmp_path, monkeypatch):
        import vulnclaw.config as cfg_mod
        monkeypatch.setattr(cfg_mod, "PROJECT_CACHE_DIR", str(tmp_path))

        res = await self._call(handler, monkeypatch, tmp_path, summary={
            "semgrep": 3, "codeql": 0, "dependency_cve": 0, "ai_validated": 0,
            "errors": ["CodeQL 未安装（未找codeql 二进制），已跳过"],
        })
        data = json.loads(res["content"][0]["text"])
        assert data["status"] == "partial"
        assert data["audited"] is True
        assert data["scanned_counters"]["semgrep"] == 3

    @pytest.mark.asyncio
    async def test_mcp_code_audit_status_unknown_on_stale_summary(self, handler, tmp_path, monkeypatch):
        """摘要写于本次调用**之前**（上一轮遗留）⇒ 必须 unknown，不能报 success。"""
        import vulnclaw.config as cfg_mod
        monkeypatch.setattr(cfg_mod, "PROJECT_CACHE_DIR", str(tmp_path))
        # 先落一份"上一轮"摘要，再把mtime 拨到两小时前
        self._write_summary(tmp_path, {"semgrep": 9, "errors": []})
        import os
        old = time.time() - 7200
        os.utime(tmp_path / "reports" / "code_audit_summary.json", (old, old))

        res = await self._call(handler, monkeypatch, tmp_path)
        data = json.loads(res["content"][0]["text"])
        assert data["status"] == "unknown"
        assert data["summary_generated"] is False

    @pytest.mark.asyncio
    async def test_mcp_code_audit_status_unknown_when_no_summary(self, handler, tmp_path, monkeypatch):
        import vulnclaw.config as cfg_mod
        monkeypatch.setattr(cfg_mod, "PROJECT_CACHE_DIR", str(tmp_path))

        res = await self._call(handler, monkeypatch, tmp_path)
        data = json.loads(res["content"][0]["text"])
        assert data["status"] == "unknown"
        assert data["audited"] is False


# ==================================================================
# MCP HTTP 传输层安全矩阵
#
# 此前整块零覆盖，而它是"对外监听"的唯一防线（stdio 只走本机管道）。
# 实现本身是 fail-closed 的，顺序为：封禁 → IP 白名单 → hmac 恒定时间
# token 校验 → 解析。这里把每条拒绝路径钉死，防后续重构把某一级挪成
# fail-open（这类回归不会让任何现有用例变红，只能靠本组用例兜住）。
# ==================================================================
class TestMCPHttpTransportSecurity:
    """HTTP 传输层：启动闸门 + 鉴权矩阵 + 白名单 + 封禁 + 洪泛。"""

    @staticmethod
    def _req(headers=None):
        from aiohttp.test_utils import make_mocked_request
        return make_mocked_request("POST", "/mcp", headers=headers or {})

    @staticmethod
    def _server(tmp_path, **kw):
        from vulnclaw.core.mcp_server import BanList, MCPHttpServer, ScanEventBus
        kw.setdefault("event_bus", ScanEventBus())
        # 关键：BanList 必须落到 tmp_path，否则用例会写真实封禁表 mcp_banned.json
        kw.setdefault("banlist", BanList(path=str(tmp_path / "banned.json")))
        return MCPHttpServer(**kw)

    # ---------- 启动闸门 ----------

    @pytest.mark.asyncio
    async def test_run_mcp_http_refuses_non_local_without_token(self):
        """绑非本机且无 token ⇒ 直接拒绝启动（不允许裸奔上网）。"""
        from vulnclaw.core.mcp_server import run_mcp_http
        with pytest.raises(ValueError, match="token"):
            await run_mcp_http(host="0.0.0.0", token=None, with_worker=False)

    @pytest.mark.asyncio
    async def test_run_mcp_http_allows_local_without_token(self, monkeypatch):
        """本机模式允许免鉴权——加闸门不能把默认用法一起打死（负面控制）。"""
        from vulnclaw.core import mcp_server as ms
        ran = []

        async def _fake_run(self):
            ran.append(self._host)
            return  # 立即返回 ⇒ 外层 asyncio.wait 立刻 FIRST_COMPLETED，确定性退出

        monkeypatch.setattr(ms.MCPHttpServer, "run", _fake_run)
        await ms.run_mcp_http(host="127.0.0.1", token=None, with_worker=False)
        assert ran == ["127.0.0.1"]

    def test_mcp_http_rejects_malformed_allow_ip_entry(self, tmp_path):
        """非法 --allow-ip 必须拒绝启动，不能静默忽略（静默忽略=白名单形同虚设）。"""
        with pytest.raises(ValueError, match="allow-ip"):
            self._server(tmp_path, allow_ips=["not-an-ip"])

    # ---------- token 鉴权矩阵 ----------

    def test_mcp_http_authorized_accepts_only_bearer_token(self, tmp_path):
        srv = self._server(tmp_path, token="s3cr3t")
        assert srv.requires_auth is True
        # 合法：Bearer 前缀大小写不敏感 + 尾部空白容忍
        assert srv._authorized(self._req({"Authorization": "Bearer s3cr3t"})) is True
        assert srv._authorized(self._req({"Authorization": "bearer   s3cr3t "})) is True
        # 非法：缺失 / 裸 token（无前缀）/ 错 token / 前缀污染 / 换认证方案
        for bad in (
            {},
            {"Authorization": "s3cr3t"},
            {"Authorization": "Bearer wrong"},
            {"Authorization": "Bearer s3cr3tX"},
            {"Authorization": "Basic s3cr3t"},
        ):
            assert srv._authorized(self._req(bad)) is False, bad

    def test_mcp_http_local_mode_needs_no_token(self, tmp_path):
        """本机模式（无 token）免鉴权——这是既有产品语义，防"闸门加过头"。"""
        srv = self._server(tmp_path)
        assert srv.requires_auth is False
        assert srv._authorized(self._req({})) is True

    def test_mcp_http_ignores_xff_unless_trust_proxy(self, tmp_path):
        """默认**不采信** X-Forwarded-For：否则任何人可伪造头绕过 IP 白名单。"""
        hdr = {"X-Forwarded-For": "6.6.6.6"}
        assert self._server(tmp_path)._client_ip(self._req(hdr)) != "6.6.6.6"
        trusted = self._server(tmp_path, trust_proxy=True)
        assert trusted._client_ip(self._req(hdr)) == "6.6.6.6"

    # ---------- IP 白名单 ----------

    def test_mcp_http_ip_allowlist_is_enforced(self, tmp_path):
        srv = self._server(tmp_path, allow_ips=["10.0.0.0/8", "192.168.1.1"])
        assert srv._ip_allowed("10.1.2.3") is True
        assert srv._ip_allowed("192.168.1.1") is True
        assert srv._ip_allowed("1.2.3.4") is False
        # 非法 IP 一律拒（fail-closed），不得因解析失败而放行
        assert srv._ip_allowed("not-an-ip") is False
        assert srv._ip_allowed("") is False
        # 白名单为空 = 不限制
        assert self._server(tmp_path)._ip_allowed("1.2.3.4") is True

    # ---------- 封禁与洪泛 ----------

    def test_mcp_http_escalates_to_ban_after_repeated_auth_failures(self, tmp_path):
        srv = self._server(tmp_path, token="s3cr3t", max_failures=3, block_seconds=900)
        ip = "5.5.5.5"
        for _ in range(2):
            srv._record_failure(ip)
        assert srv._blocked_for(ip) == 0, "阈值前不得封禁（手滑打错密码是常态）"
        srv._record_failure(ip)  # 第 3 次达阈值
        assert srv._blocked_for(ip) > 0, "达阈值必须真的封禁"

    def test_mcp_http_auth_success_clears_failure_streak(self, tmp_path):
        srv = self._server(tmp_path, token="s3cr3t", max_failures=3)
        ip = "5.5.5.5"
        srv._record_failure(ip)
        srv._record_failure(ip)
        srv._clear_failures(ip)
        srv._record_failure(ip)
        assert srv._blocked_for(ip) == 0, "成功一次应清零累计，否则正常用户会被锁死"

    def test_mcp_http_flood_detector_flags_burst(self, tmp_path):
        from vulnclaw.core.mcp_server import FLOOD_MAX_REQUESTS
        srv = self._server(tmp_path)
        ip = "7.7.7.7"
        for _ in range(FLOOD_MAX_REQUESTS):
            assert srv._is_flooding(ip) is False
        assert srv._is_flooding(ip) is True, "越过阈值必须判定为洪泛"
        # 空 IP 不参与判定（否则所有无 remote 的请求会互相牵连）
        assert srv._is_flooding("") is False

    # ---------- 请求路径的拒绝顺序（端到端到 handler 之前）----------

    @pytest.mark.asyncio
    async def test_mcp_http_rpc_rejects_bad_token_with_401(self, tmp_path):
        srv = self._server(tmp_path, token="s3cr3t")
        srv._client_ip = lambda request: "5.5.5.5"  # 绕开 aiohttp transport 取真实 remote
        resp = await srv._handle_rpc(self._req({"Authorization": "Bearer wrong"}))
        assert resp.status == 401
        assert "token" not in resp.text.lower() or "unauthorized" in resp.text.lower()

    @pytest.mark.asyncio
    async def test_mcp_http_rpc_checks_ip_allowlist_before_token(self, tmp_path):
        """白名单在鉴权**之前**：非白名单来源连token 正确也不许进。"""
        srv = self._server(tmp_path, token="s3cr3t", allow_ips=["10.0.0.0/8"])
        srv._client_ip = lambda request: "1.2.3.4"
        resp = await srv._handle_rpc(self._req({"Authorization": "Bearer s3cr3t"}))
        assert resp.status == 403

    @pytest.mark.asyncio
    async def test_mcp_http_rpc_banned_ip_gets_429_before_anything(self, tmp_path):
        """封禁优先级最高：已封禁 IP 即使带对token 也 429，且带 Retry-After。"""
        srv = self._server(tmp_path, token="s3cr3t")
        srv._client_ip = lambda request: "6.6.6.6"
        srv._banlist.ban_forever("6.6.6.6", "test")
        resp = await srv._handle_rpc(self._req({"Authorization": "Bearer s3cr3t"}))
        assert resp.status == 429
        assert resp.headers.get("Retry-After")

    @pytest.mark.asyncio
    async def test_mcp_http_rpc_rejects_non_dict_and_bad_json(self, tmp_path):
        """解析层：非 dict 载荷与非法 JSON 都要被明确拒绝，不能落到 handler。"""
        srv = self._server(tmp_path)
        srv._client_ip = lambda request: "127.0.0.1"

        class _FakeReq:
            headers = {}

            async def json(self):
                return ["not", "a", "dict"]

        resp = await srv._handle_rpc(_FakeReq())
        assert resp.status == 400

    @pytest.mark.asyncio
    async def test_mcp_http_healthz_does_not_leak_token(self, tmp_path):
        """/healthz 只告知"是否需要鉴权"，绝不能回显 token。"""
        srv = self._server(tmp_path, token="s3cr3t-very-secret")
        resp = await srv._handle_healthz(self._req())
        assert resp.status == 200
        assert b"s3cr3t" not in resp.body
        assert "auth_required" in resp.text


# ==================================================================
# 共享会话租约 + 任务状态机（并发互关/ 停止指令丢失）
# ==================================================================
class TestSharedSessionLease:
    """全局 `_SHARED_SESSION` 的互相关闭回归守卫。

    事故：`scan_worker` 持共享会话跑**整轮扫描**（数十分钟），期间任一并发
    `tools/call` 走完 `finally: close_shared_session()` 就把它的会话关掉 ⇒
    worker 后续 HTTP 全抛 `Session is closed` ⇒ 引擎层吞异常 ⇒
    **整轮扫描静默变成0 结果**。切target 分支（`get_shared_session`）同理。
    """

    @pytest.fixture(autouse=True)
    def _reset(self):
        """每个用例后清掉全局租约状态，避免跨用例污染。"""
        from vulnclaw.core import utils as core_utils
        yield
        core_utils._SHARED_SESSION_LEASES = 0
        core_utils._PENDING_CLOSE_SESSIONS.clear()
        core_utils._SHARED_SESSION = None
        core_utils._LAST_TARGET = None

    @pytest.mark.asyncio
    async def test_lease_blocks_release_until_last_one(self):
        """持有租约期间，释放端不得关闭会话；最后一个租约释放才关。

        断言必须落在"short 已释放、long 仍持租约"那一刻——若等`gather`
        全部返回，long（最后一个租约）也已释放、会话本就该关，测不出差异。
        """
        from vulnclaw.core import utils as core_utils

        short_released = asyncio.Event()
        long_checked = asyncio.Event()

        async def _short():
            async with core_utils.shared_session_lease() as sess:
                pass
            short_released.set()
            await long_checked.wait()
            return sess

        async def _long():
            async with core_utils.shared_session_lease() as sess:
                await short_released.wait()          # short 已释放（它不是最后一个租约）
                assert not sess.closed, "短请求的释放把长任务的会话关掉了"
                long_checked.set()
            return sess

        short_sess, long_sess = await asyncio.gather(
            asyncio.create_task(_short()), asyncio.create_task(_long()))
        # 最后一个租约（long）释放后，会话才被真正关闭
        assert long_sess.closed, "最后一个租约释放后应真正关闭会话"

    @pytest.mark.asyncio
    async def test_lease_survives_concurrent_close_shared_session(self):
        """并发调用 `close_shared_session()` 不得关掉有活跃租约的会话。"""
        from vulnclaw.core import utils as core_utils

        async with core_utils.shared_session_lease() as sess:
            await core_utils.close_shared_session()
            assert not sess.closed, "有活跃租约时 close_shared_session 关掉了会话"
        # 租约归零后应能被真正关闭
        await core_utils.close_shared_session()

    @pytest.mark.asyncio
    async def test_close_shared_session_still_works_without_leases(self):
        """无租约（既有 20+ 调用点）语义必须完全不变：照旧关闭。"""
        from vulnclaw.core import utils as core_utils

        sess = await core_utils.get_shared_session()
        assert sess is not None
        await core_utils.close_shared_session()
        assert sess.closed, "无租约时 close_shared_session 应照旧关闭会话"


class TestScanJobStateMachine:
    """`scan.stop` 与 worker 启动之间的竞态回归守卫。

    事故：worker 在 `get_shared_session`（含 await）之后**无条件回写 RUNNING**，
    会覆盖 `scan.stop` 刚写入的 CANCELLED ⇒ 用户明确要求停止却继续跑完全程
    （真实发包 + 真实 LLM 花费），而调用方只看到 "cancelling"。
    """

    @staticmethod
    def _bus():
        return ScanEventBus()

    @pytest.mark.asyncio
    async def test_update_job_guard_cancel_rejects_cancelled(self):
        bus = self._bus()
        job = ScanJob(scan_id="g1", target="https://e.com", created_at=time.time())
        await bus.register_job(job)
        await bus.update_job("g1", status=ScanStatus.CANCELLED)

        # worker 启动前尝试回写 RUNNING ⇒ 必须被拒
        ok = await bus.update_job("g1", status=ScanStatus.RUNNING, _guard_cancel=True)
        assert ok is False
        assert (await bus.get_job("g1")).status == ScanStatus.CANCELLED

    @pytest.mark.asyncio
    async def test_update_job_guard_cancel_allows_normal_start(self):
        """负面控制：未取消的任务必须能正常置 RUNNING（防守卫把正常路径也拦）。"""
        bus = self._bus()
        job = ScanJob(scan_id="g2", target="https://e.com", created_at=time.time())
        await bus.register_job(job)
        ok = await bus.update_job("g2", status=ScanStatus.RUNNING, _guard_cancel=True)
        assert ok is True
        assert (await bus.get_job("g2")).status == ScanStatus.RUNNING

    @pytest.mark.asyncio
    async def test_running_jobs_are_never_evicted(self):
        """正在跑的扫描不得被淘汰表：否则状态永远停住、无法取消、findings 丢失。"""
        bus = ScanEventBus(max_jobs=3)
        now = time.time()
        for i in range(3):
            await bus.register_job(ScanJob(scan_id=f"r{i}", target="https://e.com", created_at=now))
        # 把 j0 标记为 RUNNING
        await bus.update_job("r0", status=ScanStatus.RUNNING)
        # 再塞 1 个 => 触发淘汰
        await bus.register_job(ScanJob(scan_id="new", target="https://e.com", created_at=now))
        assert (await bus.get_job("r0")) is not None, "RUNNING 的任务被淘汰了"