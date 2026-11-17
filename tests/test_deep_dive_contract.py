# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
"""Contract tests for the deep-dive layer (ai/deep_dive.py + its MCP tools).

Why these exist: the layer spends real money and lets an external agent write
into the report. Four properties must hold or the feature is not safe to ship:

1. a brief always carries scope / budget / tool allowlist / output contract;
2. the budget gate is enforced in code (per call AND per target), not by the
   operator remembering a limit;
3. nothing an agent submits reaches a report without passing the emitter, and a
   rejected claim is parked in the review ledger instead of vanishing;
4. an agent can report SCANNER defects (missed engine, over-wide predicate,
   timeout) and those land where a human reviewer will see them.

All tests run offline: the ledger root is redirected to tmp_path.
"""
import asyncio
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from vulnclaw.ai import deep_dive as dd  # noqa: E402
from vulnclaw.config import settings  # noqa: E402


@pytest.fixture()
def ledger(tmp_path, monkeypatch):
    monkeypatch.setattr(dd, "_root", lambda: str(tmp_path))
    monkeypatch.setattr("vulnclaw.core.pending_review.ledger_path",
                        lambda target="": str(tmp_path / "pending_review.jsonl"))
    monkeypatch.setattr(settings, "deep_dive_enabled", True, raising=False)
    monkeypatch.setattr(settings, "deep_dive_max_calls", 2, raising=False)
    monkeypatch.setattr(settings, "deep_dive_target_usd", 3.0, raising=False)
    monkeypatch.setattr(settings, "deep_dive_max_usd", 1.5, raising=False)
    monkeypatch.setattr(settings, "deep_dive_max_turns", 20, raising=False)
    return tmp_path


def _read(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as fh:
        return [json.loads(x) for x in fh if x.strip()]


def _dd_file(root, name):
    """The layer writes under <project>/_runtime_cache/deep_dive/, not project root."""
    return os.path.join(str(root), "_runtime_cache", "deep_dive", name)


def test_brief_carries_scope_budget_tools_and_contract(ledger):
    brief = dd.build_brief("http://t.local/login.aspx",
                           focus={"type": "认证绕过", "parameter": "u"},
                           seed_findings=[{"type": "认证绕过", "url": "http://t.local/login.aspx"}],
                           endpoints=["http://t.local/a.aspx"])
    assert brief["target"] == "http://t.local/login.aspx"
    assert brief["scope"] == ["http://t.local/login.aspx"]
    assert brief["budget"]["per_call_usd"] == pytest.approx(1.5)
    assert brief["budget"]["max_turns"] == 20
    assert brief["budget"]["can_start"] is True
    assert "http.probe" in brief["tools"]["allow"]
    assert "scan.start" in brief["tools"]["deny"]
    assert brief["output_contract"]["submit_tool"] == "deep_dive.submit"
    assert set(brief["output_contract"]["required"]) == {"type", "url", "severity"}
    assert "engine_miss" in brief["feedback"]["kinds"]


def test_budget_gate_blocks_after_max_calls(ledger):
    target = "http://t.local"
    first = dd.start_task(target)
    assert first["status"] == "ok"
    dd._append("ledger.jsonl", {"event": "charge", "task_id": "x", "target": target,
                                "turns": 10, "usd": 1.0})
    second = dd.start_task(target)
    assert second["status"] == "ok"
    dd._append("ledger.jsonl", {"event": "charge", "task_id": "y", "target": target,
                                "turns": 10, "usd": 1.0})
    third = dd.start_task(target)
    assert third["status"] == "denied"
    assert "calls 2/2" in third["reason"]


def test_budget_gate_blocks_over_target_usd(ledger, monkeypatch):
    target = "http://t.local"
    dd._append("ledger.jsonl", {"event": "charge", "task_id": "z", "target": target,
                                "turns": 10, "usd": 3.5})
    denied = dd.start_task(target)
    assert denied["status"] == "denied"
    assert "usd" in denied["reason"]


def test_submit_rejects_missing_fields(ledger):
    out = dd.submit_finding("dd1", {"type": "XSS"})
    assert out["status"] == "rejected"
    assert "url" in out["reason"] or "severity" in out["reason"]


def test_submit_rejects_uncontracted_type_and_parks_it(ledger):
    out = dd.submit_finding("dd1", {"type": "Agent自造类型", "url": "http://t.local/x",
                                    "severity": "High", "evidence": "ok"})
    assert out["status"] == "rejected"
    assert out.get("parked_in_review") is True
    rejected = _read(_dd_file(ledger, "rejected.jsonl"))
    assert rejected and rejected[0]["draft"]["type"] == "Agent自造类型"
    pending = _read(ledger / "pending_review.jsonl")
    assert pending, "rejected agent claim must reach the human review ledger"


def test_submit_accepts_a_contracted_type(ledger):
    out = dd.submit_finding("dd1", {
        "type": "存储型XSS(表单POST回写)",
        "url": "http://t.local/Comments.aspx?id=0",
        "severity": "High",
        "parameter": "tbComment",
        "evidence": "payload re-read raw",
    })
    assert out["status"] == "accepted", out
    rows = _read(_dd_file(ledger, "findings.jsonl"))
    assert rows and rows[0]["type"].startswith("存储型XSS")


def test_feedback_rejects_unknown_kind(ledger):
    out = dd.record_feedback("made_up_kind", "detail")
    assert out["status"] == "rejected"


def test_feedback_engine_miss_reaches_both_ledgers(ledger):
    out = dd.record_feedback("engine_miss", "sqli engine never tested ?id=3",
                             target="http://t.local", task_id="dd1", backend="dsh",
                             evidence={"engine": "sqli"})
    assert out["status"] == "accepted"
    rows = _read(_dd_file(ledger, "feedback.jsonl"))
    assert rows and rows[0]["kind"] == "engine_miss"
    pending = _read(ledger / "pending_review.jsonl")
    assert any("agent_feedback:engine_miss" in json.dumps(x, ensure_ascii=False)
               for x in pending)


def test_should_trigger_only_for_hard_proof():
    ok, _ = dd.should_trigger({"type": "认证绕过(表单SQL注入)", "auth_bypass": True})
    assert ok is True
    no, why = dd.should_trigger({"type": "XSS-疑似(基础script标签)"})
    assert no is False and "suspected" in why
    no2, why2 = dd.should_trigger({"type": "内部信息泄露"})
    assert no2 is False and "hard-proof" in why2


def test_selected_backends_honours_explicit_setting(ledger, monkeypatch):
    monkeypatch.setattr(settings, "deep_dive_backends", ["dsh", "claude-code"], raising=False)
    assert dd.selected_backends() == ["dsh", "claude-code"]


def test_status_reports_limits_and_spend(ledger):
    dd._append("ledger.jsonl", {"event": "charge", "task_id": "a",
                                "target": "http://t.local", "usd": 0.5, "turns": 9})
    st = dd.status()
    assert st["limits"]["per_call_usd"] == pytest.approx(1.5)
    assert st["spend"]["calls"] == 1
    assert st["spend"]["usd"] == pytest.approx(0.5)


def test_mcp_tools_are_registered_and_dispatch(ledger):
    from vulnclaw.core.mcp_server import MCPJsonRpcHandler, ScanEventBus

    handler = MCPJsonRpcHandler(ScanEventBus())
    for name in ("agent.list", "agent.status", "deep_dive.brief", "deep_dive.start",
                 "deep_dive.submit", "deep_dive.feedback", "deep_dive.progress",
                 "deep_dive.finish"):
        assert name in handler._tools, name
        assert handler._tools[name]["inputSchema"]["type"] == "object"

    res = asyncio.run(handler._tool_agent_list({}))
    payload = json.loads(res["content"][0]["text"])
    assert "selected" in payload and "backends" in payload

    started = asyncio.run(handler._tool_deep_dive_start({"target": "http://t.local"}))
    body = json.loads(started["content"][0]["text"])
    assert body["status"] == "ok" and body["task_id"].startswith("dd")

def test_maybe_trigger_is_off_by_default(ledger, monkeypatch):
    monkeypatch.setattr(settings, "deep_dive_trigger_enabled", False, raising=False)
    out = asyncio.run(dd.maybe_trigger("http://t.local",
                                       {"type": "认证绕过", "auth_bypass": True}))
    assert out["status"] == "skipped" and "disabled" in out["reason"]


def test_maybe_trigger_skips_suspected_rows(ledger, monkeypatch):
    monkeypatch.setattr(settings, "deep_dive_trigger_enabled", True, raising=False)
    out = asyncio.run(dd.maybe_trigger("http://t.local",
                                       {"type": "XSS-疑似(基础script标签)"}))
    assert out["status"] == "skipped" and "suspected" in out["reason"]

def test_coder_and_model_kinds_are_kept_apart(ledger):
    coders = dd.describe_coders()
    models = dd.describe_models()
    assert coders and models
    assert all(c["kind"] == "coder" for c in coders), coders
    assert all(m["kind"] == "model" for m in models), models
    frameworks = {c["framework"] for c in coders}
    assert "local-react" in frameworks
    # an installed CLI must show up as an available coder window
    assert any(c["framework"] in ("dsh", "codex", "claude-code") for c in coders)
    assert all(not m["id"].startswith("coder:") for m in models)


def test_coder_accepts_any_model(ledger):
    """The whole point of the coder kind: the model is a parameter."""
    backend = dd.CoderBackend("claude-code", model="sonnet-4.5")
    cmd = backend.command_line()
    assert cmd.startswith("claude")
    assert "--model sonnet-4.5" in cmd, cmd
    assert backend.id == "coder:claude-code:sonnet-4.5"

    bare = dd.CoderBackend("codex")
    assert "--model" not in bare.command_line(), bare.command_line()


def test_build_backend_resolves_every_id_shape(ledger):
    assert isinstance(dd.build_backend("coder:claude-code"), dd.CoderBackend)
    assert isinstance(dd.build_backend("coder:dsh:gpt-5"), dd.CoderBackend)
    assert isinstance(dd.build_backend("coder:local-react"), dd.LocalReActBackend)
    assert isinstance(dd.build_backend("model:glm-4-flash"), dd.ModelBackend)
    assert isinstance(dd.build_backend("model:proxy:some-proxy"), dd.RemoteProxyBackend)
    assert isinstance(dd.build_backend("local"), dd.LocalReActBackend)

def test_proxy_backends_are_single_shot_models(ledger, monkeypatch):
    """A proxy entry is an OpenAI-compatible chat endpoint: it has no /deep route."""
    import types

    calls = {}

    class _FakeBackend:
        async def analyze(self, prompt, system, temperature, max_tokens):
            calls["analyze"] = True
            return '{"vulnerabilities": []}'

        async def deep(self, *a, **k):
            raise AssertionError("a proxy model must never be called as a coder (/deep)")

    monkeypatch.setattr(
        "vulnclaw.ai.remote_agents.get_remote_agents",
        lambda: [types.SimpleNamespace(name="proxy-x", type="http", transport="http")])
    monkeypatch.setattr(
        "vulnclaw.ai.remote_agents._create_backend", lambda agent: _FakeBackend())

    backend = dd.build_backend("model:proxy:proxy-x")
    out = asyncio.run(backend.run("http://t.local", {"brief": {}}, 5))
    assert calls.get("analyze") is True
    assert out == {"vulnerabilities": []}
