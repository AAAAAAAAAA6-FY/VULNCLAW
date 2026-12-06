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

def test_two_tiers_are_described(ledger):
    """tier1 = model (cheap screen), tier2 = coder (tool loop). Both exist again."""
    models = dd.describe_models()
    coders = dd.describe_coders()
    assert models and coders, (models, coders)
    assert all(m["kind"] == "model" and m["tier"] == 1 for m in models), models
    assert all(c["kind"] == "coder" and c["tier"] == 2 for c in coders), coders
    assert dd.available_backends() == models + coders
    assert any(c["framework"] in ("dsh", "codex", "claude-code") for c in coders)


def test_coder_accepts_any_model(ledger):
    """The whole point of the coder kind: the model is a parameter, not an identity."""
    backend = dd.CoderBackend("claude-code", model="sonnet-4.5")
    cmd = backend.command_line()
    assert cmd.startswith("claude")
    assert "--model sonnet-4.5" in cmd, cmd
    assert backend.id == "coder:claude-code:sonnet-4.5"
    bare = dd.CoderBackend("codex")
    assert "-m" not in bare.command_line(), bare.command_line()


def test_coder_presets_match_the_real_clis(ledger):
    assert "run" not in dd.CODER_PRESETS["dsh"]["args"], "dsh has no run subcommand"
    assert "--profile" in dd.CODER_PRESETS["dsh"]["args"]
    assert dd.CODER_PRESETS["claude-code"]["args"][0] == "-p"
    assert dd.CODER_PRESETS["codex"]["args"][0] == "exec"


def test_build_backend_resolves_both_kinds(ledger):
    assert isinstance(dd.build_backend("coder:claude-code"), dd.CoderBackend)
    assert isinstance(dd.build_backend("coder:local-react"), dd.LocalReActBackend)
    assert isinstance(dd.build_backend("model:glm-4-flash"), dd.ModelBackend)
    assert isinstance(dd.build_backend("model:proxy:some-proxy"), dd.RemoteProxyBackend)
    assert isinstance(dd.build_backend("local"), dd.LocalReActBackend)
    legacy = dd.build_backend("some-old-name")
    assert isinstance(legacy, dd.CoderBackend)
    ok, detail = legacy.available()
    assert ok is False and "not found" in detail


def _fake_backend(tier, kind, report, log, name):
    class _B:
        def __init__(self):
            self.tier = tier
            self.kind = kind
            self.id = name

        def available(self):
            return True, "fake"

        async def run(self, target, context, max_turns):
            log.append((name, tier))
            return report
    return _B()


def test_escalate_runs_model_first_then_coder(ledger, monkeypatch):
    """Hybrid routing: cheap screen, then a coder only when the screen asks for it."""
    log = []
    monkeypatch.setattr(settings, "deep_dive_strategy", "escalate", raising=False)
    monkeypatch.setattr(dd, "selected_backends",
                        lambda: ["model:m1", "coder:c1"])
    monkeypatch.setattr(dd, "build_backend", lambda ident: _fake_backend(
        1 if ident.startswith("model:") else 2,
        "model" if ident.startswith("model:") else "coder",
        {"verdict": "unclear", "next_steps": ["try id=3' order by 1"]},
        log, ident))

    out = asyncio.run(dd.run_task("http://t.local"))
    assert out["status"] == "ok"
    assert out["escalated"] is True, out
    assert [n for n, _ in log] == ["model:m1", "coder:c1"], log


def test_no_escalation_when_the_screen_finds_something(ledger, monkeypatch):
    log = []
    monkeypatch.setattr(dd, "selected_backends", lambda: ["model:m1", "coder:c1"])
    monkeypatch.setattr(dd, "build_backend", lambda ident: _fake_backend(
        1 if ident.startswith("model:") else 2,
        "model" if ident.startswith("model:") else "coder",
        {"verdict": "not_a_vuln"},
        log, ident))

    out = asyncio.run(dd.run_task("http://t.local"))
    assert out["escalated"] is False
    assert [n for n, _ in log] == ["model:m1"], log


def test_escalation_is_blocked_by_the_budget(ledger, monkeypatch):
    log = []
    monkeypatch.setattr(settings, "deep_dive_target_usd", 0.01, raising=False)
    dd._append("ledger.jsonl", {"event": "charge", "task_id": "pre",
                                "target": "http://t.local", "usd": 0.02, "turns": 2})
    monkeypatch.setattr(dd, "selected_backends", lambda: ["model:m1", "coder:c1"])
    monkeypatch.setattr(dd, "build_backend", lambda ident: _fake_backend(
        1 if ident.startswith("model:") else 2,
        "model" if ident.startswith("model:") else "coder",
        {"verdict": "unclear"}, log, ident))

    out = asyncio.run(dd.run_task("http://t.local"))
    # budget exhausted before any start() -> denied, and definitely no coder run
    assert out["status"] in ("denied", "failed"), out
    assert all(t != 2 for _, t in log), log


def test_run_task_fails_closed_without_backends(ledger, monkeypatch):
    monkeypatch.setattr(dd, "selected_backends", lambda: [])
    out = asyncio.run(dd.run_task("http://t.local"))
    assert out["status"] == "failed"
    assert "no backend available" in out["reason"]

def test_panel_requires_agreement_before_a_claim_counts(ledger, monkeypatch):
    """One model's claim is a lead, not a finding: only agreement passes the panel."""
    async def _fake_run(self, target, context, max_turns):
        return {
            "glm-a": {"verdict": "actionable",
                      "vulnerabilities": [{"type": "认证绕过", "url": "http://t/login",
                                           "parameter": "tbUsername"}],
                      "next_steps": ["try admin'--"]},
            "glm-b": {"verdict": "actionable",
                      "vulnerabilities": [{"type": "认证绕过", "url": "http://t/login",
                                           "parameter": "tbUsername"}],
                      "next_steps": ["try ' or 1=1--"]},
            "glm-c": {"verdict": "unclear",
                      "vulnerabilities": [{"type": "SQL注入", "url": "http://t/x",
                                           "parameter": "id"}],
                      "next_steps": ["try admin'--"]},
        }[self.model]

    monkeypatch.setattr(dd.ModelBackend, "run", _fake_run)
    panel = dd.PanelBackend(models=["glm-a", "glm-b", "glm-c"], agree=2)
    out = asyncio.run(panel.run("http://t/login", {"brief": {}}, 1))

    assert out["verdict"] == "actionable"
    assert len(out["vulnerabilities"]) == 1, out["vulnerabilities"]
    kept = out["vulnerabilities"][0]
    assert kept["claim"] is True and kept["support"] == 2
    assert out["panel"]["rejected"] == 1 and out["panel"]["disagreement"] is True
    assert out["next_steps"] == ["try admin'--", "try ' or 1=1--"], out["next_steps"]


def test_panel_needs_two_models(ledger):
    assert dd.PanelBackend(models=["only-one"]).available()[0] is False
    assert isinstance(dd.build_backend("panel:2"), dd.PanelBackend)

def test_coders_get_isolated_homes(ledger):
    """A CLI coder must not inherit the operator's home: that is where EPERM came from."""
    claude = dd.CoderBackend("claude-code", model="sonnet-4.5")
    env = claude._env()
    assert "CLAUDE_CONFIG_DIR" in env
    assert env["CLAUDE_CONFIG_DIR"].startswith(os.path.join(str(ledger), "_runtime_cache"))
    assert "TMPDIR" in env and "TEMP" in env
    assert "CODEX_HOME" in dd.CoderBackend("codex")._env()
    assert "DSH_HOME" in dd.CoderBackend("dsh")._env()

def test_one_relay_powers_every_coder(ledger, monkeypatch):
    """A cheap relay should be configurable once and reach claude/codex/dsh."""
    monkeypatch.setattr(settings, "deep_dive_relay_base", "https://relay.example/v1", raising=False)
    monkeypatch.setattr(settings, "deep_dive_relay_key", "sk-test-relay", raising=False)
    monkeypatch.setattr(settings, "deep_dive_relay_anthropic_base", "https://relay.example", raising=False)

    claude = dd.CoderBackend("claude-code")._env()
    assert claude["ANTHROPIC_BASE_URL"] == "https://relay.example"
    assert claude["ANTHROPIC_AUTH_TOKEN"] == "sk-test-relay"

    codex = dd.CoderBackend("codex")._env()
    assert codex["OPENAI_BASE_URL"].endswith("/v1")
    assert codex["OPENAI_API_KEY"] == "sk-test-relay"

    dsh = dd.CoderBackend("dsh")._env()
    assert dsh["DEEPSEEK_API_KEY"] == "sk-test-relay"


def test_explicit_env_beats_the_relay(ledger, monkeypatch):
    monkeypatch.setattr(settings, "deep_dive_relay_base", "https://relay.example/v1", raising=False)
    monkeypatch.setattr(settings, "deep_dive_relay_key", "relay-key", raising=False)
    backend = dd.CoderBackend("claude-code", env={"ANTHROPIC_AUTH_TOKEN": "explicit-key"})
    assert backend._env()["ANTHROPIC_AUTH_TOKEN"] == "explicit-key"


def test_descriptors_never_leak_the_secret(ledger, monkeypatch):
    monkeypatch.setattr(settings, "deep_dive_relay_base", "https://relay.example/v1", raising=False)
    monkeypatch.setattr(settings, "deep_dive_relay_key", "sk-super-secret", raising=False)
    blob = json.dumps(dd.describe_coders(), ensure_ascii=False)
    assert "sk-super-secret" not in blob

def test_dsh_prefers_the_node_entry(ledger, monkeypatch):
    """npm shim needs a symlink the sandbox forbids; the package entry does not."""
    monkeypatch.setattr(dd, "_dsh_entry", lambda: "C:/pkg/@deepseek-ai/dsh/lib/bin.js")
    cmd = dd.CoderBackend("dsh").command_line()
    assert "lib/bin.js" in cmd or "lib\\bin.js" in cmd, cmd
    assert "--profile headless" in cmd or "--profile" in cmd, cmd

    monkeypatch.setattr(dd, "_dsh_entry", lambda: "")
    fallback = dd.CoderBackend("dsh").command_line()
    assert fallback.split()[0].lower().endswith("dsh") or "dsh" in fallback

def test_session_backend_hands_the_brief_to_an_inbox(ledger):
    """The operator session is a real coder: the hand-off must be durable on disk."""
    backend = dd.build_backend("coder:session")
    assert isinstance(backend, dd.SessionInboxBackend)
    assert backend.available()[0] is True

    out = asyncio.run(backend.run("http://t/login", {"task_id": "ddTEST",
                                                     "brief": {"target": "http://t/login"}}, 5))
    assert out["status"] == "queued"
    path = out["inbox"]
    assert os.path.exists(path), path
    with open(path, encoding="utf-8") as fh:
        record = json.loads(fh.read())
    assert record["task_id"] == "ddTEST" and record["target"] == "http://t/login"


# ---------------------------------------------------------------- G6b logic mode

def test_brief_idor_seed_injects_logic_mode(ledger):
    """G6b: an IDOR-confirmed seed finding must switch the brief into logic mode."""
    seeds = [{"type": "idor", "url": "http://t/api/threads", "method": "idor_matrix",
              "parameter": "appId", "evidence": "200 owner data as foreign identity"}]
    brief = dd.build_brief("http://t", seed_findings=seeds)
    assert brief["seed_findings"][0]["method"] == "idor_matrix"
    lm = brief.get("logic_mode")
    assert lm and lm["mode"] == "idor_logic"
    assert "idor_matrix" in lm["trigger_methods"]
    assert len(lm["instructions"]) == 4
    assert "5 probes" in lm["budget_note"]


def test_brief_plain_seed_has_no_logic_mode(ledger):
    """G6b: non-IDOR findings must not carry the logic-mode block (generic template)."""
    seeds = [{"type": "sqli", "url": "http://t/search", "method": "sqli_error",
              "parameter": "q", "evidence": "unterminated string"}]
    brief = dd.build_brief("http://t", seed_findings=seeds)
    # conditional spread: no idor seed -> the block is spread away entirely
    assert "logic_mode" not in brief


def test_brief_no_seeds_no_logic_mode(ledger):
    """G6b: no seed findings -> brief must not carry logic_mode key at all."""
    brief = dd.build_brief("http://t")
    assert "logic_mode" not in brief
