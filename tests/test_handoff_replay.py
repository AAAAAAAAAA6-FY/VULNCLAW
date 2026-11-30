# -*- coding: utf-8 -*-
"""移交包（handoff）与外部指令重放（replay）测试（2026-09-17）。

背景
----
查证结论：verdict 三档分级、待人工复核桶、线索桶（含 WAF 线索）**都早已存在**，
但**从来没有把它们打包成自解释文档的组件**；`core/review_exporter.export_review_manifest`
写好了却零调用，且**本身有 async/await bug**（本轮已修）。本轮补 `ai/orchestration/handoff.py`
（打包出口）与 `ai/orchestration/replay.py`（回传执行），接成"打包 → 交外部 AI → 回传 → 重放"闭环。

本测试钉死的不变量
------------------
handoff：
1. **已确认（confirm）的发现不进包** —— 它们不需要外部判断，混进来会稀释信号；
2. 线索桶要收（WAF 拦截等就在里面）；
3. 高优先级在前；
4. `item_id` 唯一且可回指；
5. 文档必须自解释（说明 + 回传格式 + 允许步骤类型 + 怎么执行）；
6. **超限截断必须如实标注 `truncated`**（静默丢弃会让外部 AI 误以为"就这些"）；
7. fail-open。

replay（安全最关键）：
- **铁律 1**：含 shell 元字符的 curl 一律拒绝（只解析、不执行）；
- **铁律 2**：请求目标必须在扫描目标域内（同域/子域），防被诱导打第三方；
  且 `nott.local` 不得被当成 `t.local` 的子域；
- **闸门**：步骤类型白名单、wait 上限、危险特征拦截。
"""
import json


from vulnclaw.ai.orchestration.handoff import (
    build_handoff_document,
    collect_handoff_items,
    write_handoff,
)
from vulnclaw.ai.orchestration.replay import load_steps, parse_curl, validate_step


class _Ctx:
    def __init__(self, clues=None):
        self.review_clues = list(clues or [])


class _Orch:
    def __init__(self, findings=None, clues=None, target="http://t.local/"):
        self.findings = list(findings or [])
        self.context = _Ctx(clues)
        self.target = target
        self.scan_profile_name = "fast"


def _f(verdict="likely", sev="High", type_="XSS-反射型"):
    return {
        "type": type_, "severity": sev, "verdict": verdict, "url": "http://t.local/a",
        "parameter": "q", "evidence": "e", "confidence": "low",
    }


class TestHandoffCollection:
    def test_only_unconfirmed_goes_into_handoff(self):
        """核心语义：已确认的发现**不进**移交包。"""
        o = _Orch([_f("confirm"), _f("likely"), _f("suspicious")])
        assert len(collect_handoff_items(o)) == 2

    def test_confirm_only_yields_empty(self):
        assert collect_handoff_items(_Orch([_f("confirm")])) == []

    def test_clues_are_collected(self):
        o = _Orch([], [{"type": "waf_block", "url": "http://t.local/x", "priority": "high",
                        "evidence": "被 WAF 拦截", "suggestion": "手工确认"}])
        items = collect_handoff_items(o)
        assert len(items) == 1 and items[0]["kind"] == "clue"

    def test_high_priority_first(self):
        o = _Orch([_f("suspicious", "Medium")],
                  [{"type": "high_thing", "url": "u", "priority": "high"}])
        assert collect_handoff_items(o)[0]["priority"] == "high"

    def test_item_ids_unique(self):
        ids = [i["item_id"] for i in collect_handoff_items(_Orch([_f(), _f(), _f()]))]
        assert len(set(ids)) == 3 and all(i.startswith("ho-item-") for i in ids)

    def test_malformed_orch_is_fail_open(self):
        class _Boom:
            @property
            def findings(self):
                raise RuntimeError("boom")

        assert collect_handoff_items(_Boom()) == []


class TestHandoffDocument:
    def test_contains_self_explanatory_section(self):
        """外部 AI 只看文档就该懂：说明 + 回传格式 + 允许步骤类型 + 怎么执行。"""
        ext = build_handoff_document(_Orch([_f()]))["for_external_ai"]
        assert ext["instruction"]
        assert "items" in ext["reply_format"]
        assert ext["allowed_step_types"] == ["login", "http_request", "wait", "expect"]
        assert "--replay" in ext["how_to_run_steps"]

    def test_truncation_is_reported_not_silent(self, monkeypatch):
        """超限必须如实标注 —— 静默丢弃会让外部 AI 误以为"就这些"。"""
        monkeypatch.setattr(
            "vulnclaw.ai.orchestration.handoff.settings.handoff_max_clues", 2, raising=False)
        doc = build_handoff_document(_Orch([_f() for _ in range(5)]))
        assert doc["summary"]["total"] == 2
        assert doc["summary"]["truncated"] == 3

    def test_empty_yields_zero_items(self):
        doc = build_handoff_document(_Orch([]))
        assert doc["items"] == [] and doc["summary"]["total"] == 0

    def test_write_creates_file(self, tmp_path):
        p = write_handoff(_Orch([_f()]), out_dir=str(tmp_path))
        assert p and p.endswith(".json")
        assert json.loads(open(p, encoding="utf-8").read())["items"]

    def test_write_skips_when_nothing_to_hand_off(self, tmp_path):
        assert write_handoff(_Orch([_f("confirm")]), out_dir=str(tmp_path)) == ""


class TestReplaySafety:
    """replay 的安全闸门 —— 本模块最重要的部分，逐条钉死。"""

    def test_curl_with_shell_meta_is_rejected(self):
        """**铁律 1**：含 shell 元字符的 curl 一律拒绝（只解析、不执行）。"""
        for bad in [
            "curl 'http://t.local/a' ; rm -rf /",
            "curl 'http://t.local/a' | sh",
            "curl 'http://t.local/a' && whoami",
            "curl $(whoami)",
            "curl 'http://t.local/a' > /tmp/x",
            "curl 'http://t.local/a' `id`",
        ]:
            assert parse_curl(bad) is None, f"未拒绝危险 curl: {bad}"

    def test_curl_parses_common_forms(self):
        r = parse_curl(
            "curl -s -X POST 'http://t.local/api' -H 'Content-Type: application/json' -d '{\"a\":1}'"
        )
        assert r and r["method"] == "POST" and r["url"] == "http://t.local/api"
        assert r["headers"]["Content-Type"] == "application/json"
        assert r["body"] == '{"a":1}'

    def test_curl_defaults_to_get(self):
        r = parse_curl("curl http://t.local/a")
        assert r and r["method"] == "GET"

    def test_non_curl_rejected(self):
        assert parse_curl("wget http://t.local/a") is None
        assert parse_curl("") is None

    def test_third_party_host_blocked(self):
        """**铁律 2**：不得被诱导去打第三方。"""
        ok, why = validate_step({"type": "http_request", "url": "http://evil.com/x"}, "t.local")
        assert ok is False and "不在扫描目标域" in why

    def test_same_host_and_subdomain_allowed(self):
        assert validate_step({"type": "http_request", "url": "http://t.local/x"}, "t.local")[0]
        assert validate_step({"type": "http_request", "url": "http://api.t.local/x"}, "t.local")[0]

    def test_suffix_lookalike_blocked(self):
        """`nott.local` 不得被当成 `t.local` 的子域（后缀匹配必须按点分段）。"""
        assert validate_step(
            {"type": "http_request", "url": "http://nott.local/x"}, "t.local")[0] is False

    def test_dangerous_payload_blocked(self):
        """闸门③：重放是"验证"用途，不是"利用"用途。"""
        ok, why = validate_step(
            {"type": "http_request", "url": "http://t.local/a", "body": "x; rm -rf /"}, "t.local")
        assert ok is False and "危险特征" in why

    def test_step_type_whitelist(self):
        assert validate_step({"type": "shell", "cmd": "id"}, "t.local")[0] is False
        assert validate_step({"type": "exec", "cmd": "id"}, "t.local")[0] is False
        assert validate_step({"type": "expect", "contains": "x"}, "t.local")[0] is True

    def test_wait_upper_bound(self):
        assert validate_step({"type": "wait", "seconds": 5}, "t.local")[0] is True
        assert validate_step({"type": "wait", "seconds": 99999}, "t.local")[0] is False

    def test_missing_url_rejected(self):
        assert validate_step({"type": "http_request"}, "t.local")[0] is False

    def test_load_steps_supports_both_shapes(self, tmp_path):
        flat = tmp_path / "flat.json"
        flat.write_text(json.dumps({"steps": [{"type": "wait", "seconds": 1}]}), encoding="utf-8")
        assert len(load_steps(str(flat))) == 1
        nested = {"items": [{"item_id": "x", "steps": [{"type": "wait"}, {"type": "wait"}]}]}
        assert len(load_steps(nested)) == 2
        assert load_steps(tmp_path / "missing.json") == []
