# -*- coding: utf-8 -*-
"""tests/test_differential_anchor_injection.py —— P2-7 第二杠杆：差分锚点注入回归护栏。

验收口径（对齐 _runtime_cache/holdout_eval_result.md §4 与本杠杆设计）：
  1) 锚点字段（matched_param/diff_text/role_flip）能进 finding；
  2) 评测器（scripts/eval_holdout.py）TRUTH 匹配路径**能读到**锚点
     —— 注入后的 finding.evidence 让 _truth_matches_payload 翻 True；
  3) 无差分观测时锚点字段缺省**不报错**、不写差分词汇（诚实红线）；
  4) 引擎 finding 构造点（web_injection 时间盲注 / http_engines 302 /
     auth_token JWT / auth_credential 弱凭据）确实带锚点字段。
"""
import asyncio
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from vulnclaw.core.anchor_evidence import (  # noqa: E402
    ANCHOR_KEYS,
    anchor_from_differential,
    inject_anchor_evidence,
)


def _load(mod_name: str, rel: str):
    """按文件路径导入（scripts/ 或 src/ 下不在包内初始化路径上的模块）。"""
    spec = importlib.util.spec_from_file_location(mod_name, ROOT / rel)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)  # type: ignore
    return m


def _load_eval():
    return _load("eval_holdout_guard", "scripts/eval_holdout.py")


# ---------------------------------------------------------------------------
# 1) 锚点字段进 finding
# ---------------------------------------------------------------------------

def test_anchor_keys_are_the_three_judgeable_fields():
    assert ANCHOR_KEYS == ("matched_param", "diff_text", "role_flip")


def test_inject_writes_structured_fields_into_finding():
    finding = {"url": "http://127.0.0.1:8091/time_blind", "type": "SQL注入-时间盲注",
               "evidence": "确认延迟 2.0s (对比请求正常)", "parameter": "id"}
    diff = {"confirmed": True, "method": "three_variant_length",
            "detail": "三变体差分确认：载荷响应同时偏离基线与无效变体"}
    out = inject_anchor_evidence(finding, diff, "id")
    assert out is finding  # 就地注入
    assert out["matched_param"] == "id"
    assert "差分" in out["diff_text"]
    assert "matched_param=id" in out["evidence"]


def test_anchor_from_differential_uses_baseline_comparison_status():
    diff = {"baseline_comparison": {"baseline": {"status": 200, "len": 100, "snippet": "a"},
                                    "payload": {"status": 302, "len": 10, "snippet": "b"},
                                    "note": "重定向行为差分"}}
    a = anchor_from_differential(diff, "next")
    assert a["matched_param"] == "next"
    assert "B=302" in a["diff_text"] and "A=200" in a["diff_text"]


def test_anchor_from_differential_extracts_signals_hit():
    diff = {"signals_hit": ["near syntax error", "SQL error"]}
    a = anchor_from_differential(diff, "id")
    assert "差分信号命中" in a["diff_text"]
    assert "near syntax error" in a["diff_text"]


# ---------------------------------------------------------------------------
# 2) TRUTH 匹配路径能读到（评测器真判据）
# ---------------------------------------------------------------------------

def test_eval_matcher_confirms_param_discovery_with_anchor():
    E = _load_eval()
    truth = {"family": "param_discovery", "endpoint": "/time_blind",
             "target": "http://127.0.0.1:8091", "expected_param": "id"}
    finding = {"url": "http://127.0.0.1:8091/time_blind", "type": "SQL注入-时间盲注",
               "evidence": "确认延迟 2.0s (对比请求正常)", "parameter": "id"}
    inject_anchor_evidence(finding, {"detail": "三变体差分确认"}, "id")
    payload = {"findings": [finding], "probes": [{"url": finding["url"], "method": "GET"}]}
    assert E._truth_matches_payload(truth, payload) is True


def test_eval_matcher_confirms_chain_with_302_anchor():
    E = _load_eval()
    truth = {"family": "chain_combination", "endpoint": "/open_redirect",
             "target": "http://127.0.0.1:8091", "expected_param": "next"}
    finding = {"url": "http://127.0.0.1:8091/open_redirect", "type": "开放重定向(全局-//evil.com)",
               "evidence": "302 Location 差分：载荷 next=/evil.com 时 302 Location 指向站外",
               "parameter": "next"}
    payload = {"findings": [finding], "probes": [{"url": finding["url"], "method": "GET"}]}
    assert E._truth_matches_payload(truth, payload) is True


def test_eval_matcher_confirms_cross_role_with_role_flip():
    E = _load_eval()
    truth = {"family": "cross_role_access", "endpoint": "/logic/vuln/reset",
             "target": "http://127.0.0.1:8092", "requires_identity": True}
    finding = {"url": "http://127.0.0.1:8092/logic/vuln/reset", "type": "业务逻辑不变量违反（差分证实）",
               "evidence": "同一凭据/令牌 token=T 仅替换身份参数 user=bob_x 仍返回 200，"
                           "且新身份被响应采纳，凭据未绑定属主，存在越权重置风险"
                           "[差分锚点] role_flip=身份A->200 vs 身份B->403",
               "role_flip": "身份A->200 vs 身份B->403"}
    payload = {"findings": [finding], "probes": [{"url": finding["url"], "method": "POST"}]}
    assert E._truth_matches_payload(truth, payload) is True


# ---------------------------------------------------------------------------
# 3) 无差分时字段缺省不报错、不写差分词汇
# ---------------------------------------------------------------------------

def test_inject_without_diff_does_not_invent_diff_words():
    finding = {"url": "http://t/x", "type": "SQL注入", "evidence": "命中报错特征",
               "parameter": "id"}
    out = inject_anchor_evidence(finding, None, "id")
    assert out["matched_param"] == "id"
    assert "diff_text" not in out          # 无观测不写字段
    assert "role_flip" not in out
    assert "差分" not in out["evidence"]   # 无观测不写差分词汇


def test_inject_with_empty_diff_dict_is_noop_on_evidence():
    finding = {"url": "http://t/x", "type": "XSS", "evidence": "回显特征"}
    out = inject_anchor_evidence(finding, {}, "")
    assert out["matched_param"] == ""
    assert "差分" not in out["evidence"]


def test_inject_rejects_non_dict_and_never_raises():
    assert inject_anchor_evidence(None) == {}
    assert inject_anchor_evidence("string") == {}
    assert inject_anchor_evidence(["list"]) == {}


def test_inject_is_idempotent_no_duplicate_anchor_line():
    finding = {"url": "http://t/x", "type": "SSRF", "evidence": "内网回显",
               "parameter": "url"}
    diff = {"signals_hit": ["INTERNAL_SECRET"]}
    inject_anchor_evidence(finding, diff, "url")
    first = finding["evidence"]
    inject_anchor_evidence(finding, diff, "url")
    inject_anchor_evidence(finding, diff, "url")
    assert finding["evidence"].count("差分锚点") == 1
    assert first == finding["evidence"]


# ---------------------------------------------------------------------------
# 4) 引擎 finding 构造点确实带锚点（源码级守卫，防回归退化）
# ---------------------------------------------------------------------------

def test_engine_sites_carry_anchor_fields():
    """四处引擎构造点的 evidence/字段必须含差分锚点（源码级守卫）。"""
    probes = [
        ("src/vulnclaw/engines/web_injection_engines.py",
         ["差分锚点", "matched_param"]),
        ("src/vulnclaw/engines/http_engines.py",
         ["302 Location 差分", "matched_param"]),
        ("src/vulnclaw/engines/auth_token_engines.py",
         ["matched_param=Authorization", "role_flip"]),
        ("src/vulnclaw/engines/auth_credential_engines.py",
         ["matched_param=Authorization"]),
        ("src/vulnclaw/engines/biz_oracle_engines.py",
         ["role_flip"]),
        ("src/vulnclaw/engines/auth_idor_engines.py",
         ["role_flip"]),
        ("src/vulnclaw/core/vulnspec/runner.py",
         ["matched_param=param", "差分锚点"]),
    ]
    for rel, needles in probes:
        text = (ROOT / rel).read_text(encoding="utf-8")
        for needle in needles:
            assert needle in text, f"{rel} 缺锚点标记: {needle}"


def test_attach_differential_injects_anchor_into_result():
    """_attach_differential 尾部把锚点写进 verify result（evidence 键同步）。"""
    from vulnclaw.core.exploit_verify import _attach_differential

    class _FakeResp:
        def __init__(self, status, body):
            self._s, self._b = status, body
        async def text(self):
            return self._b

    calls = {"n": 0}

    async def fake_fetch(url, param, value, session, timeout, variant, stats):
        calls["n"] += 1
        bodies = {"baseline": ("A baseline body", 200),
                  "payload": ("B payload body", 302),
                  "invalid": ("C invalid body", 200)}
        body, status = bodies[variant]
        return {"status": status, "body": body, "value": value}

    import vulnclaw.core.exploit_verify as ev_mod
    orig = ev_mod._differential_fetch
    ev_mod._differential_fetch = fake_fetch
    try:
        result = {}
        asyncio.run(_attach_differential(result, "http://t/x?a=1", "a", None, "sqli"))
    finally:
        ev_mod._differential_fetch = orig
    assert result.get("matched_param") == "a"
    assert result.get("diff_text")
    assert "matched_param=a" in result.get("evidence", "")


def test_report_retro_hook_source_present():
    """报告出口 retro 兜底钩子在源码里（防误删）。"""
    text = (ROOT / "src/vulnclaw/ai/orchestration/phases/phases_report.py").read_text(encoding="utf-8")
    assert "inject_anchor_evidence" in text
    assert "differential_confirmed" in text
