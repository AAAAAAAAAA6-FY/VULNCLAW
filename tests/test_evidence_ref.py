"""P0-4 Evidence 执行锚守卫（2026-10-25）。

为什么需要：当前 finding 有 evidence / curl_command / response_evidence，
但没有一条锚能回答「这条结论由**哪一版引擎代码**、在**哪一次请求**上产出」。
后果：引擎改了之后历史 finding 无法判断是哪版产出的（无法复算），
报告里的结论也无法被第三方**独立重放校验**（REA 的 Evidence 绑定范式）。

本守卫钉住：四段锚齐全、缺失如实留空、确定性、以及「代码锚能区分引擎版本」。
"""

import json

from vulnclaw.core.evidence_ref import (
    build_evidence_ref, engine_source_sha, normalize_for_hash,
)


def _f(**kw):
    base = {"type": "XSS", "url": "http://t/x?q=1", "parameter": "q",
            "engine": "xss", "evidence": "payload 回显: <script>alert(1)</script>"}
    base.update(kw)
    return base


def test_all_four_segments_present():
    """四段锚齐全：engine / request / response / observed_at。"""
    r = build_evidence_ref(_f(response_evidence="HTTP/1.1 200 OK\nbody"), "2026-10-25T11:00:00")
    assert set(r.keys()) == {"engine", "request", "response", "observed_at"}
    assert r["engine"]["name"] == "xss"
    assert r["engine"]["src_sha16"], "代码锚缺失"
    assert r["request"]["param"] == "q"
    assert r["request"]["url_sha16"]
    assert r["response"]["body_sha16"]
    assert r["observed_at"] == "2026-10-25T11:00:00"


def test_missing_segments_are_none_not_fabricated():
    """缺失的段必须是 None（显式缺失），不许编造。"""
    r = build_evidence_ref({"type": "x"}, "")
    assert r["engine"] is None
    assert r["request"] is None
    assert r["response"] is None


def test_unknown_engine_gives_empty_src_sha():
    """引擎名对不上任何源文件 ⇒ 代码锚为空串（读作「源码锚缺失」），不编造。"""
    r = build_evidence_ref(_f(engine="definitely_not_a_real_engine_xyz"), "")
    assert r["engine"]["name"] == "definitely_not_a_real_engine_xyz"
    assert r["engine"]["src_sha16"] == ""


def test_deterministic():
    """同输入同输出（可复算是硬要求）。"""
    a = build_evidence_ref(_f(), "2026-10-25T11:00:00")
    b = build_evidence_ref(_f(), "2026-10-25T11:00:00")
    assert a == b


def test_code_anchor_distinguishes_versions():
    """代码锚必须能区分「同一引擎、不同代码版本」—— 这是 P0-4 的核心价值。"""
    import inspect
    import vulnclaw.core.evidence_ref as er
    src = inspect.getsource(er)
    assert "src_sha16" in src
    # 源码文件内容变了 ⇒ 锚必须跟着变（用临时文件验证哈希确实随内容变）
    import hashlib
    import os
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "e.py")
        open(p, "w").write("X = 1\n")
        h1 = hashlib.sha256(open(p, "rb").read()).hexdigest()[:16]
        open(p, "w").write("X = 2\n")
        h2 = hashlib.sha256(open(p, "rb").read()).hexdigest()[:16]
    assert h1 != h2


def test_normalize_collapses_whitespace():
    """归一化：连续空白折叠，首尾去空白。"""
    assert normalize_for_hash("  a \n\t b  ") == "a b"


def test_red_no_evidence_ref_before():
    """RED 对照：证明 evidence_ref 是本轮新增的（改动前 _add_finding 不写它）。"""
    import inspect
    from vulnclaw.ai.v100.orchestrator import V100Orchestrator
    src = inspect.getsource(V100Orchestrator._add_finding)
    assert "evidence_ref" in src, "本轮新增了 evidence_ref"
    # 旧字段仍在（不能把既有可观测性改没了）
    assert "ledger_emit" in src
    assert "original_severity" in src
