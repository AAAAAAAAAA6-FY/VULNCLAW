"""证据规则沉淀层的守卫（2026-10-24）。

核心断言不是"代码能跑"，而是**可复算性**：
同样的输入两次调用必须给出同样结果；AI 提议的规则必须自证才能进生产。

病灶背景：`phases_verify._technical_signal_present()` 原为 if/elif + 关键词匹配，
判据写死在代码里 ⇒ AI 的洞察用完即蒸发、判据不可审计、无法积累。
本模块把判据变成数据，但也因此引入新风险：**规则库可能被塞进一条错规则**。
下面每一条都在赌"如果这件事错了，测试会不会红"。
"""
from tests.lab import LAB_BASE  # noqa: E402  靶场基址单一事实源（P2-1）
import json

import pytest

from vulnclaw.core import evidence_rules as ER


# ---------- 样本 ----------
DOM_FINDING = {
    "type": "XSS-DOM型(dom_xss)",
    "url": LAB_BASE + "/dom-xss",
    "evidence": "检测到 DOM XSS 特征: innerHTML\\s*=（静态特征）",
    "severity": "Medium",
}
REFLECT_FINDING = {
    "type": "XSS-反射型",
    "evidence": "payload 回显: <script>alert(1)</script>",
}
SQLI_ERR_FINDING = {
    "type": "SQL注入-报错注入",
    "evidence": "You have an error in your SQL syntax near '1''",
}
SSRF_OOB_FINDING = {
    "type": "SSRF-OOB本地回环确认",
    "evidence": "OOB 回环收到回调，来自 127.0.0.1:21362",
}
# 负样本：没有硬证据的"疑似"
WEAK_FINDING = {
    "type": "XSS-反射型",
    "evidence": "疑似存在 XSS，但未取得回显",
}


# ---------- 1. 纯函数性：可复算的第一要件 ----------
def test_rule_match_is_deterministic():
    """同一条规则对同一个 finding，连续两次必须给同样结果。"""
    r = next(x for x in ER.SEED_RULES if x.rule_id == "xss.dom_sink_static.v1")
    a = r.matches(DOM_FINDING)
    b = r.matches(DOM_FINDING)
    assert a is b is True


def test_match_rules_is_deterministic():
    """整个匹配流程也必须确定（不能被 dict 顺序等隐式因素带跑）。"""
    h1 = [x.rule_id for x in ER.match_rules(DOM_FINDING)]
    h2 = [x.rule_id for x in ER.match_rules(DOM_FINDING)]
    assert h1 == h2
    assert "xss.dom_sink_static.v1" in h1


# ---------- 2. 种子规则必须真的命中真实证据 ----------
@pytest.mark.parametrize(
    "finding,expect_rule",
    [
        (DOM_FINDING, "xss.dom_sink_static.v1"),
        (REFLECT_FINDING, "xss.echo_payload.v1"),
        (SQLI_ERR_FINDING, "sqli.db_error_leak.v1"),
        (SSRF_OOB_FINDING, "ssrf.oob_callback.v1"),
    ],
)
def test_seed_rules_hit_real_evidence(finding, expect_rule):
    hits = [x.rule_id for x in ER.match_rules(finding)]
    assert expect_rule in hits, f"{expect_rule} 未命中，实际命中={hits}"


def test_weak_evidence_matches_nothing():
    """没有硬证据的疑似 finding 不应命中任何种子规则（防假灯）。"""
    hits = ER.match_rules(WEAK_FINDING)
    assert hits == [], f"弱证据不应命中，实际={[h.rule_id for h in hits]}"


# ---------- 3. 类型隔离：xss 规则不能命中 sqli ----------
def test_rules_are_type_scoped():
    """SQLi finding 不应被任何 xss 规则命中。"""
    hits = ER.match_rules(SQLI_ERR_FINDING)
    assert all(not h.rule_id.startswith("xss.") for h in hits), [h.rule_id for h in hits]


# ---------- 4. negate 规则：命中即否定 ----------
def test_negate_rule_reports_not_matched():
    r = ER.EvidenceRule(
        rule_id="xss.negate_static_note.v1",
        vuln_type_key="xss",
        name="排除纯静态说明",
        pattern=r"未经浏览器验证",
        negate=True,
        status=ER.STATUS_VERIFIED,
    )
    hit = r.matches({"type": "XSS-DOM型", "evidence": "静态特征，未经浏览器验证"})
    # negate=True 时命中应返回 False（表示"否定这条信号"）
    assert hit is False


# ---------- 5. 只有 verified 参与生产判定 ----------
def test_proposed_rule_not_used_in_matching():
    proposed = ER.EvidenceRule(
        rule_id="xss.proposed_only.v1",
        vuln_type_key="xss",
        name="未验证规则",
        pattern=r"innerHTML",
        status=ER.STATUS_PROPOSED,
    )
    hits = ER.match_rules(DOM_FINDING, rules=[proposed])
    assert hits == [], "proposed 规则不得参与生产判定"


def test_retired_rule_not_used():
    retired = ER.EvidenceRule(
        rule_id="xss.retired.v1",
        vuln_type_key="xss",
        name="已退役",
        pattern=r"innerHTML",
        status=ER.STATUS_RETIRED,
    )
    assert retired.matches(DOM_FINDING) is False


# ---------- 6. AI 提议必须自证（这是本模块的核心闸门） ----------
def test_ai_rule_cannot_self_certify_without_samples(tmp_path):
    """AI 提议的规则没带样本就想标 verified ⇒ 必须被降级为 proposed。"""
    r = ER.EvidenceRule(
        rule_id="xss.ai_no_sample.v1",
        vuln_type_key="xss",
        name="AI 提议但无样本",
        pattern=r"innerHTML",
        status=ER.STATUS_VERIFIED,
        origin="ai_proposed",
    )
    out = ER.add_rule(r, rule_dir=str(tmp_path))
    assert out["rule"]["status"] == ER.STATUS_PROPOSED
    assert out["verdict"]["ok"] is False
    assert out["verdict"]["reason"] == "no_samples"


def test_ai_rule_promoted_when_verification_passes(tmp_path):
    """AI 提议带了齐备样本且 100% 召回 + 0 误报 ⇒ 才能升 verified。"""
    r = ER.EvidenceRule(
        rule_id="xss.ai_good.v1",
        vuln_type_key="xss",
        name="AI 提议且有样本",
        pattern=r"检测到\s*DOM\s*XSS",
        status=ER.STATUS_PROPOSED,
        origin="ai_proposed",
    )
    out = ER.add_rule(
        r,
        positives=[DOM_FINDING],
        negatives=[WEAK_FINDING],
        rule_dir=str(tmp_path),
    )
    assert out["verdict"]["ok"] is True
    assert out["rule"]["status"] == ER.STATUS_VERIFIED


def test_rule_with_false_positive_cannot_verify(tmp_path):
    """召回 100% 但有误报 ⇒ 仍然不许升 verified。"""
    r = ER.EvidenceRule(
        rule_id="xss.ai_fp.v1",
        vuln_type_key="xss",
        name="有误报",
        pattern=r"XSS",  # 太宽，会命中所有 XSS 类
        origin="ai_proposed",
    )
    out = ER.add_rule(
        r,
        positives=[DOM_FINDING],
        negatives=[WEAK_FINDING],
        rule_dir=str(tmp_path),
    )
    assert out["verdict"]["ok"] is False
    assert out["verdict"]["reason"] == "false_positive"
    assert out["rule"]["status"] == ER.STATUS_PROPOSED


def test_rule_with_partial_recall_cannot_verify(tmp_path):
    """召回不满 100% ⇒ 不许升 verified（漏一条也算失败）。"""
    r = ER.EvidenceRule(
        rule_id="xss.ai_partial.v1",
        vuln_type_key="xss",
        name="召回不全",
        pattern=r"innerHTML",
        origin="ai_proposed",
    )
    out = ER.add_rule(
        r,
        positives=[DOM_FINDING, REFLECT_FINDING],  # 第二条不含 innerHTML
        negatives=[],
        rule_dir=str(tmp_path),
    )
    assert out["verdict"]["ok"] is False
    assert out["verdict"]["reason"] == "recall_incomplete"


# ---------- 7. 落盘与读取：不得丢规则、不得半份快照 ----------
def test_save_and_load_roundtrip(tmp_path):
    r = ER.EvidenceRule(
        rule_id="xss.roundtrip.v1",
        vuln_type_key="xss",
        name="往返",
        pattern=r"roundtrip",
        status=ER.STATUS_VERIFIED,
    )
    p = ER.save_rules([r], str(tmp_path))
    assert p.endswith("evidence_rules.json")
    got = ER.load_rules(str(tmp_path))
    ids = [x.rule_id for x in got]
    assert "xss.roundtrip.v1" in ids


def test_atomic_write_leaves_no_tmp(tmp_path):
    """原子写：不得残留 .tmp 半成品。"""
    ER.save_rules([ER.SEED_RULES[0]], str(tmp_path))
    import os
    leftovers = [f for f in os.listdir(str(tmp_path)) if f.endswith(".tmp")]
    assert leftovers == [], leftovers


def test_corrupt_rule_file_does_not_crash(tmp_path):
    """规则库损坏时退回种子规则，不得让扫描崩掉。"""
    p = tmp_path / "evidence_rules.json"
    p.write_text("{ this is not json", encoding="utf-8")
    rules = ER.load_rules(str(tmp_path))
    assert len(rules) >= len(ER.SEED_RULES)


# ---------- 8. 防过拟合：local_lab 来源必须可识别 ----------
def test_local_lab_scope_is_tracked():
    """来自本靶场的规则必须带 local_lab 标记，泛化验收前不得计入收益。"""
    stats = ER.rule_stats()
    assert stats["local_lab_only"] >= 1, "至少应有 dom_xss / ssrf_oob 两条本地来源规则"
    for r in ER.SEED_RULES:
        assert r.source_scope in (ER.SCOPE_LOCAL_LAB, ER.SCOPE_EXTERNAL)
        assert r.source, f"{r.rule_id} 缺来源说明，无法审计"


# ---------- 9. 冲突显式化：不静默择一 ----------
def test_conflicting_rules_both_reported():
    """正向规则与 negate 规则同时命中时，两条都要返回，交给调用方裁决。"""
    pos = ER.EvidenceRule(
        rule_id="xss.conflict.pos.v1", vuln_type_key="xss", name="正向",
        pattern=r"未经浏览器验证", status=ER.STATUS_VERIFIED,
    )
    neg = ER.EvidenceRule(
        rule_id="xss.conflict.neg.v1", vuln_type_key="xss", name="反向",
        pattern=r"未经浏览器验证", negate=True, status=ER.STATUS_VERIFIED,
    )
    f = {"type": "XSS-DOM型", "evidence": "静态特征，未经浏览器验证"}
    hits = ER.match_rules(f, rules=[pos, neg])
    matched_ids = {h.rule_id for h in hits if h.matched}
    # 至少不能"两条都当正向命中"——negate 那条的 matched 必须为 False
    assert "xss.conflict.neg.v1" not in matched_ids


# ---------- 10. fail-closed：坏正则不得放行 ----------
def test_invalid_regex_does_not_match():
    """正则写错 ⇒ 判定为不命中（fail-closed），不得抛异常也不得当成命中。"""
    r = ER.EvidenceRule(
        rule_id="xss.bad_regex.v1", vuln_type_key="xss", name="坏正则",
        pattern=r"([unclosed", status=ER.STATUS_VERIFIED,
    )
    assert r.matches(DOM_FINDING) is False


# ---------- 11. 真实回归：R31 报告里的 dom_xss 必须被认出 ----------
def test_real_r31_dom_xss_finding_is_recognized():
    """用 R31 报告里那条真实 finding 的 evidence 原文做回归。

    这条防止"规则只在我手写的样本上过，真实数据不过"的假绿。
    """
    real = {
        "type": "XSS-DOM型(dom_xss)",
        "parameter": "q",
        "severity": "Medium",
        "evidence": (
            "检测到 DOM XSS 特征: innerHTML\\s*=（**静态特征**：页面 JS 中存在危险 sink "
            "与用户输入流的组合迹象；未经浏览器验证，需人工复核是否真能被外部输入触发）"
        ),
    }
    hits = [h.rule_id for h in ER.match_rules(real)]
    assert "xss.dom_sink_static.v1" in hits
