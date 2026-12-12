# -*- coding: utf-8 -*-
"""B5 收敛门（orchestrator 终稿收敛：verify 背书 + pending_review 降级）专项测试。

钉住红线（project_memory 口径）：
  * verify 背书（ai_verdict 含"真实漏洞"，含单源"真实漏洞（本地规则确认）"）不降级；
  * 硬证据（cross_confirmed / exploited / oob_confirmed）不降级；
  * AI 未背书且无实锤 -> severity 降 Info + verdict=pending_review + 入 _pending_review 桶
    （保留 original_severity / type / evidence 可追溯）；
  * E3：cross_tool_pending（业务逻辑单点且无差分证据）强制复核降级；
  * 幂等：已是 pending_review 的 finding 不重降、不重复入桶。
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator as Orchestrator  # noqa: E402
# H 组拆分后 _apply_final_review_gate 迁至 phases/phases_verify.py（经 bind_phase_methods 绑定到实例），
# 空壳测试直接调用实现函数，语义与旧 `V100_apply_final_review_gate(o)`（unbound）一致。
from vulnclaw.ai.orchestration.phases.phases_verify import _apply_final_review_gate  # noqa: E402


def _mk(**kw):
    base = {"url": "http://t/a?b=1", "type": "x", "ai_verdict": "", "confidence": "中"}
    base.update(kw)
    return base


# ---------------------------------------------------------------- 三档分级
def test_classify_hard_proof_confirm():
    for k in ("exploited", "cross_confirmed", "oob_confirmed", "collaborator_callback"):
        assert Orchestrator._classify_finding_verdict({k: True}) == "confirm", k


def test_classify_real_high_confirm():
    assert Orchestrator._classify_finding_verdict(_mk(ai_verdict="真实漏洞", confidence="高")) == "confirm"
    assert Orchestrator._classify_finding_verdict(_mk(ai_verdict="真实漏洞", confidence=90)) == "confirm"
    # 本地规则单源背书仍算背书（+1 档，但不升 confirm 除非高置信）
    assert Orchestrator._classify_finding_verdict(
        _mk(ai_verdict="真实漏洞（本地规则确认）", confidence="高")) == "confirm"


def test_classify_real_medium_likely():
    assert Orchestrator._classify_finding_verdict(_mk(ai_verdict="真实漏洞", confidence="中")) == "likely"


def test_classify_unendorsed_suspicious():
    assert Orchestrator._classify_finding_verdict(_mk()) == "suspicious"
    assert Orchestrator._classify_finding_verdict(_mk(ai_verdict="待人工复核")) == "suspicious"
    assert Orchestrator._classify_finding_verdict(_mk(ai_verdict="预算已满")) == "suspicious"
    assert Orchestrator._classify_finding_verdict(_mk(ai_verdict="非漏洞", confidence="高")) == "suspicious"


def test_classify_verbose_confidence_real():
    assert Orchestrator._classify_finding_verdict(
        _mk(ai_verdict="真实漏洞", confidence="高（已人工复核）")) == "confirm"


# ---------------------------------------------------------------- 终稿收敛门
def _gate_apply(findings, settings=None):
    """最小空壳：只接 _apply_final_review_gate 用到的属性。"""
    o = Orchestrator.__new__(Orchestrator)
    o.findings = findings
    o._pending_review = []
    return o


def test_gate_endorsed_not_downgraded():
    f = _mk(ai_verdict="真实漏洞", confidence="高", severity="Medium")
    o = _gate_apply([f])
    _apply_final_review_gate(o)
    assert f.get("verdict") != "pending_review"
    assert f.get("severity") == "Medium"


def test_gate_local_rule_endorsed_not_downgraded():
    # sigma：'真实漏洞（本地规则确认）' 属背书，不因"非纯实锤"误降
    f = _mk(ai_verdict="真实漏洞（本地规则确认）", verdict="suspicious", severity="Medium")
    o = _gate_apply([f])
    _apply_final_review_gate(o)
    assert f.get("verdict") != "pending_review"


def test_gate_technical_confirmed_echo_not_downgraded():
    """2026-11-18：引擎亲眼看见 payload 原样回显（technical_confirmed）时，
    即使 LLM 侧降级/放弃重验，终稿也不得把真反射降成 Info/待复核。"""
    f = _mk(ai_verdict="待人工复核", severity="High",
            type="XSS-反射型(基础script标签(混淆))", technical_confirmed=True)
    o = _gate_apply([f])
    _apply_final_review_gate(o)
    assert f.get("verdict") != "pending_review", f
    assert f.get("severity") == "High", f


def test_gate_hard_proof_not_downgraded():
    for k in ("cross_confirmed", "exploited", "oob_confirmed"):
        f = _mk(ai_verdict="待人工复核", **{k: True}, severity="High")
        o = _gate_apply([f])
        _apply_final_review_gate(o)
        assert o.findings[0].get("verdict") == "confirm" or o.findings[0].get("verdict") != "pending_review", k


def test_gate_unendorsed_without_proof_downgraded():
    f = _mk(ai_verdict="待人工复核", severity="High", type="业务逻辑不变量违反（剧本差分证实）")
    o = _gate_apply([f])
    _apply_final_review_gate(o)
    assert o.findings[0]["severity"] == "Info"
    assert o.findings[0]["verdict"] == "pending_review"
    assert o.findings[0]["original_severity"] == "High"
    assert o.findings[0]["type"] == "业务逻辑不变量违反（剧本差分证实）"
    assert len(o._pending_review) == 1
    assert o._pending_review[0]["url"] == f["url"]


def test_gate_staged_suspicious_blank_verdict_downgraded():
    # 引擎裸模板：先被 _classify 拗成 suspicious 且非"真实漏洞" -> 收敛进复核桶。
    # 2026-10-18 口径调整：AI **缺席**（ai_verdict 为空）不等于"有理由怀疑"，
    # 因此进 pending_review 桶但**保留原 severity**（不再把 Critical 压成 Info）；
    # 落 verification_state="unbacked" 表明未被背书。明确存疑（ai_verdict 非空且含
    # 存疑标记）的降级路径见 test_gate_unendorsed_without_proof_downgraded。
    f = _mk(ai_verdict="", verdict="suspicious", severity="Medium")
    o = _gate_apply([f])
    _apply_final_review_gate(o)
    assert o.findings[0]["verdict"] == "pending_review"
    assert o.findings[0]["severity"] == "Medium"          # 影响面信息不被销毁
    assert o.findings[0]["verification_state"] == "unbacked"
    assert "original_severity" not in o.findings[0]        # 未发生改写


def test_gate_ai_infra_failure_is_not_opinion():
    """AI 基础设施故障（Bundle 解析失败/降级）不是"AI 表态存疑"，不得降级。

    实测事故（standard 档 62 条）：49 条 ai_verdict 全是
    "Bundle解析失败，采用规则结果"，按"非空即表态"处理会把原判 Critical 的
    Struts2 OGNL 注入压成 Info —— 严重度第二次被抹平。
    """
    for marker in ("Bundle解析失败，采用规则结果", "LLM 降级，未背书",
                   "模型不可用", "AI 调用超时", "解析失败"):
        f = _mk(ai_verdict=marker, verdict="suspicious", severity="Critical",
                type="Struts2 OGNL注入(数学回显)")
        o = _gate_apply([f])
        _apply_final_review_gate(o)
        assert o.findings[0]["severity"] == "Critical", f"基础设施故障 {marker} 不得篡改严重度"
        assert o.findings[0]["verdict"] == "pending_review", "仍须人工复核"
        assert o.findings[0]["verification_state"] == "unbacked"


def test_gate_ai_real_doubt_still_downgrades():
    """反证：AI 真的说了存疑（不含故障标记）时，降级路径必须仍然有效。"""
    f = _mk(ai_verdict="待人工复核：响应差异不显著", verdict="suspicious",
            severity="High")
    o = _gate_apply([f])
    _apply_final_review_gate(o)
    assert o.findings[0]["severity"] == "Info"
    assert o.findings[0]["verification_state"] == "downgraded_unbacked"


def test_gate_ai_absent_keeps_critical_severity():
    """真实扫描实证回归：.env 泄露原判 Critical，AI 缺席时不得被压成 Info。

    事故链：AI_MODE=0 ⇒ ai_verdict 空 ⇒ 旧门把一切 suspicious 降 Info ⇒
    报告 summary 出 critical=0/high=0，整份报告严重度分布失真。
    """
    f = _mk(ai_verdict="", verdict="suspicious", severity="Critical",
            type="环境变量泄露: /.env")
    o = _gate_apply([f])
    _apply_final_review_gate(o)
    assert o.findings[0]["severity"] == "Critical", "AI 缺席不得篡改严重度"
    assert o.findings[0]["verdict"] == "pending_review", "但仍须人工复核"
    assert o.findings[0]["verification_state"] == "unbacked"


def test_gate_llm_degraded_verdict_downgraded():
    f = _mk(ai_verdict="LLM 降级，未背书", verdict="suspicious", severity="High")
    o = _gate_apply([f])
    _apply_final_review_gate(o)
    assert o.findings[0]["verdict"] == "pending_review"


def test_gate_e3_cross_tool_pending_forced():
    # E3：业务逻辑单点且 cross_tool_pending -> 即使 AI 背书也强制复核
    f = _mk(ai_verdict="真实漏洞", confidence="高", cross_tool_pending=True, severity="High")
    o = _gate_apply([f])
    _apply_final_review_gate(o)
    assert o.findings[0]["verdict"] == "pending_review"


def test_gate_idempotent_already_pending():
    f = _mk(ai_verdict="待人工复核", verdict="pending_review", severity="Medium")
    f["original_severity"] = "High"
    o = _gate_apply([f])
    _apply_final_review_gate(o)
    assert o.findings[0]["severity"] == "Medium"  # 不再重降
    assert o._pending_review == []  # 不重复入桶


def test_gate_empty_findings_noop():
    o = _gate_apply([])
    _apply_final_review_gate(o)
    assert o._pending_review == []


# ------------------------------------- 生产者侧契约：背书标记谁负责写（2026-10-19）
# 闸门只认 finding 上 ai_verdict 里的 "真实漏洞" 字面量（phases_verify.py:2605 的
# `"真实漏洞" not in av`）与 _classify_finding_verdict（orchestrator.py:1300）。
# 所以**任何**把 finding 判成 confirmed 的本地规则路径都必须把它写上去；只写
# ai_result["verification_method"] 而漏写 finding 的背书 ⇒ 终稿闸门把它压回
# pending_review（真扫实证 R4/R6：全量 pending、cross_confirmed=0、CP 0%）。
_PHASES_VERIFY_PY = (
    Path(__file__).resolve().parent.parent
    / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_verify.py"
)


def _local_rule_confirm_sites():
    """AST 找所有「local_rule 判定即确认」的赋值点 → (行号, 最近的 if 块)。"""
    import ast

    tree = ast.parse(_PHASES_VERIFY_PY.read_text(encoding="utf-8"))
    parents = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[child] = node
    sites = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        tgt = node.targets[0]
        if not (
            isinstance(tgt, ast.Subscript)
            and isinstance(tgt.slice, ast.Constant)
            and tgt.slice.value == "verification_method"
            and "local_rule" in ast.unparse(node.value)
        ):
            continue
        scope = parents.get(node)
        while scope is not None and not isinstance(scope, ast.If):
            scope = parents.get(scope)
        sites.append((node.lineno, scope if scope is not None else node))
    return sites


def test_local_rule_confirm_records_finding_backing_marker():
    """本地规则判 confirmed 的每条路径都必须把「真实漏洞」背书落到 finding 上。

    反例（本测试钉的就是它）：主验证链 phases_verify.py:1673-1677 只写
    ai_result["verification_method"]，不写 vuln["ai_verdict"] ⇒ 同一份「引擎证据
    自洽」的判定在 A4.4 粗筛路径（:1958-1964）算背书、在主链不算。两条路径对同一
    事实给两种记账，而判据侧（闸门 + orchestrator 分级）只看那一个字面量。
    """
    import ast

    sites = _local_rule_confirm_sites()
    assert len(sites) >= 2, f"local_rule 确认路径应 >=2（主链 + A4.4 粗筛），实得 {len(sites)}"
    missing = []
    for lineno, scope in sites:
        wrote = False
        for sub in ast.walk(scope):
            if isinstance(sub, ast.Assign) and len(sub.targets) == 1:
                tg = sub.targets[0]
                if (
                    isinstance(tg, ast.Subscript)
                    and isinstance(tg.slice, ast.Constant)
                    and tg.slice.value == "ai_verdict"
                    and "真实漏洞" in ast.unparse(sub.value)
                ):
                    wrote = True
                    break
        if not wrote:
            missing.append(lineno)
    assert not missing, (
        f"这些 local_rule 确认路径没给 finding 写「真实漏洞」背书 (行号 {missing})："
        "终稿闸门 phases_verify.py:2605 与 _classify_finding_verdict"
        "(orchestrator.py:1300) 只认该字面量 ⇒ 该 finding 被压回 pending_review"
    )


def test_engine_backed_local_rule_finding_survives_final_gate():
    """端到端契约：主链本地规则确认后的 finding 形态必须过闸、且不被降级。"""
    f = _mk(
        ai_verdict="真实漏洞（本地规则确认：engine_hard_flag）",
        verdict="suspicious",
        severity="High",
        confidence="高",
        cmd_exec=True,
        type="命令注入（引擎结构化标志）",
    )
    o = _gate_apply([f])
    _apply_final_review_gate(o)
    assert o.findings[0]["verdict"] != "pending_review", "引擎证据自洽的 High 不得被压回复核桶"
    assert o._pending_review == []
    assert o.findings[0]["severity"] == "High", "背书 finding 不得被降 Info"


# ---------------------------------------------------- 交叉验证：弃权 vs 反对票
class _StubClient:
    def __init__(self, reply):
        self._reply = reply

    async def ask(self, *a, **kw):
        if isinstance(self._reply, Exception):
            raise self._reply
        return self._reply


class _StubBalancer:
    """按 provider 名返回预置应答（Exception 表示调用失败）。"""

    def __init__(self, specs):
        self._specs = dict(specs)

    def get_all_providers(self):
        return list(self._specs)

    async def get_client_by_provider(self, key):
        return _StubClient(self._specs[key]), None, None


def _verify_stub(specs):
    o = Orchestrator.__new__(Orchestrator)
    o.balancer = _StubBalancer(specs)
    o._model_pool = []
    return o


def _patch_models(monkeypatch):
    """固定可用模型集合 = stub balancer 的提供方，避免真实 provider 探测。"""
    import vulnclaw.ai.core as ai_core
    from vulnclaw.ai.orchestration.phases import phases_verify as pv

    monkeypatch.setattr(pv, "get_llm_client",
                        lambda **kw: _StubClient('{"confirmed": "是"}'))
    monkeypatch.setattr(
        ai_core, "get_model_router",
        lambda: type("_R", (), {"get_models_for_task": lambda self, t, max_models=3: []})(),
    )


@pytest.mark.asyncio
async def test_verify_cross_model_failure_is_abstention_not_negative_vote(monkeypatch):
    """回归（2026-09-18）：模型**调用失败 = 弃权**，不得计成"判定为否"的反对票。

    原实现在异常分支 `votes.append(False)`，把 infra 故障记成反对票 —— 与本项目
    `multi_agent_verify_batch` 的既定纪律（无标记=反对票，**调用失败=弃权**）自相矛盾：
    2 路里挂 1 路会被记成"两路分歧"，而不是"只有 1 路给出了判定"。
    """
    from vulnclaw.ai.orchestration.phases import phases_verify as pv

    _patch_models(monkeypatch)
    o = _verify_stub({
        "good": '{"confirmed": "是", "reason": "证据吻合"}',
        "bad": RuntimeError("provider 挂了"),
    })
    res = await pv._verify_cross(o, {"type": "xss", "url": "http://t/x?q=1"}, model_count=2)

    assert res["abstained"] == 1
    assert res["valid_votes"] == 1
    assert res["quorum"] == 2
    assert res["insufficient_evidence"] is True, "缺票属'未能验证'，必须显式标注"
    assert res["confirmed"] is False, "缺票时**不得**自动升级为确认（不新增误报面）"
    rows = {r["provider"]: r for r in res["votes"]}
    assert rows["bad"]["abstained"] is True
    assert rows["bad"]["is_vuln"] is None, "失败的路由不得被记成反对票"
    assert rows["good"]["is_vuln"] is True


@pytest.mark.asyncio
async def test_verify_cross_majority_unchanged(monkeypatch):
    """弃权修正不得削弱正常多数票：两路都有效且同判"是" → 照常确认。"""
    from vulnclaw.ai.orchestration.phases import phases_verify as pv

    _patch_models(monkeypatch)
    o = _verify_stub({"m1": '{"confirmed": "是"}', "m2": '{"confirmed": "是"}'})
    res = await pv._verify_cross(o, {"type": "xss", "url": "http://t/x?q=1"}, model_count=2)
    assert res["confirmed"] is True
    assert res["valid_votes"] == 2
    assert res.get("insufficient_evidence") is not True


@pytest.mark.asyncio
async def test_verify_cross_two_valid_denials_not_insufficient(monkeypatch):
    """两路都有效且都判"否" = 验证**已完成**并判否，不得标成"未能验证"。"""
    from vulnclaw.ai.orchestration.phases import phases_verify as pv

    _patch_models(monkeypatch)
    o = _verify_stub({"m1": '{"confirmed": "否"}', "m2": '{"confirmed": "否"}'})
    res = await pv._verify_cross(o, {"type": "xss", "url": "http://t/x?q=1"}, model_count=2)
    assert res["confirmed"] is False
    assert res.get("insufficient_evidence") is not True
    assert res["abstained"] == 0


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v", "--capture=no"]))# -*- coding: utf-8 -*-
# ---------------------------------------------------------------- redis probe solid proof
def test_gate_redis_probe_confirmed_not_downgraded():
    """2026-12-11 e2e redis:// 链路回归：RedisUnauthEngine 的 RESP 探针实锤
    （PING=+PONG）以 probe_confirmed=True 进门，即使 LLM 未确认
    （验证路由对 redis:// 靶 HTTP 探测必失败），终稿不得降 Critical 为 Info。"""
    f = _mk(ai_verdict="待人工复核（引擎证据充分，LLM未确认）",
            type="redis_unauthorized_access", severity="Critical", probe_confirmed=True,
            url="redis://127.0.0.1:6379/", parameter="tcp:6379")
    o = _gate_apply([f])
    _apply_final_review_gate(o)
    assert f.get("verdict") != "pending_review", f
    assert f.get("severity") == "Critical", f


def test_redis_engine_finding_carries_probe_confirmed():
    """引擎契约守卫：RedisUnauthEngine._probe 产出的 finding 必须自带
    probe_confirmed=True（HARD_PROOF_KEYS 豁免键），防引擎回归后终稿错杀 Critical。"""
    import inspect
    from vulnclaw.engines.redis_probe_engine import RedisUnauthEngine

    engine = RedisUnauthEngine()
    src = inspect.getsource(engine._probe)
    assert "probe_confirmed" in src, "_probe finding 缺 probe_confirmed 实锤键"
