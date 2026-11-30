"""agent 假设消费侧守卫：生命周期 + 真的触发验证（2026-10-16，第三轮 M）。

缺陷（虚假安全感）：上一轮把 MCP `hypothesis.create` 落盘的
`_runtime_cache/audit/agent_hypotheses.jsonl` 并进待复核台账 —— **只进台账、不触发验证**。
两个顶级模型的独立判断一致：
  Opus : "nothing consumes a submitted hypothesis and drives it through targeted confirmation."
  Astra: "Lifecycle: submitted → triaged → confirmation_planned → executing → adjudicated。
          Preserve execution state separately from verdict."

本文件钉死 6 条契约：

1. 合法假设**必须**被消费推进（不得滞留 submitted），并按 verifier 的**真实签名**
   （`async def verify_candidate_family(family, *, url, param, session, context=None)`）被调用；
2. 同 (target,url,param,vuln_type) 重复提交 ⇒ `duplicate`，不重复消耗（跨轮亦成立）；
3. IDOR/越权 + 只有 1 个角色 ⇒ `execution_state="blocked"` 且 `verdict=""`
   （**证明 execution_state 与 verdict 两字段分离**：blocked 是执行事实，不是 inconclusive）；
4. 验证器取不到 ⇒ `blocked: verifier_unavailable`，报告 dict 仍正常拿到漏斗总览；
   并顺带钉死"验证器自报 execution_state=unavailable/blocked ⇒ 不写 verdict"的映射；
5. `confirmation_funnel=False` ⇒ **不写** metrics 插桩（但事件台账照写）；
6. 状态迁移 **append-only**：多迁移 ⇒ 多行，历史行逐字保留、永不重写。

隔离：三条落盘路径全部 monkeypatch 到 `tmp_path`，**绝不触碰真实 `_runtime_cache`**，
也**绝不发出真实探测请求**（verifier 一律被替身顶掉）。
"""

import asyncio
import json
import types

from vulnclaw.ai.orchestration.phases import phases_report as pr
from vulnclaw.core import exploit_verify as ev

CANONICAL_STATES = ["submitted", "triaged", "confirmation_planned", "executing", "adjudicated"]
_SESSION_SENTINEL = object()


def _hyp(**over):
    """一条合法 agent 假设（字段口径与 MCP hypothesis.create 落盘一致）。"""
    base = {
        "hypothesis_id": "H-1",
        "target": "https://app.local",
        "url": "https://app.local/api/orders?id=1",
        "param": "id",
        "vuln_type": "ssrf",
        "payload": "http://127.0.0.1:PORT/",
        "confidence": 0.62,
        "rationale": "响应时间与回连通道提示盲打",
        "extra": {"source": "mcp_agent"},
    }
    base.update(over)
    return base


class _Orch:
    """最小编排器替身：**不定义** `_verify_agent_hypothesis` ⇒ 走 exploit_verify 分支。

    `session` 与真实 `V100Orchestrator.session` 同义（同一类对象被
    `async_get(session=...)` 接收）⇒ 用来验证 session 真的透传给了 verifier。
    """

    def __init__(self):
        self.session = _SESSION_SENTINEL


class _RealContractStub:
    """照抄 `exploit_verify.verify_candidate_family` 的**真实签名**（async + 关键字参数）。"""

    def __init__(self, calls, verdict="confirmed", execution_state="attempted", attempts=2):
        self.calls = calls
        self.verdict = verdict
        self.execution_state = execution_state
        self.attempts = attempts

    async def __call__(self, family, *, url, param, session, context=None):
        self.calls.append({"family": family, "url": url, "param": param,
                           "session": session, "context": context})
        return {"family": family, "verdict": self.verdict,
                "execution_state": self.execution_state, "evidence": {},
                "reason": "stub", "attempts": self.attempts}


def _sync_stub(calls, verdict="confirmed", attempts=2):
    def _stub(probe):
        calls.append(probe)
        return {"verdict": verdict, "attempts": attempts, "duration_s": 0.1}
    return _stub


def _wire(monkeypatch, tmp_path, hypotheses=None, funnel=True):
    """把三条落盘路径钉到 tmp_path；settings 换成只暴露开关的替身（测试确定性）。"""
    src = tmp_path / "audit" / "agent_hypotheses.jsonl"
    src.parent.mkdir(parents=True, exist_ok=True)
    if hypotheses is not None:
        src.write_text("".join(json.dumps(h, ensure_ascii=False) + "\n" for h in hypotheses),
                       encoding="utf-8")
    cases = tmp_path / "audit" / "hypothesis_cases.jsonl"
    metrics = tmp_path / "metrics" / "confirmation_funnel.jsonl"
    monkeypatch.setattr(pr, "_AGENT_HYP_SOURCE", str(src))
    monkeypatch.setattr(pr, "_AGENT_HYP_CASES", str(cases))
    monkeypatch.setattr(pr, "_CONFIRMATION_FUNNEL_METRICS", str(metrics))
    monkeypatch.setattr(pr, "settings",
                        types.SimpleNamespace(confirmation_funnel=bool(funnel)))
    return src, cases, metrics


def _lines(path):
    assert path.is_file(), f"{path} 不存在"
    return [json.loads(_l) for _l in path.read_text(encoding="utf-8").splitlines() if _l.strip()]


def _consume(orch, report=None):
    """驱动 async 消费入口（真实 verifier 是 async ⇒ 入口也必须是 async）。"""
    return asyncio.run(pr._consume_agent_hypotheses(orch, report))


class TestHypothesisConsumption:
    def test_valid_hypothesis_advances_to_triaged(self, tmp_path, monkeypatch):
        """合法假设必须被消费推进：走完五态状态机，且按真实签名真的调用了 verifier。"""
        _src, cases, metrics = _wire(monkeypatch, tmp_path, [_hyp()])
        calls = []
        monkeypatch.setattr(ev, "verify_candidate_family", _RealContractStub(calls),
                            raising=False)

        orch = _Orch()
        summary = _consume(orch, None)

        case = orch._hypothesis_cases[0]
        tos = [t["to"] for t in case["transitions"]]
        assert "triaged" in tos, "假设滞留 submitted —— 消费侧没接线"
        assert tos.index("triaged") > tos.index("submitted")
        assert tos == CANONICAL_STATES
        assert pr._hyp_state_rank(case["state"]) >= pr._hyp_state_rank("triaged")
        assert case["state"] == "adjudicated"
        assert case["execution_state"] == "attempted"
        assert case["verdict"] == "confirmed"
        assert case["budget"]["exhausted"] is False
        # —— 真实验证器契约：family 由 vuln_type 映射、url/param/session 按名透传
        assert len(calls) == 1
        assert calls[0]["family"] == "oob_blind"
        assert calls[0]["url"] == "https://app.local/api/orders?id=1"
        assert calls[0]["param"] == "id"
        assert calls[0]["session"] is _SESSION_SENTINEL
        assert case["verifier_result"]["attempts"] == 2
        assert case["budget"]["requests"] == 2
        assert summary["total"] == 1 and summary["advanced"] == 1
        assert summary["verifier_available"] is True
        assert summary["by_state"].get("adjudicated") == 1
        assert summary["funnel_enabled"] is True
        assert len(_lines(cases)) == len(tos) == len(_lines(metrics))

    def test_duplicate_submission_is_not_reconsumed(self, tmp_path, monkeypatch):
        """同 (target,url,param,vuln_type) 只消耗一次：第二次记 duplicate（跨轮亦成立）。"""
        _src, cases, _m = _wire(monkeypatch, tmp_path, [_hyp(), _hyp(hypothesis_id="H-2")])
        calls = []
        monkeypatch.setattr(ev, "verify_candidate_family", _sync_stub(calls), raising=False)

        orch = _Orch()
        summary = _consume(orch, None)

        dup = [c for c in orch._hypothesis_cases if c["state"] == "duplicate"]
        assert summary["total"] == 2 and summary["duplicate"] == 1
        assert len(dup) == 1
        assert dup[0]["duplicate_of"] == "H-1"
        assert dup[0]["execution_state"] == "" and dup[0]["verdict"] == ""
        assert len(calls) == 1, "重复假设又触发了一次验证 —— 去重只在进程内、没落到台账"
        assert summary["by_state"].get("duplicate") == 1
        # 第二次消费（新进程视角）：台账里的建档事件使本轮直接判重
        summary2 = _consume(_Orch(), None)
        # 两份输入行都已在台账（同一 key）⇒ 本轮 0 推进、两条都判重
        assert summary2["prior_known"] == 1 and summary2["duplicate"] == 2
        assert summary2["advanced"] == 0

    def test_idor_single_role_blocks_with_empty_verdict(self, tmp_path, monkeypatch):
        """**双字段分离铁证**：IDOR 只有 1 个角色 ⇒ execution_state=blocked、verdict 仍为空。

        `blocked`（执行前提缺失）≠ `inconclusive`（验过了但判不了）。混同会让复核方
        把"根本没验"读成"验不出"，进而误判假设质量。
        """
        _src, cases, _m = _wire(monkeypatch, tmp_path, [_hyp(vuln_type="IDOR")])
        from vulnclaw.core.auth import session_manager as sm

        class _SingleRoleSM:
            def get_roles(self):
                return ["admin"]

        monkeypatch.setattr(sm, "get_session_manager", lambda: _SingleRoleSM())
        calls = []
        monkeypatch.setattr(ev, "verify_candidate_family", _RealContractStub(calls),
                            raising=False)          # 验证器**可用** ⇒ 阻塞只能来自前置条件

        orch = _Orch()
        summary = _consume(orch, None)

        case = orch._hypothesis_cases[0]
        assert case["role_count"] == 1
        assert case["execution_state"] == "blocked"      # 执行事实
        assert case["blocked_reason"] == "insufficient_roles"
        assert case["verdict"] == ""                     # 判定结论：**未作出**
        assert case["verdict"] != "inconclusive"         # ← 两字段分离，不可混同
        assert calls == [], "前置条件不满足仍调用了验证器"
        assert case["state"] == "executing"              # 终态停在执行阶段（未产出判定）
        assert case["transitions"][-1]["to"] == "executing"
        assert case["transitions"][-1]["reason"] == "blocked:insufficient_roles"
        assert summary["by_execution_state"].get("blocked") == 1
        assert summary["by_verdict"].get("none") == 1
        assert summary["blocked_reason"].get("insufficient_roles") == 1
        assert "adjudicated" not in summary["by_state"]
        assert len(_lines(cases)) == len(case["transitions"])

    def test_verifier_unavailable_blocks_but_report_survives(self, tmp_path, monkeypatch):
        """验证器取不到 ⇒ blocked: verifier_unavailable，且**报告侧完全不受影响**。"""
        _src, cases, _m = _wire(monkeypatch, tmp_path, [_hyp()])
        monkeypatch.delattr(ev, "verify_candidate_family", raising=False)  # getattr ⇒ None

        orch = _Orch()
        report = {}
        summary = _consume(orch, report)

        case = orch._hypothesis_cases[0]
        assert pr._resolve_agent_verifier(orch) is None
        assert summary["verifier_available"] is False
        assert case["execution_state"] == "blocked"
        assert case["blocked_reason"] == "verifier_unavailable"
        assert case["verdict"] == ""
        assert case["state"] == "executing"
        assert summary["by_execution_state"].get("blocked") == 1
        assert summary["blocked_reason"].get("verifier_unavailable") == 1
        # 报告 dict 侧：键已注入、值就是返回值 ⇒ 漏斗总览可随报告落盘
        assert report["confirmation_funnel_summary"] is summary
        assert report["confirmation_funnel_summary"]["cases"] == 1
        assert cases.is_file(), "事件台账仍应落盘（阻塞也是生命周期事实）"

        # 顺带钉死映射：验证器**自报** execution_state=unavailable ⇒ 同样只记执行事实、不写 verdict
        # （换独立台账目录：同 key 会被跨轮去重成 duplicate，就测不到执行路径了）
        _wire(monkeypatch, tmp_path / "second", [_hyp()])
        monkeypatch.setattr(ev, "verify_candidate_family",
                            _RealContractStub([], verdict="inconclusive",
                                              execution_state="unavailable", attempts=0),
                            raising=False)
        orch2 = _Orch()
        s2 = _consume(orch2, None)
        case2 = orch2._hypothesis_cases[0]
        assert case2["execution_state"] == "blocked"
        assert case2["blocked_reason"] == "verifier_reported_unavailable"
        assert case2["verdict"] == "", "验证器只是'没验成'，不得写成 inconclusive"
        assert case2["verifier_result"]["verdict"] == "inconclusive"  # 原件保留，便于复核
        assert s2["by_verdict"].get("none") == 1

    def test_funnel_disabled_writes_no_metrics(self, tmp_path, monkeypatch):
        """confirmation_funnel=False ⇒ 不写 metrics 插桩；事件台账**照写**。"""
        from vulnclaw.core.settings import settings as real_settings

        assert isinstance(real_settings.confirmation_funnel, bool)  # 配置项真实存在（死配置守卫对照）
        _src, cases, metrics = _wire(monkeypatch, tmp_path, [_hyp()], funnel=False)
        calls = []
        monkeypatch.setattr(ev, "verify_candidate_family", _sync_stub(calls), raising=False)

        summary = _consume(_Orch(), None)

        assert summary["funnel_enabled"] is False
        assert summary["funnel_events"] > 0, "本轮确有迁移事件 —— 缺失只应来自开关"
        assert cases.is_file() and len(_lines(cases)) == summary["funnel_events"]
        assert not metrics.exists()

    def test_transitions_are_append_only(self, tmp_path, monkeypatch):
        """append-only：多迁移 ⇒ 多行；二次消费只追加，历史行逐字保留。"""
        _src, cases, metrics = _wire(monkeypatch, tmp_path, [_hyp()])
        calls = []
        monkeypatch.setattr(ev, "verify_candidate_family", _sync_stub(calls), raising=False)

        orch_a = _Orch()
        s1 = _consume(orch_a, None)
        rows1 = _lines(cases)
        case = orch_a._hypothesis_cases[0]
        assert len(rows1) == len(case["transitions"]) == s1["funnel_events"] == 5
        assert [r["to"] for r in rows1] == CANONICAL_STATES
        assert rows1[0]["from"] == "" and rows1[0]["to"] == "submitted"
        for _r in rows1:
            assert {"ts", "case_id", "from", "to", "reason", "duration_s"} <= set(_r)

        # 第二次消费同一份输入：只追加 1 行 duplicate 事件，旧行**逐字**保留
        s2 = _consume(_Orch(), None)
        rows2 = _lines(cases)
        assert s2["advanced"] == 0 and s2["duplicate"] == 1
        assert len(rows2) == len(rows1) + 1
        assert rows2[:len(rows1)] == rows1, "台账被覆盖写 —— 不是 append-only"
        assert rows2[-1]["to"] == "duplicate"
        assert len(_lines(metrics)) == len(rows2)
