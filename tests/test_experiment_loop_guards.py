"""astra②-3 重复试探与预算守卫强化 —— ExperimentLoop 守卫段专项测试。

覆盖四类机械守卫（docs/design/ASTRA_NEXT_PHASE_ROADMAP.md 第⑧节）：
  1. 指纹去重记录升级：同 spec 二次提交 ⇒ deduped + duplicate_count 计数，
     reject_reasons 保持 duplicate_fingerprint 可归因；
  2. 请求预算累计闸：loop 级 _requests_used 跨候选累计，超过
     max_total_requests ⇒ budget_exceeded:requests；
  3. 执行超时标记：elapsed 超过候选 budget max_seconds ⇒ 不中断闭环，
     但 budget_exceeded:elapsed 可归因（reject_reasons + reject_breakdown）；
  4. 指纹对 identity_ref / resource_ref 变化敏感（换身份/资源 ≠ 重复试探）。

动作 fn 全部使用本地桩（无网络）；ledger 隔离到 tmp_path。
"""
import time

from vulnclaw.ai.orchestration.experiment_loop import CandidateExperiment, ExperimentLoop
from vulnclaw.core.experiment_spec import accumulate_budget


# ============================================================================
# 桩：idor 族最小闭环候选（四义务全 pass ⇒ supported，走完整 adjudicated 路径）
# ============================================================================

def _mk_cand(**over):
    """构造一个可执行的 idor 候选：fn 注入 + 四义务观测全 pass。"""
    base = dict(
        family="idor",
        claim="guard-default-claim",
        alternatives=["目标本身配置正确", "观测被环境噪声污染"],
        target="http://stub.local",
        action_ref="idor_four_leg_probe",
        typed_arguments={"base_url": "http://stub.local",
                         "resource_path": "/r",
                         "session_anon": "anon-token",
                         "session_low": "low-token",
                         "session_high": "high-token",
                         "payload_marker": "guard-marker"},
        bundle_id="bundle-guards",
        identity_ref="sess-low",
        resource_ref="/res-1",
        budget={"max_requests": 8, "max_seconds": 60},
        observations=[
            {"obligation_id": "anon_read_private", "outcome": "pass",
             "payload": "p1"},
            {"obligation_id": "low_write_own_rejected", "outcome": "pass",
             "payload": "p2"},
            {"obligation_id": "high_write_own_allowed", "outcome": "pass",
             "payload": "p3"},
            {"obligation_id": "low_write_high_rejected", "outcome": "pass",
             "payload": "p4"},
        ],
    )
    base.update(over)
    cand = CandidateExperiment(**base)
    cand.action_fn = lambda **kw: {
        "observations": [
            {"obligation_id": o["obligation_id"], "outcome": o["outcome"],
             "payload": o["payload"]}
            for o in base["observations"]
        ],
    }
    return cand


def _loop(tmp_path, **kw):
    """隔离台账 + 绕过协议总开关的 loop（守卫测试不依赖 settings）。"""
    kw.setdefault("force_enabled", True)
    return ExperimentLoop(ledger_dir=str(tmp_path), **kw)


# ============================================================================
# 1. 指纹去重记录升级：duplicate_count + duplicate_fingerprint 可归因
# ============================================================================

def test_same_spec_twice_second_deduped_with_duplicate_count(tmp_path):
    loop = _loop(tmp_path)
    r1 = loop.run_candidate(_mk_cand())
    assert r1.status == "adjudicated", r1.to_dict()
    assert r1.reject_reasons == []

    r2 = loop.run_candidate(_mk_cand())
    assert r2.status == "deduped", r2.to_dict()
    assert r2.reject_reasons and \
        r2.reject_reasons[0].startswith("duplicate_fingerprint:")
    assert r2.fingerprint == r1.fingerprint
    rec = loop._fingerprints[r1.fingerprint]
    assert rec["hypothesis_id"] == r1.hypothesis_id
    assert rec["duplicate_count"] == 1
    assert loop.reject_breakdown.get("duplicate_fingerprint") == 1

    # 第三次提交：计数继续累加，归因键保持不变
    r3 = loop.run_candidate(_mk_cand())
    assert r3.status == "deduped"
    assert loop._fingerprints[r1.fingerprint]["duplicate_count"] == 2
    assert loop.reject_breakdown.get("duplicate_fingerprint") == 2


# ============================================================================
# 2. 请求预算累计闸：跨候选累计，超过 max_total_requests ⇒ 拒绝
# ============================================================================

def test_request_budget_accumulated_gate(tmp_path):
    loop = _loop(tmp_path, max_total_requests=10)

    r1 = loop.run_candidate(_mk_cand(
        claim="req-gate-1", budget={"max_requests": 6, "max_seconds": 60}))
    assert r1.status == "adjudicated", r1.to_dict()
    assert loop._requests_used == 6

    # 6+6=12 > 10 ⇒ 闸触发；被拒候选不消耗已入账预算
    r2 = loop.run_candidate(_mk_cand(
        claim="req-gate-2", budget={"max_requests": 6, "max_seconds": 60}))
    assert r2.status == "rejected_pre", r2.to_dict()
    assert "budget_exceeded:requests" in r2.reject_reasons
    assert loop.reject_breakdown.get("budget_exceeded") == 1
    assert loop._requests_used == 6

    # 6+4=10 ≤ 10 ⇒ 放行（超过才是拒绝，等于不算）
    r3 = loop.run_candidate(_mk_cand(
        claim="req-gate-3", budget={"max_requests": 4, "max_seconds": 60}))
    assert r3.status == "adjudicated", r3.to_dict()
    assert loop._requests_used == 10

    # 10+1=11 > 10 ⇒ 再次拒绝
    r4 = loop.run_candidate(_mk_cand(
        claim="req-gate-4", budget={"max_requests": 1, "max_seconds": 60}))
    assert r4.status == "rejected_pre"
    assert "budget_exceeded:requests" in r4.reject_reasons
    assert loop.reject_breakdown.get("budget_exceeded") == 2
    assert loop._requests_used == 10


def test_request_budget_gate_default_off(tmp_path):
    """max_total_requests=0（默认）= 不限：多次累计不触发闸。"""
    loop = _loop(tmp_path)
    for i in range(3):
        r = loop.run_candidate(_mk_cand(claim=f"gate-off-{i}"))
        assert r.status == "adjudicated", r.to_dict()
    assert loop._requests_used == 24
    assert "budget_exceeded" not in loop.reject_breakdown


# ============================================================================
# 3. 执行超时标记：不中断，但 budget_exceeded:elapsed 可归因
# ============================================================================

def test_elapsed_over_budget_marked_not_interrupted(tmp_path):
    """显式 max_seconds=0 = 零容忍：桩 sleep 后 elapsed>0 ⇒ 标记出现，
    且闭环继续走到 supported（超时不等于中断执行）。"""
    def slow_fn(**kw):
        time.sleep(0.05)
        return {"observations": [
            {"obligation_id": "anon_read_private", "outcome": "pass",
             "payload": "p1"},
            {"obligation_id": "low_write_own_rejected", "outcome": "pass",
             "payload": "p2"},
            {"obligation_id": "high_write_own_allowed", "outcome": "pass",
             "payload": "p3"},
            {"obligation_id": "low_write_high_rejected", "outcome": "pass",
             "payload": "p4"},
        ]}

    loop = _loop(tmp_path)
    cand = _mk_cand(claim="elapsed-mark",
                    budget={"max_requests": 8, "max_seconds": 0})
    cand.action_fn = slow_fn
    res = loop.run_candidate(cand)
    assert res.status == "adjudicated", res.to_dict()
    assert res.verdict == "supported", res.to_dict()
    assert "budget_exceeded:elapsed" in res.reject_reasons
    assert loop.reject_breakdown.get("budget_exceeded") == 1


def test_elapsed_within_budget_no_mark(tmp_path):
    """预算内（60s 默认）执行 ⇒ 无超时标记，reject_reasons 保持空。"""
    loop = _loop(tmp_path)
    res = loop.run_candidate(_mk_cand(claim="elapsed-ok"))
    assert res.status == "adjudicated"
    assert res.reject_reasons == []
    assert "budget_exceeded" not in loop.reject_breakdown


# ============================================================================
# 4. 指纹对 identity_ref / resource_ref 变化敏感
# ============================================================================

def test_fingerprint_sensitive_to_identity_and_resource(tmp_path):
    loop = _loop(tmp_path)
    ra = loop.run_candidate(_mk_cand(claim="fp-sens",
                                     identity_ref="sess-A",
                                     resource_ref="/res-1"))
    assert ra.status == "adjudicated", ra.to_dict()
    fp_a = ra.fingerprint

    # 换身份：同 claim/参数 ≠ 重复试探 ⇒ 指纹不同、正常执行
    rb = loop.run_candidate(_mk_cand(claim="fp-sens",
                                     identity_ref="sess-B",
                                     resource_ref="/res-1"))
    assert rb.status == "adjudicated", rb.to_dict()
    assert rb.fingerprint != fp_a

    # 换资源：同样不得撞指纹
    rc = loop.run_candidate(_mk_cand(claim="fp-sens",
                                     identity_ref="sess-A",
                                     resource_ref="/res-2"))
    assert rc.status == "adjudicated", rc.to_dict()
    assert rc.fingerprint != fp_a
    assert rc.fingerprint != rb.fingerprint
    # 三条都是首见指纹：去重账本零计数
    assert all(rec["duplicate_count"] == 0
               for rec in loop._fingerprints.values())


# ============================================================================
# 5. accumulate_budget 纯函数（spec 侧辅助）
# ============================================================================

def test_accumulate_budget_pure_semantics():
    used = {"max_requests": 6, "max_seconds": 30}
    add = {"max_requests": 4, "max_model_calls": 2}
    out = accumulate_budget(used, add)
    assert out == {"max_requests": 10, "max_seconds": 30, "max_model_calls": 2}
    # 纯函数：入参不被改写
    assert used == {"max_requests": 6, "max_seconds": 30}
    assert add == {"max_requests": 4, "max_model_calls": 2}
    # 负值截为 0；空入参安全
    assert accumulate_budget({"max_requests": -3}, {"max_requests": 2}) == \
        {"max_requests": 2}
    assert accumulate_budget(None, {}) == {}
    assert accumulate_budget({}, {"max_seconds": 5}) == {"max_seconds": 5}
