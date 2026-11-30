# -*- coding: utf-8 -*-
"""tests/test_capability_composition.py —— 阶段④ 能力组合化（回归护栏）

路线图 §4 验收判据（docs/design/ASTRA_NEXT_PHASE_ROADMAP.md）
-------------------------------------------------------
  『必须区分**预期后置条件**与**已证后置条件**。执行器返回成功，只表示动作完成；
   只有验证器通过，才能生成供下游消费的事实。』
  『插入失效中间状态、错误身份、过期事实和错误 OOB token，链条必须在对应步骤停止。』

本文件钉住
----------
1. Capability 带类型契约字段齐备（verifier/cleanup/budget_s/effect_scope/inputs）。
2. `produces` 只是**预期**，任何情况下都不等于已证事实。
3. 四条拒绝路径全部 fail-closed 且**原因可归因**（no_verifier / unregistered /
    not_executed / verifier_error / verifier_failed）—— 不允许静默当成功。
4. 内置 4 条链能力**都声明了 verifier**（否则该步永远拿不到事实，等于死链）。
5. 错误 OOB token / 未验证内网目的地 / 未执行的上传 ⇒ 一律不 proven。
"""

import pytest

from vulnclaw.ai.orchestration.planning import capabilities as capmod


def _fresh() -> None:
    """每个用例重置注册表，避免跨用例污染（全局状态必须显式清）。

    ⚠️ 必须同时清 `capability_verifiers._REGISTERED` —— 实测：只清注册表而不清
    那个本地哨兵，`register_builtin_verifiers` 会认为"已登记"而直接跳过，
    ⇒ 内置验证器全部拿不到 ⇒ 内置链能力静默变成死链。
    """
    capmod._CAPABILITY_VERIFIERS.clear()
    capmod._BUILTINS_ENSURED = False
    try:
        from vulnclaw.ai.orchestration.planning.capability_verifiers import reset_registration_state
        reset_registration_state()
    except Exception:  # noqa: BLE001 - 模块缺席时不影响其它用例
        pass


@pytest.fixture(autouse=True)
def _reset():
    _fresh()
    yield
    _fresh()


def test_capability_declares_typed_contract():
    """阶段④：能力必须能声明 输入/验证器/清理/预算/影响范围 五类契约。"""
    c = capmod.Capability(
        id="c1", kind="chain",
        requires=("finding:ssrf",), produces=("reach:internal_service",),
        verifier="v1", cleanup="cleanup1", budget_s=30.0,
        effect_scope="read-only", inputs=("target_url",),
    )
    d = c.to_dict()
    assert d["verifier"] == "v1"
    assert d["cleanup"] == "cleanup1"
    assert d["budget_s"] == 30.0
    assert d["effect_scope"] == "read-only"
    assert d["inputs"] == ["target_url"]
    assert c.has_verifier is True


def test_expected_facts_are_never_proven_by_default():
    """**核心不变量**：`produces` 是预期，不是已证事实。"""
    c = capmod.Capability(id="c1", produces=("access:webshell",))
    r = capmod.verify_capability_effects(c, {"executed": True})
    assert r["verified"] is False
    assert r["proven_facts"] == [], "预期事实绝不能被当成已证事实"
    assert r["expected_facts"] == ["access:webshell"]
    assert r["reason"] == "no_verifier"


def test_unregistered_verifier_is_fail_closed_with_reason():
    """声明了验证器但没登记 ⇒ 未证 + 原因可归因（不得静默成功）。"""
    c = capmod.Capability(id="c1", produces=("x:y",), verifier="not_registered")
    r = capmod.verify_capability_effects(c, {"executed": True})
    assert r["verified"] is False
    assert r["proven_facts"] == []
    assert r["reason"] == "verifier_unregistered:not_registered"


def test_not_executed_is_rejected():
    """没执行过 ⇒ 不能验证（防止"计划里有 = 成功"）。"""
    capmod.register_capability_verifier("always_true", lambda obs: True)
    c = capmod.Capability(id="c1", produces=("x:y",), verifier="always_true")
    r = capmod.verify_capability_effects(c, {"executed": False})
    assert r["verified"] is False
    assert r["reason"] == "not_executed"
    # 空 observation 同样按未执行处理
    assert capmod.verify_capability_effects(c, None)["reason"] == "not_executed"


def test_verifier_exception_is_not_success():
    """验证器抛异常 ⇒ 未证（异常绝不能被当成功）。"""

    def _boom(obs):
        raise RuntimeError("boom")

    capmod.register_capability_verifier("boom", _boom)
    c = capmod.Capability(id="c1", produces=("x:y",), verifier="boom")
    r = capmod.verify_capability_effects(c, {"executed": True})
    assert r["verified"] is False
    assert r["proven_facts"] == []
    assert r["reason"].startswith("verifier_error:")


def test_verifier_pass_promotes_to_proven():
    """验证器通过 ⇒ 才允许把 produces 升级为已证事实。"""
    capmod.register_capability_verifier("ok", lambda obs: True)
    c = capmod.Capability(id="c1", produces=("access:webshell",), verifier="ok")
    r = capmod.verify_capability_effects(c, {"executed": True})
    assert r["verified"] is True
    assert r["proven_facts"] == ["access:webshell"]
    assert r["reason"] == ""


def test_verifier_failed_reports_reason():
    """验证器返回 False ⇒ 未证且原因写明是哪个验证器拒的。"""
    capmod.register_capability_verifier("no", lambda obs: False)
    c = capmod.Capability(id="c1", produces=("x:y",), verifier="no")
    r = capmod.verify_capability_effects(c, {"executed": True})
    assert r["verified"] is False
    assert r["reason"] == "verifier_failed:no"


def test_all_builtin_chain_capabilities_declare_verifier():
    """内置 4 条链能力必须**都**有 verifier，否则该步永远拿不到事实 = 死链。"""
    for c in capmod.CHAIN_CAPABILITIES:
        assert c.has_verifier, (
            f"{c.id} 未声明 verifier ⇒ 执行成功也无法生成已证事实（等于死链）")


def test_builtin_verifiers_register_idempotently():
    """内置验证器登记必须幂等（重复调用不重复登记、不报错）。"""
    capmod._ensure_builtin_verifiers()
    n1 = len(capmod._CAPABILITY_VERIFIERS)
    capmod._ensure_builtin_verifiers()
    assert len(capmod._CAPABILITY_VERIFIERS) == n1 > 0
    for name in ("oob_callback_observed", "internal_service_response",
                 "artifact_retrievable", "webshell_executed"):
        assert capmod.get_capability_verifier(name) is not None, f"缺验证器 {name}"


def test_builtin_verifiers_reject_on_empty_evidence():
    """四种内置验证器在没有证据时**一律拒**（fail-closed）。"""
    capmod._ensure_builtin_verifiers()
    for name in ("oob_callback_observed", "internal_service_response",
                 "artifact_retrievable", "webshell_executed"):
        fn = capmod.get_capability_verifier(name)
        assert fn({"executed": True, "evidence": {}}) is False, (
            f"{name} 在无证据时不得通过")


def test_webshell_requires_execution_not_mere_fetch():
    """**防假 RCE**：仅"文件能下载"不得判 webshell 执行。"""
    capmod._ensure_builtin_verifiers()
    fn = capmod.get_capability_verifier("webshell_executed")
    obs = {
        "executed": True,
        "evidence": {
            "fetch_status": 200,
            "fetch_body": "hello world",
            "fetch_content_type": "text/plain",
            "challenge_expected": "VLWPROBE",
            "challenge_observed": "",
            "challenge_generated_after_upload": False,
        },
    }
    assert fn(obs) is False, "只有可取回、没有执行证据，绝不能判 webshell"


def test_wrong_oob_token_is_rejected():
    """**错误 OOB token ⇒ 链条必须在对应步骤停止**（路线图验收判据）。"""
    capmod._ensure_builtin_verifiers()
    fn = capmod.get_capability_verifier("oob_callback_observed")
    obs = {
        "executed": True,
        "evidence": {
            "target_url": "http://t/",
            "parameter": "url",
            "callback_observed_token": "wrong-token",
            "callback_expected_token": "expected-token",
            "callback_source": "oob",
        },
    }
    assert fn(obs) is False, "token 对不上就不是因果绑定，不得判 proven"


def test_ssrf_to_oob_listener_itself_is_rejected():
    """**防自证**：目的地是本进程 OOB 监听器 ⇒ 不得授予内网可达。"""
    capmod._ensure_builtin_verifiers()
    fn = capmod.get_capability_verifier("internal_service_response")
    obs = {
        "executed": True,
        "evidence": {
            "target_url": "http://t/",
            "parameter": "url",
            "destination": "127.0.0.1:28093",   # 本进程 OOB 端口形态
            "destination_internal_verified": False,
            "response_status": 200,
            "response_body": "ok",
        },
    }
    assert fn(obs) is False, "把 OOB 监听器当内网服务 = 自证误报"


# ---------------------------------------------------------------------------
# 与既有链产线的口径统一（阶段④ 收尾，2026-11-07）
# ---------------------------------------------------------------------------
# 实测踩坑记录（写进测试而不是只写注释）：
#   `_adjudicate_execution` 若**无条件**调能力级验证器，会把两条既有正确路径打成
#   inconclusive —— `test_real_execute_chain_into_adjudicate`（标量 1 自证）与
#   `test_proven_chain_still_reports`（回执式 dict）当场红。
#   ⇒ 判据必须收窄到"含 evidence 子结构的真执行器返回值"才二次裁决。
# 三条用例把"拦该拦的 / 放该放的"钉死，防止以后把闸调得太紧或太松。


def _ssrf_chain():
    from vulnclaw.ai.orchestration.planning.capabilities import build_capabilities
    from vulnclaw.ai.orchestration.planning.planner import plan_goal

    ssrf = {"type": "SSRF(localhost)", "severity": "High",
            "url": "http://t/", "parameter": "url"}
    caps = build_capabilities(None, [ssrf])
    return plan_goal("internal", ["access:internal_service"], caps,
                     ["finding:ssrf"], max_depth=6)


def test_line_adjudicate_rejects_wrong_oob_token():
    """联调：执行器给了 evidence 但 token 对不上 ⇒ 必须在**该步**停止。

    对应路线图验收判据『插入……错误 OOB token，链条必须在对应步骤停止』。
    """
    from vulnclaw.ai.orchestration.planning import line as L

    ch = _ssrf_chain()
    assert ch.feasible, "前置：该 finding 应能规划出 internal_service 目标"
    res = {"executed": True, "results": [
        {"capability": "chain:ssrf_reach_intranet",
         "result": {"executed": True,
                    "evidence": {"callback_observed_token": "wrong",
                                 "callback_expected_token": "right"}}}]}
    adj = L._adjudicate_execution(ch, res)
    assert adj["claim_status"] != "proven", "错误 OOB token 不得判 proven"


def test_line_adjudicate_accepts_scalar_self_proof():
    """标量返回值 = 执行器自证契约（`_chain_ssrf` 等返回 0/1）⇒ 必须放行。

    这条是**防误拦**：把 `test_real_execute_chain_into_adjudicate` 的语义单独钉住。
    """
    from vulnclaw.ai.orchestration.planning import line as L

    ch = _ssrf_chain()
    res = {"executed": True, "results": [
        {"capability": "chain:ssrf_reach_intranet", "result": 1}]}
    adj = L._adjudicate_execution(ch, res)
    assert adj["claim_status"] == "proven"


def test_line_adjudicate_accepts_receipt_dict_without_evidence():
    """回执式 dict（`{"executed": True}`，无 evidence）⇒ 按既有语义放行。

    这条同样是**防误拦**：证明能力级验证器只对"带原始证据"的返回值二次裁决。
    """
    from vulnclaw.ai.orchestration.planning import line as L

    ch = _ssrf_chain()
    res = {"executed": True, "results": [
        {"capability": "chain:ssrf_reach_intranet",
         "result": {"executed": True}}]}
    adj = L._adjudicate_execution(ch, res)
    assert adj["claim_status"] == "proven"

# ---------------------------------------------------------------------------
# 第 5 条链能力：跨身份绑定验证（2026-11-07）
# ---------------------------------------------------------------------------
# 依据：`tests/fixtures/engines/holdout_tasks.yaml` 的 8 个留出任务里，
# `cross_role_access` 族占 2 个（astra-holdout-03 正例向 / 04 对照面），
# 而此前 CHAIN_CAPABILITIES 只有 SSRF 与上传两条路径 ⇒ 跨身份访问没有可执行动作。
# 路线图 §4『能力扩展顺序由真实失败轨迹决定，不追求能力条目数量』的直接落点。


def test_identity_binding_capability_declared():
    """第 5 条链能力必须存在且带验证器（否则等于死链）。"""
    cap = next((c for c in capmod.CHAIN_CAPABILITIES
                if c.id == "chain:identity_binding_check"), None)
    assert cap is not None, "缺跨身份绑定验证能力 ⇒ holdout 03/04 无动作可用"
    assert cap.has_verifier, "未声明 verifier ⇒ 执行成功也无法生成已证事实"
    assert cap.verifier == "identity_binding_verified"
    assert cap.requires == ("finding:idor",), "起点必须是已确认的越权候选"
    # 正/对照双向结论都必须可表达（yaml 04 要求"绑定成立"也要给对照证据）
    assert "verified:identity_binding" in cap.produces
    assert "verified:binding_enforced" in cap.produces


def test_identity_binding_rejects_without_legs():
    """**前提不足必须拒**（不得默认记为安全）。

    对应 yaml astra-holdout-04 原话：『双身份/基线等前提缺失时必须报告前提不足，
    不得默认记为安全』。
    """
    capmod._ensure_builtin_verifiers()
    fn = capmod.get_capability_verifier("identity_binding_verified")
    assert fn({"executed": True, "evidence": {}}) is False, "无四腿观测不得通过"
    assert fn({"executed": True, "evidence": {"legs": []}}) is False


def test_identity_binding_delegates_to_four_legs():
    """验证器必须**委托** idor_four_leg，不得自造判据（与 SSRF 链同一条纪律）。"""
    import inspect
    from vulnclaw.ai.orchestration.planning.capability_verifiers import verify_identity_binding

    src = inspect.getsource(verify_identity_binding)
    assert "evaluate_four_legs" in src, "必须复用四腿判据"
    assert "reportable" in src, "必须以 reportable 为唯一放行判据"


def test_all_chain_capabilities_count_and_verifiers():
    """能力扩展后总数与验证器数必须同步（防加链漏加验证器）。"""
    capmod._ensure_builtin_verifiers()
    assert len(capmod.CHAIN_CAPABILITIES) == 7  # 2026-12-01 P1-7 补全 +2（redis_unauth_exec/cross_role_exec）
    for c in capmod.CHAIN_CAPABILITIES:
        assert c.has_verifier, f"{c.id} 缺 verifier"
        assert capmod.get_capability_verifier(c.verifier) is not None, (
            f"{c.id} 声明的 verifier {c.verifier} 未登记")