# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""A3 链规划器回归（hermetic：零网络；真跑闸用假 runner + monkeypatch danger_guard）。

锁死的红线：
  * 不可行必须给原因，**绝不硬编造步骤**；
  * 不闭合的链**不准执行**；
  * 真跑需三重闸（闭合 → allow_real → danger_guard），默认走 dry-run。
"""
import pytest

from vulnclaw.ai.orchestration.planning import (
    CHAIN_VULN_TYPE,
    Capability,
    build_capabilities,
    chains_to_findings,
    dry_run,
    execute_chain,
    initial_facts_for,
    plan_chains,
    plan_goal,
    produce_index,
    read_capabilities,
    run_chain_planner_line,
    verify_chain,
)


def _ir():
    """观测：/api/role（需 user 角色，写）→ 可把角色提成 admin；/admin 需 admin。"""
    return {
        "target": "http://t", "version": "ir-1",
        "endpoints": [
            {"id": "login", "method": "POST", "path": "/login",
             "params": [{"name": "username", "in": "body"}],
             "auth": {"required": False, "role": None},
             "effects": [], "idempotent": False},
            {"id": "role", "method": "POST", "path": "/api/role",
             "params": [{"name": "role", "in": "body"}],
             "auth": {"required": True, "role": "user"},
             "effects": [{"entity": "user", "op": "write"}], "idempotent": False},
            {"id": "admin", "method": "GET", "path": "/admin", "params": [],
             "auth": {"required": True, "role": "admin"},
             "effects": [], "idempotent": True},
        ],
        "transitions": [
            {"from_state": "anon", "to_state": "user", "via_endpoint": "login",
             "preconditions": ["access:t"], "postconditions": ["role=user"]},
            {"from_state": "user", "to_state": "admin", "via_endpoint": "role",
             "preconditions": ["role=user"], "postconditions": ["role=admin"]},
        ],
        "goals": [{"id": "g_admin", "requires_facts": ["visited:/admin"]}],
    }


def _caps(**kw):
    return build_capabilities(_ir(), kw.pop("findings", None), **kw)


# ============================================================
# capabilities
# ============================================================
def test_build_capabilities_sources_and_determinism():
    caps = _caps(allow_side_effect=True)
    ids = [c.id for c in caps]
    assert ids == sorted(ids)                                  # 确定性排序
    assert "ep:role" in ids and "ep:admin" in ids and "tr:role" in ids
    ep_admin = next(c for c in caps if c.id == "ep:admin")
    assert ep_admin.requires == ("role=admin",) and ep_admin.produces == ("visited:/admin",)
    assert ep_admin.side_effect is False                       # GET
    ep_role = next(c for c in caps if c.id == "ep:role")
    assert ep_role.side_effect is True                         # POST = 写


def test_side_effect_gating_on_build_and_read():
    assert "ep:role" not in [c.id for c in _caps(allow_side_effect=False)]
    assert "ep:role" in [c.id for c in _caps(allow_side_effect=True)]
    caps = _caps(allow_side_effect=True)
    assert "ep:role" not in [c.id for c in read_capabilities(caps)]          # 默认只读
    assert "ep:role" in [c.id for c in read_capabilities(caps, allow_side_effect=True)]


def test_findings_become_capabilities():
    caps = build_capabilities(_ir(), [{"type": "越权访问", "url": "http://t/api/role"}],
                              allow_side_effect=True)
    fc = [c for c in caps if c.kind == "finding"]
    assert fc and "finding:越权访问" in fc[0].produces and "access:t" in fc[0].produces
    assert fc[0].cost == 0.0


def test_produce_index_sorted():
    idx = produce_index(_caps(allow_side_effect=True))
    assert "role=admin" in idx and [c.id for c in idx["role=admin"]] == sorted(
        c.id for c in idx["role=admin"])


# ============================================================
# planner
# ============================================================
def test_plan_feasible_chain_in_execution_order():
    caps = _caps(allow_side_effect=True)
    ch = plan_goal("g_admin", ["visited:/admin"], caps,
                   ["access:t", "role=user"], allow_side_effect=True)
    assert ch.feasible and not ch.blocked_reason
    assert [s.capability_id for s in ch.steps] == ["tr:role", "ep:admin"]
    assert ch.cost == 2.0 and 0 < ch.score <= 1.0
    assert ch.to_dict()["steps"][0]["requires"] == ["role=user"]


def test_plan_infeasible_gives_reason_never_invents_steps():
    caps = _caps(allow_side_effect=True)
    ch = plan_goal("g_root", ["role=root"], caps, ["access:t"], allow_side_effect=True)
    assert ch.feasible is False and ch.steps == []
    assert "role=root" in ch.blocked_reason


def test_plan_goal_without_facts():
    ch = plan_goal("empty", [], _caps(), [])
    assert ch.feasible is False and "未声明任何事实" in ch.blocked_reason


def test_plan_respects_depth_and_side_effect_gate():
    caps = _caps(allow_side_effect=True)
    assert plan_goal("g", ["visited:/admin"], caps, ["access:t", "role=user"],
                     allow_side_effect=True, max_depth=1).feasible is False
    # 不允许写动作时，tr:role 仍可用（非写），但若唯一通路是 POST 端点则不可行
    only_ep = [c for c in caps if c.kind == "ir_endpoint"]
    assert plan_goal("g", ["visited:/admin"], only_ep, ["access:t", "role=user"],
                     allow_side_effect=False).feasible is False


def test_plan_is_deterministic_and_cycle_safe():
    caps = _caps(allow_side_effect=True)
    first = plan_goal("g", ["visited:/admin"], caps, ["access:t", "role=user"],
                      allow_side_effect=True).to_dict()
    for _ in range(3):
        assert plan_goal("g", ["visited:/admin"], caps, ["access:t", "role=user"],
                         allow_side_effect=True).to_dict() == first
    # 互相前置的环：必须终止并判不可行（不硬编造、不死循环）
    cyc = [Capability(id="a", requires=("x",), produces=("y",)),
           Capability(id="b", requires=("y",), produces=("x",))]
    ch = plan_goal("cyc", ["x"], cyc, [], allow_side_effect=True)
    assert ch.feasible is False and ch.steps == []


def test_plan_chains_sorts_feasible_first_and_dedupes():
    caps = _caps(allow_side_effect=True)
    chains = plan_chains(ir=_ir(), capabilities=caps,
                         initial_facts=["access:t", "role=user"],
                         allow_side_effect=True,
                         goals=[("g_admin", ("visited:/admin",)), ("g_root", ("role=root",))])
    assert chains and chains[0].feasible and chains[0].goal == "g_admin"
    assert any(not c.feasible for c in chains)


# ============================================================
# verifier
# ============================================================
def test_verify_chain_closure_and_violations():
    caps = _caps(allow_side_effect=True)
    ch = plan_goal("g", ["visited:/admin"], caps, ["access:t", "role=user"],
                   allow_side_effect=True)
    ok = verify_chain(ch, caps, ["access:t", "role=user"])
    assert ok["ok"] and not ok["violations"] and len(ok["trace"]) == 2
    bad = verify_chain(ch, caps, ["access:t"])                 # 缺 role=user
    assert bad["ok"] is False
    assert bad["violations"][0]["missing"] == ["role=user"]
    assert bad["missing_goal"] == ["visited:/admin"]


def test_dry_run_never_executes():
    caps = _caps(allow_side_effect=True)
    ch = plan_goal("g", ["visited:/admin"], caps, ["access:t", "role=user"],
                   allow_side_effect=True)
    r = dry_run(ch, caps, ["access:t", "role=user"])
    assert r["dry_run"] is True and r["ok"] is True


@pytest.mark.asyncio
async def test_execute_chain_three_gates(monkeypatch):
    caps = _caps(allow_side_effect=True)
    ch = plan_goal("g", ["visited:/admin"], caps, ["access:t", "role=user"],
                   allow_side_effect=True)
    init = ["access:t", "role=user"]

    # 闸1：链不闭合 → 不执行
    r0 = await execute_chain(ch, runner=lambda s: "ok", initial_facts=["access:t"], allow_real=True)
    assert r0["executed"] is False and "未闭合" in r0["reason"]

    # 闸2：默认 dry-run（未开 allow_real）
    r1 = await execute_chain(ch, runner=lambda s: "ok", initial_facts=init)
    assert r1["executed"] is False and "dry-run" in r1["reason"]

    # 闸2'：开了 allow_real 但没给 runner
    r2 = await execute_chain(ch, initial_facts=init, allow_real=True)
    assert r2["executed"] is False and "runner" in r2["reason"]

    # 闸3：danger_guard 拒绝（默认 deny）
    monkeypatch.setattr("vulnclaw.core.danger_guard.guard.require_approval",
                        lambda op, detail="": False)
    r3 = await execute_chain(ch, runner=lambda s: "ok", initial_facts=init, allow_real=True)
    assert r3["executed"] is False and "danger_guard" in r3["reason"]

    # 三闸全过（模拟放行）→ 真跑；支持 async runner
    monkeypatch.setattr("vulnclaw.core.danger_guard.guard.require_approval",
                        lambda op, detail="": True)

    async def _runner(step):
        return f"ran:{step.capability_id}"

    r4 = await execute_chain(ch, runner=_runner, initial_facts=init, allow_real=True)
    assert r4["executed"] is True
    assert [x["result"] for x in r4["results"]] == ["ran:tr:role", "ran:ep:admin"]


@pytest.mark.asyncio
async def test_execute_chain_aborts_on_step_error(monkeypatch):
    caps = _caps(allow_side_effect=True)
    ch = plan_goal("g", ["visited:/admin"], caps, ["access:t", "role=user"],
                   allow_side_effect=True)
    monkeypatch.setattr("vulnclaw.core.danger_guard.guard.require_approval",
                        lambda op, detail="": True)

    def _boom(step):
        raise RuntimeError("step failed")

    r = await execute_chain(ch, runner=_boom, initial_facts=["access:t", "role=user"],
                            allow_real=True)
    assert r["executed"] is False and "执行中途失败" in r["reason"]


# ============================================================
# line（产线）
# ============================================================
class _Stub:
    def __init__(self, brief):
        self.target = "http://t"
        self.session = None
        self._recon_brief = brief
        self.findings = []
        self.added = []
        # 统一待复核台账（对齐 orchestrator.py:207 的真实字段与
        # `_pending_review_add` 的签名），否则 auto=False 路径无法被断言。
        self._pending_review = []
        self.pending_added = []

    def _add_finding(self, f):
        self.added.append(f)

    def _pending_review_add(self, kind="finding", reason="", finding=None,
                            hint="", extra=None):
        """与 `orchestrator._pending_review_add` 同签名；走真实 `build_entry`。

        用真实 build_entry（而不是手搓 dict）是为了让用例能断言 `reason_cn` /
        `hint` 的渲染结果 —— 这正是"新 reason 不会被渲染成空白"的守卫。
        """
        from vulnclaw.core.pending_review import build_entry
        e = build_entry(kind=kind, reason=reason, finding=finding, hint=hint,
                        extra=extra, review_id="RV-%04d" % (len(self._pending_review) + 1))
        self._pending_review.append(e)
        self.pending_added.append(e)
        return e


@pytest.mark.asyncio
async def test_line_default_not_reported(monkeypatch):
    """默认（auto=False）⇒ **不进报告**，但**不静默消失**：必须进待复核台账。"""
    monkeypatch.setattr("vulnclaw.ai.orchestration.planning.line._flag",
                        lambda name, default: default)          # 全部默认（auto=False）
    stub = _Stub({**_ir(), "target": "http://t"})
    stub._recon_brief = {"target": "http://t", "business_ir": _ir()}
    made = await run_chain_planner_line(stub)
    assert made == 0 and stub.added == []                       # 绝不 _add_finding
    assert stub._pending_review, "闭合链既不进报告也不进台账 = 静默消失"
    e = stub._pending_review[0]
    assert e["kind"] == "finding" and e["reason"] == "chain_dry_run_only"
    assert e["source"] == "chain_planner"
    assert e["type"].startswith(CHAIN_VULN_TYPE)
    assert e["reason_cn"] and e["reason_cn"] != "chain_dry_run_only"   # 有中文说明
    assert e["hint"].strip()                                   # 建议动作非空白
    assert e["extra"]["dry_run_only"] is True


@pytest.mark.asyncio
async def test_line_auto_report_and_fail_closed(monkeypatch):
    def _flag(name, default):
        if name == "chain_planner_auto_report":
            return True
        if name in ("chain_planner_allow_side_effect",):
            return True
        return default

    monkeypatch.setattr("vulnclaw.ai.orchestration.planning.line._flag", _flag)
    stub = _Stub(None)
    stub._recon_brief = {"target": "http://t", "business_ir": _ir()}
    stub.findings = [{"type": "信息泄露", "url": "http://t/api/role"}]
    made = await run_chain_planner_line(stub)
    assert made == 1 and len(stub.added) == 1
    assert stub.added[0]["source"] == "chain_planner"
    assert stub.added[0]["needs_verification"] is True
    # 畸形/空输入一律 fail-closed
    assert await run_chain_planner_line(_Stub(None)) == 0
    assert await run_chain_planner_line(_Stub({"business_ir": {}})) == 0
    assert initial_facts_for("http://t/x") == ["access:t"]
    assert initial_facts_for("") == []
    assert chains_to_findings([], target="http://t") == []
    # 不可行链不得变成 finding
    bad = plan_goal("g", ["role=root"], _caps(allow_side_effect=True), [])
    assert chains_to_findings([bad]) == []


# ============================================================================
# 默认值守卫（2026-10-16 重写）：默认配置下链式利用**不得**进报告
# ============================================================================
# 为什么必须钉住"默认 False"：本文件上面两条 line 用例都用 monkeypatch 把 `_flag`
# 打桩成「全返回 default」⇒ 它们**测不到** settings 里的真实默认值。结果是
# `CHAIN_PLANNER_AUTO_REPORT` 可以被静默改回 True，而"干跑闭合的链直接进报告"
# 这件事没有任何用例拦得住。
# 语义（2026-10-16 更正）：`line.py` 的 auto 分支只经过 `chain_verifier.dry_run()`，
# 而 dry_run 自述「只做谓词回放（**不发任何请求**）」⇒ 闭合**不是漏洞证据**。
# 候选 finding 恒带 `needs_verification=True`，但全仓没有任何消费者读它 ⇒
# 未真实执行的链会以普通 finding 进报告。故默认必须 False，改走待复核台账。
def test_default_config_does_not_report_chains():
    """读真实 settings 默认值，钉住 chain_planner_auto_report 默认为 False。

    注：单例是 `vulnclaw.core.settings.settings`（与 `planning/line.py` 取的是
    同一个对象）；`config/settings.py` 只导出 `settings/Settings`，**没有**
    `get_settings()`。这里同时断言**字段声明本身**的默认值，
    避免 env（.env / 进程环境）把断言变成环境相关。
    """
    from vulnclaw.config.settings import Settings
    from vulnclaw.core.settings import settings

    declared = Settings.model_fields["chain_planner_auto_report"].default
    assert declared is False, (
        "chain_planner_auto_report 的**声明默认值**必须是 False：干跑闭合只是"
        "谓词回放（chain_verifier.dry_run 不发任何请求），不是漏洞证据"
        "（planning/line.py 在 auto=True 时直接 _add_finding）"
    )
    assert settings.chain_planner_auto_report is False, (
        "运行时默认值必须是 False；若这里是 True，说明 env 覆盖了默认值"
    )


def test_default_flag_returns_false_for_auto_report():
    """不 monkeypatch，直接问 `_flag` 的真实默认：必须为 False。

    用 `default=True` 调用 ⇒ 断言的是 settings 的真实值，而不是兜底参数
    （否则默认值被改回 True 时用例仍会绿）。
    """
    from vulnclaw.ai.orchestration.planning.line import _flag
    assert _flag("chain_planner_auto_report", True) is False


def test_env_knob_still_can_enable(monkeypatch):
    """旋钮仍可**打开**（默认 False 不是硬编码，必须可被 env/设置覆盖）。"""
    from vulnclaw.core.settings import settings
    monkeypatch.setattr(settings, "chain_planner_auto_report", True, raising=False)
    from vulnclaw.ai.orchestration.planning.line import _flag
    assert _flag("chain_planner_auto_report", False) is True


def test_chain_planner_auto_report_is_declared_with_alias():
    """该键必须有 Field 声明 + env alias（否则是假旋钮：配了不生效）。"""
    import inspect
    from vulnclaw.config.settings import Settings
    src = inspect.getsource(Settings)
    assert "chain_planner_auto_report" in src
    _alias = "CHAIN_PLANNER_AUTO_REPORT"
    _q = chr(34)
    assert ("alias=" + _q + "CHAIN_PLANNER_AUTO_REPORT" + _q) in src


# ============================================================================
# 台账守卫（2026-10-16）：auto=False 时闭合链**不进 findings**、**必进**台账
# ============================================================================
@pytest.mark.asyncio
async def test_auto_off_chains_go_to_pending_review_not_findings(monkeypatch):
    """auto=False：链**不得**进 `orchestrator.findings`，但**必须**在 `_pending_review` 里。

    这条是"链不再静默消失"的守卫：删掉 `line.py` 的 `_pending_review_add` 调用，
    或把 auto 分支改回直接 `_add_finding`，本用例都会红。
    """
    def _flag(name, default):
        if name == "chain_planner_auto_report":
            return False                                        # 显式关掉自动入账
        return default

    monkeypatch.setattr("vulnclaw.ai.orchestration.planning.line._flag", _flag)
    stub = _Stub(None)
    stub._recon_brief = {"target": "http://t", "business_ir": _ir()}
    made = await run_chain_planner_line(stub)

    # ① 绝不进报告（_add_finding 与 findings 两条路径都必须干净）
    assert stub.added == [], "auto=False 时链不得 _add_finding"
    assert stub.findings == [], "auto=False 时链不得进入 orchestrator.findings"
    assert made == 0

    # ② 必须进待复核台账（每条闭合链一条）
    assert stub._pending_review, "闭合链既不进报告也不进台账 = 静默消失"
    assert len(stub._pending_review) == len(stub.pending_added)
    for e in stub._pending_review:
        assert e["reason"] == "chain_dry_run_only"
        assert e["kind"] == "finding"
        assert e["reason_cn"] and e["reason_cn"] != "chain_dry_run_only"
        assert e["hint"].strip()
        assert e["type"].startswith(CHAIN_VULN_TYPE)
