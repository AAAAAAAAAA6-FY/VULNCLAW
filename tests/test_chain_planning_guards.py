# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""A3 攻击链规划/执行守卫（2026-11-05 修复轮）。

本文件的每一条都对应一个**曾真实存在**的缺陷，且都能靠删掉对应修复变红。
口径统一为一条红线：**执行过 ≠ 证明成立；没有证据的步不得进链、不得派发、不得入账。**

覆盖清单：
  · P0-3 事实归一（`canonical_facts`）：大小写/别名不一致 ⇒ 规划器永远产不出 chain:* 步骤
  · P0-2 种子过滤：误报 / 疑似型无原生信号的 finding 不得当链的前提
  · P0-1a 裁决两读：`execute_chain` 的 `{"capability","result"}` 形态必须被裁决侧读懂
  · P0-1c 执行器返回 0 不得算成功（此前成功分支恒真）
  · P0-1b proven 闸：真执行开启时未 proven 的链**不得**入报告
  · P1-1 seed 转发：执行器拿到 origin finding 的真实 url/param/evidence（转发≠编造）
  · P1-2 severity 分档：不得再用常量 High 冒充评估结论
  · P2-1 OOB 因果绑定：中间步的回连标记必须被末步判据消费
  · P2-4 兜底派发也必须有证据闸（能力图解析失败时闸不得静默失效）
  · D-7 upload 与 LFI 别名拆槽（`finding:upload` 必须保留）

全部离线：HTTP 一律打桩，不碰真目标。
"""

import asyncio
import hashlib

import pytest

from vulnclaw.ai.orchestration.planning.capabilities import (
    Capability,
    canonical_facts,
    build_capabilities,
    parse_chain_paths,
    seed_is_usable,
)
from vulnclaw.ai.orchestration.planning.chain_verifier import execute_chain, verify_chain
from vulnclaw.ai.orchestration.planning.planner import AttackChain, ChainStep, plan_goal

SSRF = {"type": "SSRF", "url": "http://t/f?u=1", "parameter": "u",
        "evidence": "回显 http://127.0.0.1:6379/"}
UPLOAD = {"type": "文件上传", "url": "http://t/upload",
          "evidence": "上传成功 http://t/uploads/a.php"}


# ============================================================
# P0-3：事实归一（唯一真源 canonical_facts）
# ============================================================
def test_canonical_facts_normalizes_case_and_expands_aliases():
    """归一必须：小写化 + 仅 finding: 前缀做别名展开 + 丢弃空串。"""
    got = canonical_facts(["finding:SSRF", "role=Admin", "  visited:/A ", "", None])
    assert got == frozenset({"finding:ssrf", "role=admin", "visited:/a"})
    # 非 finding: 前缀**不**做别名展开（不然 role/token 会被乱解释）
    assert canonical_facts(["access:t"]) == frozenset({"access:t"})
    assert canonical_facts([]) == frozenset()


def test_planner_reaches_chain_steps_end_to_end():
    """P0-3 的**行为级**断言：SSRF finding 必须能规划出 chain:* 步骤。

    修复前（produce_index 用原样串）：后向搜索找不到 `finding:SSRF` 的产出方
    ⇒ feasible=False，blocked_reason「无从获得的目标事实: access:internal_service」。
    """
    caps = build_capabilities(None, [SSRF])
    ch = plan_goal("internal", ["access:internal_service"], caps,
                   ["finding:ssrf"], max_depth=6)
    assert ch.feasible, "SSRF 前置下必须能规划出内网访问链（P0-3 未修复即在此红）"
    assert not ch.blocked_reason
    assert [s.capability_id for s in ch.steps] == [
        "chain:ssrf_reach_intranet", "chain:ssrf_internal_access"]
    # 规划出来的链必须能自证闭合（否则规划器与校验器两套口径）
    assert verify_chain(ch, caps, ["finding:ssrf"])["ok"] is True


def test_planner_and_verifier_share_one_fact_dialect():
    """同一批事实，规划器认为可行 ⇒ 校验器必须也认为闭合（口径不得分裂）。"""
    caps = build_capabilities(None, [SSRF])
    # 初始事实用**原样大小写**写法，目标用规范写法 —— 两处都必须消掉
    ch = plan_goal("g", ["access:internal_service"], caps, ["Finding:SSRF"], max_depth=6)
    assert ch.feasible
    assert verify_chain(ch, caps, ["Finding:SSRF"])["ok"] is True


def test_blocking_facts_does_not_misreport_reachable_facts():
    """可达闭包也必须归一：否则会把"其实可达"的事实报成阻塞项（原因与事实相反）。"""
    caps = build_capabilities(None, [SSRF])
    from vulnclaw.ai.orchestration.planning.planner import blocking_facts

    blockers = blocking_facts(["access:internal_service"], ["finding:SSRF"], caps)
    assert blockers == [], "SSRF finding 已确立前置 ⇒ 目标不应被报成封锁"


# ============================================================
# P0-2：种子过滤（误报 / 疑似型无原生信号不得当链的前提）
# ============================================================
@pytest.mark.parametrize("bad", [
    dict(SSRF, is_false_positive=True),
    dict(SSRF, verdict="refute"),
    dict(SSRF, ai_verdict="非漏洞"),
    dict(SSRF, fp_confirmed=True),
])
def test_false_positive_seed_is_unusable(bad):
    """显式误报信号 ⇒ 不得成为链的前提（前提是假的会污染后面每一步）。"""
    assert seed_is_usable(bad) is False
    caps = build_capabilities(None, [bad])
    assert not [c for c in caps if c.kind == "finding"], (
        "误报 finding 仍进了能力图 ⇒ 会被当成已确立的前置事实")
    paths = parse_chain_paths(capabilities=[], findings=[bad])
    assert paths == [], "误报 finding 仍解析出了依赖路径 ⇒ 闸没生效"


def test_suspected_seed_needs_native_signal():
    """「疑似」型：无原生信号 ⇒ 不可用；有原生信号（如 exploited）⇒ 可用。"""
    assert seed_is_usable({"type": "疑似 SSRF", "url": "http://t/f"}) is False
    assert seed_is_usable({"type": "suspected SSRF", "url": "http://t/f"}) is False
    assert seed_is_usable({"type": "疑似 SSRF", "url": "http://t/f",
                           "exploited": True}) is True


def test_normal_seed_still_usable():
    """不能因为加闸把正常候选也清零（否则 A3 产线恒为空）。"""
    assert seed_is_usable(SSRF) is True
    assert seed_is_usable(UPLOAD) is True
    assert seed_is_usable({}) is False
    assert seed_is_usable(None) is False
    assert seed_is_usable({"type": ""}) is False


# ============================================================
# P0-1a：裁决侧必须读懂 execute_chain 的真实结果形态
# ============================================================
class _Chain:
    id = "chain1"


def test_adjudicate_reads_wrapped_result_shape():
    """真执行形态 `{"capability": id, "result": {...}}` 必须被判 proven。

    修复前只读扁平 `r["executed"]` ⇒ 真执行路径下每一步都读不到 ⇒ 全判 inconclusive
    ⇒ 整链永不 proven（"接上了却永远证明不了"）。
    """
    from vulnclaw.ai.orchestration.planning import line as L

    res = {"executed": True, "results": [
        {"capability": "a", "result": {"executed": True}},
        {"capability": "b", "result": {"executed": True}},
    ]}
    r = L._adjudicate_execution(_Chain(), res)
    assert r["claim_status"] == "proven"
    assert r["strength"] == "executed_once"


def test_adjudicate_wrapped_failure_is_not_proven():
    """包裹形态里某步为假 ⇒ 不得 proven，且失败步要能被点名。"""
    from vulnclaw.ai.orchestration.planning import line as L

    res = {"executed": True, "results": [
        {"capability": "a", "result": {"executed": True}},
        {"capability": "b", "result": {"executed": False,
                                       "reason": "executor_proved_nothing"}},
    ]}
    r = L._adjudicate_execution(_Chain(), res)
    assert r["claim_status"] != "proven"
    assert "b" in r["failed_steps"]


def test_adjudicate_error_inside_result_counts_as_failure():
    from vulnclaw.ai.orchestration.planning import line as L

    res = {"executed": True, "results": [
        {"capability": "a", "result": {"executed": True, "error": "boom"}},
    ]}
    assert L._adjudicate_execution(_Chain(), res)["claim_status"] != "proven"


def test_adjudicate_flat_shape_still_supported():
    """扁平形态（既有测试/外部调用方）不得被这次修复破坏。"""
    from vulnclaw.ai.orchestration.planning import line as L

    res = {"executed": True, "results": [
        {"capability": "a", "executed": True},
        {"capability": "b", "executed": True},
    ]}
    assert L._adjudicate_execution(_Chain(), res)["claim_status"] == "proven"


# ============================================================
# P0-1c：执行器返回 0 不得算成功（原成功分支恒真）
# ============================================================
class _Step:
    capability_id = "chain:ssrf_internal_access"
    path = ""
    requires = ()
    produces = ()


def test_runner_zero_result_is_not_success():
    """执行器契约是"返回成立步数（0/1）"，返回 0 必须记未成立。

    修复前：只要没抛异常就 `executed=True` ⇒ "什么都没证明"被记成"执行成功"。
    """
    from vulnclaw.ai.orchestration.planning import line as L

    class _O:
        async def _chain_ssrf(self, f):
            return 0

    r = asyncio.run(L._make_step_runner(_O())(_Step()))
    assert r["executed"] is False
    assert "executor_proved_nothing" in r["reason"]


def test_runner_positive_result_is_success():
    from vulnclaw.ai.orchestration.planning import line as L

    class _O:
        async def _chain_ssrf(self, f):
            return 1

    r = asyncio.run(L._make_step_runner(_O())(_Step()))
    assert r["executed"] is True


@pytest.mark.parametrize("value,expect", [
    (None, False), ({}, False), ("ok", False), ([], False),
    (False, False), (0, False), (0.0, False),
    (True, True), (1, True), ({"ok": True}, True), ({"executed": True}, True),
    ({"executed": False}, False),
])
def test_outcome_predicate_is_fail_closed(value, expect):
    """判据必须 fail-closed：执行器没明确表态 ⇒ 一律不算成立。"""
    from vulnclaw.ai.orchestration.planning.line import _outcome_is_proven

    assert _outcome_is_proven(value) is expect


# ============================================================
# P0-1b：proven 闸真的拦住未证明的链（此前 proven_ids 算了不用）
# ============================================================
class _Stub:
    def __init__(self):
        self.target = "http://t"
        self.session = None
        self._recon_brief = {"target": "http://t", "business_ir": _IR}
        self.findings = []
        self.added = []
        self._pending_review = []

    def _add_finding(self, f):
        self.added.append(f)

    def _pending_review_add(self, kind="finding", reason="", finding=None,
                            hint="", extra=None):
        from vulnclaw.core.pending_review import build_entry

        e = build_entry(kind=kind, reason=reason, finding=finding, hint=hint,
                        extra=extra, review_id="RV-%04d" % (len(self._pending_review) + 1))
        self._pending_review.append(e)
        return e


_IR = {
    "target": "http://t", "version": "ir-1",
    "endpoints": [
        {"id": "admin", "method": "GET", "path": "/admin", "params": [],
         "auth": {"required": True, "role": "root"}, "effects": [], "idempotent": True},
    ],
    "transitions": [],
    # 目标事实必须能被 SSRF 前置 + 链能力满足，否则 plan_chains 无可闭合链，
    # 本组用例就测不到入账/台账分支（会变成空跑通过的假守卫）。
    "goals": [{"id": "internal_access",
               "requires_facts": ["access:internal_service"]}],
}


def _all_on_flags(name, default):
    """开关全开，但**数值开关必须给真实数值**。

    坑（本文件第一版踩过）：`_flag` 对 `chain_planner_max_depth` 也返回 True ⇒
    `int(True) == 1` ⇒ 两步链被深度上限 1 直接截断 ⇒ 用例"零产出"假失败，
    而生产代码其实是对的。数值开关一律显式给值。
    """
    if name == "chain_planner_max_chains":
        return 5
    if name == "chain_planner_max_depth":
        return 8
    if name in ("chain_planner_auto_report", "chain_planner_allow_real",
                "chain_planner_allow_side_effect", "chain_planner_enabled"):
        return True
    return default


@pytest.mark.asyncio
async def test_auto_report_but_unproven_chain_goes_to_pending(monkeypatch):
    """auto=True + allow_real=True + 执行器**什么都没证明** ⇒ 绝不入报告。

    这是 P0-1b 的行为级断言：`proven_ids` 算出后必须真的参与裁决。
    """
    from vulnclaw.ai.orchestration.planning import line as L

    monkeypatch.setattr(L, "_flag", _all_on_flags)
    # runner 全部返回 0（执行器无法证明任何一步）
    monkeypatch.setattr(L, "_make_step_runner",
                        lambda orch, seed=None: _zero_runner)
    stub = _Stub()
    stub.findings = [SSRF]
    made = await L.run_chain_planner_line(stub)
    assert made == 0, "未 proven 却入报告 ⇒ proven 闸形同虚设"
    assert stub.added == []
    assert stub._pending_review, "未 proven 的链既不进报告也不进台账 = 静默消失"
    e = stub._pending_review[0]
    assert e["reason"] == "chain_executed_unproven"
    assert e["extra"]["dry_run_only"] is False
    assert e["reason_cn"] and e["reason_cn"] != "chain_executed_unproven"
    assert e["hint"].strip()


async def _zero_runner(step):
    return {"executed": False, "capability": getattr(step, "capability_id", ""),
            "reason": "executor_proved_nothing"}


@pytest.mark.asyncio
async def test_proven_chain_still_reports(monkeypatch):
    """正对照：执行器真的证明每步 ⇒ auto 分支照旧入报告（闸不能把对的也拦掉）。"""
    from vulnclaw.ai.orchestration.planning import line as L

    monkeypatch.setattr(L, "_flag", _all_on_flags)
    monkeypatch.setattr(L, "_make_step_runner",
                        lambda orch, seed=None: _one_runner)
    # 真执行必须过 danger_guard（合规模式下 `exploit_chain` 默认 deny）。
    # 本用例测的是"proven 的链会不会被错误拦截"，故这里模拟**已授权**放行；
    # deny 路径由 test_auto_report_but_unproven_chain_goes_to_pending 与
    # test_execute_chain_three_gates 各自钉住。
    monkeypatch.setattr("vulnclaw.core.danger_guard.guard.require_approval",
                        lambda op, detail="": True)
    stub = _Stub()
    stub.findings = [SSRF]
    made = await L.run_chain_planner_line(stub)
    assert made == len(stub.added) and made >= 1
    assert stub.added[0]["source"] == "chain_planner"


async def _one_runner(step):
    return {"executed": True, "capability": getattr(step, "capability_id", "")}


# ============================================================
# P1-1：seed 转发（执行器必须拿到真实 url/param/evidence）
# ============================================================
def test_seed_forwards_origin_finding_values():
    """有 origin finding ⇒ 转发其真实取值；没有 ⇒ 留空（绝不编造）。"""
    from vulnclaw.ai.orchestration.planning import line as L

    seed = {"url": "http://t/f?u=1", "parameter": "u", "evidence": "回显 127.0.0.1:6379"}
    got = L._step_to_finding_seed(_Step(), seed)
    assert got["url"] == "http://t/f?u=1"
    assert got["parameter"] == "u"
    assert got["evidence"] == "回显 127.0.0.1:6379"
    # 无来源 ⇒ 三项全空（既不编造，也不冒充）
    bare = L._step_to_finding_seed(_Step())
    assert bare["url"] == "" and bare["parameter"] == "" and bare["evidence"] == ""


def test_seed_lookup_finds_origin_by_requires():
    """链首步 requires 由哪条 finding 确立 ⇒ 那就是 origin（找不到就 None）。"""
    from vulnclaw.ai.orchestration.planning import line as L

    ch = AttackChain(id="c", goal="g", steps=[
        ChainStep(capability_id="chain:ssrf_internal_access",
                  requires=("finding:ssrf",), produces=("access:internal_service",))])
    assert L._seed_finding_for_chain(ch, [UPLOAD, SSRF]) is SSRF
    assert L._seed_finding_for_chain(ch, [UPLOAD]) is None
    # 误报的 origin 不得被选中（与 P0-2 同闸）
    assert L._seed_finding_for_chain(ch, [dict(SSRF, is_false_positive=True)]) is None


# ============================================================
# P1-2：severity 分档（不得用常量冒充评估结论）
# ============================================================
def _chain_with(produces):
    return AttackChain(id="c", goal="g", feasible=True, cost=1.0, steps=[
        ChainStep(capability_id="chain:x", requires=("finding:ssrf",),
                  produces=tuple(produces))])


@pytest.mark.parametrize("produces,expect", [
    (("access:webshell",), "High"),
    (("access:internal_service",), "High"),
    (("written:user",), "High"),
    (("finding:upload_exec",), "Medium"),
    (("role=admin",), "Medium"),
    (("token:session",), "Medium"),
    (("visited:/x",), "Low"),])
def test_severity_reflects_demonstrated_impact(produces, expect):
    from vulnclaw.ai.orchestration.planning.line import chains_to_findings

    f = chains_to_findings([_chain_with(produces)], target="http://t")[0]
    assert f["severity"] == expect
    # 候选链是干跑闭合 ⇒ 不得给 Critical（严重性不能跑在证据前面）
    assert f["severity"] != "Critical"


def test_severity_is_title_five_tier():
    """存储约定：必须是 Title 五档之一（`tests/test_severity_hygiene.py` 同口径）。"""
    from vulnclaw.ai.orchestration.planning.line import chains_to_findings

    TITLE5 = {"Critical", "High", "Medium", "Low", "Info"}
    for produces in (("access:webshell",), ("role=admin",), ("visited:/x",)):
        assert chains_to_findings([_chain_with(produces)])[0]["severity"] in TITLE5


# ============================================================
# P2-1：OOB 因果绑定必须被末步判据消费
# ============================================================
@pytest.mark.asyncio
async def test_ssrf_final_step_without_oob_token_yields_nothing(monkeypatch):
    """无已确认回连标记 ⇒ 因果绑定缺 ⇒ **不得**产出 finding（fail-closed）。"""
    import vulnclaw.ai.orchestration.phases.phases_executor as pe

    async def _get(url, **kw):
        return (200, "redis_version:7.0.0", {})

    monkeypatch.setattr("vulnclaw.core.utils.async_get", _get)
    monkeypatch.setattr("vulnclaw.core.settings.settings.max_intranet_addrs", 3,
                        raising=False)

    class _O:
        session = None
        target = "http://t"
        added = []

        def _add_finding(self, f):
            self.added.append(f)

    n = await pe._chain_ssrf(_O(), dict(SSRF))
    assert n == 0 and _O.added == []


@pytest.mark.asyncio
async def test_ssrf_final_step_consumes_confirmed_oob_token(monkeypatch):
    """有已确认 token ⇒ 判据拿到因果绑定 ⇒ 才允许产出（且严重性按已证命题）。"""
    import vulnclaw.ai.orchestration.phases.phases_executor as pe

    async def _get(url, **kw):
        return (200, "redis_version:7.0.0", {})

    monkeypatch.setattr("vulnclaw.core.utils.async_get", _get)
    monkeypatch.setattr("vulnclaw.core.settings.settings.max_intranet_addrs", 3,
                        raising=False)

    class _O:
        session = None
        target = "http://t"
        added = []

        def _add_finding(self, f):
            self.added.append(f)

    n = await pe._chain_ssrf(_O(), dict(SSRF, chain_oob_reach_confirmed=True,
                                        chain_oob_token="tok-abc123"))
    assert n == 1
    f = _O.added[-1]
    assert f["chain_proof"]["claim_id"] == "internal_service_reached"
    assert f["severity"] == "High"


@pytest.mark.asyncio
async def test_ssrf_unconfirmed_flag_alone_is_not_enough(monkeypatch):
    """只置了 confirmed 标志但没有 token ⇒ 仍不得产出（缺 token 就是缺绑定）。"""
    import vulnclaw.ai.orchestration.phases.phases_executor as pe

    async def _get(url, **kw):
        return (200, "redis_version:7.0.0", {})

    monkeypatch.setattr("vulnclaw.core.utils.async_get", _get)
    monkeypatch.setattr("vulnclaw.core.settings.settings.max_intranet_addrs", 3,
                        raising=False)

    class _O:
        session = None
        target = "http://t"
        added = []

        def _add_finding(self, f):
            self.added.append(f)

    n = await pe._chain_ssrf(_O(), dict(SSRF, chain_oob_reach_confirmed=True))
    assert n == 0 and _O.added == []


# ============================================================
# P2-4：兜底派发也必须有证据闸（能力图失败时闸不得静默失效）
# ============================================================
@pytest.mark.asyncio
async def test_fallback_dispatch_applies_evidence_gate(monkeypatch):
    """能力图解析不出路径 ⇒ 走兜底；兜底**也**必须跳过不可用种子。"""
    from vulnclaw.ai.orchestration.planning import capabilities as capmod
    from vulnclaw.ai.orchestration.phases import phases_executor as pe
    from vulnclaw.core.settings import settings

    monkeypatch.setattr(settings, "enable_chain_router", True, raising=False)
    monkeypatch.setattr(capmod, "parse_chain_paths", lambda **kw: [])

    class _Stub2:
        session = None
        target = "http://t"
        _recon_brief = {}

        def __init__(self, findings):
            self.findings = findings
            self.calls = []          # 实例级（类属性会被多个用例共享 ⇒ 假通过/假失败）

        def _add_finding(self, f):
            pass

        async def _chain_ssrf(self, finding):
            self.calls.append(("ssrf", finding))
            return 1

        async def _chain_upload(self, finding):
            self.calls.append(("upload", finding))
            return 1

    # ① 正常 finding ⇒ 照旧派发（零回归）
    ok = _Stub2([SSRF])
    await pe._run_chain_router(ok)
    assert [c[0] for c in ok.calls] == ["ssrf"]

    # ② 误报 finding ⇒ 兜底也**不**派发（修复前这里一定会调 _chain_ssrf）
    bad = _Stub2([dict(SSRF, is_false_positive=True)])
    await pe._run_chain_router(bad)
    assert bad.calls == [], "兜底分支没有证据闸 ⇒ 越不确定的时候闸越松"

    # ③ 疑似型无原生信号 ⇒ 同样不派发
    sus = _Stub2([dict(SSRF, type="疑似 SSRF")])
    await pe._run_chain_router(sus)
    assert sus.calls == []


# ============================================================
# D-7：upload 与 LFI 别名拆槽（finding:upload 必须保留）
# ============================================================
def test_alias_split_keeps_upload_and_separates_lfi():
    """`finding:upload` 必须保留（既有路径依赖它）；LFI 不得再顶替 upload 槽。"""
    assert "finding:upload" in canonical_facts(["finding:文件上传"])
    assert "finding:upload" in canonical_facts(["finding:文件上传-产物可取回"])
    assert "finding:lfi" in canonical_facts(["finding:文件包含-LFI(../../etc/passwd)"])
    # 拆槽的本质：LFI **不**再被当成 upload（两者前提不同：回执/哈希 vs 可读路径）
    assert "finding:upload" not in canonical_facts(["finding:文件包含-LFI"])
    # SSRF 别名不受影响
    assert "finding:ssrf" in canonical_facts(["finding:SSRF-Redis未授权"])


def test_lfi_finding_no_longer_satisfies_upload_path():
    """行为级：LFI finding 不得解析出 upload 依赖路径（否则前提被偷换）。"""
    lfi = {"type": "文件包含-LFI(../../etc/passwd)", "url": "http://t/dl?f=1"}
    paths = parse_chain_paths(capabilities=[], findings=[lfi])
    goals = {p["goal"] for p in paths}
    assert "chain:upload_exec_impact" not in goals, (
        "LFI finding 顶替了 upload 槽 ⇒ 产物可取回/执行的前提被偷换")
    # 正对照：真上传 finding 仍能解析出 upload 链
    up = {"type": "文件上传", "url": "http://t/up",
          "evidence": "上传成功 http://t/uploads/a.php"}
    assert "chain:upload_exec_impact" in {
        p["goal"] for p in parse_chain_paths(capabilities=[], findings=[up])}


# ============================================================
# 回归：既有导出面与真实 execute_chain 集成
# ============================================================
@pytest.mark.asyncio
async def test_real_execute_chain_into_adjudicate(monkeypatch):
    """端到端：真 `execute_chain` → `_adjudicate_execution`，两步都成立才 proven。

    这条是 P0-1a 的集成版守卫：单测各自绿、接起来断掉，是这类缺陷的典型形态。
    """
    from vulnclaw.ai.orchestration.planning import line as L

    caps = build_capabilities(None, [SSRF])
    ch = plan_goal("internal", ["access:internal_service"], caps,
                   ["finding:ssrf"], max_depth=6)
    assert ch.feasible

    async def _ok_runner(step):
        return 1

    monkeypatch.setattr("vulnclaw.core.danger_guard.guard.require_approval",
                        lambda op, detail="": True)
    res = await execute_chain(ch, runner=_ok_runner,
                              initial_facts=["finding:ssrf"], caps=caps,
                              allow_real=True)
    assert res["executed"] is True
    adj = L._adjudicate_execution(ch, res)
    assert adj["claim_status"] == "proven", (
        "真执行结果经裁决后必须 proven（P0-1a 未修复时这里是 inconclusive）")


@pytest.mark.asyncio
async def test_real_execute_chain_zero_runner_never_proven(monkeypatch):
    """执行器全返回 0 ⇒ 整链绝不 proven（P0-1c + P0-1a 的联合守卫）。"""
    from vulnclaw.ai.orchestration.planning import line as L

    caps = build_capabilities(None, [SSRF])
    ch = plan_goal("internal", ["access:internal_service"], caps,
                   ["finding:ssrf"], max_depth=6)

    async def _zero(step):
        return 0

    monkeypatch.setattr("vulnclaw.core.danger_guard.guard.require_approval",
                        lambda op, detail="": True)
    res = await execute_chain(ch, runner=_zero,
                              initial_facts=["finding:ssrf"], caps=caps,
                              allow_real=True)
    adj = L._adjudicate_execution(ch, res)
    assert adj["claim_status"] != "proven"
    assert set(adj["failed_steps"]) == {"chain:ssrf_reach_intranet",
                                        "chain:ssrf_internal_access"}


def test_public_exports_intact():
    """导出面不得缩水（既有调用方按名导入）。"""
    import vulnclaw.ai.orchestration.planning as P

    for name in ("Capability", "build_capabilities", "produce_index",
                 "read_capabilities", "ChainStep", "AttackChain", "plan_goal",
                 "plan_chains", "blocking_facts", "verify_chain", "dry_run",
                 "execute_chain", "CHAIN_VULN_TYPE", "chains_to_findings",
                 "initial_facts_for", "run_chain_planner_line"):
        assert name in P.__all__, "%s 从导出面消失" % name
    from vulnclaw.ai.orchestration.planning.capabilities import __all__ as cap_all

    for name in ("canonical_facts", "seed_is_usable", "CHAIN_CAPABILITIES",
                 "parse_chain_paths", "path_is_evidence_backed"):
        assert name in cap_all, "%s 未导出" % name


def test_step_pool_requires_still_evidence_gated():
    """既有证据闸不得被本轮改动放松（无前置的动作不得当链上一步）。"""
    ghost = Capability(id="chain:no_req", kind="chain", requires=(),
                       produces=("access:root",))
    paths = parse_chain_paths(capabilities=[ghost], findings=[SSRF])
    for p in paths:
        assert ghost.id not in [s.capability_id for s in p["steps"]]
