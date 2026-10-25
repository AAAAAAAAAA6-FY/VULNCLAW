# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""P1-10 守卫：门卫 G8 fail-closed + 动作契约三字段扩八字段（含**执行器真读契约**）。

为什么需要这个守卫（不是"补个测试"而是补一类缺口）
----------------------------------------------------
`docs/design/SYNTHESIS_EIGHT_TASKS.md:142` 对 P1-10 的验收口径里有一句最容易做假的要求：

    "契约加 when_to_use/evidence_shape/limitations/blast_radius/idempotency/
     max_calls_per_scan/expected_discriminating_result/requires_prerequisite，
     **安全限制必须由执行器读同一契约强制**"

"只写给人看"的契约是纯文档：把 `max_calls_per_scan: 3` 写进 YAML、执行器不读，
扫描照样调 30 次，而且**没有任何测试会红**。本文件因此把三件事钉死：

  A. 八字段**齐、非空、类型对**（结构面）；
  B. 执行器**真的读** `max_calls_per_scan` / `blast_radius` / `requires_prerequisite`
     并据此拦截（行为面）—— 用"调两次，第二次必须被拒"的可执行断言，不是读源码猜；
  C. **RED 对照**：把执行器的拦截逻辑删掉 ⇒ B 的那条断言必须真的失败。
     没有 C，B 可能只是"恰好因为别的原因通过了"。

另加两条本项的**领域约束**（设计文档 §4.3.2 明写、代码里必须能查到）：
  D. nuclei 的模板验证面必须限 `info/low/medium` 且排除 `intrusive`；
  E. `sqlmap` **不进首批也不进灰区** —— 断言它根本不在动作清单里，且执行器见到即拒。
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

from vulnclaw.core import adaptive_actions as aa

#: 八字段（**从被测模块取**，不是在这里另写一份 —— 另写一份就成了"两边各自维护"
#: 的老问题，契约加字段而守卫不知道）。
EIGHT = aa.ACTION_CONTRACT_FIELDS

#: 首批动作的键（设计文档 §4.3.2 的 6 行 + 明确"不进首批"的 sqlmap 作为反例）。
EXPECTED_ACTION_KEYS = {
    "controlled_http_diff",
    "endpoint_discovery",
    "path_enum",
    "template_scan",
    "engine_probe",
    "oob_verification",
}


# ======================================================================
# A. 结构面：八字段齐、非空、类型正确
# ======================================================================
def test_eight_field_tuple_is_exactly_the_designed_eight():
    """字段名集合必须与设计文档逐字一致（多一个少一个都是契约漂移）。"""
    assert set(EIGHT) == {
        "when_to_use", "evidence_shape", "limitations", "blast_radius",
        "idempotency", "max_calls_per_scan", "expected_discriminating_result",
        "requires_prerequisite",
    }
    assert len(EIGHT) == 8


def test_every_action_has_all_eight_fields_and_none_is_empty():
    """每个动作八字段齐全且无空值（空值 = 字段写了等于没写）。"""
    assert aa.ACTION_CONTRACT, "契约表为空：守卫会变成空跑"
    assert set(aa.ACTION_CONTRACT) == EXPECTED_ACTION_KEYS, (
        "首批动作集合与设计文档不一致：多出 %s，缺少 %s"
        % (sorted(set(aa.ACTION_CONTRACT) - EXPECTED_ACTION_KEYS),
           sorted(EXPECTED_ACTION_KEYS - set(aa.ACTION_CONTRACT))))
    for key, entry in aa.ACTION_CONTRACT.items():
        assert isinstance(entry, dict), "%s 的契约不是 dict" % key
        missing = [f for f in EIGHT if f not in entry]
        assert not missing, "%s 缺字段 %s" % (key, missing)
        extra = sorted(set(entry) - set(EIGHT))
        assert not extra, "%s 有契约外的多余字段 %s（八字段是封闭集合）" % (key, extra)
        for field in EIGHT:
            value = entry[field]
            assert value not in (None, "", [], {}), "%s.%s 为空值" % (key, field)


def test_every_action_field_has_correct_type():
    """类型必须对：bool 不是 int、int 不是 bool、blast_radius 在枚举内。"""
    for key, entry in aa.ACTION_CONTRACT.items():
        # when_to_use / evidence_shape / expected_discriminating_result：非空文本
        for field in ("when_to_use", "evidence_shape", "expected_discriminating_result"):
            assert isinstance(entry[field], str) and entry[field].strip(), \
                "%s.%s 必须是非空字符串" % (key, field)
        # limitations / requires_prerequisite：非空字符串列表
        for field in ("limitations", "requires_prerequisite"):
            value = entry[field]
            assert isinstance(value, list) and value, "%s.%s 必须是非空列表" % (key, field)
            assert all(isinstance(x, str) and x.strip() for x in value), \
                "%s.%s 内有非字符串或空串" % (key, field)
        # idempotency：**真 bool**（用 isinstance 而不是真值判断：1 不是 bool 语义）
        assert isinstance(entry["idempotency"], bool), \
            "%s.idempotency 必须是 bool，实际 %r" % (key, type(entry["idempotency"]))
        # max_calls_per_scan：int 且 > 0，且**不能是 bool**（True 是 int 的子类，这是经典坑）
        cap = entry["max_calls_per_scan"]
        assert isinstance(cap, int) and not isinstance(cap, bool), \
            "%s.max_calls_per_scan 必须是 int（bool 不算），实际 %r" % (key, type(cap))
        assert cap > 0, "%s.max_calls_per_scan 必须为正，实际 %r" % (key, cap)
        # blast_radius：枚举内
        assert entry["blast_radius"] in aa.BLAST_RADIUS_LEVELS, \
            "%s.blast_radius=%r 不在 %r 内" % (
                key, entry["blast_radius"], aa.BLAST_RADIUS_LEVELS)


def test_contract_is_defensive_copy_not_shared_mutable():
    """取契约必须给副本：调用方就地改一个键不得污染全局常量。"""
    got = aa.contract_for_action("template_scan")
    assert isinstance(got, dict)
    got["max_calls_per_scan"] = 99999
    got["limitations"].append("tampered")
    fresh = aa.contract_for_action("template_scan")
    assert fresh["max_calls_per_scan"] == aa.ACTION_CONTRACT["template_scan"]["max_calls_per_scan"]
    assert "tampered" not in fresh["limitations"]
    # 未知键 ⇒ None（"没有契约"必须可被识别，不能静默返回空 dict 冒充有契约）
    assert aa.contract_for_action("no_such_action") is None
    assert aa.contract_for_action("") is None
    assert aa.contract_for_action(None) is None


# ======================================================================
# D. 领域约束：nuclei 的安全边界必须落在**字段**里
# ======================================================================
def test_template_scan_boundary_is_machine_readable_in_the_field():
    """nuclei 限 info/low/medium、排除 intrusive —— 必须是可被解析的字段，不是散文。"""
    lim = aa.ACTION_CONTRACT["template_scan"]["limitations"]
    assert isinstance(lim, list)
    severity_lines = [x for x in lim if x.startswith("severity_cap:")]
    assert len(severity_lines) == 1, "template_scan 必须恰好声明一条 severity_cap:*：%r" % (lim,)
    caps = {s.strip().lower() for s in severity_lines[0].split(":", 1)[1].split(",")}
    assert caps == {"info", "low", "medium"}, "severity 上限必须是 info/low/medium，实际 %r" % (caps,)
    assert "high" not in caps and "critical" not in caps, "high/critical 不得进首批模板面"
    assert "exclude_tag:intrusive" in lim, "必须显式排除 intrusive tag（缺了就等于放开破坏性模板）"
    # 边界必须**能被机器读到**（执行器/审计按前缀解析），而不是一句给人看的话
    parsed = aa.contract_for_action("template_scan")["limitations"]
    assert any(x.startswith("severity_cap:") for x in parsed)


# ======================================================================
# E. sqlmap：不进首批、也不进灰区
# ======================================================================
def test_sqlmap_is_not_in_the_action_contract_at_all():
    """sqlmap 不得以任何形式出现在动作清单里（含"灰区"式的旁路键名）。"""
    assert "sqlmap" in aa.FORBIDDEN_ACTIONS
    for key in aa.ACTION_CONTRACT:
        assert "sqlmap" not in key.lower(), "动作键里出现 sqlmap：%s" % key
        blob = repr(aa.ACTION_CONTRACT[key]).lower()
        # 例外：limitations 里可以出现"不做 sqlmap 式全量注入"这类否定句，但
        # requires_prerequisite / evidence_shape 里出现就说明真的接线了。
        assert "sqlmap" not in str(
            aa.ACTION_CONTRACT[key]["requires_prerequisite"]).lower(), \
            "%s.requires_prerequisite 提到 sqlmap ⇒ 疑似接线" % key
        assert "sqlmap" not in str(aa.ACTION_CONTRACT[key]["evidence_shape"]).lower()
        del blob


def test_executor_refuses_sqlmap_even_if_someone_injects_it_into_the_contract():
    """执行器的拒绝**不依赖契约表**：即使有人把 sqlmap 塞进注入契约，也必须拒。"""
    ex = aa.ActionContractExecutor(contract={
        "sqlmap": dict(aa.ACTION_CONTRACT["template_scan"]),  # 借一份合法形状
    })
    r = ex.execute("sqlmap", scope_ok=True, prerequisites_met=True,
                   satisfied_prerequisites=["host_resolved", "scope_verified",
                                            "template_whitelist"])
    assert r["ok"] is False
    assert r["blocked_by"] == "contract"
    assert r["reason"] == "action_forbidden:sqlmap"
    assert ex.calls_used("sqlmap") == 0, "被拒的动作绝不能计入调用次数"


# ======================================================================
# B. 行为面：执行器**真的读**契约并拦截
# ======================================================================
#: 一个 write 档、预算 1 次的测试契约（**注入**而非改全局常量：改全局会污染其它用例）。
WRITE_CAP_ONE = {
    "test_write_action": {
        "when_to_use": "fixture：验证执行器真读 max_calls_per_scan",
        "evidence_shape": "fixture{none}",
        "limitations": ["fixture_only"],
        "blast_radius": "write",
        "idempotency": False,
        "max_calls_per_scan": 1,
        "expected_discriminating_result": "fixture：第二次调用必须被拒",
        "requires_prerequisite": ["scope_verified"],
    },
}


def _second_call_verdict(executor_cls, contract):
    """**RED 对照的唯一判据**：调用两次，返回第二次的结论。

    只做这一件事（不掺 `budgeted` 标记、不掺计数），是为了让 RED 对照红在
    「第二次有没有被拒」这一条上 —— 如果这里还夹着别的断言，变异体可能先挂在
    别的条件上，对照就变成了"红了但没证伪想证伪的事"。
    """
    ex = executor_cls(contract=contract)
    kw = dict(scope_ok=True, prerequisites_met=True,
              satisfied_prerequisites=["scope_verified"])
    first = ex.execute("test_write_action", **kw)
    assert first["ok"] is True, "第一次调用本应放行，实际被拒：%r" % (first,)
    return ex, first, ex.execute("test_write_action", **kw)


def _assert_second_call_is_blocked(executor_cls, contract):
    """**RED 对照用的同一段断言**：主实现必须过，变异体必须挂在这一条上。

    这条断言是本次交付的核心可执行口径：不是"读源码看到有 if"，而是
    "构造一个预算=1 的动作，调用两次，第二次必须 ok=False 且 reason 可读"。
    """
    ex, first, second = _second_call_verdict(executor_cls, contract)
    assert second["ok"] is False, (
        "**第二次调用必须被拒**（max_calls_per_scan=1），实际放行了：%r" % (second,))
    assert second["blocked_by"] == "max_calls_per_scan", second
    # 原因必须**可读**：带已用次数与上限两个数，而不是一个光秃秃的 False
    assert second["reason"].startswith("max_calls_per_scan_exceeded:"), second
    assert "1/1" in second["reason"], "原因里必须能读出 used/cap，实际 %r" % (second["reason"],)
    # 计数只在**真的被放行**时加：被拒的那次不得计数
    assert first["calls_used"] == 1
    assert first["budgeted"] is True, "write 档必须被标记为受预算约束"
    assert ex.calls_used("test_write_action") == 1
    return second


def test_executor_really_blocks_second_call_when_max_calls_is_one():
    """主实现：max_calls_per_scan=1 ⇒ 第二次被拒（且原因可读）。"""
    second = _assert_second_call_is_blocked(aa.ActionContractExecutor, WRITE_CAP_ONE)
    assert second["calls_used"] == 1


def test_read_blast_radius_is_not_budget_constrained_but_is_audited():
    """只读动作不受调用预算约束（blast_radius 真被读了，不是摆设）。

    这是"读 blast_radius"与"只读 max_calls_per_scan"的分水岭：如果执行器不读
    blast_radius，read 档也会被 max_calls_per_scan=1 拦在第二次 —— 那说明它把
    「次数」当成了唯一尺度，而契约里写了 blast_radius 却没读。
    """
    contract = {"read_action": dict(WRITE_CAP_ONE["test_write_action"],
                                    blast_radius="read", max_calls_per_scan=1,
                                    idempotency=True)}
    ex = aa.ActionContractExecutor(contract=contract)
    kw = dict(scope_ok=True, prerequisites_met=True, satisfied_prerequisites=["scope_verified"])
    results = [ex.execute("read_action", **kw) for _ in range(3)]
    assert [r["ok"] for r in results] == [True, True, True], (
        "read 档不应被调用预算拦下（那是 blast_radius 的语义）：%r"
        % ([r.get("reason") for r in results],))
    assert all(r["budgeted"] is False for r in results)
    # 但仍要有审计痕迹：次数照记（不拦 ≠ 不记）
    assert ex.calls_used("read_action") == 3
    assert any("不受调用预算约束" in n for n in results[0]["notes"])


def test_blast_radius_derives_side_effect_level_for_the_gate():
    """blast_radius 必须**驱动**第三道闸的 side_effect_level（单向映射可测）。"""
    assert aa._blast_to_side_effect("read") == "read"
    assert aa._blast_to_side_effect("probe") == "read"      # probe 在副作用维度等同 read
    assert aa._blast_to_side_effect("write") == "write"
    assert aa._blast_to_side_effect("destructive") == "destructive"
    assert aa._blast_to_side_effect("melt") == ""           # 未知 ⇒ 空 ⇒ 必被闸拒
    # 端到端：契约说 destructive ⇒ 执行器即使拿到 allow_destructive=False 也必须拒
    contract = {"boom_action": dict(WRITE_CAP_ONE["test_write_action"],
                                    blast_radius="destructive",
                                    max_calls_per_scan=5)}
    ex = aa.ActionContractExecutor(contract=contract)
    r = ex.execute("boom_action", scope_ok=True, prerequisites_met=True,
                   satisfied_prerequisites=["scope_verified"])
    assert r["ok"] is False
    assert r["blocked_by"] == "side_effects", r
    assert r["reason"] == "destructive_side_effect_denied", r


def test_requires_prerequisite_is_read_from_the_contract_not_trusted_from_caller():
    """前置条件必须来自契约；调用方少报 ⇒ 拒（不能让调用方口头声称通过）。"""
    ex = aa.ActionContractExecutor(contract=WRITE_CAP_ONE)
    r = ex.execute("test_write_action", scope_ok=True, prerequisites_met=True,
                   satisfied_prerequisites=[])          # 缺 scope_verified
    assert r["ok"] is False
    assert r["blocked_by"] == "prerequisites", r
    assert r["reason"] == "prerequisite_missing:scope_verified", r
    assert ex.calls_used("test_write_action") == 0


def test_unknown_action_is_refused_not_silently_allowed():
    """没有契约 ⇒ 没有安全边界 ⇒ 拒（fail-closed，不是"未声明即放行"）。"""
    ex = aa.ActionContractExecutor()
    r = ex.execute("never_declared_action", scope_ok=True, prerequisites_met=True)
    assert r["ok"] is False
    assert r["blocked_by"] == "contract"
    assert r["reason"] == "action_not_in_contract"


def test_executor_counts_are_per_instance_not_global():
    """预算是**每次扫描的局部量**：两个实例互不污染（模块级计数 = 等于没限制）。"""
    ex1 = aa.ActionContractExecutor(contract=WRITE_CAP_ONE)
    ex2 = aa.ActionContractExecutor(contract=WRITE_CAP_ONE)
    kw = dict(scope_ok=True, prerequisites_met=True, satisfied_prerequisites=["scope_verified"])
    assert ex1.execute("test_write_action", **kw)["ok"] is True
    assert ex1.execute("test_write_action", **kw)["ok"] is False
    # 另一个实例（= 下一次扫描）必须从零开始
    assert ex2.calls_used("test_write_action") == 0
    assert ex2.execute("test_write_action", **kw)["ok"] is True


def test_executor_fails_closed_when_its_own_guard_raises(monkeypatch):
    """执行器自身异常 ⇒ 拒绝执行（G8 同口径），绝不冒泡成"放行"。"""
    ex = aa.ActionContractExecutor(contract=WRITE_CAP_ONE)

    def _boom(*_a, **_kw):
        raise RuntimeError("executor-internal-boom")

    monkeypatch.setattr(aa, "_as_sequence", _boom)
    r = ex.execute("test_write_action", scope_ok=True, prerequisites_met=True)
    assert r["ok"] is False
    assert r["blocked_by"] == aa.GUARD_INTERNAL_ERROR, r
    assert r["reason"] == "guard_internal_error"
    assert "executor-internal-boom" in r.get("detail", "")
    assert ex.calls_used("test_write_action") == 0


# ======================================================================
# G8：validate_proposal 的 fail-closed 外层
# ======================================================================
class _BoomBool:
    """`bool(x)` 抛异常的对象 —— 这是改前实测能穿透到调用方的那个输入。"""

    def __bool__(self):
        raise RuntimeError("boom-in-bool")


def test_g8_guard_own_exception_is_fail_closed_not_fail_open():
    """G8：门卫自身异常 ⇒ ok=False + blocked_by="guard_internal_error"（**不得放行**）。

    改前实测（`adaptive_actions.py` 原 :349-350 在 try 之外）：
        validate_proposal(p, ..., allow_destructive=_BoomBool())
        ⇒ RuntimeError 穿透到调用方，函数**没有返回**。
    调用方 phases_verify.py:2017 捕获后回落既有遍历并**继续执行候选**
    ⇒ 门卫坏了 = 动作照跑 = fail-open。
    """
    p = aa.ActionProposal("act-g8", "distinguish_explanation", target="http://127.0.0.1:1")
    r = aa.validate_proposal(p, scope_ok=True, prerequisites_met=True,
                             allow_destructive=_BoomBool())
    assert r["ok"] is False
    assert r["blocked_by"] == "guard_internal_error", r
    assert r["reason"] == "guard_internal_error"
    assert "boom-in-bool" in r.get("detail", "")
    # 结构完整：调用方拿到的仍是"四道闸形状"的字典，不是一个裸异常也不是缺键对象
    assert set(r["checks"]) == {"scope", "prerequisites", "side_effects", "cost"}
    assert not any(r["checks"].values())


def test_g8_malformed_inner_return_is_also_refused(monkeypatch):
    """内层返回畸形值（非 dict）⇒ 同样按拒绝处理（不给"畸形=通过"留口子）。"""
    p = aa.ActionProposal("act-g8b", "close_case", target="t")
    monkeypatch.setattr(aa, "_validate_proposal_inner", lambda *a, **k: "not-a-dict")
    r = aa.validate_proposal(p, scope_ok=True, prerequisites_met=True)
    assert r["ok"] is False
    assert r["blocked_by"] == "guard_internal_error"
    assert r["reason"] == "guard_bad_return"


def test_g8_truthy_but_not_true_ok_is_normalized_to_false(monkeypatch):
    """`ok=1`（真值但非 True）不得被当作通过 —— 严格 `is True` 判定。"""
    p = aa.ActionProposal("act-g8c", "close_case", target="t")
    monkeypatch.setattr(aa, "_validate_proposal_inner",
                        lambda *a, **k: {"ok": 1, "blocked_by": "", "reason": "x"})
    r = aa.validate_proposal(p, scope_ok=True, prerequisites_met=True)
    assert r["ok"] is False


def test_g8_does_not_change_normal_business_verdicts():
    """G8 只处理"门卫坏了"；业务拒绝（scope/prereq/side_effect/cost）的取值一个字不变。"""
    p = aa.ActionProposal("act-g8d", "close_case", target="t")
    assert aa.validate_proposal(p, scope_ok=False)["blocked_by"] == "scope"
    assert aa.validate_proposal(p, scope_ok=True)["reason"] == "prerequisites_not_verified"
    assert aa.validate_proposal(p, scope_ok=True, prerequisites_met=True,
                                side_effect_level="melt")["reason"] == "unknown_side_effect_level"
    assert aa.validate_proposal(p, scope_ok=True, prerequisites_met=True,
                                budget_remaining=-1.0)["blocked_by"] == "cost"
    ok = aa.validate_proposal(p, scope_ok=True, prerequisites_met=True)
    assert ok["ok"] is True and ok["reason"] == "all_checks_passed"


# ======================================================================
# C. RED 对照：删掉拦截逻辑 ⇒ B 的断言必须真的红
# ======================================================================
#: 变异的**唯一**注入点：把"哪些 blast_radius 受调用预算约束"改成恒 False
#: （= 完全没有次数拦截）。选这一处而不是注释掉整段，是因为它是语义最单一的一行：
#: 改完之后执行器仍然会统计次数、仍然会过四道闸 —— 只有预算拦截消失，
#: 于是 RED 对照证伪的正是"我们能靠那段逻辑拦住第二次调用"。
_MUTATION_NEEDLE = "budgeted = blast in self.BUDGETED_BLAST_RADII"
_MUTATION_REPLACEMENT = "budgeted = False  # MUTANT: 预算拦截已删除（RED 对照用）"


def _load_mutant_module(tmp_path):
    """把 `adaptive_actions.py` 复制一份并注入变异，作为独立模块加载。"""
    src_path = Path(aa.__file__)
    src = src_path.read_text(encoding="utf-8")
    assert _MUTATION_NEEDLE in src, (
        "变异注入点不存在：%r —— 源码结构变了，RED 对照必须同步更新，"
        "不能让这个测试因为找不到锚点而变成空跑" % _MUTATION_NEEDLE)
    mutated = src.replace(_MUTATION_NEEDLE, _MUTATION_REPLACEMENT, 1)
    assert mutated != src
    target = tmp_path / "mutant_adaptive_actions.py"
    target.write_text(mutated, encoding="utf-8")

    spec = importlib.util.spec_from_file_location("mutant_adaptive_actions", target)
    module = importlib.util.module_from_spec(spec)
    sys.modules["mutant_adaptive_actions"] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop("mutant_adaptive_actions", None)
    return module


def test_red_control_removing_interception_really_breaks_the_assertion(tmp_path):
    """**RED 对照**：把执行器的拦截逻辑去掉，`_assert_second_call_is_blocked` 必须失败。

    这正是"守卫会不会空转"的自我证伪：
      - 主实现跑同一段断言 ⇒ 通过（绿）；
      - 变异体跑同一段断言 ⇒ 必须抛 AssertionError（红）。
    若变异体也"通过"，说明主实现那条断言并不依赖拦截逻辑（例如恰好被四道闸挡住），
    那么原来的绿就是假绿 —— 本测试会直接 fail 把这件事揭出来。
    """
    mutant = _load_mutant_module(tmp_path)
    # 变异生效性自证：同一输入、同一契约，变异体的第二次调用**放行**
    # （这一条用 _second_call_verdict，只问"第二次被拒了吗"，不掺杂其它断言）
    _ex, _first, second = _second_call_verdict(mutant.ActionContractExecutor, WRITE_CAP_ONE)
    assert second["ok"] is True, (
        "变异未生效：删掉预算拦截后第二次仍被拒（%r）⇒ 本次 RED 对照无效，"
        "说明拦它的不是预算逻辑" % (second,))
    assert second["budgeted"] is False, "变异体的 budgeted 标记应恒 False"

    # 用**同一段断言**跑变异体 ⇒ 必须红（且必须红在"第二次被拒"这一条上）
    with pytest.raises(AssertionError) as excinfo:
        _assert_second_call_is_blocked(mutant.ActionContractExecutor, WRITE_CAP_ONE)
    assert "第二次调用必须被拒" in str(excinfo.value), (
        "变异体虽然红了，但不是红在本项要证伪的那一条上：%s" % excinfo.value)

    # 再确认一次：主实现用同一段断言是**绿的**（否则整组对照无意义）
    _assert_second_call_is_blocked(aa.ActionContractExecutor, WRITE_CAP_ONE)


def test_no_ml_no_settings_still_holds_after_adding_the_contract():
    """既有红线不因新增契约而破：本模块仍只 import 标准库 + 路径单源。"""
    import re
    src = Path(aa.__file__).read_text(encoding="utf-8")
    full_imports = re.findall(r"^(?:from|import)\s+([A-Za-z_][\w.]*)", src, re.M)
    assert set(full_imports) <= {"json", "time", "pathlib", "typing", "__future__",
                                 "vulnclaw.paths"}
