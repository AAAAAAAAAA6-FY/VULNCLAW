"""P1-4-B —— 业务不变量的**可信度分档**（30 项任务里唯一剩下的可闭合项）。

## 病灶（实测确认）

`docs/design/SYNTHESIS_EIGHT_TASKS.md:186` 的 P1-4-B 要求「三态 + **可信度分档**」。
- 三态（`violated` / `held` / `inconclusive`）**早已落地**；
- 分档此前是**假的**：`business_invariants.to_finding()` 里写死了

      "confidence": "high",

  即**任何**违反判定一律标 high —— 与证据实际强度无关。于是
  「A/B 两腿齐备 + differential 完整」与「只靠差分比率勉强过闸」这两种强度
  完全不同的判定，在报告里长得一模一样。这属于本项目反复出现的
  「声明≠现实」：字段名叫 confidence，内容是常量。

## 分档定义（判据是**证据齐备度**，不是主观确信）

按 `Invariant.evidence_shape` 声明逐字段核对（`derive_facts` 的哲学：
「没拿到 ≠ 拿到了空值」）：

| 档 | 判据 |
|---|---|
| `high` | evidence_shape 声明的字段**全部**齐备，且 A/B 两腿都有 status + body |
| `medium` | 声明字段齐备但某腿缺 body；或只缺 1 个**非核心**字段 |
| `low` | 缺任一**核心**字段（control/probe/differential）；或缺 ≥2 个字段 |

刻意**不设"无证据"档**：那种情况本就不该产出 finding（`to_finding` 只在
`violated` 时产出，而 violated 要求 A/B 观测存在）。

## 本守卫钉住

1. 三档都能真实产生（不是永远 high）；
2. 分档**随证据强度单调下降**（砍一个字段就降档）；
3. `confidence_basis` / `confidence_evidence` 让分档**可独立复算**
   （不是黑箱小数 —— 项目反对不可核对的分数）；
4. non-violated 不分档、不产出；
5. **RED 对照**：把 `to_finding` 里的 `_grade["level"]` 改回 `"high"` ⇒ 守卫必须红。
"""
from __future__ import annotations

import pathlib
import sys

import pytest

_SRC = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from vulnclaw.core.business_invariants import (  # noqa: E402
    CONFIDENCE_HIGH, CONFIDENCE_LOW, CONFIDENCE_MEDIUM,
    STATUS_HELD, STATUS_INCONCLUSIVE, STATUS_VIOLATED,
    Leg, Verdict, grade_confidence, to_finding,
)

_INV = "BL-INV-001"   # evidence_shape=("control","probe","differential","adopted_value")


def _leg(label: str, status: int = 200, body: str = '{"ok":true}', url: str = "http://t/x") -> Leg:
    return Leg(label, "GET", url, status, body, {})


def _verdict(evidence: dict) -> Verdict:
    return Verdict(_INV, STATUS_VIOLATED, "http://127.0.0.1:9/biz", "域外值被采纳", evidence)


def _full_evidence() -> dict:
    """evidence_shape 的四个字段全齐 + 两腿都有 body ⇒ 应为 high。"""
    return {
        "control": _leg("control", 200, '{"total":100}').to_dict(),
        "probe": _leg("probe", 200, '{"total":-100}').to_dict(),
        "differential": {"same_schema": True, "schema": "abc123"},
        "adopted_value": "-100",
    }


# ---------------------------------------------------------------------------
# 1. 三档都真实可达
# ---------------------------------------------------------------------------
def test_high_when_all_declared_fields_present():
    g = grade_confidence(_verdict(_full_evidence()))
    assert g["level"] == CONFIDENCE_HIGH, f"应有 high，实际 {g}"
    assert g["missing"] == [], f"报缺却齐备: {g['missing']}"


def test_medium_when_only_noncore_field_missing():
    ev = _full_evidence()
    ev.pop("adopted_value")            # 非核心字段（不在 _CONFIDENCE_CORE_FIELDS）
    g = grade_confidence(_verdict(ev))
    assert g["level"] == CONFIDENCE_MEDIUM, f"缺 1 个非核心字段应降 medium，实际 {g}"
    assert g["missing"] == ["adopted_value"], g


def test_low_when_core_field_missing():
    ev = _full_evidence()
    ev.pop("differential")             # 核心字段
    g = grade_confidence(_verdict(ev))
    assert g["level"] == CONFIDENCE_LOW, f"缺核心字段应降 low，实际 {g}"
    assert "differential" in g["missing"], g


def test_medium_when_a_leg_lacks_body():
    """字段齐备但某腿缺 body ⇒ 只能看状态看不到内容 ⇒ 降一档。"""
    ev = _full_evidence()
    ev["probe"] = _leg("probe", 200, "").to_dict()   # body 空
    g = grade_confidence(_verdict(ev))
    assert g["level"] == CONFIDENCE_MEDIUM, f"腿缺 body 应降 medium，实际 {g}"
    assert "body" in g["basis"], g


# ---------------------------------------------------------------------------
# 2. 单调性：证据越全档越高（防"永远 high"与"永远 low"两头）
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("dropped,expect", [
    ((), CONFIDENCE_HIGH),
    (("adopted_value",), CONFIDENCE_MEDIUM),
    (("adopted_value", "differential"), CONFIDENCE_LOW),
    (("control",), CONFIDENCE_LOW),
])
def test_confidence_degrades_monotonically(dropped, expect):
    ev = _full_evidence()
    for k in dropped:
        ev.pop(k, None)
    g = grade_confidence(_verdict(ev))
    assert g["level"] == expect, (
        f"砍掉 {dropped} 后应为 {expect}，实际 {g['level']}（basis={g['basis']}）。"
        "若恒为 high ⇒ 分档是假的（原病灶：to_finding 硬编码 high）"
    )


def test_not_always_high():
    """反向兜底：至少存在一个非 high 的判定（防分档退化成常量）。"""
    levels = set()
    for drop in ((), ("differential",), ("control", "probe")):
        ev = _full_evidence()
        for k in drop:
            ev.pop(k, None)
        levels.add(grade_confidence(_verdict(ev))["level"])
    assert len(levels) > 1, f"所有证据强度都得到同一个档 {levels} ⇒ 分档无效"


# ---------------------------------------------------------------------------
# 3. to_finding 真的用了分档结果（不是只在旁边算了一下）
# ---------------------------------------------------------------------------
def test_to_finding_uses_graded_confidence():
    """finding.confidence 必须等于 grade_confidence() 的 level（三档各验一次）。"""
    for drop, expect in (((), CONFIDENCE_HIGH),
                         (("adopted_value",), CONFIDENCE_MEDIUM),
                         (("control",), CONFIDENCE_LOW)):
        ev = _full_evidence()
        for k in drop:
            ev.pop(k, None)
        f = to_finding(_verdict(ev))
        assert f, "violated 应产出 finding"
        assert f["confidence"] == expect, (
            f"砍掉 {drop} ⇒ 期望 confidence={expect}，实际 {f['confidence']}。"
            "原病灶：to_finding 里写死 confidence='high'"
        )


def test_to_finding_exposes_recomputable_basis():
    """分档依据必须可独立复算（字段名清单），不能是黑箱小数。"""
    f = to_finding(_verdict(_full_evidence()))
    assert "confidence_basis" in f and f["confidence_basis"], "缺少分档理由"
    ce = f.get("confidence_evidence") or {}
    assert isinstance(ce.get("satisfied"), list), f"缺少齐备字段清单: {ce}"
    assert isinstance(ce.get("missing"), list), f"缺少缺失字段清单: {ce}"
    # 不得出现无法核对的小数分（项目明确反对无来源的分数）
    assert not isinstance(f["confidence"], float), (
        "confidence 退化成了不可核对的小数 —— 本设计刻意用可复算的三档"
    )


# ---------------------------------------------------------------------------
# 4. non-violated 不分档 / 不产出
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("status", [STATUS_HELD, STATUS_INCONCLUSIVE])
def test_non_violated_not_graded_and_not_emitted(status):
    v = Verdict(_INV, status, "http://127.0.0.1:9/biz", "x", _full_evidence())
    g = grade_confidence(v)
    assert g["level"] == CONFIDENCE_LOW, "非 violated 不做正面分档"
    assert "非 violated" in g["basis"], g
    assert to_finding(v) == {}, f"{status} 不得产出 finding"
