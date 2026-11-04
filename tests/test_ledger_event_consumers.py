"""P1（体检报告复核）—— 账本事件必须被对账器「消费」，而不只是被写进去。

## 三个同族缺陷（本轮实测逐个暴露）

体检原话：「降级事件落进了账本，但账本对账器与报告都不消费它 ⇒ 降级仍然不可见」。
顺着这条线实测，发现**三处**「账本发了、消费者不认」：

| # | 事件 | 发出方 | 对账器原行为 | 后果 |
|---|---|---|---|---|
| 1 | `skipped` + `detail.kind="tool_degraded"` | `task_ledger.ledger_tool_degraded` | 只 `continue` 豁免，**从不计数/展示** | 降级不可见 |
| 2 | `tool_selected` | `capability_dispatch._emit_tool_selected` | `KNOWN_EVENTS` 未登记 ⇒ **I6 恒 FAIL** | 对账器天天红，红线钝化 |
| 3 | 同上（`task_id=None`） | 同上 | 未登记为设计协议 ⇒ **I5 恒 FAIL** | 同上 |

第 2/3 条是**追加发现**（体检没报）：实测账本 11 条 `tool_selected`，对账器一律报
「未知事件名」+「疑似漏传 task_id」。一个恒红的对账器 = 没人看对账器。

## 本守卫钉住

1. `tool_selected` 在 `KNOWN_EVENTS` 里（I6 不再误报）；
2. 它被登记为**设计协议事件**（`PROTOCOL_NONE_TASK_EVENTS`），且判据是「事件自身
   带足自述字段」——不是「名字在白名单里就放行」（后者会把真漏传也一起洗白）；
3. `tool_degraded` 必须**被计数并在报告里出现**（不是只豁免）；
4. 三者都**不进**任务级恒等式（语义与改前一致）；
5. RED 对照：删掉 `KNOWN_EVENTS` 里的 `tool_selected` ⇒ 守卫 1 红。
"""
from __future__ import annotations

import json
import pathlib
import sys


_ROOT = pathlib.Path(__file__).resolve().parents[1]
_SCRIPTS = _ROOT / "scripts"
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))

import ledger_reconcile as LR  # noqa: E402


# ---------------------------------------------------------------------------
# 1. 事件登记
# ---------------------------------------------------------------------------
def test_tool_selected_is_known():
    """`tool_selected` 必须登记进 KNOWN_EVENTS（否则 I6 恒 FAIL）。"""
    assert "tool_selected" in LR.KNOWN_EVENTS, (
        "`capability_dispatch` 一直在发 `tool_selected`，但 KNOWN_EVENTS 没登记 ⇒ "
        "对账器 I6 判「未知事件名」恒 FAIL（实测账本 11 条）。"
    )


def test_tool_selected_is_protocol_substep():
    """它必须登记为「刻意 task_id=None」的设计协议事件。"""
    assert "tool_selected" in LR.PROTOCOL_NONE_TASK_EVENTS, (
        "`tool_selected` 刻意 task_id=None，未登记为设计协议事件 ⇒ I5 判「疑似漏传」"
    )
    fields = LR.PROTOCOL_NONE_TASK_EVENTS["tool_selected"]
    assert fields, "协议事件的判据字段不能为空（否则等于无条件放行）"


def test_protocol_requires_self_describing_fields():
    """协议判定必须看**字段**，不能只看名字 —— 否则真漏传也被洗白。

    RED 控制：把 `_is_protocol_substep` 改成 `bool(_proto_fields)`（只看名字）⇒
    本测试红。
    """
    src = (_SCRIPTS / "ledger_reconcile.py").read_text(encoding="utf-8", errors="replace")
    assert "any(r[\"detail\"].get(f) not in (None, \"\") for f in _proto_fields)" in src, (
        "协议事件判定退化成了「名字在白名单里就放行」⇒ 真·漏传 task_id 的事件会被"
        "一起洗白，I5 失去检测能力"
    )


# ---------------------------------------------------------------------------
# 2. 合成账本：端到端验证三类事件都被正确消费
# ---------------------------------------------------------------------------
def _write_ledger(tmp_path, records):
    p = tmp_path / "task_events.jsonl"
    p.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n",
                 encoding="utf-8")
    return p


def _base_task_flow(tid="task_x"):
    return [
        {"event": "enqueued", "task_id": tid},
        {"event": "dispatched", "task_id": tid},
        {"event": "started", "task_id": tid},
        {"event": "finished", "task_id": tid},
    ]


def test_degraded_is_counted_and_rendered(tmp_path):
    """`tool_degraded` 必须在报告里出现（不是只豁免）。"""
    recs = _base_task_flow() + [
        {"event": "skipped", "task_id": "NO_TASK_ID",
         "detail": {"kind": "tool_degraded", "tool": "nuclei",
                    "capability": "template_scan", "fallback": "local_engines"}},
        {"event": "skipped", "task_id": "NO_TASK_ID",
         "detail": {"kind": "tool_degraded", "tool": "nuclei",
                    "capability": "template_scan", "fallback": "local_engines"}},
    ]
    p = _write_ledger(tmp_path, recs)
    ok, report = LR.reconcile(str(p))

    assert "能力降级" in report, f"报告里没有降级段；实际:\n{report}"
    assert "nuclei" in report and "template_scan" in report, (
        f"降级事件未被展示（只有豁免、没有消费）；实际:\n{report}"
    )
    assert "x2" in report, f"降级次数未累计；实际:\n{report}"
    assert "local_engines" in report, f"fallback 走向未展示；实际:\n{report}"


def test_degraded_does_not_break_task_identities(tmp_path):
    """降级事件**不得**进入任务级恒等式（否则 I1/I2 凭空多算）。"""
    recs = _base_task_flow() + [
        {"event": "skipped", "task_id": "task_x",
         "detail": {"kind": "tool_degraded", "tool": "nuclei",
                    "capability": "template_scan", "fallback": "local_engines"}},
    ]
    p = _write_ledger(tmp_path, recs)
    _ok, report = LR.reconcile(str(p))
    assert "I1  PASS" in report or "[PASS] I1" in report, (
        f"带 task_id 的 tool_degraded 污染了 I1（应为豁免不进恒等式）；实际:\n{report}"
    )


def test_tool_selected_no_longer_fails_i5_i6(tmp_path):
    """`tool_selected` 不得再触发 I5/I6 失败。"""
    recs = _base_task_flow() + [
        {"event": "tool_selected", "task_id": None, "source": "capability_dispatch",
         "detail": {"capability": "web_scan", "selector": "static_v1",
                    "tool": "nuclei", "ok": True, "tried": 1}},
    ]
    p = _write_ledger(tmp_path, recs)
    _ok, report = LR.reconcile(str(p))

    assert "I6" in report and "[PASS] I6" in report, f"I6 仍报未知事件；实际:\n{report}"
    assert "[PASS] I5" in report, f"I5 仍报疑似漏传；实际:\n{report}"


def test_tool_selected_without_fields_still_alarms(tmp_path):
    """**反向**：`tool_selected` 若不带自述字段 ⇒ 仍应算疑似漏传（不能无条件放行）。

    这是「正向必须配同源反向」——只测"登记了就通过"的守卫，对"把所有无主事件
    一起洗白"这种退化毫无检测力。
    """
    recs = _base_task_flow() + [
        {"event": "tool_selected", "task_id": None, "detail": {}},
    ]
    p = _write_ledger(tmp_path, recs)
    _ok, report = LR.reconcile(str(p))
    assert "[FAIL] I5" in report, (
        "无自述字段的 tool_selected 也被当成设计协议事件 ⇒ I5 失去检测能力；"
        f"实际:\n{report}"
    )
