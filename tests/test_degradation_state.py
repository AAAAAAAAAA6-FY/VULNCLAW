"""P1-9 / AGT §6.2 第 6、7、8 条：降级状态持久化 + 分因计数 + 回归基线保护。

病灶：LLM 全熔断时「哪些阶段降级、哪些机会因 AI 不可用而没执行」只活在 orchestrator
的内存里 ⇒ 报告出不来、coverage.json 查不到、回归工具还会拿降级扫描当正常基线
（未执行的引擎不产出 finding ⇒ 端点被误记成 FN，FP/检出率口径全歪）。

本守卫钉住：降级状态落盘、三桶分因计数、回归排除降级扫描。
"""

import json
import os

from vulnclaw.core.coverage import CoverageLedger


def test_degradation_state_persisted_in_snapshot():
    """降级状态必须进 snapshot（⇒ coverage.json），否则报告/回归都看不到。"""
    ledger = CoverageLedger("http://t")
    ledger.mark_ai_degraded("verify", "ai_unavailable")
    ledger.mark_ai_degraded("verify", "ai_unavailable")   # 幂等
    ledger.mark_ai_degraded("report", "ai_unavailable")
    s = ledger.snapshot()
    deg = s["degradation"]
    assert deg["ai_degraded"] is True
    assert deg["degraded_phases"] == ["verify", "report"]
    assert deg["degrade_reasons"] == ["ai_unavailable"]


def test_not_executed_reason_buckets_are_separated():
    """「因 AI 不可用未执行」与「门卫拒绝」必须分开统计（原因完全不同）。"""
    ledger = CoverageLedger("http://t")
    ledger.record_not_executed("http://t/a", "xss", "ai_unavailable")
    ledger.record_not_executed("http://t/b", "sqli", "ai_unavailable")
    ledger.record_not_executed("http://t/c", "lfi", "guard_rejected")
    ledger.record_not_executed("http://t/d", "cmdi", "danger_blocked")
    ledger.record_not_executed("http://t/e", "rce", "some_other")
    b = ledger.snapshot()["degradation"]["not_executed_by_reason"]
    assert b["ai_unavailable"] == 2, b
    assert b["guard_rejected"] == 2, b
    assert b["other"] == 1, b


def test_regression_excludes_degraded_scan(tmp_path):
    """回归工具必须排除降级扫描（否则污染 FP/检出率基线）。"""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "dr", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "scripts", "detect_regression.py"))
    dr = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(dr)

    rep = str(tmp_path / "report_x.json")
    with open(rep, "w", encoding="utf-8") as f:
        json.dump({"vulnerabilities": []}, f)

    cov = tmp_path / "coverage.json"
    with open(cov, "w", encoding="utf-8") as f:
        json.dump({"degradation": {"ai_degraded": True}}, f)
    assert dr._is_degraded_scan(rep) is True

    # 非降级 ⇒ 不排除
    with open(cov, "w", encoding="utf-8") as f:
        json.dump({"degradation": {"ai_degraded": False}}, f)
    assert dr._is_degraded_scan(rep) is False

    # 旧数据（无 degradation 字段）⇒ 不排除（向后兼容）
    with open(cov, "w", encoding="utf-8") as f:
        json.dump({"rows": []}, f)
    assert dr._is_degraded_scan(rep) is False


def test_red_degradation_state_was_not_persisted():
    """RED 对照：改动前 coverage 快照里**没有** degradation 段。"""
    ledger = CoverageLedger("http://t")
    s = ledger.snapshot()
    assert "degradation" in s, "本轮新增了 degradation 段"
    # 旧字段仍在（不能把既有可观测性改没了）
    for k in ("schema_version", "rows", "rollup", "gaps", "stats", "complete"):
        assert k in s, k
