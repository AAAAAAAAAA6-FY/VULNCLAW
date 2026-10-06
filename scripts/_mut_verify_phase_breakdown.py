#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# Licensed under GNU Affero General Public License v3.0 or later.

"""对阶段耗时台账守卫做变异验证（2026-10-06 复核补缺）。

本轮针对复核指出的**三个已确证的功能性失效**设计变异，
每条都必须是"等价性看似合理、但会重新引入该失效"的改动：

M37 `absorb_dag_profile` 整体返回 0（DAG 台账重新全 0）
M38 `DAG_TYPE_TO_PHASE` 删掉 `verify` 映射（verify 阶段重新恒 0）
M39 `duration_ms=None` 当 0 计入（"没跑"被说成"跑了 0 秒"）
M40 `snapshot` 缺 `elapsed_seconds` 时回退删除（全字段 None）
M41 `install_on_report` 遇缺 elapsed 直接 return False（台账静默丢失）
M42 scan_runner 的 `absorb_dag_profile` 调用被摘掉（接线被拆）
M43 `coverage_pct` 字段被删（答不出"覆盖了多少"）

还原纪律（沿用前几轮踩出来的模板）：
逐变异立刻还原 + 字节级比对 + 不一致以退出码 2 收场。
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TIMER = ROOT / "src" / "vulnclaw" / "core" / "phase_timer.py"
RUNNER = ROOT / "src" / "vulnclaw" / "runners" / "scan_runner.py"
TEST_FILE = "tests/test_phase_breakdown.py"

VENV_PY = ROOT / "venv" / "Scripts" / "python.exe"
if not VENV_PY.exists():
    VENV_PY = Path(sys.executable)

MUTATIONS = [
    (
        "M37_absorb_returns_zero",
        "absorb_dag_profile 恒返回 0（DAG 台账重新全 0）",
        TIMER,
        "        return absorbed",
        "        return 0  # MUTATION: 假装什么都没折算",
    ),
    (
        "M38_drop_verify_mapping",
        "DAG_TYPE_TO_PHASE 删掉 verify 映射（verify 阶段重新恒 0）",
        TIMER,
        '    "verify": "verify",\n',
        '    # MUTATION: verify 映射被删\n',
    ),
    (
        "M39_null_duration_counted_as_zero",
        'duration_ms=None 当 0 计入（"没跑"被说成"跑了 0 秒"）',
        TIMER,
        "                if raw_ms is None:\n                    continue",
        "                if raw_ms is None:\n"
        "                    raw_ms = 0  # MUTATION: 未执行当0 秒",
    ),
    (
        "M40_no_liveness_fallback",
        "缺 elapsed_seconds 时不回退（全字段 None）",
        TIMER,
        "                total = max(0.0, time.time() - self._t0)\n"
        '                total_source = "timer_liveness"',
        "                total = None  # MUTATION: 不回退",
    ),
    (
        "M41_install_skips_when_no_elapsed",
        "install_on_report 遇缺 elapsed 直接返回 False（台账静默丢失）",
        TIMER,
        "        total = report.get(\"elapsed_seconds\")\n"
        "        perf[\"phase_breakdown\"] = timer.snapshot(",
        "        total = report.get(\"elapsed_seconds\")\n"
        "        if not isinstance(total, (int, float)):\n"
        "            return False  # MUTATION: 缺 elapsed 就不装\n"
        "        perf[\"phase_breakdown\"] = timer.snapshot(",
    ),
    (
        "M42_runner_call_removed",
        "scan_runner 的 absorb_dag_profile 调用被摘掉（接线被拆）",
        RUNNER,
        "                    _absorbed = _ptimer.absorb_dag_profile(results[\"dag_profile\"])",
        "                    _absorbed = 0  # MUTATION: 调用被摘",
    ),
    (
        "M43_drop_coverage_pct",
        "coverage_pct 字段被删（答不出覆盖了多少）",
        TIMER,
        '            "coverage_pct": coverage_pct,',
        '            # MUTATION: coverage_pct 被删',
    ),
    (
        "M44_clamp_over_attribution",
        "max(0.0, ...) 夹掉超量（端到端实测打脸的那条）",
        TIMER,
        "            unattributed = round(delta, 2)",
        "            unattributed = round(max(0.0, delta), 2)  # MUTATION: 夹成0",
    ),
    (
        "M45_drop_unmeasured_phases",
        "unmeasured_phases 被删（未计时被伪装成 0 秒耗时）",
        TIMER,
        '            "unmeasured_phases": unmeasured,',
        '            "unmeasured_phases": [],  # MUTATION: 不报未计时',
    ),
    (
        "M46_always_fully_attributed",
        "fully_attributed 恒为 True（台账最该报警时报好消息）",
        TIMER,
        '            "fully_attributed": bool(total) and not unmeasured and delta >= 0,',
        '            "fully_attributed": True,  # MUTATION: 恒真',
    ),
]


def run_tests() -> tuple[bool, str]:
    proc = subprocess.run(
        [str(VENV_PY), "-m", "pytest", TEST_FILE, "-q", "--no-header", "-x",
         "--deselect", "tests/test_phase_breakdown.py::"
         "test_real_report_on_disk_contains_phase_breakdown"],
        cwd=ROOT, capture_output=True, text=True, timeout=900,
    )
    return proc.returncode == 0, (proc.stdout or "") + (proc.stderr or "")


def main() -> int:
    # 先跑一次基线，确认全绿（否则变异结果无意义）
    ok, out = run_tests()
    if not ok:
        print("❌ 基线不绿，先修测试再谈变异：")
        print(out[-3000:])
        return 2

    killed, survived, broken = [], [], []
    for name, desc, target, old, new in MUTATIONS:
        raw = target.read_bytes()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            print(f"⚠️ {name}: 非UTF-8，跳过")
            broken.append(name)
            continue

        nl = "\r\n" if "\r\n" in text else "\n"
        old_n, new_n = old.replace("\n", nl), new.replace("\n", nl)
        cnt = text.count(old_n)
        if cnt != 1:
            print(f"⚠️ {name}: 锚点命中 {cnt} 次（需恰好 1）⇒ 跳过")
            broken.append(name)
            continue

        print(f"\n▶ {name}: {desc}")
        try:
            target.write_bytes(text.replace(old_n, new_n, 1).encode("utf-8"))
            ok2, out2 = run_tests()
        finally:
            target.write_bytes(raw)  # 逐变异立刻还原
            back = target.read_bytes()
            if back != raw:
                print(f"❌ {name}: 还原后字节不一致！")
                return 2

        if ok2:
            survived.append(name)
            print(f"  ❌ SURVIVED —— 守卫没拦住（{name}）")
        else:
            killed.append(name)
            tail = [ln for ln in out2.splitlines() if ln.startswith(("E ", "FAILED", "assert"))]
            for ln in tail[:3]:
                print(f"  ✅ KILLED: {ln.strip()[:150]}")

    print("\n" + "=" * 60)
    print(f"KILLED={len(killed)}  SURVIVED={len(survived)}  BROKEN={len(broken)}")
    if survived:
        print("❌ 存活变异（守卫无效）：", survived)
    if broken:
        print("❌ 锚点问题：", broken)
    return 1 if (survived or broken) else 0


if __name__ == "__main__":
    sys.exit(main())