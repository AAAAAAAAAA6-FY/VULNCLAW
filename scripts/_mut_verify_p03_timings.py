#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# Licensed under GNU Affero General Public License v3.0 or later.

"""对非 DAG 三段埋点守卫做变异验证（2026-10-06 P0-3）。

M1verify 记账被删（回到"漏记"缺陷）
M2 verify 记账挪出 finally（异常路径丢耗时）
M3 phase_timings 从报告里删掉（台账读不到）
M4 scan_runner 的 absorb_phase_timings 调用被摘
M5 映射表删掉 verify（verify 恒0）
M6 映射表删掉 recon（recon 恒 0）
M7 映射表删掉 report（report 恒 0）
M8 攻击段改成相加（虚高覆盖率）
M9 absorb恒返回 0（折算形同虚设）
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ORCH = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "orchestrator.py"
REPORT = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_report.py"
RUNNER = ROOT / "src" / "vulnclaw" / "runners" / "scan_runner.py"
TIMER = ROOT / "src" / "vulnclaw" / "core" / "phase_timer.py"
TEST_FILE = "tests/test_phase_timings_nondag.py"

VENV_PY = ROOT / "venv" / "Scripts" / "python.exe"
if not VENV_PY.exists():
    VENV_PY = Path(sys.executable)

MUTATIONS = [
    ("M1_verify_store_removed", "verify 记账被删", ORCH,
     '                    self._record_phase_timing("verify", _verify_t0)',
     '                    pass  # MUTATION: verify 不记账'),

    ("M2_verify_store_outside_finally", "verify 记账挪出 finally", ORCH,
     '                try:\n'
     '                    await self._run_phase_timeboxed("verify", self._run_verify_block())\n'
     '                finally:\n'
     '                    self._record_phase_timing("verify", _verify_t0)',
     '                await self._run_phase_timeboxed("verify", self._run_verify_block())\n'
     '                self._record_phase_timing("verify", _verify_t0)  # MUTATION: 不在 finally'),

    ("M3_phase_timings_dropped_from_report", "phase_timings 从报告删掉", REPORT,
     '        "phase_timings": dict(getattr(self, "_phase_timings", {}) or {}),',
     '        # MUTATION: phase_timings 被删'),

    ("M4_runner_call_removed", "scan_runner 调用被摘", RUNNER,
     "                    _n = _ptimer.absorb_phase_timings(_pt)",
     "                    _n = 0  # MUTATION: 不折算"),

    ("M5_mapping_drop_verify", "映射表删 verify", TIMER,
     '            "verify": "verify",',
     '            # MUTATION: verify 映射被删'),

    ("M6_mapping_drop_recon", "映射表删 recon", TIMER,
     '            "recon": "recon",',
     '            # MUTATION: recon 映射被删'),

    ("M7_mapping_drop_report", "映射表删 report", TIMER,
     '            "report": "report",',
     '            # MUTATION: report 映射被删'),

    ("M8_attack_stages_summed", "攻击段改成相加（虚高覆盖率）", TIMER,
     "                agg[phase] = max(agg.get(phase, 0.0), v)",
     "                agg[phase] = agg.get(phase, 0.0) + v  # MUTATION: 相加"),

    ("M9_absorb_returns_zero", "absorb 恒返回 0", TIMER,
     "        return len(agg)",
     "        return 0  # MUTATION: 假装没折算"),

    # ──2026-10-07 续：端到端实测发现 report 键整个缺失 ──
    ("M12_report_outside_finally", "report 记账挪出 finally（回到实测缺陷）", ORCH,
     '                try:\n'
     '                    report = await self._run_phase_timeboxed("report", self._generate_report())\n'
     '                finally:\n'
     '                    self._record_phase_timing("report", _pt)',
     '                report = await self._run_phase_timeboxed("report", self._generate_report())\n'
     '                self._record_phase_timing("report", _pt)  # MUTATION: 不在 finally'),

    ("M13_recon_outside_finally", "recon 记账挪出 finally", ORCH,
     '                try:\n'
     '                    await self._run_phase_timeboxed("recon", self._recon())\n'
     '                finally:\n'
     '                    self._record_phase_timing("recon", _pt)',
     '                await self._run_phase_timeboxed("recon", self._recon())\n'
     '                self._record_phase_timing("recon", _pt)  # MUTATION'),

    ("M14_helper_noop", "_record_phase_timing 变成空操作（记账整体失效）", ORCH,
     "            self._phase_timings[name] = time.monotonic() - float(start_ts)",
     "            pass  # MUTATION: 计时不记录"),
]


def run_tests() -> tuple[bool, str]:
    proc = subprocess.run(
        [str(VENV_PY), "-m", "pytest", TEST_FILE, "-q", "--no-header"],
        cwd=ROOT, capture_output=True, text=True, timeout=900,
    )
    return proc.returncode == 0, (proc.stdout or "") + (proc.stderr or "")


def main() -> int:
    ok, out = run_tests()
    if not ok:
        print("❌ 基线不绿：")
        print(out[-3000:])
        return 2

    killed, survived, broken = [], [], []
    for name, desc, target, old, new in MUTATIONS:
        raw = target.read_bytes()
        text = raw.decode("utf-8")
        nl = "\r\n" if "\r\n" in text else "\n"
        old_n, new_n = old.replace("\n", nl), new.replace("\n", nl)
        cnt = text.count(old_n)
        if cnt != 1:
            print(f"⚠️ {name}: 锚点命中 {cnt} 次（需 1）⇒ 跳过")
            broken.append(name)
            continue
        print(f"\n▶ {name}: {desc}")
        try:
            target.write_bytes(text.replace(old_n, new_n, 1).encode("utf-8"))
            ok2, out2 = run_tests()
        finally:
            target.write_bytes(raw)
            if target.read_bytes() != raw:
                print(f"❌ {name}: 还原后字节不一致！")
                return 2
        if ok2:
            survived.append(name)
            print(f"  ❌ SURVIVED —— 守卫没拦住（{name}）")
        else:
            killed.append(name)
            for ln in [x for x in out2.splitlines() if x.startswith(("E   ", "FAILED"))][:2]:
                print(f"  ✅ KILLED: {ln.strip()[:140]}")

    print("\n" + "=" * 60)
    print(f"KILLED={len(killed)}  SURVIVED={len(survived)}  BROKEN={len(broken)}")
    if survived:
        print("❌ 存活：", survived)
    if broken:
        print("❌ 锚点：", broken)
    return 1 if (survived or broken) else 0


if __name__ == "__main__":
    sys.exit(main())