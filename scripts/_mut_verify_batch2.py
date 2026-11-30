#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# Licensed under GNU Affero General Public License v3.0 or later.

"""批次 2 守卫的变异验证（T2-1 / T2-2 / T2-4）。

M1record_result 归属丢失退回静默 return（恢复 T2-1）
M2  归属丢弃改抛异常（会打断扫描）
M3  balancer 口径说明键被删（恢复 T2-2）
M4  口径说明键写了但不返回（等于没写）
M5  rate_limiter 口径说明被删
M6  口径说明偷删计数字段（违反"零数值变化"）
M7  orchestrator 成功回写被删（恢复 T2-4）
M8  orchestrator 失败回写被删
M9  回写不包 try（记账异常会打断主流程）
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BAL = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "provider_balancer.py"
ORCH = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "orchestrator.py"
RATE = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "rate_limiter.py"
REPORT = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_report.py"
TEST_FILE = "tests/test_batch2_health_feedback_guards.py"

VENV_PY = ROOT / "venv" / "Scripts" / "python.exe"
if not VENV_PY.exists():
    VENV_PY = Path(sys.executable)

MUTATIONS = [
    # ⚠️ M1 必须**整段替换**（不是只换logger.debug 那一行）：
    #   只换行首会让后面的 f-string 仍留在源码里 ⇒ 短语"健康反馈丢弃"还在
    #   ⇒ 守卫（按短语判定）必然通过 ⇒ 假绿。
    #   教训：锚点要覆盖**整个待删单元**，不是它的第一行。
    ("M1_silent_drop_again", "归属丢失退回静默 return（恢复 T2-1）", BAL,
     '                logger.debug(\n'
     '                    f"[balancer] 健康反馈丢弃：provider_key={provider_key!r} "\n'
     '                    f"不在已登记供应商内（可能该模型无厂商归属）"\n'
     '                    f" ⇒ 本次结果**未记入任何厂商账**。"\n'
     '                    f"已登记: {sorted(self.providers)}"\n'
     '                )',
     '                pass  # MUTATION: 静默丢弃，无披露'),

    ("M2_drop_raises", "归属丢弃改抛异常（会打断扫描）", BAL,
     '                logger.debug(\n'
     '                    f"[balancer] 健康反馈丢弃：provider_key={provider_key!r} "',
     '                raise RuntimeError("MUTATION 归属不上就抛")\n'
     '                logger.debug(\n'
     '                    f"[balancer] 健康反馈丢弃：provider_key={provider_key!r} "'),

    ("M3_balancer_note_removed", "balancer 口径说明键被删（恢复 T2-2）", REPORT,
     '    balancer_stats["_metric_note"] = (',
     '    balancer_stats["_MUTATION_removed"] = ('),

    ("M4_note_not_returned", "口径说明写了但不返回（等于没写）", RATE,
     '                "_metric_note": (',
     '                # MUTATION: 不返回口径说明'),

    ("M5_rate_note_removed", "rate_limiter 口径说明被删", RATE,
     '                "_metric_note": (\n'
     '                    "success_requests / total_requests 计的是**引擎检查**次数"',
     '                "_MUTATION": (\n'
     '                    "success_requests / total_requests 计的是**引擎检查**次数"'),

    ("M6_note_drops_counter", "口径说明偷删计数字段（违反零数值变化）", RATE,
     '                "success_rate": f"{self._success_requests / max(1, self._total_requests) * 100:.1f}%",',
     '                # MUTATION: 删掉 success_rate'),

    ("M7_drop_success_writeback", "orchestrator 成功回写被删（恢复 T2-4）", ORCH,
     '                        try:\n'
     '                            await self.balancer.record_result(provider_key, True)\n'
     '                        except Exception:  # noqa: BLE001 - 记账绝不阻断\n'
     '                            logger.debug("balancer 记账失败（忽略）")',
     '                        pass  # MUTATION: 无成功回写'),

    ("M8_drop_failure_writeback", "orchestrator 失败回写被删", ORCH,
     '                try:\n'
     '                    await self.balancer.record_result(provider_key, False)\n'
     '                except Exception:  # noqa: BLE001 - 记账绝不阻断\n'
     '                    logger.debug("balancer 记账失败（忽略）")',
     '                pass  # MUTATION: 无失败回写'),

    # ⚠️ 必须带**上一行注释**做唯一定位：四处回写形态完全相同，
    #   只靠 try/except 三行会命中第一处（fallback 内），
    #   而守卫的"最内层 try"判定也跟着失效 ⇒ 假绿。
    ("M9_writeback_not_guarded", "回写不包 try（记账异常会打断主流程）", ORCH,
     '                # ⚠️ 2026-10-07（T2-4）：同上（主路径），provider_key 原先被丢弃。\n'
     '                try:\n'
     '                    await self.balancer.record_result(provider_key, True)\n'
     '                except Exception:  # noqa: BLE001 - 记账绝不阻断\n'
     '                    logger.debug("balancer 记账失败（忽略）")',
     '                await self.balancer.record_result(provider_key, True)  # MUTATION: 无 try'),
]


def run_tests() -> tuple[bool, str]:
    p = subprocess.run(
        [str(VENV_PY), "-m", "pytest", TEST_FILE, "-q", "--no-header"],
        cwd=ROOT, capture_output=True, text=True, timeout=900)
    return p.returncode == 0, (p.stdout or "") + (p.stderr or "")


def main() -> int:
    ok, out = run_tests()
    if not ok:
        print("❌ 基线不绿：")
        print(out[-2500:])
        return 2

    killed, survived, broken = [], [], []
    for name, desc, target, old, new in MUTATIONS:
        raw = target.read_bytes()
        text = raw.decode("utf-8")
        nl = "\r\n" if "\r\n" in text else "\n"
        o, n_ = old.replace("\n", nl), new.replace("\n", nl)
        c = text.count(o)
        if c != 1:
            print(f"⚠️ {name}: 锚点命中 {c} 次（需 1）⇒ 跳过")
            broken.append(name)
            continue
        print(f"\n▶ {name}: {desc}")
        try:
            target.write_bytes(text.replace(o, n_, 1).encode("utf-8"))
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
                print(f"  ✅ KILLED: {ln.strip()[:130]}")

    print("\n" + "=" * 60)
    print(f"KILLED={len(killed)}  SURVIVED={len(survived)}  BROKEN={len(broken)}")
    if survived:
        print("❌ 存活：", survived)
    if broken:
        print("❌ 锚点：", broken)
    return 1 if (survived or broken) else 0


if __name__ == "__main__":
    sys.exit(main())