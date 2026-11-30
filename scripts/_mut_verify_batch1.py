#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# Licensed under GNU Affero General Public License v3.0 or later.

"""批次 1 守卫的变异验证（T1-1 ~ T1-5）。

M1  httpx 门禁退回 shutil.which（恢复 T1-1 缺陷）
M2  httpx 门禁换成别的工具名（张冠李戴）
M3  档位全冷却退回 logger.debug（恢复 T1-3 缺陷）
M4  档位不可用日志去掉 cooldown_remaining（信息不足）
M5  容量探测关闭分支删掉日志（恢复 T1-4 缺陷）
M6  容量探测披露降级为 debug（控制台不可见）
M7  容量探测披露去掉「不是『目标无压力』」
M8  元态探针删掉 logger（恢复 T1-5 缺陷）
M9  元态披露去掉「不是未发现问题」
M10 元态门禁被放松（**回归护栏**：本批只应加日志）
M11 .env 重新教 --profile safe（恢复 T1-2 缺陷）
M12 幻影档位守卫显式排除 .env（守卫盲区）
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RECON = ROOT / "src" / "vulnclaw" / "modules" / "recon.py"
BAL = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "provider_balancer.py"
PROBE = ROOT / "src" / "vulnclaw" / "core" / "target_capacity_probe.py"
META = ROOT / "src" / "vulnclaw" / "engines" / "metamorphic_engines.py"
ENVF = ROOT / ".env"
PGUARD = ROOT / "tests" / "test_batch1_disclosure_guards.py"
TEST_FILE = "tests/test_batch1_disclosure_guards.py"

VENV_PY = ROOT / "venv" / "Scripts" / "python.exe"
if not VENV_PY.exists():
    VENV_PY = Path(sys.executable)

MUTATIONS = [
    ("M1_httpx_which_again", "httpx 门禁退回 shutil.which（恢复 T1-1）", RECON,
     'if tool_available("httpx"):', 'if shutil.which("httpx"):  # MUTATION'),

    ("M2_httpx_wrong_tool", "httpx 门禁张冠李戴", RECON,
     'if tool_available("httpx"):', 'if tool_available("httpx-notexist"):  # MUTATION'),

    ("M3_tier_debug_again", "档位全冷却退回 logger.debug（恢复 T1-3）", BAL,
     'logger.warning(\n                    "⚠️ [tier-router] 档位 %s 的供应商**全部不可用**',
     'logger.debug(  # MUTATION\n                    "⚠️ [tier-router] 档位 %s 的供应商**全部不可用**'),

    ("M4_drop_cooldown_remaining", "档位日志去掉冷却剩余", BAL,
     '"cooldown_remaining": max(0.0, round(_cd - now, 1)),',
     '# MUTATION: 去掉冷却剩余'),

    ("M5_probe_no_log", "容量探测关闭分支删掉日志（恢复 T1-4）", PROBE,
     '        logger.warning(\n'
     '            "🛡️ [容量探测] 未执行（ENABLE_TARGET_PROBE=0）→ 全链路沿用静态默认限流"\n'
     '            "（不是「目标无压力」）"\n'
     '        )',
     '        pass  # MUTATION: 无披露'),

    ("M6_probe_debug", "容量探测披露降级为 debug", PROBE,
     '        logger.warning(\n            "🛡️ [容量探测] 未执行',
     '        logger.debug(  # MUTATION\n            "🛡️ [容量探测] 未执行'),

    ("M7_probe_drop_notphrase", "容量探测披露去掉「不是目标无压力」", PROBE,
     '            "（不是「目标无压力」）"',
     '            ""  # MUTATION'),

    # ⚠️ 两个探针的日志形态完全相同 ⇒ 必须带探针名（"price_tampering"）
    #  才能唯一定位。第一版只匹配日志块 ⇒ 命中 2 次被跳过（教训：锚点要够具体）。
    ("M8_meta_no_log", "元态探针删掉 logger（恢复 T1-5）", META,
     '                "[metamorphic] 跳过探针：%s 属状态改写探针，"\n'
     '                "需显式授权（METAMORPHIC_ALLOW_STATE_CHANGING=0）—— 不是「未发现问题」",\n'
     '                "price_tampering",\n'
     '            )',
     '                "price_tampering",  # MUTATION: 无披露'),

    ("M9_meta_drop_notphrase", "元态披露去掉「不是未发现问题」", META,
     '需显式授权（METAMORPHIC_ALLOW_STATE_CHANGING=0）—— 不是「未发现问题」",\n'
     '                "price_tampering",',
     '需显式授权（METAMORPHIC_ALLOW_STATE_CHANGING=0）",  # MUTATION\n'
     '                "price_tampering",'),

    ("M10_meta_gate_relaxed", "元态门禁被放松（本批只应加日志）", META,
     '        if not self._state_changing_allowed():\n'
     '            logger.info(\n'
     '                "[metamorphic] 跳过探针：%s 属状态改写探针，"\n'
     '                "需显式授权（METAMORPHIC_ALLOW_STATE_CHANGING=0）—— 不是「未发现问题」",\n'
     '                "price_tampering",\n'
     '            )\n'
     '            return None',
     '        if False:  # MUTATION: 门禁被放松'),

    ("M11_env_teaches_safe", ".env 重新教 --profile safe（恢复 T1-2）", ENVF,
     "#    如需临时关闭，走单次 CLI 覆盖，不要改这里。",
     "#    如需临时关闭，走 --profile safe 或单次 CLI 覆盖，不要改这里。"),

    ("M12_guard_excludes_env", "幻影档位守卫显式排除 .env（守卫盲区）", PGUARD,
     'ifnot env.is_file" in src,',
     'if True else True,  # MUTATION'),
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