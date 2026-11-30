#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# Licensed under GNU Affero General Public License v3.0 or later.

"""对 D2 授权范围守卫做变异验证（2026-10-06 P0 法律风险项）。

变异清单
--------
M1  授权判定退回"在 ALLOWED_SCOPE 里就放行"（**恢复事故根因**）
M2  授权判定恒为True（门形同虚设）
M3  fail-closed 改成 fail-open（异常时放行）
M4  移除上界判定（只留授权）
M5  移除授权判定（只留上界 ⇒ 又回到根因）
M6  端口隔离失效（本地多靶场 8791 vs 8090 串扫）
M7  子域不再放行（子域枚举能力被误杀）
M8  剔除计数被摘（静默丢弃）
M9  报告里的 scope_enforcement 段被删（不可复核）
M10 D2 调用点从 _run_one_task 摘掉（门不被调用）
M11 多目标支持被摘（P0 修复破坏多目标）
M12 D2 判定挪到第一个 await 之后（可能已发包才判定）

还原纪律：逐变异立刻还原 + 字节级比对 + 不一致以退出码 2 收场。
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXEC = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_executor.py"
REPORT = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_report.py"
TEST_FILE = "tests/test_scope_enforcement.py"

VENV_PY = ROOT / "venv" / "Scripts" / "python.exe"
if not VENV_PY.exists():
    VENV_PY = Path(sys.executable)

# (name, desc, file, old, new)
MUTATIONS = [
    (
        "M1_scope_as_authorization",
        "授权判定退回「在 ALLOWED_SCOPE 里就放行」（恢复事故根因）",
        EXEC,
        "        if _authority_allows(target, authorities):\n"
        "            return True, \"显式目标/子域\"",
        "        if entries and url_in_scope(target, entries):\n"
        "            return True, \"MUTATION: allowed_scope 白名单\"",
    ),
    (
        "M2_always_allow",
        "授权判定恒为 True（门形同虚设）",
        EXEC,
        "        if _authority_allows(target, authorities):",
        "        if True:  # MUTATION: 恒放行",
    ),
    (
        "M3_fail_open",
        "判定异常时 fail-open（异常即放行）",
        EXEC,
        "    except Exception as _e:  # noqa: BLE001\n"
        "        return False, f\"域校验异常: {_e}\"",
        "    except Exception as _e:  # noqa: BLE001\n"
        "        return True, f\"MUTATION 异常放行: {_e}\"  # MUTATION",
    ),
    (
        "M4_drop_upper_bound",
        "移除上界判定（只留授权）",
        EXEC,
        "        if entries and not url_in_scope(target, entries):",
        "        if False and entries and not url_in_scope(target, entries):"
        "  # MUTATION",
    ),
    (
        "M5_drop_authorization",
        "移除授权判定（只留上界 ⇒ 回到根因）",
        EXEC,
        "        if _authority_allows(target, authorities):\n"
        "            return True, \"显式目标/子域\"\n"
        "        return False, (\n"
        "            f\"host={host} 未获授权（不在本轮显式目标内：\"\n"
        "            f\"{[str(a) for a in authorities] or '无'}）\"\n"
        "            \"—— ALLOWED_SCOPE 只是上界，非授权\"\n"
        "        )",
        "        return True, \"MUTATION: 只看上界就放行\"  # MUTATION",
    ),
    (
        "M6_port_isolation_off",
        "端口隔离失效（本地多靶场 8791 vs 8090 串扫）",
        EXEC,
        "        if p.port is not None and ap.port is not None and p.port != ap.port:\n"
        "            continue",
        "        if False:  # MUTATION: 端口隔离失效\n"
        "            continue",
    ),
    (
        "M7_no_subdomain",
        "子域不再放行（子域枚举能力被误杀）",
        EXEC,
        "        if not ah or not (host == ah or host.endswith(\".\" + ah)):",
        "        if not ah or host != ah:  # MUTATION: 只精确匹配",
    ),
    (
        "M8_no_counter",
        "剔除计数被摘（静默丢弃）",
        EXEC,
        "                self._d2_dropped = getattr(self, \"_d2_dropped\", 0) + 1",
        "                self._d2_dropped = 0  # MUTATION: 不计数",
    ),
    (
        "M9_report_block_removed",
        "报告里的 scope_enforcement 段被删（不可复核）",
        REPORT,
        '            "scope_enforcement": {',
        '            "MUTATION_removed_scope_enforcement": {',
    ),
    (
        "M10_call_removed",
        "D2 调用点从 _run_one_task 摘掉（门不被调用）",
        EXEC,
        "        allowed, reason = _engine_task_target_allowed(self, task)",
        "        allowed, reason = True, \"MUTATION: 不调用门\"",
    ),
    (
        "M11_multi_target_removed",
        "多目标支持被摘（P0 修复破坏多目标）",
        EXEC,
        '    for attr in ("targets", "_targets"):\n'
        '        v = getattr(self, attr, None) or []\n'
        "        if isinstance(v, (list, tuple, set)):\n"
        "            out.extend(str(x) for x in v if x)",
        "    # MUTATION: 多目标支持被摘\n"
        "    pass",
    ),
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
        print("❌ 基线不绿，先修测试再谈变异：")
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
            print(f"⚠️ {name}: 锚点命中 {cnt} 次（需恰好 1）⇒ 跳过")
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
            tail = [ln for ln in out2.splitlines()
                    if ln.startswith(("E ", "FAILED"))]
            for ln in tail[:2]:
                print(f"  ✅ KILLED: {ln.strip()[:140]}")

    print("\n" + "=" * 62)
    print(f"KILLED={len(killed)}  SURVIVED={len(survived)}  BROKEN={len(broken)}")
    if survived:
        print("❌ 存活变异（守卫无效）：", survived)
    if broken:
        print("❌ 锚点问题：", broken)
    return 1 if (survived or broken) else 0


if __name__ == "__main__":
    sys.exit(main())