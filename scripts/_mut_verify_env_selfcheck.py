#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)

"""对环境自检守卫做变异验证（2026-10-06 「装了但项目看不见」家族事故）。

纪律：**没差异 ≠ 没问题**。每个变异必须让对应守卫变红（KILLED）。
M3/M4 是**守卫自检变异**（对面特别要求的一类）——
验证"把守卫自己的前提/口径拿掉，守卫会不会失效"。

变异清单
--------
M1  制造静默 return        ⇒ 契约 1 必须红
M2  从 pyproject 删掉 yarl  ⇒ 契约 2 严级必须红
M3  守卫自检：把"模块级裸import"判据去掉（让 AST 口径失效）⇒ 契约 2 必须红
M4  守卫自检：把 EXEMPT 全清空（模拟"豁免清单变成垃圾桶"）⇒豁免自检必须红
M5  让 enable_sast 属性消失 ⇒ 契约 3 必须红

还原纪律（2026-10-06 SAST 那轮踩过两次）：
① 每个变异后**立刻**还原，不依赖外层 finally；
② 收尾**文本 + 字节双轮**比对；
③ 不一致 ⇒ 退出码 2，结论不可信。
"""
from __future__ import annotations

import ast
import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROBE = ROOT / "src" / "vulnclaw" / "core" / "target_capacity_probe.py"
PYPROJECT = ROOT / "pyproject.toml"
GUARD = ROOT / "tests" / "test_env_selfcheck.py"
SETTINGS = ROOT / "src" / "vulnclaw" / "config" / "settings.py"
RUNNER = ROOT / "src" / "vulnclaw" / "runners" / "code_audit_runner.py"
HTTPX = ROOT / "src" / "vulnclaw" / "core" / "http_client.py"
SETTINGS_CFG = ROOT / "src" / "vulnclaw" / "config" / "settings.py"
ENV_EXAMPLE = ROOT / ".env.example"
DEPSCAN = ROOT / "src" / "vulnclaw" / "code" / "dependency_scanner.py"
SWEEP = ROOT / "scripts" / "capability_liveness_sweep.py"
GOV_AUDIT = ROOT / "scripts" / "tool_governance_audit.py"
CI_YML = ROOT / ".github" / "workflows" / "ci.yml"
AB_SCRIPT = ROOT / "scripts" / "authorized_target_ab_compare.py"
UTILS = ROOT / "src" / "vulnclaw" / "core" / "utils.py"
PHASE_TIMER = ROOT / "src" / "vulnclaw" / "core" / "phase_timer.py"
SCAN_RUNNER = ROOT / "src" / "vulnclaw" / "runners" / "scan_runner.py"
TEST_FILE = "tests/test_env_selfcheck.py"

VENV_PY = ROOT / "venv" / "Scripts" / "python.exe"
if not VENV_PY.exists():
    VENV_PY = sys.executable

_TMP = Path(os.environ.get("TEMP", "/tmp"))
BACKUPS = {
    PROBE: _TMP / "envmut_probe.py",
    PYPROJECT: _TMP / "envmut_pyproject.toml",
    GUARD: _TMP / "envmut_guard.py",
    SETTINGS: _TMP / "envmut_settings.py",
    RUNNER: _TMP / "envmut_runner.py",
    HTTPX: _TMP / "envmut_http_client.py",
    SETTINGS_CFG: _TMP / "envmut_settings_cfg.py",
    ENV_EXAMPLE: _TMP / "envmut_env_example",
    DEPSCAN: _TMP / "envmut_depscan.py",
    SWEEP: _TMP / "envmut_sweep.py",
    GOV_AUDIT: _TMP / "envmut_gov_audit.py",
    CI_YML: _TMP / "envmut_ci.yml",
    AB_SCRIPT: _TMP / "envmut_ab.py",
    UTILS: _TMP / "envmut_utils.py",
    PHASE_TIMER: _TMP / "envmut_phase_timer.py",
    SCAN_RUNNER: _TMP / "envmut_scan_runner.py",
}

MUTATIONS = [
    (
        "M1_silent_importerror_return",
        "把 E5 scope 的告警还原成静默 pass（契约 1 的目标形态）",
        PROBE,
        "            except ImportError as e:",
        "            except ImportError:\n                pass\n            if False:  # MUTATION",
    ),
    (
        "M2_remove_yarl_declaration",
        "把 yarl 声明注释掉（等价于未声明，契约 2 严级）",
        PYPROJECT,
        '    "yarl>=1.17.0",\n',
        '    # "yarl>=1.17.0",  # MUTATION: 声明被移除\n',
    ),
    (
        "M3_guard_selfcheck_invert_col_offset",
        "守卫自检：模块级判据反向（函数内 import 也被当模块级）",
        GUARD,
        "            if node.col_offset != 0:\n                continue  # 只看模块级",
        "            if node.col_offset == 0:  # MUTATION: 判据反向\n                continue",
    ),
    (
        "M4_guard_selfcheck_empty_exempt",
        "守卫自检：把 EXEMPT 清空（豁免清单失去约束力）",
        GUARD,
        '    "torch": "本机无 NVIDIA GPU，训练/蒸馏路径属有意降级",\n',
        '    "torch_unused_mutation": "x",  # MUTATION: 理由被掏空\n',
    ),
    (
        "M32_phase_timer_swallows_exception",
        "计时器吞掉阶段内异常（改变主流程控制流，违反只加观测）",
        PHASE_TIMER,
        "        try:\n            yield\n        finally:\n",
        "        try:\n            yield\n        except Exception:  # MUTATION: 吞异常，改变主流程控制流\n            return\n        finally:\n",
    ),
    (
        "M33_drop_unattributed_fields",
        "台账不再报 unattributed（26 分钟失踪又被藏起来）",
        PHASE_TIMER,
        '            "unattributed_seconds": unattributed,\n'
        '            "unattributed_pct": unattributed_pct,',
        '            "unattributed_seconds": None,  # MUTATION: 不再暴露\n'
        '            "unattributed_pct": None,',
    ),
    (
        "M34_phase_breakdown_install_removed",
        "scan_runner 不再挂载台账（建了但不进报告 = 等于没有）",
        SCAN_RUNNER,
        "        if not _install_pb(report, _ptimer):",
        "        if False:  # MUTATION: 不再挂载\n            pass\n        elif False:",
    ),
    (
        "M35_phase_marks_removed",
        "scan_runner 去掉全部埋点（台账恒为全 0）",
        SCAN_RUNNER,
        '            _ptimer.add_duration("ai_orchestrate", time.perf_counter() - _ai_t0)',
        '            pass  # MUTATION: 无埋点',
    ),
    (
        "M36_phases_always_listed_removed",
        "未计时阶段不再列出（未计时与耗时为 0 无法区分）",
        PHASE_TIMER,
        "        for name in PHASES:",
        "        for name in [k for k, v in self._durations.items() if v]:  # MUTATION",
    ),
    (
        "M27_archive_roll_drops_files_arg",
        "归档轮转漏传 files（P0 事故根因回归：单轮可涨 121GB）",
        UTILS,
        "        _roll_if_oversize(target, files)",
        "        _roll_if_oversize(target)  # MUTATION: 漏传 files",
    ),
    (
        "M28_archive_oversize_back_to_info",
        "轮转告警退回 logger.info（默认不可见 = 静默撑爆）",
        UTILS,
        "            logger.warning(\n"
        "                \"⚠️ [归档轮转] %s 超 %dMB（现有 %d 字节 + 待追加 %d 字节）\"",
        "            logger.info(  # MUTATION: 退回 INFO 默认看不见\n"
        "                \"[归档轮转] %s 超 %dMB（现有 %d 字节 + 待追加 %d 字节）\"",
    ),
    (
        "M29_prune_rolls_deletes_oversize",
        "轮转包超预算即删（实测会连带丢整批数据）",
        UTILS,
        "        for r in survivors:\n            try:\n                if os.path.getsize(r) > max_bytes:\n                    logger.warning(\n",
        "        for r in survivors:\n            try:\n                if os.path.getsize(r) > max_bytes:\n                    os.remove(r)  # MUTATION: 删了就丢数据\n                    logger.warning(\n",
    ),
    (
        "M30_drop_post_append_budget_check",
        "去掉追加后的预算核对（兜底消失）",
        UTILS,
        "            _enforce_archive_budget(target)",
        "            pass  # MUTATION: 无追加后核对",
    ),
    (
        "M31_archive_failure_back_to_silent",
        "归档失败退回except: pass（计数说已归档、数据其实丢了）",
        UTILS,
        "            _enforce_archive_budget(target)\n"
        "        except Exception as exc:  # noqa: BLE001",
        "            pass  # MUTATION: 无预算核对\n"
        "        except Exception:  # noqa: BLE001  # MUTATION: 退回静默",
    ),
    (
        "M23_ab_back_to_global_latest_report",
        "A/B 脚本改回「全局最新报告」（两个 arm 串号）",
        AB_SCRIPT,
        "        new_files = [p for p in rp.glob(\"report_*.json\") if p.name not in before]",
        "        new_files = sorted(rp.glob(\"report_*.json\"), key=lambda x: x.stat().st_mtime)  # MUTATION",
    ),
    (
        "M24_ab_drop_snapshot",
        "A/B 脚本去掉报告目录快照（无法绑定 arm）",
        AB_SCRIPT,
        "    before = {p.name for p in rp.glob(\"report_*.json\")} if rp.is_dir() else set()",
        "    before = set()  # MUTATION: 无快照",
    ),
    (
        "M25_ab_server_back_to_single_thread",
        "A/B 靶标服务改回单线程 TCPServer（41KB traceback 回归）",
        AB_SCRIPT,
        "class _QuietTCPServer(socketserver.ThreadingTCPServer):",
        "class _QuietTCPServer(socketserver.TCPServer):  # MUTATION",
    ),
    (
        "M26_ab_server_silence_all_errors",
        "A/B 靶标服务静默**所有**异常（真实故障也被藏）",
        AB_SCRIPT,
        "        if isinstance(exc, (ConnectionResetError, BrokenPipeError, ConnectionAbortedError)):\n            return",
        "        return  # MUTATION: 全静默",
    ),
    (
        "M19_bad_markers_drop_no_module_named",
        "_BAD_MARKERS 去掉 no module named（缺依赖又被判可用 = 2026-10-05 事故形态）",
        ROOT / "scripts" / "tool_governance_audit.py",
        '    "no module named", "modulenotfounderror", "importerror",',
        '    "modulenotfounderror", "importerror",  # MUTATION',
    ),
    (
        "M20_probe_removed_from_ci",
        "CI 里去掉 --probe（工具可执行性探针形同没接）",
        ROOT / ".github" / "workflows" / "ci.yml",
        "          python scripts/tool_governance_audit.py --probe \\",
        "          python scripts/tool_governance_audit.py  # MUTATION: 无 --probe",
    ),
    (
        "M21_governance_audit_dropped_from_ci",
        "CI 里整个删掉 tool_governance_audit 调用",
        ROOT / ".github" / "workflows" / "ci.yml",
        "      - name: Tool liveness probe gate (can it really run)",
        "      - name: MUTATION: 工具探针步骤被删",
    ),
    (
        "M22_ci_passes_unrecognized_arg",
        "CI 给审计脚本传它不认的 --report（静默忽略 = 步骤空转）",
        ROOT / ".github" / "workflows" / "ci.yml",
        "          python scripts/tool_governance_audit.py --probe \\",
        "          python scripts/tool_governance_audit.py --probe --report docs/x.md \\",
    ),
    (
        "M17_failopen_proven_without_evidence",
        "FAIL_OPEN_PROVEN 去掉证据（真缺陷被凭空豁免）",
        ROOT / "scripts" / "capability_liveness_sweep.py",
        '    "cross_check": (\n        "modules/vuln_scanner/cross_verify.py:219 无条件设 "',
        '    "cross_check": ("无证据的豁免",\n        "modules/vuln_scanner/cross_verify.py:219 无条件设 "',
    ),
    (
        "M18_sweep_selfcheck_decoupled",
        "普查器自检改回耦合式（假绿风险）",
        ROOT / "scripts" / "capability_liveness_sweep.py",
        '    _probe = tool_available("nmap")',
        "    _probe = None  # MUTATION: 自检与引擎声明耦合",
    ),
    (
        "M16_timeout_uses_getattr_fallback",
        "把显式属性访问改回 getattr 兜底（项目守卫明令禁止）",
        ROOT / "src" / "vulnclaw" / "code" / "dependency_scanner.py",
        "            timeout = int(settings.dependency_scan_timeout_s or 300)",
        '            timeout = int(getattr(settings, "dependency_scan_timeout_s", 0) or 300)',
    ),
    (
        "M12_drop_pyproject_from_denylist",
        "依赖白名单移除 pyproject.toml（现代项目又被打回结构性失效）",
        ROOT / "src" / "vulnclaw" / "code" / "dependency_scanner.py",
        '        "requirements.txt", "pyproject.toml", "uv.lock", "Pipfile",',
        '        "requirements.txt", "Pipfile",',
    ),
    (
        "M13_restore_bare_pip_audit_fallback",
        "恢复 get_tool_path or 裸名（工具缺失又被静默吞）",
        ROOT / "src" / "vulnclaw" / "code" / "dependency_scanner.py",
        '        pip_audit = get_tool_path("pip-audit")\n',
        '        pip_audit = get_tool_path("pip-audit") or "pip-audit"\n',
    ),
    (
        "M14_drop_absolute_path",
        "去掉绝对路径转换（pip-audit 在错误目录找文件）",
        ROOT / "src" / "vulnclaw" / "code" / "dependency_scanner.py",
        "            req_abs = req if os.path.isabs(req) else os.path.join(path, req)\n"
        "            cmd = [pip_audit, \"-r\", req_abs, \"-f\", \"json\"]",
        "            cmd = [pip_audit, \"-r\", req, \"-f\", \"json\"]  # MUTATION",
    ),
    (
        "M15_hardcode_timeout_back_to_120",
        "把 timeout 硬编码回 120s（静默截断）",
        ROOT / "src" / "vulnclaw" / "code" / "dependency_scanner.py",
        "    def __init__(self, timeout: int = 0):",
        "    def __init__(self, timeout: int = 120):  # MUTATION",
    ),
    (
        "M9_safe_profile_loses_footprint_guard",
        "safe 档不再关掉端口扫描/子域名枚举（残留兜底失效）",
        ROOT / "src" / "vulnclaw" / "config" / "settings.py",
        "            self.enable_port_scan = False\n"
        "            self.enable_subdomain_enum = False",
        "            pass  # MUTATION: safe 档不再兜底",
    ),
    (
        "M10_env_example_drops_switch_docs",
        ".env.example 删掉 ENABLE_* 说明（残留复发）",
        ROOT / ".env.example",
        "#ENABLE_SAST=true             # 代码审计",
        "# MUTATION: ENABLE_SAST 说明被删",
    ),
    (
        "M11_denylist_docs_removed",
        ".env.example 删掉 TOOL_DENYLIST 说明（禁用又变回'缺口'）",
        ROOT / ".env.example",
        "#TOOL_DENYLIST=",
        "# MUTATION: TOOL_DENYLIST 说明被删",
    ),
    (
        "M7_httpx_degrade_silent",
        "http_client 降级路径不再告警（静默失能回归）",
        ROOT / "src" / "vulnclaw" / "core" / "http_client.py",
        "            logger.warning(\n"
        "                \"⚠️ [HTTP2] httpx 未安装 ⇒ HTTP/2 路径已关闭，\"",
        "            logger.debug(  # MUTATION: 降级不再告警\n"
        "                \"[HTTP2] httpx 未安装 ⇒ HTTP/2 路径已关闭，\"",
    ),
    (
        "M8_missing_global_stmt",
        "删掉 global 声明（UnboundLocalError ⇒ 告警永不触发）",
        ROOT / "src" / "vulnclaw" / "core" / "http_client.py",
        "        global _HTTPX_MISSING_WARNED\n",
        "",
    ),
    (
        "M6_runner_swallows_disabled_sast",
        "runner 里 SAST 关闭不再 errors.append（第三重缺陷回归）",
        ROOT / "src" / "vulnclaw" / "runners" / "code_audit_runner.py",
        "            errors.append(_msg)",
        "            pass  # MUTATION: 不再 errors.append（缺陷回归）",
    ),
    (
        "M5_sast_switch_not_discoverable",
        "让 enable_sast 不可读（契约 3）",
        SETTINGS,
        "    enable_sast: bool = Field(",
        "    enable_sast_renamed_probe: bool = Field(",
    ),
]


def _read(p: Path) -> str:
    """统一按 LF 读入 —— ⚠️ 必须归一化换行（Windows 源码是 CRLF，
    而变异锚点里写 LF ⇒ `old not in original` 永远为假 ⇒ 全部 SKIP。
    SKIP 是最危险的结果：看起来像"变异无效"，实际是"根本没测"。

    2026-10-06 实测：M7（http_client 降级告警）因此一直 SURVIVED，
    被误读成"守卫无效"，实际是锚点根本没命中。
    """
    return p.read_text(encoding="utf-8").replace("\r\n", "\n")


def _write(p: Path, text: str) -> None:
    """写回时保持原文件换行风格（避免产生 git 伪改动）。"""
    raw = p.read_bytes()
    nl = "\r\n" if b"\r\n" in raw else "\n"
    body = text.replace("\r\n", "\n")
    p.write_bytes(body.replace("\n", nl).encode("utf-8"))


#: 本脚本的变异会改`src/vulnclaw/{code,config,core}/`，
#: 而**抓这些改动的守卫不只在本文件里**：
#:   · tests/test_core_imports.py —— 禁 getattr 兜底、幽灵配置、死配置等
#:   · tests/test_tool_governance.py —— 工具治理
#:   · tests/test_tool_path_resolution.py —— get_tool_path（改 core/utils 时）
#: ⚠️ 2026-10-06 实测踩坑：只跑 TEST_FILE 时，M16（改回 getattr 兜底）
#:    **SURVIVED** —— 因为抓它的是 test_core_imports 里的棘轮守卫，
#    根本没被执行到。⇒ 变异验证**必须覆盖所有相关守卫文件**，
#    否则「SURVIVED」会被误读成"守卫无效"，而真相是"守卫没跑"。
_GUARD_FILES = [
    TEST_FILE,
    "tests/test_core_imports.py",
    "tests/test_archive_budget.py",
    "tests/test_phase_breakdown.py",
    "tests/test_tool_governance.py",
    "tests/test_tool_path_resolution.py",
]


def run_tests() -> tuple[int, str]:
    proc = subprocess.run(
        [str(VENV_PY), "-m", "pytest", *_GUARD_FILES, "-q", "-p", "no:warnings", "--tb=no"],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    return proc.returncode, (proc.stdout or "")[-1200:]


def restore_all(backups: dict[Path, Path], originals: dict[Path, str]) -> bool:
    ok = True
    for f in backups:
        f.write_text(originals[f], encoding="utf-8")
    for f, b in backups.items():
        if f.read_bytes() != b.read_bytes():
            shutil.copy2(b, f)
            print(f"  ↻ {f.relative_to(ROOT)} 行尾被改，已按备份字节还原")
        same = f.read_bytes() == b.read_bytes()
        print(f"  {'✅' if same else '❌'} {f.relative_to(ROOT)}")
        if not same:
            ok = False
    return ok


def main() -> int:
    for f, b in BACKUPS.items():
        if not f.exists():
            print(f"❌ 目标文件不存在：{f}")
            return 2
        shutil.copy2(f, b)
    originals = {f: _read(f) for f in BACKUPS}

    results: list[tuple[str, str, str]] = []
    restore_ok = True
    try:
        print("=" * 74)
        print("基线（未变异）")
        print("=" * 74)
        rc, out = run_tests()
        tail = out.strip().splitlines()[-1] if out.strip() else "(no output)"
        print(f"基线退出码={rc}  {tail}")
        baseline_green = rc == 0
        if not baseline_green:
            print("❌ 基线就红 ⇒ 变异无意义，先修基线")
        else:
            print("✅ 基线绿（可作为对照）")

        for name, desc, target, old, new in MUTATIONS:
            original = originals[target]
            if old not in original:
                results.append((name, desc, "SKIP"))
                print(f"\n[{name}] {desc}\n  ⛔ 锚点未命中 ⇒ 变异**根本没执行**，结论无效！")
                continue
            mutated = original.replace(old, new, 1)
            # ⚠️ 语法检查必须按文件类型分流（2026-10-06 实测翻车）：
            #   拿 tomllib 能解析的 pyproject.toml 去 ast.parse ⇒ 必然报
            #   "cannot assign to expression"，被误判成 INVALID。
            try:
                if target.suffix in (".yml", ".yaml"):
                    pass  # 纯文本
                elif target.suffix == ".py" and target.name == "capability_liveness_sweep.py":
                    ast.parse(mutated)  # 语法层面必须有效
                elif target.suffix in (".example",) or target.name == ".env.example":
                    pass  # 纯文本，无需语法校验
                elif target.suffix == ".toml":
                    tomllib.loads(mutated)
                else:
                    ast.parse(mutated)
            except Exception as e:  # noqa: BLE001 - 变异体检脚本：单个变异体异常记为 INVALID，不中断整批
                results.append((name, desc, "INVALID"))
                print(f"\n[{name}] {desc}\n  ❌ 语法错误: {type(e).__name__}: {e}")
                continue
            if mutated == original:
                results.append((name, desc, "INVALID"))
                print(f"\n[{name}] {desc}\n  ❌ replace 未生效")
                continue

            target.write_text(mutated, encoding="utf-8")
            try:
                probe_line = next((x for x in new.splitlines() if x.strip()), "")
                landed = bool(probe_line) and probe_line.strip()[:50] in _read(target)
                rc, out = run_tests()
                killed = rc != 0
                status = "KILLED ✅" if killed else "SURVIVED ❌"
                results.append((name, desc, status))
                print(f"\n[{name}] {desc}")
                print(f"  落地={landed}  退出码={rc}  {status}")
                if not killed:
                    print("  ⛔ 守卫未抓住该变异 ⇒ 该守卫无效，必须修")
            finally:
                _write(target, originals[target])
    finally:
        print("\n" + "=" * 74)
        print("还原自检")
        print("=" * 74)
        restore_ok = restore_all(BACKUPS, originals)
        for b in BACKUPS.values():
            b.unlink(missing_ok=True)
        if not restore_ok:
            print("  ⛔ 源码未完全还原！请 `git checkout --` 后重跑。")

    print("\n" + "=" * 74)
    print("变异验证汇总")
    print("=" * 74)
    if not restore_ok:
        print("  ❌ 源码未还原，结论不可信（退出码 2）")
        return 2
    killed_n = sum(1 for r in results if r[2].startswith("KILLED"))
    for name, desc, status in results:
        print(f"  {status:12s} {name:36s} {desc}")
    print(f"\n  KILLED {killed_n}/{len(results)}")
    if killed_n == len(results) and baseline_green:
        print("  ✅ 全部变异被抓住 ⇒ 环境自检守卫真实有效")
        return 0
    print("  ❌ 存在未被抓住的变异 / 基线异常 ⇒ 守卫需返工")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())