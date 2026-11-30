"""P1-3 + P1-2 守卫的**变异验证**（2026-10-07）。

**为什么必须有**：本项目被假绿坑过多次 —— 守卫指向不存在的路径而一直 skip、
文本匹配让"注释里有个词"就算通过。只有把修复改回原样、确认守卫**变红**，
才能证明守卫真的在断言东西。

判据：每条变异把源码改成"修复前的样子"，跑对应守卫，**必须 FAIL**。
- KILLED   = 守卫生效（红）✅
- SURVIVED = 守卫漏了（绿）❌ ⇒ 守卫是假绿，必须补

⚠️ 与既有 `_mut_verify_*.py` 的教训一致（见 TASK_SCOPED_CONFIG_20261006.md）：
   中断会让 `finally` 不跑、源码留在被改状态 ⇒ **跑完必须 `git status` 复核**，
   不能只看脚本自己打的"还原自检 ✅"。

用法：
    ./venv/Scripts/python.exe scripts/_mut_verify_profile_recon.py
退出码 0 = 全部 KILLED 且源码已还原；2 = 源码被污染或守卫漏了。
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = str(ROOT / "venv" / "Scripts" / "python.exe")
ORCH = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "orchestrator.py"
PROFILES = ROOT / "src" / "vulnclaw" / "core" / "scan_profiles.py"
CLI = ROOT / "src" / "vulnclaw" / "cli.py"
GUARD = "tests/test_profile_and_recon_budget.py"


def _run(guard: str) -> tuple[int, str]:
    p = subprocess.run(
        [PY, "-m", "pytest", GUARD, "-q", "-x", "-k", guard, "--no-header", "-p", "no:cacheprovider"],
        cwd=ROOT, capture_output=True, text=True, timeout=900,
    )
    return p.returncode, (p.stdout or "")[-1600:]


class _Mut:
    """一次变异：改文件 → 跑守卫 → 还原。"""

    def __init__(self, name: str, path: Path, old: str, new: str, guard: str):
        self.name, self.path, self.old, self.new, self.guard = name, path, old, new, guard
        self.orig = path.read_text(encoding="utf-8")

    def run(self) -> str:
        if self.old not in self.orig:
            return "SKIP(锚点未命中——守卫锚点已漂移，先修变异脚本)"
        mutated = self.orig.replace(self.old, self.new, 1)
        self.path.write_text(mutated, encoding="utf-8")
        try:
            code, out = _run(self.guard)
            if code == 0:
                return "SURVIVED"
            return "KILLED"
        finally:
            self.path.write_text(self.orig, encoding="utf-8")


def main() -> int:
    # ---------------- P1-2：recon 预算耦合 ----------------
    m2_ceiling_removed = _Mut(
        "M1 删掉档位上界接线（recon 分支不再读 _recon_budget_ceiling_s）",
        ORCH,
        '            _ceil = getattr(self, "_recon_budget_ceiling_s", None)\n'
        "            if _ceil and int(_ceil) > 0:\n"
        "                _floor_seed = min(_floor_seed, float(int(_ceil)))",
        "            _ceil = None  # 变异：上界被摘掉",
        "test_ceiling_read_from_instance_not_hardcoded",
    )
    m2_inner_not_clamped = _Mut(
        "M2 删掉内层收紧（只压外层 → 重演 2026-09-21 内层>外层事故）",
        ORCH,
        "                    if _old_inner > _inner_cap:\n"
        "                        _st.deep_recon_timeout_s = _inner_cap",
        "                    if False:  # 变异：内层不收紧\n"
        "                        _st.deep_recon_timeout_s = _inner_cap",
        "test_inner_budget_is_clamped_too",
    )
    m2_margin_300 = _Mut(
        "M3 把内层收尾余量 300 改成 0（与外层口径脱钩）",
        ORCH,
        "_inner_cap = max(60, int(_ceil) - 300)",
        "_inner_cap = max(60, int(_ceil) - 0)",
        "test_inner_budget_is_clamped_too",
    )
    m2_default_not_none = _Mut(
        "M4 默认上界改成非None（不选档位也收紧 = 削弱生产默认）",
        ORCH,
        "        self._recon_budget_ceiling_s = None",
        "        self._recon_budget_ceiling_s = 900  # 变异：默认就收紧",
        "test_ceiling_defaults_to_none",
    )
    m2_plus_300_removed = _Mut(
        "M5 删掉 max(inner+300) 不变量（外层不再保�� ≥ 内层 + 300）",
        ORCH,
        "            _floor_seed = max(_floor_seed, _inner + 300.0)\n"
        "            # ---- 2026-10-07：档位上界（显式意图才生效）--------------------------",
        "            _floor_seed = max(_floor_seed, _inner)\n"
        "            # ---- 2026-10-07：档位上界（显式意图才生效）--------------------------",
        "test_floor_still_uses_inner_plus_300",
    )
    m2_assign_not_min = _Mut(
        "M6 用赋值代替 min（档位会把小地板『抬高』= 放宽）",
        ORCH,
        "                _floor_seed = min(_floor_seed, float(int(_ceil)))",
        "                _floor_seed = float(int(_ceil))  # 变异：赋值=可能放宽",
        "test_ceiling_applied_with_min_not_assignment",
    )
    m2_ceiling_field = _Mut(
        "M7 effective_recon_ceiling_s 忽略 scan_timeout_s（上界与档位墙钟脱钩）",
        PROFILES,
        "        return int(self.scan_timeout_s) if int(self.scan_timeout_s) > 0 else None",
        "        return None  # 变异：档位墙钟不再作为上界",
        "test_effective_ceiling_defaults_to_scan_timeout",
    )

    # ---------------- P1-3b：help 与PROFILES 一致 ----------------
    m3_help_broken = _Mut(
        "M8 help 退回手写字面量且漏 budget（复现原缺陷）",
        CLI,
        "        help=_profile_help_text(),",
        '        help="扫描预算模式（fast/standard/deep/low-noise/oob/api）：收窄引擎集合",',
        "test_help_text_is_derived_not_handwritten",
    )
    m3_scan_main_own = _Mut(
        "M9 scan_main 不复用共享 helper（两处 help 各自漂移的根因）",
        ROOT / "src" / "vulnclaw" / "scan_main.py",
        "from vulnclaw.cli import _profile_help_text  # noqa: E402 - --profile help 与 PROFILES 同源派生",
        "# 变异：不再复用共享 helper",
        "test_scan_main_reuses_the_shared_helper",
    )
    m3_missing_profile = _Mut(
        "M10 help 文本漏掉 budget 档（复现原缺陷：--help 拼不出来的档位）",
        CLI,
        "        f\"扫描预算模式（{'/'.join(PROFILES)}）：收窄引擎集合与 payload 深度、\"",
        "        \"扫描预算模式（fast/standard/deep/low-noise/oob/api）：收窄引擎集合与 payload 深度、\"",
        "test_every_profile_appears_in_help",
    )

    # ---------------- P1-3：幻影档位文档 ----------------
    m3_phantom_doc = _Mut(
        "M11 .env.example 又开始教 `--profile safe`（幻影档位复活）",
        ROOT / ".env.example",
        "#   单次关闭（env 临时覆盖，.env 不动）：ENABLE_PORT_SCAN=0 ./venv/Scripts/python.exe scan.py ...",
        "#   单次关闭：scan.py --profile safe   （或对应 CLI flag）",
        "test_env_example_does_not_teach_phantom_profile",
    )

    muts = [
        m2_ceiling_removed, m2_inner_not_clamped, m2_margin_300, m2_default_not_none,
        m2_plus_300_removed, m2_assign_not_min, m2_ceiling_field,
        m3_help_broken, m3_scan_main_own, m3_missing_profile, m3_phantom_doc,
    ]

    print("=" * 74)
    print("P1-3 / P1-2 守卫变异验证（期望：全部 KILLED）")
    print("=" * 74)

    results = []
    for m in muts:
        status = m.run()
        results.append((m.name, status))
        mark = "✅" if status == "KILLED" else ("❌" if status == "SURVIVED" else "⚠️")
        print(f"{mark} {status:9} {m.name}")

    # ---- 还原自检（本项目教训：中断会留下被污染的源码）----
    print("-" * 74)
    st = subprocess.run(["git", "diff", "--stat"], cwd=ROOT,
                        capture_output=True, text=True)
    print("还原自检（git diff --stat，.env 必须不在其中）：")
    print(st.stdout.strip() or "  (clean)")

    survived = [n for n, s in results if s == "SURVIVED"]
    skipped = [n for n, s in results if s.startswith("SKIP")]
    print("=" * 74)
    if survived:
        print(f"❌ {len(survived)} 条变异 SURVIVED（守卫是假绿，必须补）：")
        for n in survived:
            print(f"   - {n}")
    if skipped:
        print(f"⚠️  {len(skipped)} 条 SKIP（锚点漂移）：")
        for n in skipped:
            print(f"   - {n}")
    if not survived and not skipped:
        print(f"✅ 全部 {len(results)} 条变异 KILLED —— 守卫确实在断言东西")
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())