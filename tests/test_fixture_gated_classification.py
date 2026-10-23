"""守卫：fixture 健康检查的 `GATED(danger)` 分类。

背景（2026-10-11）：P0 知识库闸门 fail-closed 后，
`llm_agent_injection::kb_unauth_write_accepted`（`expect: positive`，依赖 KB 写入探测）
在闸门关闭时未检出 ⇒ 被判成「假正例」⇒ 全绿基线永久为红。

修法不是放宽判据，而是**新增第三类**：因安全闸门关闭而故意没跑的 case
既不算 BAD、也不算 KNOWN(oracle)，单列 `GATED(danger)` 保持可见。

⚠️ 本守卫全部**真调** `scripts/fixture_health_check.py` 的 `main()`，
不做源码文本匹配 —— 文本匹配会被改注释骗过（本项目已因此栽过多次）。
"""
import io
import logging
import os
import subprocess
import sys
from contextlib import redirect_stdout
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_SCRIPTS = _ROOT / "scripts"
_REPORT = _ROOT / "_runtime_cache" / "verify" / "_gated_guard_report.md"

sys.path.insert(0, str(_SCRIPTS))
sys.path.insert(0, str(_ROOT / "src"))


def _run_health_check(allow_write: bool, only: str = "llm_agent_injection"):
    """真调 `main()`，返回 (exit_code, 汇总行, GATED 明细行列表)。

    ⚠️ `allow_write=True` 必须**完整**打开写级闸门：分级开关 + **退出合规硬上限**。
    只开 `danger_level_write_allow` 不足以放行（2026-10-11 起合规是硬上限），
    这正是生产上 `--dangerous` + 双因子走的那条路。
    """
    import fixture_health_check as fhc
    from vulnclaw.config import settings as settings_mod
    from vulnclaw.core.danger_guard import guard

    settings_mod.danger_level_write_allow = allow_write
    settings_mod.dangerous_mode = "deny"       # 显式钉死，不依赖环境默认值
    guard.set_compliance(not allow_write)     # 合规上限：开⇒退，放行⇒恢复

    old_argv = sys.argv
    sys.argv = ["fixture_health_check", "--only", only, "--quiet",
                "--report", str(_REPORT)]
    buf = io.StringIO()
    try:
        with redirect_stdout(buf):
            rc = fhc.main()
    except SystemExit as exc:      # argparse 正常退出路径
        rc = exc.code
    finally:
        sys.argv = old_argv

    text = buf.getvalue()
    summary = next((ln for ln in text.splitlines()
                    if ln.startswith("FIXTURE_CASES=")), "")
    gated = [ln.strip() for ln in text.splitlines()
             if ln.strip().startswith("GATED(danger)")]
    return rc, summary, gated


@pytest.fixture(autouse=True)
def _restore_settings():
    """settings、`guard`、**logging.disable** 都是**进程级单例** —— 必须逐个测试恢复，否则串批污染。

    ⚠️ `logging.disable` 是 2026-10-12 补的：`fixture_health_check.main()` 在
    `scripts/fixture_health_check.py:72` 调 `logging.disable(logging.CRITICAL)` 且**不还原**，
    pytest 9.1.1 的 `catching_logs` 不重置它 ⇒ 同进程后续任何用 `caplog` 的测试都会**收不到任何记录**
    （`tests/test_re_disasm.py:550`/`:682`、`tests/test_tool_health.py:146` 三处受害，全量跑必红）。
    写法对齐 `tests/test_generated_reports_guard.py:221/:236` 的既有修法。
    """
    from vulnclaw.config import settings as settings_mod
    from vulnclaw.core.danger_guard import guard
    old_allow = settings_mod.danger_level_write_allow
    old_mode = settings_mod.dangerous_mode
    old_compliance = guard.compliance
    saved_disable = logging.root.manager.disable
    yield
    settings_mod.danger_level_write_allow = old_allow
    settings_mod.dangerous_mode = old_mode
    guard.set_compliance(old_compliance)
    logging.disable(saved_disable)


class TestGatedNotCountedAsBad:
    """闸门关闭 ⇒ 未检出**不得**判成假正例。"""

    def test_gate_closed_yields_no_bad(self):
        rc, summary, gated = _run_health_check(allow_write=False)
        assert "BAD=0" in summary, f"闸门关闭时不应有 BAD（gate 语义）: {summary}"
        assert rc == 0, f"闸门关闭时退出码应为 0，实际 {rc}"

    def test_gate_closed_records_gated_entry(self):
        """⚠️ 反向断言：**必须真的被记进 GATED**，不能悄悄消失。

        把它改成"直接跳过、不记录"就会让「因策略没跑」这件事不可见
        ⇒ 那正是本仓头号缺陷族「静默」。"""
        _, summary, gated = _run_health_check(allow_write=False)
        assert "GATED=1" in summary, f"应有 1 条 GATED 记录: {summary}"
        assert len(gated) == 1, f"GATED 明细应有 1 条，实际 {len(gated)}"
        assert "kb_unauth_write_accepted" in gated[0], gated[0]
        assert "write" in gated[0], f"应写明缺的是哪个档位: {gated[0]}"

    def test_case_still_counted_in_totals(self):
        """`GATED` 的 case **仍计入** CASES/POSITIVE（口径不变，便于跨期比较）。"""
        _, summary, _ = _run_health_check(allow_write=False)
        assert "FIXTURE_CASES=3" in summary, summary
        assert "POSITIVE=2" in summary, summary


class TestGateOpenRunsForReal:
    """闸门开启 ⇒ 该 case **真跑**，且应被检出（不是被跳过）。"""

    def test_gate_open_has_no_gated_entry(self):
        _, summary, gated = _run_health_check(allow_write=True)
        assert "GATED=0" in summary, f"闸门开启时不应有 GATED: {summary}"
        assert gated == [], gated

    def test_gate_open_still_passes(self):
        """闸门开 ⇒ 真跑一遍必须通过（否则说明 GATED 掩盖了真实缺陷）。"""
        rc, summary, _ = _run_health_check(allow_write=True)
        assert "BAD=0" in summary, summary
        assert rc == 0, f"闸门开启时应全绿，实际 {rc}"


class TestGateFailsClosed:
    """判定系统不可用 ⇒ fail-closed（视为不允许），不得 fail-open。"""

    def test_danger_helper_fails_closed(self, monkeypatch):
        import fixture_health_check as fhc

        # 让 `core.tool_registry.is_danger_allowed` 不可导入 ⇒ 必须返回 False
        monkeypatch.setitem(sys.modules, "vulnclaw.core.tool_registry", None)
        assert fhc._danger_allowed("write") is False, (
            "危险动作判定不可用时**必须** fail-closed（返回 False）"
            "—— fail-open 会让高危 case 在无授权下被跑"
        )

    def test_helper_is_used_not_a_second_gauge(self):
        """🔴 守卫 `_danger_allowed` **必须复用** tool_registry 的唯一入口。

        若改成自己读 settings 拼条件，就会出现第二套口径
        ⇒ 判「闸门开着」而引擎实际 fail-closed（头号缺陷族「声明≠接线」）。

        ⚠️ 2026-10-11 **自查修正**：本条原先是
        `assert "is_danger_allowed" in inspect.getsource(...)` —— 子串判据。
        缺陷：把调用改名后仍能骗过（`import is_danger_allowed as _f` 后调 `_f`，
        源里仍有 `is_danger_allowed` 这个串）⇒ **与本项目反复批的"文本冒充行为"同族**，
        而我自己正是今天批 DSH 这条的人。⇒ 改为 **AST**：判「函数体里真的调用了
        从 `tool_registry` 导入的那个名字」。
        """
        import ast
        import inspect
        import textwrap

        import fixture_health_check as fhc
        tree = ast.parse(textwrap.dedent(
            inspect.getsource(fhc._danger_allowed)))
        fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef))

        # ① 函数体里必须真的**调用**（Call）了某个名字，而不是只提到它
        called_names = set()
        for node in ast.walk(fn):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)):
                called_names.add(node.func.id)

        # ② 该名字必须来自 `vulnclaw.core.tool_registry` 的导入
        imported = set()
        for node in ast.walk(fn):
            if isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if "tool_registry" in mod:
                    imported |= {a.asname or a.name for a in node.names}

        assert imported & called_names, (
            f"_danger_allowed 没有调用 tool_registry 的唯一分级入口："
            f"调用了 {sorted(called_names)}，导入的 {sorted(imported)}"
            " ⇒ 出现第二套口径（声明≠接线）"
        )

        # ③ 反向：不得自己读 settings.compliance_mode（AST 判据，不含 docstring）
        settings_reads = [
            n.attr for n in ast.walk(fn)
            if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)
            and n.value.id == "settings"
        ]
        assert "compliance_mode" not in settings_reads, (
            f"不能用 settings.compliance_mode 判定（实际读了 {settings_reads}）"
            " —— 它只是启动时的配置快照，`guard.set_compliance(False)` 不会回写它"
            " ⇒ 会与运行时脱节"
        )

class TestFixtureDeclaresRequirement:
    """fixture 用例必须**显式声明**依赖哪个危险档位（不能靠引擎名硬编码）。"""

    def test_yaml_declares_requires_danger_level(self):
        import yaml
        p = _ROOT / "tests" / "fixtures" / "engines" / "llm_agent_injection.yaml"
        spec = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        cases = {c.get("id"): c for c in (spec.get("cases") or [])}
        assert "kb_unauth_write_accepted" in cases, "用例不见了"
        req = cases["kb_unauth_write_accepted"].get("requires_danger_level")
        assert req == "write", (
            f"该 case 必须声明 requires_danger_level: write，实际 {req!r}"
            "—— 漏声明会让它被误判成假正例"
        )

    def test_other_cases_do_not_claim_gate(self):
        """反向：只有真正依赖写动作的 case 才声明（别把闸门当万能借口）。"""
        import yaml
        p = _ROOT / "tests" / "fixtures" / "engines" / "llm_agent_injection.yaml"
        spec = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        for case in spec.get("cases") or []:
            if case.get("id") == "kb_unauth_write_accepted":
                continue
            assert "requires_danger_level" not in case, (
                f"{case.get('id')} 声明了 requires_danger_level，"
                "但它并不执行写动作 ⇒ 会把真缺陷藏进 GATED"
            )


if __name__ == "__main__":       # 手动跑时输出可读报告
    for allow in (False, True):
        print(f"--- allow_write={allow} ---")
        print(_run_health_check(allow))