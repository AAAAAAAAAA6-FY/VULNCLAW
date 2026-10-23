"""守卫：`is_danger_allowed()` 必须把合规模式当**硬上限**（不得被分级开关绕过）。

背景（2026-10-11 修的真实缺口）：`tool_registry.is_danger_allowed()` 原先**只**读
settings（`danger_level_write_allow` / `dangerous_mode`），于是设
`DANGER_LEVEL_WRITE_ALLOW=1` 会在 `COMPLIANCE_MODE=true`（**默认值**）时
**单方面绕过合规上限** —— 而 `DangerGuard.require_approval()` 明确把合规当作
「无论 `--dangerous` / allow 清单都一律拒绝」的硬上限。
两套判据口径不一致 = 合规上限可被绕过，方向是**更危险**而不是更安全。

⚠️ 全部断言**真调** `is_danger_allowed()`，不做源码文本匹配。
"""
import ast
import inspect
import sys
import textwrap
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_ROOT / "src"))


@pytest.fixture(autouse=True)
def _restore_singletons():
    """`settings` 与 `danger_guard.guard` 都是**进程级单例**，逐测试恢复防串批。"""
    from vulnclaw.config import settings as settings_mod
    from vulnclaw.core.danger_guard import guard
    snap = (settings_mod.danger_level_write_allow,
            settings_mod.danger_level_destructive_allow,
            settings_mod.dangerous_mode, guard.compliance)
    yield
    (settings_mod.danger_level_write_allow,
     settings_mod.danger_level_destructive_allow,
     settings_mod.dangerous_mode) = snap[:3]
    guard.set_compliance(snap[3])


def _levels():
    from vulnclaw.core.tool_registry import is_danger_allowed
    return {lv: is_danger_allowed(lv)
            for lv in ("read", "write", "destructive")}


class TestComplianceIsHardCeiling:
    """核心：合规在生效时，**任何**分级开关都不得放行写级/破坏级动作。"""

    def test_write_switch_cannot_bypass_compliance(self):
        """🔴 回归防护：`DANGER_LEVEL_WRITE_ALLOW=1` + 合规仍开 ⇒ write 必须被拒。

        这正是修复前的漏洞（当时返回 True）。"""
        from vulnclaw.config import settings as s
        from vulnclaw.core.danger_guard import guard
        s.danger_level_write_allow = True
        s.dangerous_mode = "deny"
        guard.set_compliance(True)
        got = _levels()
        assert got["write"] is False, (
            f"分级开关绕过了合规上限：{got} ⇒ 合规形同虚设"
        )

    def test_destructive_switch_cannot_bypass_compliance(self):
        from vulnclaw.config import settings as s
        from vulnclaw.core.danger_guard import guard
        s.danger_level_destructive_allow = True
        s.dangerous_mode = "deny"
        guard.set_compliance(True)
        assert _levels()["destructive"] is False, (
            f"破坏级开关绕过了合规上限：{_levels()}"
        )

    def test_dangerous_mode_allow_cannot_bypass_compliance(self):
        """`dangerous_mode=allow` 是**另一条**放行路径，同样不得越过合规上限。

        （用户实测过的坑：`--dangerous` 会被合规上限完全覆盖 ⇒ 空开关。）"""
        from vulnclaw.config import settings as s
        from vulnclaw.core.danger_guard import guard
        s.dangerous_mode = "allow"
        guard.set_compliance(True)
        assert _levels()["write"] is False, (
            f"dangerous_mode=allow 绕过了合规上限：{_levels()}"
        )

    def test_read_is_unaffected_by_compliance(self):
        """反向：合规**只**拦写级/破坏级。只读探测不需要授权（否则等于全面停摆）。"""
        from vulnclaw.core.danger_guard import guard
        from vulnclaw.config import settings as s
        s.danger_level_write_allow = False
        guard.set_compliance(True)
        assert _levels()["read"] is True, f"只读被合规误伤：{_levels()}"
        guard.set_compliance(False)
        assert _levels()["read"] is True, f"只读被合规误伤：{_levels()}"


class TestComplianceExitRestoresWrite:
    """退出合规后（`--dangerous` + 双因子走的那条路）写级动作**必须**能放行。

    ⚠️ 没有这条，修合规缺口就会变成「把能力焊死」——
    本仓有过 `is_danger_allowed()` 把整个工具拦成**假集成**的先例。"""

    def test_write_allowed_after_compliance_exit(self):
        from vulnclaw.config import settings as s
        from vulnclaw.core.danger_guard import guard
        s.danger_level_write_allow = True
        s.dangerous_mode = "deny"
        guard.set_compliance(False)
        assert _levels()["write"] is True, (
            f"退出合规后 write 仍被拦：{_levels()} ⇒ 能力被焊死"
        )

    def test_destructive_still_blocked_when_its_switch_off(self):
        """退出合规 ≠ 全放开：破坏级还要看它自己的开关。"""
        from vulnclaw.config import settings as s
        from vulnclaw.core.danger_guard import guard
        s.danger_level_write_allow = True
        s.danger_level_destructive_allow = False
        guard.set_compliance(False)
        got = _levels()
        assert got["write"] is True, got
        assert got["destructive"] is False, (
            f"破坏级在自身开关关闭时仍被放行：{got}"
        )


class TestUsesRuntimeStateNotStaleSettings:
    """🔴 关键实现约束：必须查**运行时** `guard`，不能查 `settings.compliance_mode`。

    `scan_main.py:984` 的 `--dangerous` + 双因子走 `guard.set_compliance(False)`
    —— 只改运行时实例、**不回写 settings**。
    查 settings 会看不到这条路径 ⇒ 合规判定与真实运行时状态脱节。
    """

    def test_helper_reads_guard_not_settings(self):
        """🔴 必须读运行时 `guard`，不能读 `settings.compliance_mode`。

        `scan_main.py:984` 的 `--dangerous` + 双因子走 `guard.set_compliance(False)`
        —— 只改运行时实例、**不回写 settings**。查 settings 会看不到这条路径。

        ⚠️ 用 **AST** 判定，不能用 `"settings.compliance_mode" not in src` 这种文本断言
        —— 本函数的**文档字符串里就写着这个串**（解释为什么不能用它），
        文本断言会自己把自己判红（本项目已因此栽过多次）。
        """
        from vulnclaw.core import tool_registry
        tree = ast.parse(textwrap.dedent(inspect.getsource(
            tool_registry._compliance_blocks_writes)))
        fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef))

        # 真的读了 `guard.compliance`？
        guard_attrs = {n.attr for n in ast.walk(fn)
                       if isinstance(n, ast.Attribute)
                       and isinstance(n.value, ast.Name) and n.value.id == "guard"}
        assert "compliance" in guard_attrs, (
            f"必须读运行时 `guard.compliance`，实际读了 guard.{sorted(guard_attrs) or '无'}"
        )

        # 真的读了 `settings.compliance_mode`？（AST 层面，不含文档字符串）
        settings_attrs = [
            n.attr for n in ast.walk(fn)
            if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)
            and n.value.id == "settings"
        ]
        assert "compliance_mode" not in settings_attrs, (
            f"不能用 `settings.compliance_mode` 判定（实际读了 {settings_attrs}）"
            "—— 它只是启动时的配置快照，`guard.set_compliance(False)` 不会回写它"
            "⇒ 会与运行时脱节"
        )

    def test_helper_fails_closed(self, monkeypatch):
        from vulnclaw.core import tool_registry
        # 让 danger_guard 不可导入 ⇒ 必须 fail-closed（视为合规在生效）
        monkeypatch.setitem(sys.modules, "vulnclaw.core.danger_guard", None)
        assert tool_registry._compliance_blocks_writes() is True, (
            "拿不到运行时合规状态时**必须** fail-closed（返回 True）"
            "—— fail-open 会让高危动作在未知状态下被放行"
        )

    def test_is_danger_allowed_source_has_no_bare_settings_only_gate(self):
        """AST 口径：函数体必须调用 `_compliance_blocks_writes()`。

        ⚠️ 不能用「源码里有没有那个字符串」这种文本断言 ——
        它被注释引用也会命中（本项目已因此栽过多次）。
        """
        from vulnclaw.core import tool_registry
        tree = ast.parse(inspect.getsource(tool_registry.is_danger_allowed))
        called = {n.func.id for n in ast.walk(tree)
                  if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
        assert "_compliance_blocks_writes" in called, (
            f"is_danger_allowed 的函数体没有调用合规判定（实际调用={sorted(called)}）"
            "⇒ 合规上限形同虚设"
        )